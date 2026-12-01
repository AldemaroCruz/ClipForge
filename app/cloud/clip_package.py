"""Authenticated, bounded ZIP streams from generation-pinned clip versions."""
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
import hashlib
import json
import re
from time import monotonic
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from fastapi import HTTPException
from requests import RequestException

from ..auth_db import get_engine
from . import clip_captions, publication, repository as repo, storage

MAX_CLIPS = 30
MAX_BYTES = 128 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024
STREAM_SECONDS = 150
OBJECT_TIMEOUT = (5, 15)
SELECTION = re.compile(r"(clip_[0-9]{2}\.mp4):([1-9][0-9]{0,9}):([a-f0-9]{32}(?:[a-f0-9]{32})?)")
EXPORT_SELECTION = re.compile(r"export:([a-f0-9]{32}):([1-9][0-9]{0,18})")
DOCUMENT_ID = re.compile(r"[a-f0-9]{32}")
CONTENT_TYPES = {"mp4": "video/mp4", "srt": "application/x-subrip", "vtt": "text/vtt"}


@dataclass(frozen=True)
class Selection:
    filename: str | None
    revision: int
    output_id: str


@dataclass(frozen=True)
class Member:
    filename: str
    object: dict | None = None
    content: bytes | None = None


@dataclass(frozen=True)
class Package:
    clips: int
    bytes: int
    members: tuple[Member, ...]
    provenance: tuple[dict, ...]
    export_provenance: tuple[dict, ...] = ()
    progress: dict | None = None

    def summary(self):
        return {"clips": self.clips, "bytes": self.bytes, "max_clips": MAX_CLIPS, "max_bytes": MAX_BYTES}


def _parse(tokens: list[str]) -> list[Selection]:
    selections = []
    for token in tokens:
        match = SELECTION.fullmatch(token)
        if match is not None:
            filename, revision, output_id = match.groups()
            selections.append(Selection(filename, int(revision), output_id))
            continue
        match = EXPORT_SELECTION.fullmatch(token)
        if match is None:
            raise HTTPException(422, "La selección de clips no es válida.")
        output_id, revision = match.groups()
        selections.append(Selection(None, int(revision), output_id))
    if not 1 <= len(selections) <= MAX_CLIPS or len({item.filename or item.output_id for item in selections}) != len(selections):
        raise HTTPException(422, "Seleccioná entre 1 y 30 clips distintos.")
    return selections


def _validate_object(item, kind, project_prefix):
    if (not isinstance(item, dict) or item.get("content_type") != CONTENT_TYPES[kind]
            or not isinstance(item.get("name"), str) or not item["name"].startswith(project_prefix)
            or not re.fullmatch(r"[a-z0-9/._-]+", item["name"]) or ".." in item["name"]
            or type(item.get("bytes")) is not int or item["bytes"] < (1 if kind == "mp4" else 0)
            or not isinstance(item.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
            or not isinstance(item.get("generation"), str) or not re.fullmatch(r"[1-9][0-9]{0,30}", item["generation"])):
        raise HTTPException(409, "No se puede verificar uno de los archivos del clip. Volvé a generar el clip.")


def is_pilot_manual_export(item):
    return (item.get("clip_file") == "manual.mp4" and item.get("title") == "Fragmento manual"
            and (item.get("pilot") is True or item.get("pilot") is None))


def translated_stem(item):
    origin = item.get("translation_origin", {})
    language, export_id = origin.get("target_language"), item.get("id", "")
    if language in {"es", "en"} and isinstance(export_id, str) and DOCUMENT_ID.fullmatch(export_id):
        return f"translation_{language}_{export_id}"
    return None


def pause_stem(item):
    identity = item.get("id", "")
    if item.get("pause_origin") and isinstance(identity, str) and DOCUMENT_ID.fullmatch(identity):
        return f"pauses_{identity}"
    return None


def audio_stem(item):
    identity = item.get("id", "")
    origin = item.get("audio_origin", {})
    if isinstance(identity, str) and DOCUMENT_ID.fullmatch(identity) and origin.get("edit_id") == identity:
        return f"audio_{identity}"
    return None


def export_format(item):
    from ..presentation import OUTPUT_FORMATS

    options = item.get("options") or {}
    name = options.get("format", "9:16")
    width, height = OUTPUT_FORMATS[name]
    framing = options.get("framing", "contain")
    geometry = {"ratio": name, "width": width, "height": height, "framing": framing}
    if framing == "crop":
        geometry["crop"] = {key: options[key] for key in ("crop_x", "crop_y", "crop_zoom") if key in options}
    else:
        geometry["background"] = "blurred" if framing == "blur" else "black"
    return geometry


def export_stem(item):
    ratio = export_format(item)["ratio"]
    identity = item.get("id", "")
    if item.get("person_follow_origin") and isinstance(identity, str) and DOCUMENT_ID.fullmatch(identity):
        return f"seguimiento_{identity}"
    if (ratio != "9:16" or item.get("format_origin")) and isinstance(identity, str) and DOCUMENT_ID.fullmatch(identity):
        return f"formato_{ratio.replace(':', 'x')}_{identity}"
    return audio_stem(item) or pause_stem(item) or translated_stem(item)


def _completed_export(document):
    item = document["payload"]
    if item.get("status") != "completed":
        return None, {}
    draft_id = item.get("draft_id")
    if item.get("clip_captions") is True:
        filename = item.get("source_clip")
        if (item.get("pilot") is not True or not isinstance(filename, str)
                or not re.fullmatch(r"clip_[0-9]{2}\.mp4", filename) or item.get("clip_file") != filename):
            return None, {}
        kind = "caption"
    elif item.get("pilot") is True and item.get("person_follow_origin"):
        kind = "person_follow"
    elif item.get("pilot") is True and audio_stem(item):
        kind = "audio"
    elif item.get("pilot") is True and item.get("format_origin"):
        kind = "format"
    elif item.get("pilot") is True and pause_stem(item):
        kind = "pauses"
    elif item.get("pilot") is True and isinstance(draft_id, str) and DOCUMENT_ID.fullmatch(draft_id):
        kind = "translation" if translated_stem(item) else "editorial"
    elif is_pilot_manual_export(item):
        kind = "manual"
    else:
        return None, {}
    manifest = document["manifest"]
    if "clip.mp4" not in manifest:
        return None, {}
    return kind, {part: manifest[f"clip.{part}"] for part in CONTENT_TYPES if f"clip.{part}" in manifest}


def export_selection(document, job_id, workspace_id):
    """Advertise only completed exports with verifiable files from this project."""
    _, objects = _completed_export(document)
    export_id = document["payload"].get("id")
    if not objects or not isinstance(export_id, str) or not DOCUMENT_ID.fullmatch(export_id):
        return {}
    try:
        for kind, original in objects.items():
            _validate_object(original, kind, f"workspaces/{workspace_id}/jobs/{job_id}/")
    except HTTPException:
        return {}
    result = {"archive_selection": f"export:{export_id}:{document['revision']}", "archive_files": list(objects)}
    if document["payload"].get("person_follow_origin"):
        result["archive_kind"] = "person_follow"
    elif audio_stem(document["payload"]):
        result["archive_kind"] = "audio"
    elif document["payload"].get("format_origin"):
        result["archive_kind"] = "format"
    elif pause_stem(document["payload"]):
        result["archive_kind"] = "pauses"
    elif translated_stem(document["payload"]):
        result["archive_kind"] = "translation"
    return result


def _publication_revisions(tokens, publications):
    revisions = {}
    for token in publications:
        selection, _, revision = token.rpartition("~")
        if (selection not in tokens or selection in revisions
                or not re.fullmatch(r"[1-9][0-9]{0,18}", revision)):
            raise HTTPException(422, "La selección de textos para el ZIP no es válida.")
        revisions[selection] = int(revision)
    return revisions


def prepare(job_id, tokens: list[str], principal, publications=()) -> Package:
    selections = _parse(tokens)
    text_revisions = _publication_revisions(set(tokens), publications)
    members: list[Member] = []
    provenance = []
    export_provenance = []
    total = 0
    # The project row serializes the snapshot with caption edits and deletion.
    # Release it before starting the stream. No request marks an active task.
    with get_engine().begin() as connection:
        doc = repo.beta_document(connection, principal, job_id)
        progress = doc["payload"].get("clip_progress")
        snapshot = ({key: progress[key] for key in ("total", "available", "pending", "failed", "outcome")}
                    if progress else None)
        project_prefix = f"workspaces/{principal.workspace_id}/jobs/{job_id}/"
        for token, item in zip(tokens, selections, strict=True):
            files = []
            if item.filename is not None:
                objects = clip_captions.selected_output(doc, item.filename, item.revision, item.output_id, connection)
                stem = item.filename.removesuffix(".mp4")
                entry = {
                    "clip": item.filename, "caption_revision": item.revision, "output_id": item.output_id, "files": files,
                }
                if snapshot:
                    automatic = clip_captions._clip(doc, item.filename)
                    entry.update(source=publication._asset(doc["manifest"]["input.mp4"]),
                                 transcript=publication._asset(doc["manifest"].get("transcript.json", {})),
                                 start=automatic["start"], end=automatic["end"])
                provenance.append(entry)
            else:
                export = repo.document(job_id, "export", item.output_id, connection)
                export_kind, objects = _completed_export(export)
                if export["revision"] != item.revision or export["payload"].get("id") != item.output_id or not objects:
                    raise HTTPException(409, "Cambió una exportación seleccionada. Actualizá la lista y volvé a seleccionarla.")
                payload = export["payload"]
                stem = export_stem(payload) or f"{export_kind}_{item.output_id}"
                entry = {"kind": export_kind, "export_id": item.output_id, "revision": item.revision, "files": files,
                         "format": export_format(payload)}
                if export_kind == "caption":
                    entry.update(clip=payload["source_clip"], caption_revision=payload.get(
                        "saved_caption_revision", payload.get("caption_revision")))
                if origin := payload.get("translation_origin"):
                    entry.update(subtitle_language=origin["target_language"], audio_language=origin["audio_language"],
                                 translation_run_id=origin["run_id"], source=origin["source"])
                if paused := payload.get("pause_origin"):
                    entry.update(source=paused["source"], source_generation=paused["source_generation"],
                                 plan=paused["plan"], subtitle_alignment=paused["subtitle_alignment"],
                                 audio_language=payload.get("audio_language"),
                                 subtitle_language=payload.get("subtitle_language"))
                    if "translation_source" in paused:
                        entry["translation_source"] = paused["translation_source"]
                if audio := payload.get("audio_origin"):
                    entry["audio"] = {key: audio[key] for key in ("edit_id", "source", "settings", "profile")}
                if formatted := payload.get("format_origin"):
                    entry["format_source"] = formatted
                if followed := payload.get("person_follow_origin"):
                    entry["person_follow"] = followed
                export_provenance.append(entry)
            folder = ""
            text_content = None
            if token in text_revisions:
                revision = text_revisions[token]
                saved = publication.saved_for_selection(connection, job_id, token)
                if not saved or saved["revision"] != revision:
                    raise HTTPException(409, "Cambió una revisión de textos. Volvé a seleccionarla para el ZIP.")
                text_content = publication.text_bytes(saved)
                folder = f"{stem}/"
                entry["publication_revision"] = revision
            for kind, original in objects.items():
                _validate_object(original, kind, project_prefix)
                total += original["bytes"]
                if total > MAX_BYTES:
                    raise HTTPException(413, "Los archivos seleccionados superan 128 MiB. Seleccioná menos clips.")
                filename = f"{folder}{stem}.{kind}"
                members.append(Member(filename, original))
                files.append({"file": filename, "bytes": original["bytes"], "sha256": original["sha256"]})
            if text_content is not None:
                total += len(text_content)
                if total > MAX_BYTES:
                    raise HTTPException(413, "Los archivos seleccionados superan 128 MiB. Seleccioná menos clips.")
                filename = f"{folder}publicacion.txt"
                members.append(Member(filename, content=text_content))
                files.append({"file": filename, "bytes": len(text_content),
                              "sha256": hashlib.sha256(text_content).hexdigest()})
    return Package(len(selections), total, tuple(members), tuple(provenance), tuple(export_provenance), snapshot)


class _ChunkSink:
    """Unseekable ZIP sink that retains only the output of one write step."""
    def __init__(self):
        self.chunks: list[bytes] = []

    def write(self, data: bytes) -> int:
        if data:
            self.chunks.append(data)
        return len(data)

    def flush(self):
        pass

    def drain(self) -> Iterable[bytes]:
        chunks, self.chunks = self.chunks, []
        return chunks


def _check_deadline(deadline):
    if monotonic() > deadline:
        raise storage.StorageError("Se agotó el tiempo de transferencia del ZIP.")


def _write_member(archive, sink, member, deadline) -> Iterator[bytes]:
    _check_deadline(deadline)
    if member.content is not None:
        archive.writestr(ZipInfo(member.filename), member.content)
        yield from sink.drain()
        return
    item = member.object
    source = storage.open_object(item, retry=False, timeout=OBJECT_TIMEOUT)
    digest = hashlib.sha256()
    size = 0
    try:
        entry = ZipInfo(member.filename)
        entry.file_size = item["bytes"]
        with archive.open(entry, "w", force_zip64=True) as target:
            for chunk in source.iter_content(CHUNK_BYTES):
                _check_deadline(deadline)
                size += len(chunk)
                if size > item["bytes"]:
                    raise storage.StorageError("Cambió el tamaño de un archivo del ZIP.")
                digest.update(chunk)
                target.write(chunk)
                yield from sink.drain()
            if size != item["bytes"] or digest.hexdigest() != item["sha256"]:
                raise storage.StorageError("Un archivo del ZIP no pasó la verificación.")
    except RequestException:
        raise storage.TransportError("Se interrumpió la transferencia de un archivo del ZIP.") from None
    finally:
        storage.close(source)
    yield from sink.drain()


def chunks(package: Package) -> Iterator[bytes]:
    deadline = monotonic() + STREAM_SECONDS
    sink = _ChunkSink()
    with ZipFile(sink, "w", compression=ZIP_STORED, allowZip64=True) as archive:
        for member in package.members:
            yield from _write_member(archive, sink, member, deadline)
        info = ZipInfo("manifest.json")
        manifest = {"clips": package.provenance}
        if package.progress:
            manifest.update(scope="selected_revisions", processing_at_request=package.progress)
        if package.export_provenance:
            manifest["exports"] = package.export_provenance
        data = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
        archive.writestr(info, data)
    # An interrupted or corrupt member never emits the archive footer.
    yield from sink.drain()
