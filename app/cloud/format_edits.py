"""Pinned source exports for changing the canvas in the INT variant editor."""

from pathlib import Path
import time
import uuid

from fastapi import HTTPException

from ..auth_db import get_engine
from ..editorial import validate_range
from ..logo_placement import LogoPlacement
from ..presentation import Presentation
from . import clip_package, project_deletion, publication, repository as repo, storage, translation
from .config import BETA_MAX_BYTES
from .creator_logos import MAX_STORED_BYTES, storage_item_for_job
from .worker_measurements import completed_receipt, record_stage, scratch_context


PROVENANCE = ("selection_origin", "translation_origin", "audio_language", "subtitle_language", "pause_origin",
              "audio_origin", "word_highlight")
PRESENTATION = ("style_template", "logo")


def _snapshot(connection, job, source_id, revision, workspace):
    if not clip_package.DOCUMENT_ID.fullmatch(source_id):
        raise HTTPException(404, "Exportación no disponible.")
    project = job["payload"]
    job_id = project["id"]
    original = translation._source_asset(job, workspace)
    source = repo.document(job_id, "export", source_id, connection)
    archive = clip_package.export_selection(source, job_id, workspace)
    if source["revision"] != revision or source["payload"].get("id") != source_id or not archive:
        raise HTTPException(409, "La revisión de la exportación fuente ya no coincide.")
    item = source["payload"]
    try:
        start, end = validate_range(item["start"], item["end"], project["media"]["duration_seconds"])
        pause_origin = item.get("pause_origin")
        if pause_origin and pause_origin["source_generation"] != original["generation"]:
            raise ValueError("The source generation changed")
        if item.get("format_origin") and item["format_origin"]["original"] != original:
            raise ValueError("The source generation changed")
        timeline = {"kind": "pauses", "plan": pause_origin["plan"]} if pause_origin else {
            "kind": "continuous", "start": start, "end": end,
        }
        # The two clocks remain distinct. Cue intervals for a pause export are
        # already translated onto the shortened output clock.
        duration = timeline["plan"]["duration"] if pause_origin else round(end - start, 3)
        if not 1 <= duration <= 60:
            raise ValueError("Invalid output duration")
        cue_source = ({key: item[key] for key in ("draft_id", "draft_revision") if key in item}
                      if not item.get("format_origin") else item["format_origin"]["captions"])
        if pause_origin and not cue_source:
            cue_source = {key: pause_origin["source"][key] for key in ("id", "kind", "revision")
                          if key in pause_origin["source"]}
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise HTTPException(422, "La exportación necesita un intervalo verificable de 1 a 60 segundos.") from exc
    origin = {"source": {"id": source_id, "revision": revision, "selection": archive["archive_selection"]},
              "original": original, "timeline": timeline, "captions": cue_source,
              "media": {key: publication._asset(source["manifest"][key]) for key in sorted(source["manifest"])
                        if key in {"clip.mp4", "clip.srt", "clip.vtt"}}}
    return origin, source, start, end, duration


def create_draft(job_id, source_id, revision, principal, version):
    with get_engine().begin() as connection:
        job = repo.beta_document(connection, principal, job_id)
        origin, source, start, end, duration = _snapshot(connection, job, source_id, revision, principal.workspace_id)
        previous_id = uuid.uuid5(uuid.NAMESPACE_URL, f"clipforge:format:{job_id}:{source_id}:{revision}").hex
        if existing := repo.document(job_id, "draft", previous_id, connection, required=False):
            require_source(connection, job, existing["payload"], principal.workspace_id)
            return existing["payload"]
        item = source["payload"]
        now = time.time()
        draft = {key: item[key] for key in (*PROVENANCE, *PRESENTATION) if key in item}
        draft.update(id=previous_id, job_id=job_id, revision=1, created_at=now, updated_at=now, version=version,
                     title=item.get("title") or "Variante de formato", clip_file=None, start=start, end=end,
                     duration=duration, cues=item.get("cues", []),
                     options=Presentation.model_validate(item["options"]).model_dump(),
                     format_origin=origin)
        repo.insert_document(connection, job_id, "draft", draft)
        return draft


def require_source(connection, job, item, workspace):
    origin = item["format_origin"]
    source = origin["source"]
    expected, source_document, start, end, duration = _snapshot(connection, job, source["id"], source["revision"], workspace)
    if (expected != origin or (start, end, duration) != (item["start"], item["end"], item["duration"])
            or source_document["payload"].get("cues", []) != item["cues"]):
        raise HTTPException(409, "Cambió la revisión, la línea de tiempo o los subtítulos de la fuente.")
    return source_document


def validate_update(current, item):
    if any(item[key] != current[key] for key in ("start", "end", "cues", "clip_file")):
        raise HTTPException(422, "Los intervalos y subtítulos de esta variante se conservan desde la fuente.")


def export_fields(draft):
    return {key: draft[key] for key in ("format_origin", "duration", *PROVENANCE) if key in draft}


def execute_task(task, workspace):
    from ..pause_review import render_plan
    from ..render import render_clip

    started = time.monotonic()
    job_id = task["job_id"]
    with get_engine().begin() as connection:
        repo.worker_guard(connection, task)
        item = repo.document(job_id, "export", task["item_id"], connection, live=True)["payload"]
        item.update(status="rendering", started_at=time.time())
        repo.update_document(connection, job_id, "export", item)
    failure = "SOURCE_UNAVAILABLE"
    with scratch_context() as cache:
        folder = Path(cache) / job_id
        folder.mkdir()
        timings = {}
        try:
            with get_engine().begin() as connection:
                repo.worker_guard(connection, task)
                job = repo.document(job_id, connection=connection)
                source = require_source(connection, job, item, workspace)
            record_stage(cache, timings, "prepare", started)
            began = time.monotonic()
            original = folder / "input.mp4"
            storage.download(job["manifest"]["input.mp4"], original, max_bytes=BETA_MAX_BYTES)
            approved_audio = None
            if item.get("audio_origin"):
                approved_audio = folder / "approved-audio.mp4"
                storage.download(source["manifest"]["clip.mp4"], approved_audio, max_bytes=BETA_MAX_BYTES)
            logo, logo_path = None, None
            if item.get("logo"):
                failure = "LOGO_UNAVAILABLE"
                logo = LogoPlacement.model_validate(item["logo"])
                logo_path = folder / "logo.png"
                storage.download(storage_item_for_job(job_id, logo), logo_path, max_bytes=MAX_STORED_BYTES)
            record_stage(cache, timings, "download", began)
            failure = "PROCESSING_FAILED"
            options = Presentation.model_validate(item["options"])
            output = folder / "clip.mp4"
            media_options = {"options": options, "cues": item["cues"], "logo": logo, "logo_path": logo_path,
                             "video_index": job["payload"]["media"]["video_stream_index"],
                             "word_highlight": item.get("word_highlight"), "approved_audio": approved_audio}
            timeline = item["format_origin"]["timeline"]
            began = time.monotonic()
            if timeline["kind"] == "pauses":
                highlighted = render_plan(original, output, plan=timeline["plan"], **media_options)
            else:
                highlighted = render_clip(original, output, start=item["start"], end=item["end"], pilot=True,
                                          **media_options)
            item["word_highlight_rendered"] = highlighted
            record_stage(cache, timings, "render", began)
            began = time.monotonic()
            target = f"workspaces/{workspace}/jobs/{job_id}/tasks/{task['id']}/{task['fence']}/clip.mp4"
            with project_deletion.publication(task), output.open("rb") as stream:
                media = storage.upload(target, stream, "video/mp4")
            record_stage(cache, timings, "publish", began)
        except (HTTPException, OSError, ValueError, RuntimeError, storage.StorageError):
            item.update(status="failed", error_code=failure, completed_at=time.time())
            repo.finish_task(task, item, {})
            return
        item.update(status="completed", completed_at=time.time(), processing_receipt=completed_receipt(cache, task, timings))
    captions = {name: source["manifest"][name] for name in ("clip.srt", "clip.vtt") if name in source["manifest"]}
    repo.finish_task(task, item, {"clip.mp4": media, **captions})
