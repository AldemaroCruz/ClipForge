"""Analyze and preview internal audio pauses from an exact saved clip revision."""
import re
import time
from pathlib import Path
from typing import Annotated

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from .. import pause_review
from ..auth_db import get_engine
from ..logo_placement import LogoPlacement
from ..presentation import Presentation
from . import clip_package, editorial_selection, project_deletion, publication, repository as repo, storage
from . import transcript_selection, translation, word_highlight
from .config import BETA_MAX_BYTES
from .creator_logos import MAX_STORED_BYTES, storage_item_for_job
from .worker_measurements import completed_receipt, record_stage, scratch_context

ANALYSIS = "pause_analysis"
RENDER = "pause_render"
MAX_SAVED = 100
VIEW_LIMIT = 20


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source: translation.SourceRef


class RenderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    pause_ids: list[Annotated[str, Field(pattern=r"^p(?:[1-9]|1[0-9]|20)$")]] = Field(min_length=1, max_length=20)


def _document(connection, job_id, kind, identity):
    if not re.fullmatch(translation.DOCUMENT_ID, identity):
        raise HTTPException(404, "Revisión de pausas no disponible.")
    return repo.document(job_id, kind, identity, connection)


def _source(connection, job, ref, workspace):
    snapshot = translation._source(connection, job, ref, workspace, for_pauses=True)
    snapshot["alignment_asset"] = _alignment_asset(job, connection)
    return snapshot


def _alignment_asset(job, connection=None):
    if not job["manifest"].get("transcript.json"):
        return {}
    identity = editorial_selection.source_identity(job)
    record, asset = transcript_selection.alignment_record(job, identity, connection)
    return publication._asset(asset) if record.get("status") == "completed" and asset else {}


def _require_source(connection, job, item, workspace):
    fields = item["snapshot"]["source"]
    ref = translation.SourceRef.model_validate({key: fields[key] for key in ("kind", "id", "revision", "selection")
                                                 if key in fields})
    current = _source(connection, job, ref, workspace)
    if current != item["snapshot"]:
        raise HTTPException(409, "Cambió la revisión fuente. Volvé a analizar sus pausas.")


def _review(item):
    source = item["snapshot"]["source"]
    if item["snapshot"].get("translation_origin"):
        source = {**source, "translated": True}
    return {"id": item["id"], "source": source, "status": item["status"],
            "source_url": f"/jobs/{item['job_id']}/source", "candidates": item.get("candidates", []),
            "error": item.get("error"), "processing_receipt": item.get("processing_receipt")}


def _render(item, saved):
    job_id, review_id, identity = (item[key] for key in ("job_id", "review_id", "id"))
    ready = item["status"] == "completed"
    return {"id": identity, "status": item["status"], "pause_ids": item["pause_ids"],
            "duration": item["plan"]["duration"], "plan": item["plan"], "error": item.get("error"),
            "error_code": item.get("error_code"), "failure_stage": item.get("failure_stage"),
            "highlight_status": item.get("word_highlight", {}).get("status"),
            "preview_url": f"/jobs/{job_id}/pause-reviews/{review_id}/renders/{identity}/preview" if ready else None,
            "saved_export": {"id": identity, "revision": saved["revision"]} if saved else None,
            "processing_receipt": item.get("processing_receipt")}


def _saved(connection, item):
    return repo.document(item["job_id"], "export", item["id"], connection, required=False)


def _render_document(connection, job_id, review_id, identity):
    doc = _document(connection, job_id, RENDER, identity)
    if doc["payload"]["review_id"] != review_id:
        raise HTTPException(404, "Vista previa no disponible.")
    return doc


def _admit(connection, job_id, kind, principal):
    repo.admit_beta(connection, principal.id)
    count = connection.execute(text("SELECT count(*) FROM cloud_documents WHERE job_id=:j AND kind=:k"),
                               {"j": job_id, "k": kind}).scalar_one()
    if count >= MAX_SAVED:
        raise HTTPException(409, "El proyecto alcanzó el máximo de revisiones de pausas guardadas.")


def index(job_id, principal):
    with get_engine().begin() as connection:
        job = repo.beta_document(connection, principal, job_id)
        sources = translation._available_sources(connection, job, principal.workspace_id, for_pauses=True)
        rows = repo.list_documents(job_id, ANALYSIS, connection)
        return {"sources": sources, "reviews": [_review(row["payload"]) for row in rows[:VIEW_LIMIT]]}


def analyze(job_id, payload, principal):
    with get_engine().begin() as connection:
        job = repo.beta_document(connection, principal, job_id)
        snapshot = _source(connection, job, payload.source, principal.workspace_id)
        identity = publication.digest([ANALYSIS, pause_review.RULE_VERSION, job_id, snapshot])[:32]
        previous = repo.document(job_id, ANALYSIS, identity, connection, required=False)
        if previous:
            return _review(previous["payload"])
        _admit(connection, job_id, ANALYSIS, principal)
        item = {"id": identity, "job_id": job_id, "owner_id": principal.id, "pilot": True, "status": "queued",
                "created_at": time.time(), "snapshot": snapshot}
        repo.insert_document(connection, job_id, ANALYSIS, item)
        repo.enqueue(connection, job_id, ANALYSIS, identity)
        return _review(item)


def read_review(job_id, review_id, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        item = _document(connection, job_id, ANALYSIS, review_id)["payload"]
        rows = repo.list_documents(job_id, RENDER, connection)
        own = [row["payload"] for row in rows if row["payload"]["review_id"] == review_id][:VIEW_LIMIT]
        return {**_review(item), "renders": [_render(record, _saved(connection, record)) for record in own]}


def make_preview(job_id, review_id, payload, principal):
    with get_engine().begin() as connection:
        job = repo.beta_document(connection, principal, job_id)
        review = _document(connection, job_id, ANALYSIS, review_id)["payload"]
        if review["status"] != "completed":
            raise HTTPException(409, "La revisión de pausas todavía no está disponible.")
        _require_source(connection, job, review, principal.workspace_id)
        source = review["snapshot"]["source"]
        translated = bool(review["snapshot"].get("translation_origin"))
        try:
            plan = pause_review.build_plan(source["start"], source["end"], review["candidates"], payload.pause_ids)
            cues, highlight = pause_review.remap_subtitles(
                review["snapshot"]["cues"], plan, word_highlight=review.get("word_plan"), translated=translated)
        except (TypeError, ValueError) as exc:
            if translated:
                raise HTTPException(422, "Conservá las pausas que atraviesan un subtítulo traducido para mantener su texto y sus tiempos.") from exc
            raise HTTPException(422, "La selección de pausas no se puede aplicar a esta revisión.") from exc
        pause_ids = [pause["id"] for pause in plan["removed"]]
        identity = publication.digest([RENDER, review_id, plan])[:32]
        previous = repo.document(job_id, RENDER, identity, connection, required=False)
        if previous:
            item = previous["payload"]
            return _render(item, _saved(connection, item))
        _admit(connection, job_id, RENDER, principal)
        item = {"id": identity, "job_id": job_id, "owner_id": principal.id, "pilot": True, "status": "queued",
                "created_at": time.time(), "review_id": review_id, "plan": plan, "pause_ids": pause_ids, "cues": cues,
                "word_highlight": highlight or {}}
        repo.insert_document(connection, job_id, RENDER, item)
        repo.enqueue(connection, job_id, RENDER, identity)
        return _render(item, None)


def read_render(job_id, review_id, identity, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        item = _render_document(connection, job_id, review_id, identity)["payload"]
        return _render(item, _saved(connection, item))


def preview_asset(job_id, review_id, identity, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        doc = _render_document(connection, job_id, review_id, identity)
        if doc["payload"]["status"] != "completed" or "clip.mp4" not in doc["manifest"]:
            raise HTTPException(409, "La vista previa todavía se está preparando.")
        return doc["manifest"]["clip.mp4"]


def approve(job_id, review_id, identity, principal, version):
    with get_engine().begin() as connection:
        job = repo.beta_document(connection, principal, job_id)
        doc = _render_document(connection, job_id, review_id, identity)
        item = doc["payload"]
        if saved := _saved(connection, item):
            return _render(item, saved)
        if item["status"] != "completed" or set(doc["manifest"]) != {"clip.mp4", "clip.srt", "clip.vtt"}:
            raise HTTPException(409, "Prepará una vista previa completa antes de guardar.")
        review = _document(connection, job_id, ANALYSIS, review_id)["payload"]
        _require_source(connection, job, review, principal.workspace_id)
        snapshot = review["snapshot"]
        source = snapshot["source"]
        for filename, asset in doc["manifest"].items():
            clip_package._validate_object(
                asset, filename.rsplit(".", 1)[-1], f"workspaces/{principal.workspace_id}/jobs/{job_id}/")
        origin = {"review_id": review_id, "render_id": identity, "plan": item["plan"], "source": source,
                  "source_generation": snapshot["original"]["generation"],
                  "source_content_sha256": snapshot["content_sha256"], "subtitle_alignment": review.get("alignment", {})}
        if snapshot.get("archive_selection"):
            origin["source_selection"] = snapshot["archive_selection"]
        if "translation_origin" in snapshot:
            origin["translation_source"] = snapshot["translation_origin"]
        export = {"id": identity, "job_id": job_id, "pilot": True, "status": "completed",
                  "created_at": item["created_at"], "completed_at": item["completed_at"], "version": version,
                  "title": source["title"][:108] + " · Pausas", "clip_file": f"pauses_{identity[:8]}.mp4",
                  "start": source["start"], "end": source["end"], "duration": item["plan"]["duration"],
                  "audio_language": source["audio_language"], "subtitle_language": source["subtitle_language"],
                  "options": snapshot["options"], "cues": item["cues"], "pause_origin": origin,
                  "processing_receipt": item["processing_receipt"]}
        for key in ("logo", "style_template"):
            if key in snapshot:
                export[key] = snapshot[key]
        if item.get("word_highlight"):
            export["word_highlight"] = item["word_highlight"]
            export["word_highlight_rendered"] = item["word_highlight_rendered"]
        repo.insert_document(connection, job_id, "export", export, doc["manifest"])
        return _render(item, _saved(connection, item))


def failure(item, code):
    messages = {
        "PAUSE_SOURCE_CHANGED": "Cambió el original o su transcripción. Volvé a elegir la revisión fuente.",
        "PAUSE_AUDIO_UNAVAILABLE": "No se pudo verificar el audio del original. El clip original se conserva.",
        "PAUSE_RENDER_FAILED": "No se pudo preparar la vista previa. El clip original se conserva.",
        "WORKER_INTERRUPTED": "Se interrumpió el procesamiento. El clip original se conserva.",
    }
    item.update(status="failed", completed_at=time.time(), error_code=code, error=messages[code])


def _process_analysis(job, item, source_path):
    snapshot = item["snapshot"]
    source = snapshot["source"]
    aligned = word_highlight.load(job)
    pin = snapshot["alignment_asset"]
    if pin and (aligned.get("alignment_generation"), aligned.get("alignment_sha256")) != (pin["generation"], pin["sha256"]):
        raise ValueError("The generation-pinned acoustic marks could not be verified")
    start, end = source["start"], source["end"]
    translated = "translation_origin" in snapshot
    transcript = []
    if snapshot["transcript"]:
        transcript = editorial_selection.transcript_segments(job, editorial_selection.source_identity(job))
    media = job["payload"]["media"]
    candidates = pause_review.analyze(source_path, start=start, end=end, alignment=aligned,
                                      transcript=transcript, cues=snapshot["cues"],
                                      translated_cues=snapshot["cues"] if translated else None,
                                      audio_index=media.get("audio_stream_index"), channels=media.get("audio_channels"))
    item["candidates"] = candidates
    item["alignment"] = {key: aligned[key] for key in ("alignment_status", "version", "alignment_generation",
                                                         "alignment_sha256", "method") if key in aligned}
    if snapshot["options"]["subtitle_highlight_enabled"] and not translated:
        selected = word_highlight.selected_version(snapshot)
        item["word_plan"] = word_highlight.plan(snapshot["cues"], start, end, aligned, version=selected)


def _process_render(job, item, task, folder, snapshot):
    logo, logo_path = None, None
    if "logo" in snapshot:
        logo = LogoPlacement.model_validate(snapshot["logo"])
        logo_path = folder / "logo.png"
        storage.download(storage_item_for_job(task["job_id"], logo), logo_path, max_bytes=MAX_STORED_BYTES)
    options = Presentation.model_validate(snapshot["options"])
    item["word_highlight_rendered"] = pause_review.render_plan(
        folder / "input.mp4", folder / "clip.mp4", plan=item["plan"], options=options,
        cues=item["cues"], video_index=job["payload"]["media"]["video_stream_index"],
        logo=logo, logo_path=logo_path, word_highlight=item["word_highlight"] or None)


def _publish(task, folder, storage_prefix):
    manifest = {}
    for suffix, mime in clip_package.CONTENT_TYPES.items():
        name = f"clip.{suffix}"
        with project_deletion.publication(task), (folder / name).open("rb") as stream:
            manifest[name] = storage.upload(f"{storage_prefix}/{name}", stream, mime)
    return manifest


def execute_task(task, workspace):
    started = time.monotonic()
    job_id, identity, kind = (task[key] for key in ("job_id", "item_id", "kind"))
    with get_engine().begin() as connection:
        repo.worker_guard(connection, task)
        job = repo.document(job_id, connection=connection)
        item = repo.document(job_id, kind, identity, connection)["payload"]
        review = item if kind == ANALYSIS else repo.document(job_id, ANALYSIS, item["review_id"], connection)["payload"]
        snapshot = review["snapshot"]
        item.update(status="running", started_at=time.time())
        repo.update_document(connection, job_id, kind, item)
    manifest = {}
    code = "PAUSE_SOURCE_CHANGED"
    stage = "verify_source"
    with scratch_context() as cache:
        folder = Path(cache) / job_id
        folder.mkdir()
        timings = {}
        record_stage(cache, timings, "prepare", started)
        try:
            if (translation._source_asset(job, workspace) != snapshot["original"]
                    or publication._asset(job["manifest"].get("transcript.json", {})) != snapshot["transcript"]
                    or _alignment_asset(job) != snapshot["alignment_asset"]):
                raise ValueError("The original generation or transcript changed")
            code = "PAUSE_AUDIO_UNAVAILABLE" if kind == ANALYSIS else "PAUSE_RENDER_FAILED"
            stage = "download"
            began = time.monotonic()
            storage.download(job["manifest"]["input.mp4"], folder / "input.mp4", max_bytes=BETA_MAX_BYTES)
            record_stage(cache, timings, "download", began)
            began = time.monotonic()
            if kind == ANALYSIS:
                stage = "analyze"
                _process_analysis(job, item, folder / "input.mp4")
                record_stage(cache, timings, "analyze", began)
            else:
                stage = "render"
                _process_render(job, item, task, folder, snapshot)
                record_stage(cache, timings, "render", began)
                began = time.monotonic()
                stage = "publish"
                prefix = f"workspaces/{workspace}/jobs/{job_id}/tasks/{task['id']}/{task['fence']}"
                manifest = _publish(task, folder, prefix)
                record_stage(cache, timings, "publish", began)
        except (OSError, ValueError, RuntimeError, storage.StorageError, HTTPException):
            failure(item, code)
            item["failure_stage"] = stage
            repo.finish_task(task, item, {})
            return
        item.update(status="completed", completed_at=time.time())
        item["processing_receipt"] = completed_receipt(cache, task, timings)
        repo.finish_task(task, item, manifest)
