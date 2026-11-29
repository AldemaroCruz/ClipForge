"""Creator-selected framing on a pinned clip. Preview and export share bytes."""
import hashlib
import json
import math
from pathlib import Path
import shutil
import time
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import text

from ..auth_db import get_engine
from ..logo_placement import LogoPlacement
from ..pause_review import _canonical_plan
from ..presentation import OutputFormat, Presentation
from . import clip_captions, clip_package, project_deletion, publication, repository as repo, storage, translation
from .config import BETA_MAX_BYTES
from .creator_logos import MAX_STORED_BYTES, storage_item_for_job
from .worker_measurements import completed_receipt, record_stage, scratch_context


KIND = "person_follow"
PROFILE = "f01-person-follow-1"
MAX_PREPARATIONS = 30
MIN_RENDER_SCRATCH = 128 * 1024 * 1024
PRESERVED = ("selection_origin", "translation_origin", "audio_language", "subtitle_language",
             "pause_origin", "audio_origin", "word_highlight", "style_template", "logo")


class Region(BaseModel):
    model_config = ConfigDict(extra="forbid")
    x: float = Field(ge=0, lt=1, allow_inf_nan=False)
    y: float = Field(ge=0, lt=1, allow_inf_nan=False)
    width: float = Field(ge=0.025, le=1, allow_inf_nan=False)
    height: float = Field(ge=0.025, le=1, allow_inf_nan=False)

    @model_validator(mode="after")
    def inside_original(self):
        if self.x + self.width > 1.000000001 or self.y + self.height > 1.000000001:
            raise ValueError("La región debe quedar dentro del fotograma original.")
        return self


class Prepare(BaseModel):
    model_config = ConfigDict(extra="forbid")
    selection: str = Field(min_length=1, max_length=128)
    reference_time: float = Field(ge=0, lt=60, allow_inf_nan=False)
    region: Region
    format: OutputFormat = "9:16"
    framing: Literal["crop"] = "crop"
    crop_x: float = Field(default=0.5, ge=0, le=1, allow_inf_nan=False)
    crop_y: float = Field(default=0.5, ge=0, le=1, allow_inf_nan=False)
    crop_zoom: float = Field(default=1, ge=1, le=3, allow_inf_nan=False)
    retry: bool = Field(default=False, strict=True)


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accept_losses: bool = Field(default=False, strict=True)


def _automatic(connection, job, selection):
    filename = selection.filename
    assets = clip_captions.selected_output(job, filename, selection.revision, selection.output_id, connection)
    base = clip_captions._clip(job, filename)
    settings = clip_captions._settings(job["payload"], base)
    if export_id := settings.get("export_id"):
        base = repo.document(job["payload"]["id"], "export", export_id, connection)["payload"]
    return base, {f"clip.{kind}": asset for kind, asset in assets.items()}


def _export(connection, job_id, workspace, token, selection):
    document = repo.document(job_id, "export", selection.output_id, connection)
    archive = clip_package.export_selection(document, job_id, workspace)
    if archive.get("archive_selection") != token:
        raise HTTPException(409, "Cambió la revisión fuente. Volvé a abrir la exportación.")
    return document["payload"], {f"clip.{part}": document["manifest"][f"clip.{part}"]
                                 for part in archive["archive_files"]}


def snapshot(connection, job, workspace, token):
    project = job["payload"]
    job_id = project["id"]
    original = translation._source_asset(job, workspace)
    selection, = clip_package._parse([token])
    if selection.filename:
        base, assets = _automatic(connection, job, selection)
    else:
        base, assets = _export(connection, job_id, workspace, token, selection)
    for name, asset in assets.items():
        clip_package._validate_object(asset, name.rsplit(".", 1)[1], f"workspaces/{workspace}/jobs/{job_id}/")
    try:
        start, end = float(base["start"]), float(base["end"])
        duration = round(end - start, 3)
        if not math.isfinite(start + end) or not 0 <= start < end <= project["media"]["duration_seconds"] + 0.001:
            raise ValueError("Source interval")
        segments = [{"start": 0, "end": duration, "source_start": start, "source_end": end}]
        timeline = {"kind": "continuous", "start": start, "end": end}
        if paused := base.get("pause_origin"):
            plan = _canonical_plan(paused["plan"])
            if paused["source_generation"] != original["generation"] or (start, end) != (plan["start"], plan["end"]):
                raise ValueError("Source timeline")
            timeline = {"kind": "pauses", "plan": plan}
            duration = plan["duration"]
            segments = [{"start": row["output_start"], "end": row["output_end"],
                         "source_start": row["source_start"], "source_end": row["source_end"]} for row in plan["kept"]]
        if not 1 <= duration <= 60:
            raise ValueError("Clip duration")
        options = Presentation.model_validate(base["options"])
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise HTTPException(422, "Elegí un clip guardado de 1 a 60 segundos con tiempos verificables.") from exc
    info = project["media"]
    source = {"selection": token, "title": base.get("title") or "Clip", "duration": duration,
              "original_url": f"/jobs/{job_id}/source", "options": {**options.model_dump(), "format": options.format},
              "width": info["width"], "height": info["height"], "segments": segments}
    return {"source": source, "assets": assets, "original": original, "timeline": timeline,
            "video_index": info["video_stream_index"], "start": start, "end": end,
            "cues": base.get("cues", []), "preserved": {key: base[key] for key in PRESERVED if key in base}}


def _unchanged(connection, job, workspace, item):
    current = snapshot(connection, job, workspace, item["snapshot"]["source"]["selection"])
    if current != item["snapshot"]:
        raise HTTPException(409, "Cambió el original o la revisión fuente. Volvé a seleccionarla.")


def _document(connection, job_id, identity):
    if not clip_package.DOCUMENT_ID.fullmatch(identity):
        raise HTTPException(404, "Seguimiento no encontrado.")
    return repo.document(job_id, KIND, identity, connection)


def _view(connection, item):
    job_id, identity = item["job_id"], item["id"]
    export = repo.document(job_id, "export", identity, connection, required=False)
    return {"id": identity, "source": item["snapshot"]["source"], "settings": item["settings"],
            "status": item["status"], "stage": item.get("stage"),
            "error": item.get("error"), "error_code": item.get("error_code"),
            "tracking_error": item.get("tracking_error"),
            "trajectory": item.get("trajectory"), "processing_receipt": item.get("processing_receipt"),
            "preview_url": f"/jobs/{job_id}/person-follow/{identity}/preview" if item["status"] == "completed" else None,
            "saved_export": {"id": identity, "revision": export["revision"]} if export else None}


def index(job_id, selection, principal):
    with get_engine().begin() as connection:
        job = repo.beta_document(connection, principal, job_id)
        source = snapshot(connection, job, principal.workspace_id, selection)["source"]
        records = repo.list_documents(job_id, KIND, connection)
        return {"source": source, "preparations": [_view(connection, row["payload"]) for row in records
                                                     if row["payload"]["snapshot"]["source"] == source]}


def prepare(job_id, payload, principal):
    with get_engine().begin() as connection:
        job = repo.beta_document(connection, principal, job_id)
        pinned = snapshot(connection, job, principal.workspace_id, payload.selection)
        if payload.reference_time >= pinned["source"]["duration"]:
            raise HTTPException(422, "Elegí un fotograma dentro del clip.")
        settings = payload.model_dump(exclude={"selection", "retry"})
        fingerprint = json.dumps([PROFILE, job_id, pinned, settings], sort_keys=True, separators=(",", ":"), allow_nan=False)
        identity = hashlib.sha256(fingerprint.encode()).hexdigest()[:32]
        if previous := repo.document(job_id, KIND, identity, connection, required=False):
            item = previous["payload"]
            if payload.retry and item["status"] == "failed":
                repo.admit_beta(connection, principal.id)
                task = repo._failed_task(connection, job_id, KIND, identity)
                if item.get("retry_count", 0) >= 1:
                    raise HTTPException(409, "Ya se reintentó esta preparación. Revisá la selección y prepará otra.")
                item.pop("tracking_error", None)
                repo._requeue_failed_task(connection, job_id, KIND, item, task)
            return _view(connection, item)
        count = connection.execute(text("SELECT count(*) FROM cloud_documents WHERE job_id=:j AND kind=:kind"),
                                   {"j": job_id, "kind": KIND}).scalar_one()
        if count >= MAX_PREPARATIONS:
            raise HTTPException(409, "El proyecto alcanzó el máximo de preparaciones guardadas.")
        after = repo.automatic_processing(job["payload"])
        repo.admit_beta(connection, principal.id, after_process=job_id if after else "")
        item = {"id": identity, "job_id": job_id, "pilot": True, "status": "queued", "created_at": time.time(),
                "profile": PROFILE, "snapshot": pinned, "settings": settings, "after_process": after}
        repo.insert_document(connection, job_id, KIND, item)
        repo.enqueue(connection, job_id, KIND, identity)
        return _view(connection, item)


def read(job_id, identity, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        return _view(connection, _document(connection, job_id, identity)["payload"])


def preview_asset(job_id, identity, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        doc = _document(connection, job_id, identity)
        if doc["payload"]["status"] != "completed" or "clip.mp4" not in doc["manifest"]:
            raise HTTPException(409, "La vista previa todavía no está lista.")
        return doc["manifest"]["clip.mp4"]


def approve(job_id, identity, payload, principal, version):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        doc = _document(connection, job_id, identity)
        item = doc["payload"]
        view = _view(connection, item)
        if view["saved_export"]:
            return view
        if item["status"] != "completed" or "clip.mp4" not in doc["manifest"]:
            raise HTTPException(409, "Prepará una vista previa antes de guardar.")
        pinned = item["snapshot"]
        trajectory = item["trajectory"]
        if trajectory.get("requires_selection") and not payload.accept_losses:
            raise HTTPException(409, "Elegí otra referencia o aceptá el encuadre manual en los tramos marcados.")
        for name, asset in doc["manifest"].items():
            clip_package._validate_object(asset, name.rsplit(".", 1)[1], f"workspaces/{principal.workspace_id}/jobs/{job_id}/")
        options = _presentation(item).model_dump()
        origin = {"preparation_id": identity, "source_selection": pinned["source"]["selection"],
                  "original": pinned["original"], "timeline": pinned["timeline"], "settings": item["settings"],
                  "profile": item["profile"], "trajectory_sha256": item["trajectory_sha256"],
                  "reference": trajectory["reference"], "losses": trajectory["losses"]}
        export = {**pinned["preserved"], "id": identity, "job_id": job_id, "version": version,
                  "pilot": True, "status": "completed", "title": pinned["source"]["title"][:98] + " · Seguimiento",
                  "clip_file": f"seguimiento_{identity[:8]}.mp4", "created_at": item["created_at"],
                  "completed_at": item["completed_at"], "start": pinned["start"], "end": pinned["end"],
                  "duration": pinned["source"]["duration"], "options": options, "cues": pinned["cues"],
                  "word_highlight_rendered": item["word_highlight_rendered"], "person_follow_origin": origin}
        repo.insert_document(connection, job_id, "export", export, doc["manifest"])
        return _view(connection, item)


def _presentation(item):
    settings = item["settings"]
    return Presentation.model_validate({**item["snapshot"]["source"]["options"],
                                        **{key: settings[key] for key in ("format", "framing", "crop_x", "crop_y", "crop_zoom")}})


def failure(item, code):
    messages = {
        "FOLLOW_SOURCE_CHANGED": "Cambió la fuente del clip. Volvé a seleccionarla.",
        "FOLLOW_NO_TRACK": "No se pudo seguir esa región con el margen elegido. Probá otra selección o usá el encuadre manual.",
        "FOLLOW_PROCESSING_FAILED": "No se pudo preparar la vista previa. El clip fuente se conserva.",
        "WORKER_INTERRUPTED": "Se interrumpió la preparación. El clip fuente se conserva.",
    }
    item.update(status="failed", stage=None, completed_at=time.time(), error_code=code, error=messages[code])


def _stage(task, item, stage):
    with get_engine().begin() as connection:
        repo.worker_guard(connection, task)
        item.update(status="running", stage=stage)
        repo.update_document(connection, task["job_id"], KIND, item)


def execute_task(task, workspace):
    from ..person_tracking import TrackingError, analyze
    from .person_follow_media import prepare_media

    job_id = task["job_id"]
    item = repo.document(job_id, KIND, task["item_id"], live=True)["payload"]
    pinned = item["snapshot"]
    started = time.monotonic()
    _stage(task, item, "download")
    error_code = "FOLLOW_SOURCE_CHANGED"
    with scratch_context() as cache:
        folder = Path(cache) / job_id
        folder.mkdir()
        timings = {}
        try:
            with get_engine().begin() as connection:
                repo.worker_guard(connection, task)
                job = repo.document(job_id, connection=connection, live=True)
                _unchanged(connection, job, workspace, item)
            record_stage(cache, timings, "prepare", started)
            began = time.monotonic()
            error_code = "FOLLOW_PROCESSING_FAILED"
            original, output = folder / "input.mp4", folder / "clip.mp4"
            assets, extras = pinned["assets"], pinned["preserved"]
            original_asset = job["manifest"]["input.mp4"]
            free = shutil.disk_usage(folder).free
            audio_bytes = assets["clip.mp4"]["bytes"] if extras.get("audio_origin") else 0
            if free < original_asset["bytes"] + audio_bytes + MIN_RENDER_SCRATCH:
                raise OSError("Insufficient scratch space for person follow")
            storage.download(original_asset, original, max_bytes=BETA_MAX_BYTES)
            audio = None
            if audio_bytes:
                audio = folder / "approved-audio.mp4"
                storage.download(assets["clip.mp4"], audio, max_bytes=BETA_MAX_BYTES)
            logo = LogoPlacement.model_validate(extras["logo"]) if extras.get("logo") else None
            logo_path = None
            if logo:
                logo_path = folder / "logo.png"
                storage.download(storage_item_for_job(job_id, logo), logo_path, max_bytes=MAX_STORED_BYTES)
            record_stage(cache, timings, "download", began)
            _stage(task, item, "tracking")
            began = time.monotonic()
            error_code = "FOLLOW_NO_TRACK"
            start, end, timeline = pinned["start"], pinned["end"], pinned["timeline"]
            kept = (tuple((round((row["source_start"] - start) * 1000), round((row["source_end"] - start) * 1000))
                          for row in timeline["plan"]["kept"]) if timeline["kind"] == "pauses" else None)
            trajectory = analyze(original, start=start, end=end, video_index=pinned["video_index"],
                                 options=_presentation(item), reference_time=item["settings"]["reference_time"],
                                 region=item["settings"]["region"], kept=kept)
            encoded = json.dumps(trajectory, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            item.update(trajectory=trajectory, trajectory_sha256=hashlib.sha256(encoded).hexdigest())
            record_stage(cache, timings, "tracking", began)
            _stage(task, item, "render")
            began = time.monotonic()
            error_code = "FOLLOW_PROCESSING_FAILED"
            item["word_highlight_rendered"] = prepare_media(
                original, output, timeline=timeline, start=start, end=end, options=_presentation(item),
                cues=pinned["cues"], video_index=pinned["video_index"], trajectory=trajectory,
                approved_audio=audio, logo=logo, logo_path=logo_path, word_highlight=extras.get("word_highlight"),
            )
            record_stage(cache, timings, "render", began)
            began = time.monotonic()
            prefix = f"workspaces/{workspace}/jobs/{job_id}/tasks/{task['id']}/{task['fence']}/"
            with project_deletion.publication(task), output.open("rb") as stream:
                media = storage.upload(prefix + "clip.mp4", stream, "video/mp4", verify_generation=True)
            record_stage(cache, timings, "publish", began)
        except TrackingError as exc:
            failure(item, "FOLLOW_NO_TRACK")
            item.update(tracking_error=exc.code, error=str(exc))
            repo.finish_task(task, item, {})
            return
        except (OSError, ValueError, RuntimeError, HTTPException, storage.StorageError):
            failure(item, error_code)
            repo.finish_task(task, item, {})
            return
        receipt = completed_receipt(cache, task, timings)
        receipt.update(scratch_free_before_bytes=free, scratch_free_after_bytes=shutil.disk_usage(folder).free)
        item.update(status="completed", stage=None, completed_at=time.time(), processing_receipt=receipt)
        repo.finish_task(task, item, {**assets, "clip.mp4": media})


def freeze_for_rollback():
    """Drain F01 before restoring a worker that cannot claim its tasks."""
    from .progressive import RollbackPending
    from .worker_reuse import BETA_CLAIM_LOCK

    with get_engine().begin() as connection:
        connection.execute(text("SET LOCAL lock_timeout='10s'"))
        connection.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": BETA_CLAIM_LOCK})
        tasks = connection.execute(text("""
            SELECT t.*, (t.lease_until > clock_timestamp()) IS TRUE AS live
            FROM cloud_tasks t WHERE t.kind=:kind AND t.status IN ('queued','running','cancelled')
            ORDER BY t.job_id FOR UPDATE OF t
            """), {"kind": KIND}).mappings().all()
        queued = sum(task["status"] == "queued" for task in tasks)
        live = sum(task["live"] for task in tasks)
        if queued or live:
            raise RollbackPending(queued=queued, live=live)
        expired = [task for task in tasks if task["status"] == "running"]
        for task in expired:
            doc = repo.document(task["job_id"], KIND, task["item_id"], connection)
            item = doc["payload"]
            failure(item, "WORKER_INTERRUPTED")
            repo.update_document(connection, task["job_id"], KIND, item)
            connection.execute(text("""
                UPDATE cloud_tasks SET status='failed',fence=fence+1,lease_until=NULL,updated_at=clock_timestamp()
                WHERE id=:id AND fence=:fence
                """), {"id": task["id"], "fence": task["fence"]})
        return {"expired_attempts_fenced": len(expired)}
