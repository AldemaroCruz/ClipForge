"""Versioned, creator-approved audio processing of an immutable INT export."""

import hashlib
import json
import math
from pathlib import Path
import time

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from ..auth_db import get_engine
from . import clip_package, project_deletion, repository as repo, storage
from .config import BETA_MAX_BYTES
from .worker_measurements import completed_receipt, record_stage, scratch_context

KIND = "audio_render"
PROFILE = "clipforge-e04-v1"
PARTS = set(clip_package.CONTENT_TYPES)
MAX_SAVED = 100


class EditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    revision: int = Field(ge=1, lt=10**19)
    level_volume: bool = False
    reduce_noise: bool = False
    retry: bool = False


def _document(connection, job_id, kind, identity):
    if not isinstance(identity, str) or not clip_package.DOCUMENT_ID.fullmatch(identity):
        raise HTTPException(404, "La variante de audio no está disponible.")
    return repo.document(job_id, kind, identity, connection)


def _source(connection, job_id, identity, revision, workspace):
    document = _document(connection, job_id, "export", identity)
    if document["revision"] != revision:
        raise HTTPException(409, "Cambió la revisión fuente. Volvé a abrir la exportación.")
    if origin := document["payload"].get("audio_origin"):
        source = origin["source"]
        identity, revision = source["id"], source["revision"]
        document = _document(connection, job_id, "export", identity)
        if document["revision"] != revision or document["payload"].get("audio_origin"):
            raise HTTPException(409, "Cambió la fuente conservada de la variante de audio.")
    item = document["payload"]
    archive = clip_package.export_selection(document, job_id, workspace)
    if (not archive.get("archive_selection") or set(archive["archive_files"]) != PARTS
            or item.get("status") != "completed"):
        raise HTTPException(422, "Elegí una exportación finalizada con sus archivos disponibles.")
    try:
        duration = item["pause_origin"]["plan"]["duration"] if item.get("pause_origin") else (
            round(float(item["end"]) - float(item["start"]), 3))
        if not math.isfinite(duration) or not 1 <= duration <= 60:
            raise ValueError("Audio clip duration")
    except (KeyError, ValueError, TypeError, OverflowError) as exc:
        raise HTTPException(422, "Elegí una exportación de 1 a 60 segundos.") from exc
    descriptor = {"id": identity, "revision": revision, "title": item.get("title") or "Clip", "duration": duration,
                  "selection": archive["archive_selection"],
                  "media_url": f"/jobs/{job_id}/exports/{identity}/files/clip.mp4?inline=true"}
    manifest = {f"clip.{part}": document["manifest"][f"clip.{part}"] for part in PARTS}
    return descriptor, manifest, item


def _source_unchanged(connection, item, workspace):
    source = item["source"]
    current, manifest, payload = _source(connection, item["job_id"], source["id"], source["revision"], workspace)
    if current != source or manifest != item["source_assets"]:
        raise HTTPException(409, "La revisión o los archivos fuente cambiaron.")
    return payload


def _view(connection, item):
    identity = item["id"]
    status = item["status"]
    saved = None
    if item.get("source_only"):
        saved = {key: item["source"][key] for key in ("id", "revision")}
    elif export := repo.document(item["job_id"], "export", identity, connection, required=False):
        saved = {"id": identity, "revision": export["revision"]}
    return {"id": identity, "source": item["source"], "settings": item["settings"], "profile": item["profile"],
            "status": status, "stage": item.get("stage"), "saved_export": saved,
            "source_only": bool(item.get("source_only")), "error": item.get("error"), "error_code": item.get("error_code"),
            "preview_url": (f"/jobs/{item['job_id']}/audio-edits/{identity}/preview" if status == "completed" else None),
            "verification": item.get("verification"), "processing_receipt": item.get("processing_receipt")}


def index(job_id, source_id, revision, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        source, _, _ = _source(connection, job_id, source_id, revision, principal.workspace_id)
        records = [row["payload"] for row in repo.list_documents(job_id, KIND, connection)
                   if row["payload"]["source"] == source]
        return {"source": source, "edits": [_view(connection, item) for item in records[:20]]}


def prepare(job_id, payload, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        source, assets, _ = _source(connection, job_id, payload.source_id, payload.revision, principal.workspace_id)
        settings = payload.model_dump(include={"level_volume", "reduce_noise"})
        fingerprint = json.dumps([KIND, PROFILE, job_id, source, assets, settings],
                                 allow_nan=False, sort_keys=True, separators=(",", ":"))
        identity = hashlib.sha256(fingerprint.encode()).hexdigest()[:32]
        if previous := repo.document(job_id, KIND, identity, connection, required=False):
            item = previous["payload"]
            if payload.retry and item["status"] == "failed":
                repo.admit_beta(connection, principal.id)
                item.update(status="queued", stage=None, error=None, error_code=None, completed_at=None)
                repo.update_document(connection, job_id, KIND, item, manifest={})
                repo.enqueue(connection, job_id, KIND, identity)
            return _view(connection, item)
        if connection.execute(text("SELECT count(*) FROM cloud_documents WHERE job_id=:j AND kind=:k"),
                              {"j": job_id, "k": KIND}).scalar_one() >= MAX_SAVED:
            raise HTTPException(409, "El proyecto alcanzó el máximo de comparaciones de audio guardadas.")
        unchanged = not any(settings.values())
        item = {"id": identity, "job_id": job_id, "owner_id": principal.id, "pilot": True,
                "status": "completed" if unchanged else "queued", "source_only": unchanged, "created_at": time.time(),
                "source": source, "source_assets": assets, "settings": settings, "profile": PROFILE}
        if not unchanged:
            repo.admit_beta(connection, principal.id)
        repo.insert_document(connection, job_id, KIND, item, assets if unchanged else {})
        if not unchanged:
            repo.enqueue(connection, job_id, KIND, identity)
        return _view(connection, item)


def read(job_id, identity, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        return _view(connection, _document(connection, job_id, KIND, identity)["payload"])


def preview_asset(job_id, identity, principal):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        document = _document(connection, job_id, KIND, identity)
        if document["payload"]["status"] != "completed" or "clip.mp4" not in document["manifest"]:
            raise HTTPException(409, "La comparación todavía se está preparando.")
        return document["manifest"]["clip.mp4"]


def approve(job_id, identity, principal, version):
    with get_engine().begin() as connection:
        repo.beta_document(connection, principal, job_id)
        document = _document(connection, job_id, KIND, identity)
        item = document["payload"]
        current = _view(connection, item)
        if current["saved_export"]:
            return current
        media = document["manifest"]
        if item["status"] != "completed" or set(media) != {f"clip.{part}" for part in PARTS}:
            raise HTTPException(409, "Prepará una comparación completa antes de guardar.")
        base = _source_unchanged(connection, item, principal.workspace_id)
        for name, asset in media.items():
            clip_package._validate_object(asset, name.rsplit(".", 1)[-1],
                                         f"workspaces/{principal.workspace_id}/jobs/{job_id}/")
        if any(media[name] != item["source_assets"][name] for name in ("clip.srt", "clip.vtt")):
            raise HTTPException(409, "La comparación cambió los archivos de subtítulos.")
        archive = {key: value for key, value in base.items()
                   if key not in {"id", "version", "status", "clip_file", "title", "processing_receipt",
                                  "created_at", "completed_at", "updated_at", "revision"}}
        archive.update(id=identity, version=version, status="completed", clip_file=f"audio_{identity[:8]}.mp4",
                       title=item["source"]["title"][:108] + " · Audio", duration=item["source"]["duration"],
                       created_at=item["created_at"], completed_at=item["completed_at"],
                       processing_receipt=item["processing_receipt"],
                       audio_origin={"edit_id": identity, "source": item["source"], "settings": item["settings"],
                                     "profile": PROFILE, "verification": item.get("verification")})
        repo.insert_document(connection, job_id, "export", archive, media)
        return _view(connection, item)


def failure(item, code):
    messages = {
        "AUDIO_SOURCE_CHANGED": "Cambió la exportación fuente. Volvé a abrirla.",
        "AUDIO_PROCESSING_FAILED": "No se pudo preparar la comparación. La exportación fuente se conserva.",
        "WORKER_INTERRUPTED": "Se interrumpió la preparación. La exportación fuente se conserva.",
    }
    item.update(status="failed", stage=None, completed_at=time.time(), error_code=code, error=messages[code])


def _progress(task, item, stage):
    with get_engine().begin() as connection:
        repo.worker_guard(connection, task)
        item.update(status="running", stage=stage)
        repo.update_document(connection, task["job_id"], KIND, item)


def execute_task(task, workspace):
    from ..audio_review import AUDIO_REVIEW_PROFILE, improve_audio

    job_id = task["job_id"]
    item = repo.document(job_id, KIND, task["item_id"], live=True)["payload"]
    _progress(task, item, None)
    code = "AUDIO_SOURCE_CHANGED"
    with scratch_context() as cache:
        root = Path(cache) / job_id
        root.mkdir()
        timings = {}
        try:
            if item["profile"] != AUDIO_REVIEW_PROFILE:
                raise ValueError("The E04 profile changed")
            with get_engine().begin() as connection:
                _source_unchanged(connection, item, workspace)
            code = "AUDIO_PROCESSING_FAILED"
            start = time.monotonic()
            assets = item["source_assets"]
            storage.download(assets["clip.mp4"], root / "source.mp4", max_bytes=BETA_MAX_BYTES)
            record_stage(cache, timings, "download", start)
            start = time.monotonic()
            item["verification"] = improve_audio(root / "source.mp4", root / "clip.mp4",
                                                 level=item["settings"]["level_volume"],
                                                 reduce_noise=item["settings"]["reduce_noise"],
                                                 on_stage=lambda stage: _progress(task, item, stage))
            record_stage(cache, timings, "audio_processing", start)
            start = time.monotonic()
            target = f"workspaces/{workspace}/jobs/{job_id}/tasks/{task['id']}/{task['fence']}/clip.mp4"
            with project_deletion.publication(task), (root / "clip.mp4").open("rb") as stream:
                mp4 = storage.upload(target, stream, "video/mp4")
            record_stage(cache, timings, "publish", start)
        except (OSError, ValueError, RuntimeError, HTTPException, storage.StorageError):
            failure(item, code)
            repo.finish_task(task, item, {})
            return
        item.update(status="completed", stage=None, completed_at=time.time(),
                    processing_receipt=completed_receipt(cache, task, timings))
        repo.finish_task(task, item, {**assets, "clip.mp4": mp4})
