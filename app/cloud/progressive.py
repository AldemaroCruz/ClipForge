"""Fenced PostgreSQL publication of immutable automatic clip revisions."""
import time

from fastapi import HTTPException
from sqlalchemy import text

from ..auth_db import get_engine
from . import repository as repo
from .config import BETA_RETRIES
from .transcript_selection import SIDECAR as ALIGNMENT_FILE

PLAN_KIND = "process_plan"
PLAN_FILES = {"transcript.json", ALIGNMENT_FILE}
ANALYSIS_FIELDS = ("media", "language", "analysis_seconds", "speech_until_seconds")


def read_plan(job_id, connection=None):
    return repo.document(job_id, PLAN_KIND, connection=connection, required=False)


def _stamp(connection):
    return connection.execute(text("SELECT extract(epoch FROM clock_timestamp())::float8")).scalar_one()


def _lock_job(connection, job_id):
    connection.execute(text("""
        SELECT id FROM cloud_documents WHERE job_id=:j AND kind='job' AND id=:j FOR UPDATE
        """), {"j": job_id}).scalar_one()
    return repo.document(job_id, connection=connection)


def _live_job(connection, task):
    project = connection.execute(text("""
        SELECT id FROM auth_projects WHERE id=:j AND deletion_started_at IS NULL FOR UPDATE
        """), {"j": task["job_id"]}).scalar()
    if project is None:
        raise RuntimeError("Project no longer permits task publication")
    repo.worker_guard(connection, task)
    return _lock_job(connection, task["job_id"])


def working(task, status, *, claim_at=None):
    with get_engine().begin() as connection:
        doc = _live_job(connection, task)
        item = doc["payload"]
        item["status"] = status
        if claim_at is not None:
            item["processing_claim_at"] = claim_at
        repo.update_document(connection, task["job_id"], "job", item, revision=doc["revision"])
        return item


def _counts(progress):
    for status in ("available", "pending", "failed"):
        progress[status] = sum(slot["status"] == status for slot in progress["items"])


def _match_plan(doc, plan, task):
    snapshots = plan["payload"]
    manifest = doc["manifest"]
    item = doc["payload"]
    progress = item["clip_progress"]
    if (snapshots["schema"] != 1 or snapshots["id"] != task["job_id"]
            or snapshots["task_id"] != task["id"]
            or snapshots["original"] != manifest["input.mp4"]
            or plan["manifest"].get("transcript.json") is None
            or any(manifest.get(name) != asset for name, asset in plan["manifest"].items())
            or [s["id"] for s in snapshots["items"]] != [s["id"] for s in progress["items"]]):
        raise RuntimeError("The saved clip plan no longer matches this project")
    return progress


def capture_plan(task, original, analysis, chosen, options, logo, assets, transcript_ready_at):
    if "transcript.json" not in assets or not set(assets) <= PLAN_FILES or not chosen:
        raise RuntimeError("Incomplete clip plan")
    job_id = task["job_id"]
    with get_engine().begin() as connection:
        doc = _live_job(connection, task)
        item, manifest = doc["payload"], doc["manifest"]
        if original != manifest["input.mp4"] or item["clips"] or read_plan(job_id, connection):
            raise RuntimeError("A clip plan already exists or the original changed")
        plan_slots = [{"id": f"clip_{index:02}.mp4", "order": index,
                       "clip": {key: ranges[key] for key in ("start", "end", "text")}}
                      for index, ranges in enumerate(chosen, 1)]
        plan = {"id": job_id, "schema": 1, "task_id": task["id"], "original": original,
                "analysis": {key: analysis[key] for key in ANALYSIS_FIELDS if key in analysis},
                "options": options, "logo": logo, "items": plan_slots}
        repo.insert_document(connection, job_id, PLAN_KIND, plan, assets)
        item.update(plan["analysis"], status="rendering")
        manifest.update(assets)
        if alignment := manifest.get(ALIGNMENT_FILE):
            item["transcript_alignment"] = {"status": "completed", "source_fingerprint": source_identity(plan, assets)}
        stamp = _stamp(connection)
        slots = [{"id": slot["id"], "order": slot["order"], "status": "pending"} for slot in plan_slots]
        progress = item["clip_progress"] = {
            "total": len(slots), "items": slots, "outcome": "processing", "retryable": False,
            "transcript_ready_at": transcript_ready_at, "plan_ready_at": stamp,
            "transcript_sha256": assets["transcript.json"]["sha256"],
        }
        _counts(progress)
        repo.update_document(connection, job_id, "job", item, revision=doc["revision"], manifest=manifest)
        return {"payload": plan, "manifest": assets}


def source_identity(plan, assets):
    source, transcript = plan["original"], assets["transcript.json"]
    return {"source_generation": source["generation"], "transcript_generation": transcript["generation"],
            "transcript_sha256": transcript["sha256"], "source_duration": plan["analysis"]["media"]["duration_seconds"]}


def next_clips(task, plan):
    with get_engine().begin() as connection:
        doc = _live_job(connection, task)
        progress = _match_plan(doc, plan, task)
        available = {slot["id"] for slot in progress["items"] if slot["status"] == "available"}
        return [slot for slot in plan["payload"]["items"] if slot["id"] not in available]


def clip_files(clip):
    stem = clip["file"].removesuffix(".mp4")
    return (clip["file"], f"{stem}.srt", f"{stem}.vtt")


def confirm_clip(task, plan, planned_slot, clip, assets, render_seconds, publish_started):
    """Only a verified complete generation set can enter the visible document."""
    filename = planned_slot["id"]
    if (clip["file"] != filename or planned_slot not in plan["payload"]["items"]
            or any(clip[key] != planned_slot["clip"][key] for key in ("start", "end", "text"))
            or set(assets) != set(clip_files(clip))):
        raise RuntimeError("Incomplete or mismatched clip publication")
    with get_engine().begin() as connection:
        doc = _live_job(connection, task)
        item, manifest = doc["payload"], doc["manifest"]
        progress = _match_plan(doc, plan, task)
        slot = progress["items"][planned_slot["order"] - 1]
        if slot["status"] == "available":
            return False
        if any(name in manifest for name in assets):
            raise RuntimeError("A published clip artifact cannot be replaced")
        stamp = _stamp(connection)
        slot.update(status="available", available_at=stamp, render_seconds=round(render_seconds, 6),
                    publish_seconds=round(time.monotonic() - publish_started, 6))
        slot.pop("error_code", None)
        progress.setdefault("first_available_at", stamp)
        progress["last_available_at"] = stamp
        _counts(progress)
        item["clips"] = sorted([*item["clips"], clip], key=lambda result: result["file"])
        manifest.update(assets)
        repo.update_document(connection, task["job_id"], "job", item,
                             revision=doc["revision"], manifest=manifest)
        return True


def fail_clip(task, plan, planned_slot, code):
    with get_engine().begin() as connection:
        doc = _live_job(connection, task)
        progress = _match_plan(doc, plan, task)
        slot = progress["items"][planned_slot["order"] - 1]
        if slot["status"] == "available":
            return
        slot.update(status="failed", error_code=code)
        _counts(progress)
        repo.update_document(connection, task["job_id"], "job", doc["payload"], revision=doc["revision"])


def _terminal(connection, task, doc, code, receipt, *, invalidate=False):
    item = doc["payload"]
    progress = item.get("clip_progress")
    if progress is None:
        item.update(status="failed", error_code=code or "PROCESSING_FAILED")
        repo.public_beta_failure(item)
    else:
        for slot in progress["items"]:
            if slot["status"] == "pending":
                slot.update(status="failed", error_code=code or "WORKER_INTERRUPTED")
        _counts(progress)
        partial = bool(progress["failed"])
        retryable = partial and item.get("retry_count", 0) < BETA_RETRIES
        progress.update(outcome="partial" if partial else "complete",
                        retryable=retryable, finished_at=_stamp(connection))
        item.update(status="completed" if item["clips"] else "failed", retryable=retryable)
        if partial:
            item["error_code"] = code or "PROCESSING_FAILED"
            if not item["clips"]:
                item["error"] = "No se pudieron publicar los clips. El original y el plan se conservan."
        if receipt is not None:
            item["processing_receipt"] = receipt
    status = "failed" if progress is None or progress["failed"] else "succeeded"
    repo.update_document(connection, task["job_id"], "job", item, revision=doc["revision"])
    connection.execute(text("""
        UPDATE cloud_tasks SET status=:status, lease_until=NULL, cleaned_at=NULL,
            fence=fence + :invalidate, updated_at=clock_timestamp()
        WHERE id=:i AND fence=:f
        """), {"i": task["id"], "f": task["fence"], "status": status, "invalidate": int(invalidate)})
    return status


def finish(task, *, code=None, receipt=None):
    with get_engine().begin() as connection:
        return _terminal(connection, task, _live_job(connection, task), code, receipt)


def interrupt_locked(connection, task, *, invalidate=False):
    """A reaper that already holds the running task row may finish this attempt."""
    return _terminal(connection, task, _lock_job(connection, task["job_id"]),
                     "WORKER_INTERRUPTED", None, invalidate=invalidate)


def retry(connection, job_id, document):
    """Resume the uniquely fenced process, keeping any committed revisions."""
    item = document["payload"]
    task = connection.execute(text("""
        SELECT t.id, t.status, t.fence, t.updated_at, o.attempts
        FROM cloud_tasks t JOIN cloud_outbox o ON o.task_id=t.id
        WHERE t.job_id=:j AND t.kind=:kind AND t.item_id=:j FOR UPDATE OF t
        """), {"j": job_id, "kind": repo.PROGRESSIVE_TASK}).mappings().first()
    if task is None:
        raise HTTPException(409, "La tarea de procesamiento no está disponible.")
    if task["status"] in {"queued", "running"} and item.get("retry_count", 0):
        return False
    if (task["status"] != "failed" or not item.get("retryable")
            or item.get("retry_count", 0) >= BETA_RETRIES or "input.mp4" not in document["manifest"]):
        raise HTTPException(409, "Este trabajo no se puede reintentar.")
    if progress := item.get("clip_progress"):
        _match_plan(document, read_plan(job_id, connection), {"id": task["id"], "job_id": job_id})
        for slot in progress["items"]:
            if slot["status"] == "failed":
                slot["status"] = "pending"
                slot.pop("error_code", None)
        progress.update(outcome="processing", retryable=False)
        progress.pop("finished_at", None)
        _counts(progress)
    item.pop("processing_receipt", None)
    repo._requeue_failed_task(connection, job_id, "job", item, task)
    return True


class RollbackPending(RuntimeError):
    def __init__(self, *, queued, live):
        super().__init__("Progressive work remains active or queued; wait for it to finish before rollback")
        self.queued = queued
        self.live = live


def freeze_for_rollback():
    """Quiesce expired attempts after stopping new progressive work at ingress."""
    from .worker_reuse import BETA_CLAIM_LOCK

    with get_engine().begin() as connection:
        connection.execute(text("SET LOCAL lock_timeout='10s'"))
        connection.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": BETA_CLAIM_LOCK})
        tasks = connection.execute(text("""
            SELECT t.*, (t.lease_until > clock_timestamp()) IS TRUE AS live
            FROM cloud_tasks t WHERE t.kind=:kind AND t.status IN ('queued','running','cancelled')
            ORDER BY t.job_id FOR UPDATE OF t
            """), {"kind": repo.PROGRESSIVE_TASK}).mappings().all()
        queued = sum(task["status"] == "queued" for task in tasks)
        live = sum(task["live"] for task in tasks)
        if queued or live:
            raise RollbackPending(queued=queued, live=live)
        expired = [task for task in tasks if task["status"] == "running"]
        for task in expired:
            interrupt_locked(connection, task, invalidate=True)
        return {"expired_attempts_fenced": len(expired)}
