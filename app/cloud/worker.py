"""Cloud Run Jobs entrypoint for the fenced PostgreSQL queue.

Legacy processing keeps the exclusive supervisor lock. Pilot supervisors hold
its shared form and serialize claims to enforce the pilot's lease capacity.
"""
import time

# The Python interpreter and package loader precede this marker.
MODULE_ENTRY_EPOCH = time.time()
MODULE_ENTRY_MONOTONIC = time.monotonic()

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

from fastapi import HTTPException
from sqlalchemy import text
from ..auth_db import get_engine
from ..logo_placement import LogoPlacement
from ..media import MediaValidationError, inspect_beta_media
from ..telemetry import Recorder
from ..transcribe import ALIGNMENT_FILE, transcribe_pilot, write_alignment
from . import enabled
from .config import BETA_MAX_BYTES, BETA_WORKER_CONCURRENCY, beta_enabled, settings
from .creator_logos import MAX_STORED_BYTES, storage_item_for_job
from . import progressive, project_deletion
from . import repository as repo
from . import storage
from .worker_measurements import (
    CLAIM_ENV, DRAIN_TO_CLAIM_ENV, ENTRY_ENV, IDLE_BEFORE_CLAIM_ENV, IMPORTS_END_ENV,
    IMPORTS_TO_DRAIN_ENV, IMPORT_SECONDS_ENV, MODULE_ENTRY_ENV, SAMPLE_INTERVAL_SECONDS,
    SCRATCH_ENV, SCRATCH_PREFIX, TASK_ORDINAL_ENV, WorkerMeasurements,
    completed_receipt, record_stage, scratch_context, startup_identity, startup_markers,
)
from .worker_reuse import BETA_CLAIM_LOCK, IDLE_BUDGET_SECONDS, REUSE_MAX_AGE_SECONDS, IdleWindow, idle_window

IMPORTS_END_EPOCH = time.time()
IMPORTS_END_MONOTONIC = time.monotonic()
PROGRESSIVE_ROLLBACK_WAIT_SECONDS = 180


def _terminate(child):
    if child.poll() is not None:
        return
    if os.name == "posix":
        os.killpg(child.pid, signal.SIGTERM)
    else:
        child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            os.killpg(child.pid, signal.SIGKILL)
        else:
            child.kill()
        child.wait(timeout=5)


def _claim(connection, job_id=None, *, reuse=None):
    beta = beta_enabled()
    # The legacy supervisor holds the exclusive form. After losing its lock a
    # disconnected peer may retain a valid lease, so also check the task rows.
    if not beta and connection.execute(text("""
        SELECT EXISTS(SELECT 1 FROM cloud_tasks WHERE status='running' AND lease_until>clock_timestamp())
        """)).scalar():
        return "wait"
    profile = {"beta": beta, "job": job_id}
    with get_engine().begin() as c:
        if beta:
            c.execute(text("SET LOCAL statement_timeout='10s'"))
            c.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": BETA_CLAIM_LOCK})
        expired = c.execute(text("""
            SELECT t.* FROM cloud_tasks t
            LEFT JOIN cloud_documents d ON d.job_id=t.job_id AND d.kind='job' AND d.id=t.job_id
            LEFT JOIN cloud_documents e ON e.job_id=t.job_id AND e.kind='export' AND e.id=t.item_id
            WHERE t.status='running' AND (t.lease_until IS NULL OR t.lease_until<=clock_timestamp())
              AND COALESCE(d.payload->'pilot'=CAST('true' AS jsonb),false)=:beta
              AND (NOT :beta OR t.kind IN ('process','clip_process','selection','delete','alignment','publication_ai','translation_ai',
                                          'pause_analysis','pause_render','audio_render','format_render','person_follow') OR e.payload->'pilot'=CAST('true' AS jsonb))
              AND (CAST(:job AS text) IS NULL OR t.job_id=:job)
            ORDER BY t.created_at,t.id LIMIT :limit FOR UPDATE OF t SKIP LOCKED
            """), {**profile, "limit": BETA_WORKER_CONCURRENCY if beta else 1}).mappings().all()
        for row in expired:
            if row["kind"] == "delete":
                project_deletion.release_expired(row, c)
                continue
            if row["kind"] == repo.PROGRESSIVE_TASK:
                progressive.interrupt_locked(c, row, invalidate=True)
                continue
            kind = repo.task_document_kind(row["kind"])
            doc = repo.document(row["job_id"], kind, row["item_id"], c)
            item = doc["payload"]
            if kind == "selection":
                repo.interrupt_selection(item)
            elif kind == "publication_ai":
                repo.interrupt_publication(item)
            elif kind == "translation_ai":
                repo.interrupt_translation(item)
            elif kind in {"pause_analysis", "pause_render"}:
                from .pauses import failure

                failure(item, "WORKER_INTERRUPTED")
            elif kind == "audio_render":
                from .audio_edits import failure

                failure(item, "WORKER_INTERRUPTED")
            elif kind == "person_follow":
                from .person_follow import failure

                failure(item, "WORKER_INTERRUPTED")
            elif kind == "alignment":
                repo.alignment_failure(item, "WORKER_INTERRUPTED")
            else:
                item.update(status="failed", error="Procesamiento interrumpido; el original se conserva. Crea una nueva variante para reintentar.", error_code="WORKER_INTERRUPTED")
                if row["kind"] == repo.FORMAT_TASK:
                    item["pilot"] = True
                    item.pop("format_pending", None)
                repo.public_beta_failure(item)
            repo.update_document(c, row["job_id"], kind, item)
            c.execute(text("UPDATE cloud_tasks SET status='failed',fence=fence+1,lease_until=NULL,updated_at=clock_timestamp() WHERE id=:i"), {"i": row["id"]})
        if beta:
            active, other_profile = c.execute(text("""
                SELECT count(*), count(*) FILTER (
                    WHERE NOT (t.status='cancelled' AND p.deletion_started_at IS NOT NULL)
                      AND NOT (COALESCE(d.payload->'pilot'=CAST('true' AS jsonb),false)
                      AND (t.kind IN ('process','clip_process','selection','delete','alignment','publication_ai','translation_ai',
                                      'pause_analysis','pause_render','audio_render','format_render','person_follow') OR COALESCE(e.payload->'pilot'=CAST('true' AS jsonb),false))))
                FROM cloud_tasks t
                JOIN auth_projects p ON p.id=t.job_id
                LEFT JOIN cloud_documents d ON d.job_id=t.job_id AND d.kind='job' AND d.id=t.job_id
                LEFT JOIN cloud_documents e ON e.job_id=t.job_id AND e.kind='export' AND e.id=t.item_id
                WHERE t.status IN ('running','cancelled') AND t.lease_until>clock_timestamp()
                """)).one()
            if (other_profile or active >= BETA_WORKER_CONCURRENCY) and reuse:
                reuse.clear(connection)
            if other_profile:
                return "wait"
            if active >= BETA_WORKER_CONCURRENCY:
                # Extra wakeups are harmless. Supervisors with a live lease
                # will return here after processing to handle remaining work.
                return None
        deferred = project_deletion.deferred_tasks(c) if beta else []
        row = c.execute(text("""
            SELECT t.* FROM cloud_tasks t
            JOIN auth_projects p ON p.id=t.job_id
            LEFT JOIN cloud_documents d ON d.job_id=t.job_id AND d.kind='job' AND d.id=t.job_id
            LEFT JOIN cloud_documents e ON e.job_id=t.job_id AND e.kind='export' AND e.id=t.item_id
            LEFT JOIN cloud_documents f ON f.job_id=t.job_id AND f.kind='person_follow' AND f.id=t.item_id
            WHERE t.status='queued' AND COALESCE(d.payload->'pilot'=CAST('true' AS jsonb),false)=:beta
              AND (NOT :beta OR t.kind IN ('process','clip_process','selection','delete','alignment','publication_ai','translation_ai',
                                          'pause_analysis','pause_render','audio_render','format_render','person_follow') OR e.payload->'pilot'=CAST('true' AS jsonb))
              AND (CAST(:job AS text) IS NULL OR t.job_id=:job)
              AND NOT (t.id=ANY(CAST(:deferred AS varchar[])))
              AND NOT (COALESCE(e.payload->'after_process',f.payload->'after_process')=CAST('true' AS jsonb) IS TRUE AND EXISTS (
                SELECT 1 FROM cloud_tasks process WHERE process.job_id=t.job_id
                  AND process.kind='clip_process' AND process.status IN ('queued','running')
              ))
              AND (NOT COALESCE(e.payload->'clip_captions'=CAST('true' AS jsonb),false) OR NOT EXISTS (
                SELECT 1 FROM cloud_tasks peer JOIN auth_projects peer_project ON peer_project.id=peer.job_id
                WHERE peer_project.owner_id=p.owner_id AND peer.status IN ('running','cancelled')
                  AND peer.lease_until>clock_timestamp()
              ))
            ORDER BY CASE WHEN :beta AND t.kind='delete' THEN 0 ELSE 1 END,t.created_at,t.id
            LIMIT 1 FOR UPDATE OF t SKIP LOCKED
            """), {**profile, "deferred": deferred}).mappings().first()
        if row is None:
            return "idle" if reuse and reuse.wait(connection) else None
        if reuse:
            # Claim once more before closing, even just after the deadline.
            # A dispatch may have observed our slot and committed work.
            reuse.claim(connection)
        return dict(c.execute(text("UPDATE cloud_tasks SET status='running',fence=fence+1,lease_until=clock_timestamp()+interval '60 seconds',updated_at=clock_timestamp() WHERE id=:i RETURNING *"), {"i": row["id"]}).mappings().one())


def cleanup_failed():
    """Clean unpublished generations owned by terminal task attempts.

    The supervisor still owns a global advisory lock. The task row serializes
    cleanup and retry. Originals are outside the staged namespace.
    """
    with get_engine().connect() as c:
        tasks = c.execute(text("""
            SELECT t.*,p.workspace_id FROM cloud_tasks t JOIN auth_projects p ON p.id=t.job_id
            LEFT JOIN cloud_documents d ON d.job_id=t.job_id AND d.kind='job' AND d.id=t.job_id
            LEFT JOIN cloud_documents e ON e.job_id=t.job_id AND e.kind='export' AND e.id=t.item_id
            WHERE (t.status='failed' OR (t.kind='clip_process' AND t.status='succeeded'))
              AND t.cleaned_at IS NULL
              AND (NOT :beta OR to_jsonb(p)->>'deletion_started_at' IS NULL)
              AND COALESCE(d.payload->'pilot'=CAST('true' AS jsonb),false)=:beta
              AND (NOT :beta OR t.kind IN ('process','clip_process','selection','alignment','publication_ai','translation_ai',
                                          'pause_analysis','pause_render','audio_render','format_render','person_follow') OR e.payload->'pilot'=CAST('true' AS jsonb))
            ORDER BY t.created_at LIMIT 100
            """), {"beta": beta_enabled()}).mappings().all()
    for task in tasks:
        prefix = f"workspaces/{task['workspace_id']}/jobs/{task['job_id']}/tasks/{task['id']}/"
        try:
            with get_engine().begin() as c:
                current = c.execute(text("""
                    SELECT status,cleaned_at FROM cloud_tasks
                    WHERE id=:i FOR UPDATE SKIP LOCKED
                    """), {"i": task["id"]}).mappings().first()
                is_progressive = task["kind"] == repo.PROGRESSIVE_TASK
                terminal = {"failed", "succeeded"} if is_progressive else {"failed"}
                if current is None or current["status"] not in terminal or current["cleaned_at"] is not None:
                    continue
                # A superseded attempt can still be completing a private upload.
                if is_progressive and not c.execute(
                        text("SELECT pg_try_advisory_xact_lock(:first,:second)"),
                        project_deletion._publication_key(task["job_id"])).scalar_one():
                    continue
                if task["kind"] not in {"selection", "publication_ai", "translation_ai", "pause_analysis"}:
                    manifests = c.execute(text("SELECT manifest FROM cloud_documents WHERE job_id=:j"), {"j": task["job_id"]}).scalars().all()
                    references = {(value["name"], value["generation"]) for manifest in manifests for value in manifest.values()}
                    for item in storage.list_staged(prefix):
                        if (item["name"], item["generation"]) in references:
                            if is_progressive:
                                continue
                            raise RuntimeError("Failed task has a published manifest reference; cleanup refused")
                        if beta_enabled():
                            storage.delete_staged(item, prefix, live_only=True)
                        else:
                            storage.delete_staged(item, prefix)
                c.execute(text("UPDATE cloud_tasks SET cleaned_at=clock_timestamp() WHERE id=:i AND status=:status"),
                          {"i": task["id"], "status": current["status"]})
        except Exception:
            # Keep the exact task/fence durable so the operator can reconcile.
            print(json.dumps({"status": "cleanup_pending", "task_id": task["id"]}), file=sys.stderr)


def prepare_recovery(job_id, generation):
    """Only retry the confirmed generation of an existing beta limit rejection."""
    with get_engine().begin() as c:
        project = c.execute(text("""
            SELECT p.owner_id,p.workspace_id FROM auth_projects p
            JOIN auth_users u ON u.id=p.owner_id AND u.is_active
            WHERE p.id=:job FOR UPDATE OF p
            """), {"job": job_id}).mappings().first()
        if project is None:
            raise ValueError("The approved recovery project is unavailable")
        doc = repo.document(job_id, connection=c)
        item, manifest = doc["payload"], doc["manifest"]
        original = manifest.get("input.mp4", {})
        if (item.get("pilot") is not True or original.get("generation") != generation
                or original.get("name") != storage.beta_original(project["workspace_id"], job_id)):
            raise ValueError("Recovery source identity did not match the approved original")
        if item["status"] == "completed":
            return False
        if item["status"] == "queued" and item.get("attempt_history"):
            return True
        if item["status"] != "failed" or set(manifest) != {"input.mp4"}:
            raise ValueError("Recovery requires a failed job without published results")
        observed = storage.beta_original_metadata(original["name"])
        if observed != original:
            raise ValueError("Recovery source metadata or generation changed")
        repo.admit_beta(c, project["owner_id"])
        repo.retry_beta(c, job_id, item, expected_error="VIDEO_OUTSIDE_LIMITS")
        print(json.dumps({"status": "recovery_queued", "job_id": job_id,
                          "previous_error": "VIDEO_OUTSIDE_LIMITS", "generation": generation}), flush=True)
        return True


def _child_status(connection, task):
    return connection.execute(text("""
        SELECT status FROM cloud_tasks WHERE id=:i AND (
            fence=:f OR (status='cancelled' AND fence=:f + 1)
        )
        """), {"i": task["id"], "f": task["fence"]}).scalar()


def _finish_child(task):
    with get_engine().begin() as connection:
        status = _child_status(connection, task)
        if status == "running" and task["kind"] == "delete":
            project_deletion.release_expired(task, connection)
            return "queued"
    if status == "cancelled":
        project_deletion.ack_stopped(task)
    elif status == "running":
        try:
            if task["kind"] == repo.PROGRESSIVE_TASK:
                return progressive.finish(task, code="WORKER_INTERRUPTED")
            repo.mark_crashed(task)
            return "failed"
        except RuntimeError:
            if project_deletion.ack_stopped(task):
                return "cancelled"
            raise
    elif status is None and task["kind"] == "delete":
        return "succeeded"
    return status


def drain(max_tasks=None, recovery=None):
    started_at = time.time()
    started_monotonic = time.monotonic()
    cfg = settings()
    if not enabled():
        raise ValueError("Worker requires the explicit cloud backend")
    completed = claimed = 0
    outcome = "failed"
    child = None
    interrupted = False
    previous = {}
    beta = beta_enabled()
    execution = os.getenv("CLOUD_RUN_EXECUTION")
    identity = startup_identity()
    reuse_seconds = idle_window(cfg) if beta and recovery is None and max_tasks is None else 0
    reuse = IdleWindow(reuse_seconds, started_monotonic) if reuse_seconds else None
    import_seconds = round(IMPORTS_END_MONOTONIC - MODULE_ENTRY_MONOTONIC, 6)
    imports_to_drain = round(started_monotonic - IMPORTS_END_MONOTONIC, 6)
    if beta and execution:
        print(json.dumps({"event": "worker_started", "execution": execution, **identity, **startup_markers(),
                          "module_entry_epoch": MODULE_ENTRY_EPOCH,
                          "imports_end_epoch": IMPORTS_END_EPOCH, "supervisor_entry_epoch": started_at,
                          "import_seconds": import_seconds, "imports_to_drain_seconds": imports_to_drain,
                          "reuse_window_seconds": reuse_seconds,
                          "reuse_idle_budget_seconds": IDLE_BUDGET_SECONDS if reuse else 0,
                          "reuse_max_age_seconds": REUSE_MAX_AGE_SECONDS if reuse else 0}), flush=True)
    # The exact recovery command reserves and claims its target exclusively
    # so a normal shared supervisor cannot claim it between those operations.
    shared = beta and recovery is None
    acquire = "SELECT pg_advisory_lock_shared(:i)" if shared else "SELECT pg_advisory_lock(:i)"
    release = "SELECT pg_advisory_unlock_shared(:i)" if shared else "SELECT pg_advisory_unlock(:i)"
    def stop(signum, frame):
        nonlocal interrupted
        interrupted = True
        if child is not None:
            _terminate(child)
        raise KeyboardInterrupt
    for signum in (signal.SIGTERM, signal.SIGINT):
        previous[signum] = signal.signal(signum, stop)
    try:
        with get_engine().connect().execution_options(isolation_level="AUTOCOMMIT") as lock:
            lock.execute(text(acquire), {"i": repo.GLOBAL_LOCK})
            lock.execute(text("SET statement_timeout='10s'"))
            try:
                cleanup_failed()
                recover_job = None
                if recovery:
                    recover_job, generation = recovery
                    if not prepare_recovery(recover_job, generation):
                        return {"status": "already_completed", "job_id": recover_job}
                while max_tasks is None or completed < max_tasks:
                    task = _claim(lock, recover_job, reuse=reuse if completed else None)
                    if task == "idle":
                        time.sleep(reuse.poll_delay())
                        continue
                    if task == "wait":
                        time.sleep(1)
                        continue
                    if task is None:
                        cleanup_failed()
                        break
                    claimed += 1
                    idle_before_claim = round(reuse.before_claim, 6) if reuse else 0.0
                    if beta and execution:
                        claimed_at = task["updated_at"].timestamp()
                        claim_elapsed = round(time.monotonic() - started_monotonic, 6)
                        print(json.dumps({
                            "event": "worker_claim", "execution": execution, **identity, "job_id": task["job_id"],
                            "task_id": task["id"], "item_id": task["item_id"], "kind": task["kind"],
                            "fence": task["fence"], "worker_started_epoch": started_at, "claim_epoch": claimed_at,
                            "enqueued_epoch": task["created_at"].timestamp(), "worker_task_ordinal": claimed,
                            "worker_idle_before_claim_seconds": idle_before_claim,
                            "drain_to_claim_return_seconds": claim_elapsed,
                        }), flush=True)
                    command = [sys.executable, "-m", "app.cloud.worker", "--execute", task["id"], "--fence", str(task["fence"])]
                    # Fixed interpreter/module; only database-generated UUID/fence arguments.
                    scratch = tempfile.TemporaryDirectory(prefix=SCRATCH_PREFIX)
                    env = {**os.environ, SCRATCH_ENV: str(Path(scratch.name).resolve())}
                    if beta and execution:
                        env.update({
                            ENTRY_ENV: str(started_at), CLAIM_ENV: str(claimed_at),
                            MODULE_ENTRY_ENV: str(MODULE_ENTRY_EPOCH), IMPORTS_END_ENV: str(IMPORTS_END_EPOCH),
                            IMPORT_SECONDS_ENV: str(import_seconds), IMPORTS_TO_DRAIN_ENV: str(imports_to_drain),
                            DRAIN_TO_CLAIM_ENV: str(claim_elapsed),
                            IDLE_BEFORE_CLAIM_ENV: str(idle_before_claim), TASK_ORDINAL_ENV: str(claimed),
                        })
                    measurements = (WorkerMeasurements(scratch.name, task, execution)
                                    if beta and execution and task["kind"] in {
                                        "process", repo.PROGRESSIVE_TASK, "export", "alignment", "pause_analysis",
                                        "pause_render", "audio_render", "person_follow", repo.FORMAT_TASK,
                                    } else None)
                    status = "interrupted"
                    try:
                        child = subprocess.Popen(command, start_new_session=os.name == "posix", env=env)
                        if measurements:
                            measurements.sample(child.pid)
                        while child.poll() is None:
                            try:
                                child.wait(timeout=SAMPLE_INTERVAL_SECONDS)
                            except subprocess.TimeoutExpired:
                                if measurements:
                                    measurements.sample(child.pid)
                                result = lock.execute(text("UPDATE cloud_tasks SET lease_until=clock_timestamp()+interval '60 seconds',updated_at=clock_timestamp() WHERE id=:i AND fence=:f AND status='running' AND lease_until>clock_timestamp()"), {"i": task["id"], "f": task["fence"]})
                                if result.rowcount != 1:
                                    status = _child_status(lock, task)
                                    if status == "cancelled":
                                        _terminate(child)
                                        break
                                    if status not in {"succeeded", "failed"} and not (
                                        task["kind"] == "delete" and status in {None, "queued"}
                                    ):
                                        raise RuntimeError("Worker lease lost")
                        status = _finish_child(task)
                        if beta and execution:
                            print(json.dumps({
                                "event": "worker_finish", "execution": execution, "job_id": task["job_id"],
                                "task_id": task["id"], "fence": task["fence"], "status": status,
                            }), flush=True)
                    except BaseException:
                        if child is not None:
                            _terminate(child)
                        if beta:
                            if task["kind"] == repo.PROGRESSIVE_TASK:
                                status = _finish_child(task)
                            else:
                                project_deletion.ack_stopped(task)
                        raise
                    finally:
                        child = None
                        try:
                            if measurements:
                                print(json.dumps(measurements.receipt(status)), flush=True)
                        finally:
                            scratch.cleanup()
                    completed += 1
                    cleanup_failed()
            finally:
                # A failed connection invalidates its lock; no child survives us.
                if child is not None:
                    _terminate(child)
                if not lock.invalidated:
                    try:
                        if reuse:
                            reuse.clear(lock)
                        lock.execute(text(release), {"i": repo.GLOBAL_LOCK})
                    except Exception:
                        lock.invalidate()
                        raise
        outcome = "drained"
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
        if beta and identity:
            print(json.dumps({
                "event": "worker_execution_finished", **identity,
                "status": "interrupted" if interrupted else outcome, "tasks_claimed": claimed,
                "tasks_finished": completed, "idle_seconds": round(reuse.seconds_used, 6) if reuse else 0.0,
                "supervisor_seconds": round(time.monotonic() - started_monotonic, 6),
            }), flush=True)
    if recovery:
        item = repo.document(recover_job)["payload"]
        report = {"status": item["status"], "job_id": recover_job, "clips": len(item["clips"]),
                  "error_code": item.get("error_code"), "analysis_seconds": item.get("analysis_seconds"),
                  "speech_until_seconds": item.get("speech_until_seconds")}
        print(json.dumps(report), flush=True)
        if item["status"] != "completed" or not item["clips"]:
            raise ValueError("The recovery did not publish clips")
        return report
    return {"status": "interrupted" if interrupted else "drained", "tasks": completed, "local_test": cfg.local_test}


def _alignment_task(task, workspace, entry):
    from .editorial_selection import source_identity

    job_id = task["job_id"]
    with get_engine().begin() as connection:
        repo.worker_guard(connection, task)
        document = repo.document(job_id, "alignment", task["item_id"], connection)
        item = document["payload"]
        item.update(status="running", started_at=time.time())
        repo.update_document(connection, job_id, "alignment", item)
    job = repo.document(job_id, live=True)
    try:
        matches = source_identity(job) == item["source_fingerprint"]
    except HTTPException:
        matches = False
    if not matches:
        repo.alignment_failure(item, "ALIGNMENT_SOURCE_CHANGED")
        repo.finish_task(task, item, {})
        return
    with scratch_context() as cache:
        root = Path(cache)
        folder = root / job_id
        folder.mkdir()
        recorder = Recorder(root, job_id, "alignment", item["id"])
        timings, manifest = {}, {}
        execution = os.getenv("CLOUD_RUN_EXECUTION")
        if execution:
            record_stage(cache, timings, "prepare", entry)
        began = time.monotonic()
        original = folder / "input.mp4"
        try:
            storage.download(job["manifest"]["input.mp4"], original, max_bytes=BETA_MAX_BYTES)
        except storage.TransportError:
            repo.alignment_failure(item, "ALIGNMENT_TRANSPORT")
        except storage.StorageError:
            repo.alignment_failure(item, "SOURCE_UNAVAILABLE")
        record_stage(cache, timings, "download", began)
        if item["status"] == "running":
            try:
                result = transcribe_pilot(original, item["source_fingerprint"]["source_duration"], recorder)
                if write_alignment(folder / ALIGNMENT_FILE, result.alignment):
                    item.update(status="completed", completed_at=time.time(),
                                word_segments=sum(bool(row["words"]) for row in result.alignment["segments"]))
                else:
                    repo.alignment_failure(item, "ALIGNMENT_INCOMPLETE")
            except MediaValidationError:
                repo.alignment_failure(item, "ALIGNMENT_INCOMPLETE")
            except Exception:
                repo.alignment_failure(item, "ALIGNMENT_FAILED")
        recorder.finish(item["status"], item.get("error_code"))
        if item["status"] == "completed":
            began = time.monotonic()
            object_name = f"workspaces/{workspace}/jobs/{job_id}/tasks/{task['id']}/{task['fence']}/{ALIGNMENT_FILE}"
            try:
                with project_deletion.publication(task), (folder / ALIGNMENT_FILE).open("rb") as source:
                    manifest[ALIGNMENT_FILE] = storage.upload(object_name, source, "application/json")
            except storage.TransportError:
                repo.alignment_failure(item, "ALIGNMENT_TRANSPORT")
            except storage.StorageError:
                repo.alignment_failure(item, "ALIGNMENT_FAILED")
            record_stage(cache, timings, "publish", began)
            if execution and item["status"] == "completed":
                item["processing_receipt"] = completed_receipt(cache, task, timings)
        repo.finish_task(task, item, manifest)


def execute(task_id, fence):
    entry = time.monotonic()
    cfg = settings()
    with get_engine().connect() as c:
        task = c.execute(text("""
            SELECT t.*,p.workspace_id,
                EXTRACT(EPOCH FROM CASE WHEN o.last_error IS NULL THEN o.dispatched_at END)::float8 AS dispatch_ack_epoch,
                CASE WHEN o.last_error IS NULL THEN o.operation_name END AS dispatch_operation,
                o.attempts AS dispatch_attempt
            FROM cloud_tasks t
            LEFT JOIN cloud_outbox o ON o.task_id=t.id
            JOIN auth_projects p ON p.id=t.job_id
            LEFT JOIN cloud_documents d ON d.job_id=t.job_id AND d.kind='job' AND d.id=t.job_id
            LEFT JOIN cloud_documents e ON e.job_id=t.job_id AND e.kind='export' AND e.id=t.item_id
            WHERE t.id=:i AND t.fence=:f AND t.status='running' AND t.lease_until>clock_timestamp()
              AND COALESCE(d.payload->'pilot'=CAST('true' AS jsonb),false)=:beta
              AND (NOT :beta OR t.kind IN ('process','clip_process','selection','delete','alignment','publication_ai','translation_ai',
                                          'pause_analysis','pause_render','audio_render','format_render','person_follow') OR e.payload->'pilot'=CAST('true' AS jsonb))
            """), {"i": task_id, "f": fence, "beta": beta_enabled()}).mappings().first()
        if task is None:
            raise RuntimeError("Task lease unavailable")
        task = dict(task)
        workspace = task.pop("workspace_id")
    if task["kind"] == "delete":
        return project_deletion.execute(task)
    if task["kind"] == "selection":
        from .editorial_selection import execute_task
        return execute_task(task)
    if task["kind"] == "publication_ai":
        from .publication import execute_task
        return execute_task(task, workspace)
    if task["kind"] == "translation_ai":
        from .translation import execute_task
        return execute_task(task, workspace)
    if task["kind"] in {"pause_analysis", "pause_render"}:
        from .pauses import execute_task
        return execute_task(task, workspace)
    if task["kind"] == "audio_render":
        from .audio_edits import execute_task
        return execute_task(task, workspace)
    if task["kind"] == "person_follow":
        from .person_follow import execute_task
        return execute_task(task, workspace)
    if task["kind"] == repo.FORMAT_TASK and repo.document(
            task["job_id"], "export", task["item_id"])["payload"].get("format_origin"):
        from .format_edits import execute_task
        return execute_task(task, workspace)
    # Offline weights are compulsory for automatic cloud transcription.
    if not cfg.local_test and not os.getenv("CLIPFORGE_MODEL_LOCK"):
        raise RuntimeError("Cloud worker requires an identified offline model lock")
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    if task["kind"] == "alignment":
        return _alignment_task(task, workspace, entry)
    with scratch_context() as cache:
        os.environ["CLIPFORGE_DATA_DIR"] = cache
        from .. import main
        main.ROOT = Path(cache)
        folder = main.ROOT / task["job_id"]
        folder.mkdir()
        job = repo.document(task["job_id"])
        pilot = job["payload"].get("pilot") is True
        if task["kind"] == repo.PROGRESSIVE_TASK:
            from .progressive_worker import execute_task

            execution = os.getenv("CLOUD_RUN_EXECUTION")
            timings = {}
            if execution:
                record_stage(cache, timings, "prepare", entry)
            return execute_task(main, task, workspace, folder, job, timings, execution=execution)
        processing = task["kind"] == "process"
        document = job if processing else repo.document(task["job_id"], "export", task["item_id"])
        logo, logo_path = None, None
        snapshot = document["payload"].get("caption_logo" if processing else "logo") if pilot else None
        if snapshot is not None:
            try:
                logo = LogoPlacement.model_validate(snapshot)
                logo_path = folder / "logo.png"
                private_logo = storage_item_for_job(task["job_id"], logo)
                storage.download(private_logo, logo_path, max_bytes=MAX_STORED_BYTES)
            except (HTTPException, ValueError, storage.StorageError):
                item = {**document["payload"], "status": "failed", "error_code": "LOGO_UNAVAILABLE"}
                repo.finish_task(task, item, document["manifest"])
                return
        execution = os.getenv("CLOUD_RUN_EXECUTION")
        measure = pilot and bool(execution)
        timings = {}
        if measure:
            record_stage(cache, timings, "prepare", entry)
        began = time.monotonic()
        try:
            storage.download(job["manifest"]["input.mp4"], folder / "input.mp4",
                             max_bytes=BETA_MAX_BYTES if pilot else None)
        except storage.StorageError as exc:
            if not pilot:
                raise
            item = document["payload"]
            code = "UPLOAD_MISMATCH" if isinstance(exc, storage.InvalidUpload) else "SOURCE_UNAVAILABLE"
            item.update(status="failed", error_code=code)
            manifest = job["manifest"] if task["kind"] == "process" else {}
            repo.finish_task(task, item, manifest)
            return
        finally:
            if measure:
                record_stage(cache, timings, "download", began)
        if task["kind"] == "process" and "transcript.json" in job["manifest"]:
            storage.download(job["manifest"]["transcript.json"], folder / "transcript.json")
        context = {"task": task, "staged": None}
        reset = repo.CURRENT_TASK.set(context)
        try:
            if task["kind"] == "process":
                if pilot:
                    item = job["payload"]
                    item["status"] = "validating"
                    repo.worker_progress(task["job_id"], "job", item)
                    began = time.monotonic()
                    try:
                        media = inspect_beta_media(folder / "input.mp4")
                    except MediaValidationError as exc:
                        print(json.dumps({"status": "media_rejected", "job_id": task["job_id"],
                                          "error_code": exc.code}), flush=True)
                        item.update(status="failed", error_code=exc.code)
                        repo.finish_task(task, item, job["manifest"])
                        return
                    finally:
                        if measure:
                            record_stage(cache, timings, "probe", began)
                    main._process(task["job_id"], validated_media=media, logo=logo, logo_path=logo_path)
                else:
                    main._process(task["job_id"])
                kind, directory = "job", folder
            else:
                (folder / "exports" / task["item_id"]).mkdir(parents=True)
                main.process_export(task["job_id"], task["item_id"], pilot=pilot, logo=logo, logo_path=logo_path)
                kind, directory = "export", folder / "exports" / task["item_id"]
            payload = context["staged"]
            if payload is None:
                raise RuntimeError("Worker produced no durable state")
            doc = repo.document(task["job_id"], kind, task["item_id"])
            manifest = doc["manifest"]
            began = time.monotonic()
            if payload["status"] == "completed":
                if kind == "job":
                    names = ["transcript.json"] if (directory / "transcript.json").is_file() else []
                    if pilot and (directory / ALIGNMENT_FILE).is_file():
                        names.append(ALIGNMENT_FILE)
                    for clip in payload["clips"]:
                        names.extend([clip["file"], Path(clip["file"]).with_suffix(".srt").name, Path(clip["file"]).with_suffix(".vtt").name])
                else:
                    names = ["clip.mp4", "clip.srt", "clip.vtt"]
                for name in names:
                    path = directory / name
                    if not path.is_file():
                        raise RuntimeError("Incomplete worker artifact set")
                    mime = {".mp4": "video/mp4", ".srt": "application/x-subrip", ".vtt": "text/vtt", ".json": "application/json"}[path.suffix]
                    object_name = f"workspaces/{workspace}/jobs/{task['job_id']}/tasks/{task['id']}/{task['fence']}/{name}"
                    publication = project_deletion.publication(task) if pilot else nullcontext()
                    with publication, path.open("rb") as source:
                        manifest[name] = storage.upload(object_name, source, mime)
                if kind == "job" and ALIGNMENT_FILE in manifest:
                    from .editorial_selection import source_identity
                    from .word_highlight import provenance

                    identity = source_identity({"payload": payload, "manifest": manifest})
                    payload["transcript_alignment"] = {"status": "completed", "source_fingerprint": identity}
                    for clip in payload["clips"]:
                        plan = clip.get("word_highlight")
                        if plan and plan["alignment_status"] == "ready":
                            plan.update(provenance(task["job_id"], identity, manifest[ALIGNMENT_FILE]))
            if measure and payload["status"] == "completed":
                timings["publish"] = round(time.monotonic() - began, 6)
                payload["processing_receipt"] = completed_receipt(cache, task, timings)
            repo.finish_task(task, payload, manifest)
            if measure and payload["status"] == "completed":
                record_stage(cache, timings, "publish", began)
                print(json.dumps({
                    "event": "worker_results_published", "execution": execution,
                    "job_id": task["job_id"], "task_id": task["id"],
                    "fence": task["fence"], "kind": task["kind"],
                }), flush=True)
        finally:
            repo.CURRENT_TASK.reset(reset)


def _freeze_for_rollback(freeze=progressive.freeze_for_rollback):
    # Ingress must already serve the previous release. Allow an in-flight claim to finish;
    # never revoke a live lease or cancel a creator's queued work.
    deadline = time.monotonic() + PROGRESSIVE_ROLLBACK_WAIT_SECONDS
    while True:
        try:
            return {"status": "frozen", **freeze()}
        except progressive.RollbackPending as pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"status": "pending", "queued": pending.queued, "live": pending.live}
            time.sleep(min(2, remaining))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Drain persistent multimedia tasks with native PostgreSQL exclusion")
    parser.add_argument("--max-tasks", type=int)
    parser.add_argument("--execute", help=argparse.SUPPRESS)
    parser.add_argument("--fence", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--recover-job")
    parser.add_argument("--expected-generation")
    rollback = parser.add_mutually_exclusive_group()
    rollback.add_argument("--freeze-progressive-for-rollback", action="store_true")
    rollback.add_argument("--freeze-person-follow-for-rollback", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.freeze_progressive_for_rollback or args.freeze_person_follow_for_rollback:
            if not beta_enabled() or any(value is not None for value in (
                    args.execute, args.fence, args.max_tasks, args.recover_job, args.expected_generation)):
                raise ValueError("The rollback check is an exclusive INT worker operation")
            if args.freeze_person_follow_for_rollback:
                from .person_follow import freeze_for_rollback
            else:
                freeze_for_rollback = progressive.freeze_for_rollback
            result = _freeze_for_rollback(freeze_for_rollback)
            print(json.dumps(result))
            return 0 if result["status"] == "frozen" else 2
        if args.execute:
            if not re.fullmatch("[a-f0-9]{32}", args.execute) or not args.fence or args.fence < 1:
                raise ValueError("Invalid task identity")
            execute(args.execute, args.fence)
        else:
            if args.max_tasks is not None and args.max_tasks < 1:
                raise ValueError("Invalid task limit")
            if args.recover_job or args.expected_generation:
                if (not beta_enabled() or not re.fullmatch(r"[a-f0-9]{32}", args.recover_job or "")
                        or not re.fullmatch(r"[1-9][0-9]{0,30}", args.expected_generation or "")):
                    raise ValueError("Approved recovery job and generation required")
                print(json.dumps(drain(1, (args.recover_job, args.expected_generation))))
            else:
                print(json.dumps(drain(args.max_tasks)))
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        result = {"status": "failed", "error_type": type(exc).__name__,
                  "message": "Cloud worker stopped; inspect durable task status, no credentials logged."}
        if isinstance(exc, storage.StorageError):
            result["cloud_error"] = str(exc)  # Fixed messages and HTTP status only.
        print(json.dumps(result), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
