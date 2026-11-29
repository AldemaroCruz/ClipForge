"""Protected INT rehearsal input for comparing batch and progressive rendering.

Run only as an override of the existing INT worker. Scope comes from the
privately prepared browser reservation. No public route uses this fixture.
"""
import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import signal
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from fastapi import HTTPException
from sqlalchemy import text

from app.auth_db import get_engine
from app.cloud import dispatch, project_deletion, repository as repo, storage, worker
from app.cloud.caption_color_fixture import MAX_ORIGINAL, _locked_job
from app.cloud.translation_fixture import protected_execution
from app.cloud.worker_measurements import CLAIM_ENV, ENTRY_ENV, SAMPLE_INTERVAL_SECONDS, TASK_ORDINAL_ENV
from app.cloud.worker_reuse import BETA_CLAIM_LOCK
from app.media import inspect_beta_media
from app.transcribe import ALIGNMENT_METHOD, PilotTranscript


C05 = "ea2c424bcd17899c1ac292149af8b58791c8bbb8"
FIXTURE = "cf032-canonical-transcript-v1"
NAME = "progressive.mp4"
ROWS = (
    (2.0, 40.0, "Cada creador puede revisar el primer clip mientras se preparan los demás."),
    (64.0, 102.0, "La selección del archivo conserva la revisión exacta que eligió el creador."),
    (124.0, 162.0, "El reintento usa el mismo plan y conserva los resultados ya publicados."),
)


def canonical_transcript(source, duration, recorder):
    if source.name != "input.mp4" or not 163 <= duration <= 167:
        raise ValueError("Unexpected source for the protected transcript fixture")
    recorder.phase("transcription")
    segments = [{"start": start, "end": end, "text": phrase} for start, end, phrase in ROWS]
    marks = []
    for segment in segments:
        words = segment["text"].split()
        start = segment["start"]
        # These are stable fixture marks, independent of acoustic inference.
        marks.append({**segment, "words": [
            {"start": start + index, "end": start + index + 0.75, "text": word}
            for index, word in enumerate(words)
        ]})
    revision = hashlib.sha256(FIXTURE.encode("ascii")).hexdigest()[:40]
    alignment = {
        "schema": 1, "method": ALIGNMENT_METHOD, "transcriber_version": FIXTURE,
        "model_revision": revision, "segments": marks,
    }
    return PilotTranscript(segments, alignment, "es", 0.0)


def fixture_reservation(connection, args):
    workspace, doc = _locked_job(connection, args.owner, args.project)
    item = doc["payload"]
    if (item.get("pilot") is not True or item["status"] != "awaiting_upload" or item["clips"]
            or item.get("source_filename") != NAME or item.get("source_bytes") != args.size
            or item.get("upload_tracking") is not True or item.get("processing_mode") != "auto"
            or item.get("selection_mode") != "heuristic_voice" or item["upload_expires_at"] <= time.time()
            or doc["manifest"] or connection.execute(text("""
                SELECT EXISTS(SELECT 1 FROM cloud_tasks WHERE job_id=:j)
            """), {"j": args.project}).scalar_one()):
        raise ValueError("The project is outside the fresh synthetic reservation")
    return workspace, doc


def verify_original(args):
    with get_engine().begin() as connection:
        workspace, _ = fixture_reservation(connection, args)
        original = storage.beta_original_metadata(storage.beta_original(workspace, args.project))
        if not original or original["bytes"] != args.size or original["md5"] != args.md5:
            raise ValueError("The synthetic original metadata does not match the browser receipt")
    with TemporaryDirectory(prefix="clipforge-progressive-source-") as directory:
        source = Path(directory) / "input.mp4"
        storage.download(original, source, max_bytes=MAX_ORIGINAL)
        with source.open("rb") as content:
            if hashlib.file_digest(content, "sha256").hexdigest() != args.sha256:
                raise ValueError("The synthetic original SHA256 changed")
        media = inspect_beta_media(source)
        if not 163 <= media["duration_seconds"] <= 167:
            raise ValueError("The synthetic original has a different clock")
    return original


class FixtureCapacity(RuntimeError):
    pass


def claim_fixture(args, original, kind):
    with get_engine().begin() as connection:
        connection.execute(text("SET LOCAL statement_timeout='10s'"))
        workspace, doc = fixture_reservation(connection, args)
        name = storage.beta_original(workspace, args.project)
        if storage.beta_original_metadata(name) != original:
            raise ValueError("The verified synthetic source generation changed")
        connection.execute(text("SELECT pg_advisory_xact_lock(:i)"), {"i": BETA_CLAIM_LOCK})
        live = connection.execute(text("""
            SELECT EXISTS(SELECT 1 FROM cloud_tasks
            WHERE status IN ('running','cancelled') AND lease_until>clock_timestamp())
            """)).scalar_one()
        if live:
            raise FixtureCapacity("live_worker_lease")
        try:
            repo.admit_beta(connection, args.owner, current_job=args.project)
        except HTTPException as error:
            if error.status_code == 429:
                raise FixtureCapacity("pilot_admission_full") from None
            raise
        # Compare cold claims and give ordinary work priority while holding
        # the admission lock. Each image's native dispatch snapshot also
        # tracks reserved starts and excludes work it cannot run yet.
        pending, reused, snapshot = dispatch._pending(connection, beta=True, cleanup_only=False)
        if pending or reused or snapshot["reserved_or_running"]:
            raise FixtureCapacity("pilot_dispatch_pending")
        item = doc["payload"]
        item["status"] = "queued"
        if kind != "process":
            item["progressive_auto"] = True
        connection.execute(text("DELETE FROM cloud_upload_sessions WHERE job_id=:j"), {"j": args.project})
        repo.update_document(connection, args.project, "job", item, revision=doc["revision"],
                             manifest={"input.mp4": original})
        task_id = repo.enqueue(connection, args.project, kind, args.project)
        # Creation, claim and original confirmation commit together. A normal
        # supervisor cannot observe and claim a queued version of this task.
        task = connection.execute(text("""
            UPDATE cloud_tasks SET status='running', fence=fence+1,
                lease_until=clock_timestamp()+interval '60 seconds', updated_at=clock_timestamp()
            WHERE id=:i AND job_id=:j AND status='queued' AND fence=0 RETURNING *
            """), {"i": task_id, "j": args.project}).mappings().one()
        return dict(task), workspace


def await_claim(args, original, kind):
    deadline = time.monotonic() + 120
    waited = 0.0
    while True:
        try:
            task, workspace = claim_fixture(args, original, kind)
            return task, workspace, round(waited, 6)
        except FixtureCapacity:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            started = time.monotonic()
            time.sleep(min(2, remaining))
            waited += time.monotonic() - started


class FixtureInterrupted(BaseException):
    pass


def stop_execution(_signum, _frame):
    raise FixtureInterrupted()


def renew_lease(task, stop):
    try:
        with get_engine().connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            connection.execute(text("SET statement_timeout='10s'"))
            params = {"i": task["id"], "f": task["fence"]}
            while not stop.wait(SAMPLE_INTERVAL_SECONDS):
                result = connection.execute(text("""
                    UPDATE cloud_tasks SET lease_until=clock_timestamp()+interval '60 seconds',
                        updated_at=clock_timestamp()
                    WHERE id=:i AND fence=:f AND status='running' AND lease_until>clock_timestamp()
                    """), params)
                if result.rowcount != 1:
                    if worker._child_status(connection, task) in {"succeeded", "failed"}:
                        return
                    break
        reason = "lease_changed"
    except Exception as error:
        reason = type(error).__name__
    if not stop.is_set():
        print(json.dumps({"event": "progressive_fixture_lease_failed", "reason": reason}), flush=True)
        os.kill(os.getpid(), signal.SIGTERM)


def inject_upload_failure(task, workspace):
    if task["fence"] != 1:
        raise RuntimeError("Only the newly claimed synthetic attempt can receive the fault")
    name = f"workspaces/{workspace}/jobs/{task['job_id']}/tasks/{task['id']}/{task['fence']}/clip_02.srt"
    with project_deletion.publication(task):
        # upload defaults to create-only and refuses any existing live object.
        return storage.upload(name, BytesIO(b"cf032 isolated fixture upload conflict\n"),
                              "application/x-subrip", verify_generation=True)


def run_fixture(args, task, workspace, evidence):
    # Import the same module worker.execute uses. The override is process-local
    # and applies only to the freshly claimed fixture's first attempt.
    from app import main

    process_transcriber = main.transcribe_pilot
    previous = signal.signal(signal.SIGTERM, stop_execution)
    stop = Event()
    renewer = Thread(target=renew_lease, args=(task, stop), daemon=True)
    main.transcribe_pilot = canonical_transcript
    try:
        renewer.start()
        if args.mode == "fault":
            evidence["injected_generation"] = inject_upload_failure(task, workspace)["generation"]
        worker.execute(task["id"], task["fence"])
    finally:
        stop.set()
        renewer.join()
        main.transcribe_pilot = process_transcriber
        signal.signal(signal.SIGTERM, previous)
        status = worker._finish_child(task)
    return status


def check_result(args, status):
    doc = repo.document(args.project)
    item, manifest = doc["payload"], doc["manifest"]
    expected = ["clip_01.mp4", "clip_03.mp4"] if args.mode == "fault" else [
        "clip_01.mp4", "clip_02.mp4", "clip_03.mp4",
    ]
    if (status != ("failed" if args.mode == "fault" else "succeeded")
            or item["status"] != "completed"
            or [clip["file"] for clip in item["clips"]] != expected
            or any(f"{output[:-4]}.{ext}" not in manifest for output in expected for ext in ("mp4", "srt", "vtt"))):
        raise RuntimeError("The fixture did not publish the expected revisions")
    if args.mode == "fault":
        progress = item["clip_progress"]
        slot = progress["items"][1]
        if (progress["outcome"] != "partial" or progress["available"] != 2 or progress["failed"] != 1
                or slot["id"] != "clip_02.mp4" or slot.get("error_code") != "CLIP_UPLOAD_FAILED"
                or any(f"clip_02.{ext}" in manifest for ext in ("mp4", "srt", "vtt"))):
            raise RuntimeError("The fixture did not observe the isolated upload failure")
    transcript = manifest["transcript.json"]["sha256"]
    expected_rows = [{"start": start, "end": end, "text": phrase} for start, end, phrase in ROWS]
    expected_digest = hashlib.sha256(json.dumps(expected_rows, ensure_ascii=False, indent=2).encode()).hexdigest()
    if transcript != expected_digest:
        raise RuntimeError("The worker used a different transcript")
    return transcript


def command(argv=None):
    started = time.time()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("batch", "progressive", "fault"))
    parser.add_argument("owner")
    parser.add_argument("project")
    parser.add_argument("sha256")
    parser.add_argument("md5")
    parser.add_argument("size", type=int)
    parser.add_argument("expected_commit")
    args = parser.parse_args(argv)
    execution = protected_execution(args.owner, args.project, args.sha256)
    candidate = args.mode != "batch"
    kind = getattr(repo, "PROGRESSIVE_TASK", None) if candidate else "process"
    if (not re.fullmatch(r"[a-f0-9]{40}", args.expected_commit)
            or (args.expected_commit == C05) != (args.mode == "batch")
            or os.environ.get("CLIPFORGE_REVISION") != args.expected_commit or not worker.enabled()
            or not re.fullmatch(r"[a-f0-9]{32}", args.md5)
            or not 0 < args.size <= MAX_ORIGINAL or not kind):
        raise ValueError("Unexpected protected fixture identity or runtime revision")
    original = verify_original(args)
    ready = time.time()
    with get_engine().connect().execution_options(isolation_level="AUTOCOMMIT") as lock:
        if not lock.execute(text("SELECT pg_try_advisory_lock_shared(:i)"), {"i": repo.GLOBAL_LOCK}).scalar_one():
            raise RuntimeError("An exclusive worker process is active")
        try:
            task, workspace, waited = await_claim(args, original, kind)
            claimed = task["updated_at"].timestamp()
            os.environ[ENTRY_ENV] = str(started)
            os.environ[CLAIM_ENV] = str(claimed)
            os.environ[TASK_ORDINAL_ENV] = "1"
            evidence = {"event": "progressive_fixture_claim", "fixture": FIXTURE, "mode": args.mode,
                        "commit": args.expected_commit, "execution": execution, "job_id": args.project,
                        "task_id": task["id"], "fence": task["fence"], "kind": kind,
                        "source_sha256": args.sha256, "source_generation": original["generation"],
                        "fixture_source_verified_epoch": ready, "claim_epoch": claimed,
                        "fixture_queue_wait_seconds": waited,
                        "synthetic_transcript": True, "asr_invoked": False}
            print(json.dumps(evidence), flush=True)
            status = run_fixture(args, task, workspace, evidence)
            transcript = check_result(args, status)
            print(json.dumps({**evidence, "event": "progressive_fixture_finish", "status": status,
                              "transcript_sha256": transcript}), flush=True)
            return 0
        finally:
            lock.execute(text("SELECT pg_advisory_unlock_shared(:i)"), {"i": repo.GLOBAL_LOCK})


if __name__ == "__main__":
    try:
        raise SystemExit(command())
    except FixtureCapacity as exc:
        print(json.dumps({"event": "progressive_fixture_error", "error_type": type(exc).__name__,
                          "capacity_reason": str(exc)}), flush=True)
        raise SystemExit(1) from None
    except (Exception, FixtureInterrupted, KeyboardInterrupt) as exc:
        print(json.dumps({"event": "progressive_fixture_error", "error_type": type(exc).__name__}), flush=True)
        raise SystemExit(1) from None
