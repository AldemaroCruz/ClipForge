"""Sequential rendering and private staging for one progressive process task."""
import json
import os
import time

from fastapi import HTTPException

from ..logo_placement import LogoPlacement
from ..media import MediaValidationError, inspect_beta_media
from ..presentation import Presentation
from ..telemetry import Recorder
from ..transcribe import ALIGNMENT_FILE, MAX_ALIGNMENT_BYTES
from . import progressive, project_deletion, storage, word_highlight
from .config import BETA_MAX_BYTES
from .creator_logos import MAX_STORED_BYTES, storage_item_for_job
from .editorial_selection import MAX_TRANSCRIPT_BYTES
from .worker_measurements import CLAIM_ENV, completed_receipt, record_stage

MIME = {".mp4": "video/mp4", ".srt": "application/x-subrip", ".vtt": "text/vtt", ".json": "application/json"}


def stage(task, workspace, paths):
    prefix = f"workspaces/{workspace}/jobs/{task['job_id']}/tasks/{task['id']}/{task['fence']}"
    receipts = {}
    with project_deletion.publication(task):
        for path in paths:
            with path.open("rb") as source:
                receipts[path.name] = storage.upload(
                    f"{prefix}/{path.name}", source, MIME[path.suffix],
                    reuse_identical=True, verify_generation=True,
                )
    return receipts


def _logo(folder, task, item, saved_plan):
    if saved_plan is None:
        snapshot = item.get("caption_logo")
        if snapshot is None:
            return None, None, None
        placement = LogoPlacement.model_validate(snapshot)
        asset = storage_item_for_job(task["job_id"], placement)
        saved = {"placement": placement.model_dump(), "object": asset}
    else:
        saved = saved_plan["payload"]["logo"]
        if saved is None:
            return None, None, None
        placement = LogoPlacement.model_validate(saved["placement"])
    path = folder / "logo.png"
    storage.download(saved["object"], path, max_bytes=MAX_STORED_BYTES)
    return placement, path, saved


def _resume(folder, plan):
    transcript = folder / "transcript.json"
    alignment = folder / ALIGNMENT_FILE
    storage.download(plan["manifest"][transcript.name], transcript, max_bytes=MAX_TRANSCRIPT_BYTES)
    native = None
    if alignment.name in plan["manifest"]:
        storage.download(plan["manifest"][alignment.name], alignment, max_bytes=MAX_ALIGNMENT_BYTES)
        native = json.loads(alignment.read_text(encoding="utf-8"))
    return json.loads(transcript.read_text(encoding="utf-8")), native


def _render_plan(main, task, workspace, folder, plan, segs, native, logo, logo_path, recorder):
    item = plan["payload"]
    options = Presentation.model_validate(item["options"])
    aligned = (word_highlight.local_alignment(native, item["analysis"]["media"]["duration_seconds"])
               if options.subtitle_highlight_enabled else None)
    render_job = {"id": task["job_id"], **item["analysis"]}
    recorder.phase("render")
    render_total = publish_total = 0.0
    for slot in progressive.next_clips(task, plan):
        clip = dict(slot["clip"], file=slot["id"])
        paths = [folder / name for name in progressive.clip_files(clip)]
        try:
            render_started = time.monotonic()
            try:
                main.render_automatic_clip(folder, render_job, clip, slot["order"], len(item["items"]),
                                           segs, options, aligned, recorder,
                                           pilot=True, logo=logo, logo_path=logo_path)
            except (OSError, RuntimeError, ValueError):
                progressive.fail_clip(task, plan, slot, "CLIP_RENDER_FAILED")
                continue
            finally:
                render_seconds = time.monotonic() - render_started
                render_total += render_seconds
            if clip.get("word_highlight", {}).get("alignment_status") == "ready":
                clip["word_highlight"].update(word_highlight.provenance(
                    task["job_id"], progressive.source_identity(item, plan["manifest"]),
                    plan["manifest"][ALIGNMENT_FILE],
                ))
            publish_started = time.monotonic()
            try:
                assets = stage(task, workspace, paths)
            except (OSError, storage.StorageError):
                progressive.fail_clip(task, plan, slot, "CLIP_UPLOAD_FAILED")
                continue
            else:
                progressive.confirm_clip(task, plan, slot, clip, assets, render_seconds, publish_started)
            finally:
                publish_total += time.monotonic() - publish_started
        finally:
            # Keep scratch proportional to the original and one result.
            for path in paths:
                path.unlink(missing_ok=True)
    return {"render": round(render_total, 6), "publish": round(publish_total, 6)}


def execute_task(main, task, workspace, folder, doc, timings, *, execution):
    cache = folder.parent
    source = folder / "input.mp4"
    job_id = task["job_id"]
    recorder = Recorder(cache, job_id, "process", job_id)
    recorder.phase("validation")
    plan = progressive.read_plan(job_id)
    claimed_epoch = float(os.environ[CLAIM_ENV]) if CLAIM_ENV in os.environ else task["updated_at"].timestamp()
    item = progressive.working(task, "rendering" if plan else "validating", claim_at=claimed_epoch)
    original = doc["manifest"]["input.mp4"]
    error = None
    try:
        began = time.monotonic()
        try:
            storage.download(original, source, max_bytes=BETA_MAX_BYTES)
        except storage.InvalidUpload:
            error = "UPLOAD_MISMATCH"
        except storage.StorageError:
            error = "SOURCE_UNAVAILABLE"
        finally:
            if execution:
                record_stage(cache, timings, "download", began)
        if error:
            return progressive.finish(task, code=error)
        try:
            logo, logo_path, logo_revision = _logo(folder, task, item, plan)
        except (HTTPException, ValueError, storage.StorageError):
            error = "LOGO_UNAVAILABLE"
            return progressive.finish(task, code=error)
        if plan is None:
            began = time.monotonic()
            try:
                item["media"] = inspect_beta_media(source)
            except MediaValidationError as exc:
                error = exc.code
                return progressive.finish(task, code=error)
            finally:
                if execution:
                    record_stage(cache, timings, "probe", began)
            progressive.working(task, "transcribing")
            try:
                segs, native = main.transcribe_automatic(source, item, item["media"], recorder, pilot=True)
                transcript_ready_at = time.time()
                chosen = main.automatic_ranges(segs, item, recorder)
            except MediaValidationError as exc:
                error = exc.code
                return progressive.finish(task, code=error)
            options, _ = main.automatic_options(item, native, pilot=True)
            paths = [folder / "transcript.json"]
            if native is not None:
                paths.append(folder / ALIGNMENT_FILE)
            assets = stage(task, workspace, paths)
            plan = progressive.capture_plan(task, original, item, chosen, options.model_dump(),
                                            logo_revision, assets, transcript_ready_at)
        else:
            segs, native = _resume(folder, plan)
        stages = _render_plan(main, task, workspace, folder, plan, segs, native, logo, logo_path, recorder)
        if execution:
            for name, seconds in stages.items():
                record_stage(cache, timings, name, time.monotonic() - seconds)
        recorder.finish("completed")
        receipt = completed_receipt(cache, task, timings) if execution else None
        status = progressive.finish(task, receipt=receipt)
        if execution:
            print(json.dumps({"event": "worker_results_published", "execution": execution,
                              "job_id": job_id, "task_id": task["id"], "fence": task["fence"],
                              "kind": task["kind"], "status": status}), flush=True)
        return status
    finally:
        if recorder.current is not None:
            recorder.finish("failed", error)
