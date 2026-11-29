"""Compare a real E03 analysis-to-preview sequence with and without worker reuse."""

import argparse
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlencode

from scripts import int_hito_e03_startup as startup
from scripts.int_hito_e02_startup import IDENTITY, OPERATION, diff, epoch, execution_name, subject


CASES = {"cold": 1, "reuse": 3}
READ_LIMIT = 1_048_576
TASK_FIELDS = "tasks(name,execution,index,retried,createTime,scheduledTime,startTime,completionTime)"
EXECUTION_FIELDS = ("name,createTime,startTime,completionTime,taskCount,parallelism,"
                    "template(containers(image,resources,env(name,value)),maxRetries,timeout,serviceAccount)")
WORKER_IMAGE = r"us-central1-docker\.pkg\.dev/clipforgebeta2/clipforge-int/beta-worker@sha256:[0-9a-f]{64}"
WORKER_ACCOUNT = "clipforge-worker-int@clipforgebeta2.iam.gserviceaccount.com"
REVISION = r"[0-9a-f]{40}"
QUEUE_FIELDS = {"reserved_or_running", "available_reuse_slots", "wake_limit",
                "eligible_in_dispatch_batch", "deferred_cleanup_count"}
DISPATCH_EVENTS = {"worker_dispatch_request", "worker_dispatch_ack", "worker_dispatch_failed",
                   "worker_dispatch_delegated"}
WORKER_EVENTS = {"worker_started", "worker_claim", "worker_finish", "worker_execution_finished"}
WINDOW_SECONDS = 12
WAIT_AFTER_PREVIEW_SECONDS = 16
INVENTORY_LOOKBACK_SECONDS = 3600
HISTORICAL_COMMIT = "a38a5a36969dd4fc187a3582a8049b1fbc338194"
HISTORICAL_SOURCE = {
    "github_run_id": 46203995220,
    "short_artifact_id": 15287279340,
    "artifact_sha256": "a6b68a5cc87c29b29e685ad7883845db48e1f434a0fc012151e60026c48f6782",
    "cold_browser_sha256": "40367d1d22b2f6b72067e5b6cdd3749cd47e79a293456f0f6f1804339b92ef0d",
    "reuse_browser_sha256": "3c00ab55fff682555a7b7981b030c718286147e5ca7f0ccc799d186e2356540b",
}


def run_case(browser, args, report):
    from scripts import int_hito_e03_browser as e03
    from scripts import int_hito_e01_browser as e01

    portal = e03.portal
    phase = args.mode.split("-")[-1]
    actor = e03.actors(args, require_full=True)[CASES[phase] - 1]
    job = actor["job_id"]
    report["synthetic_job"] = job
    with portal.browser_page(browser) as page:
        report["step"] = "e04_worker_open_seeded_pause_draft"
        e03.fixture.owned_session(page, actor, args.commit)
        item = portal.open_saved_job(page, job)
        fixture_hash = portal.digest_of(args.video)
        portal.require(item["fixture_sha256"] == fixture_hash, "e04_worker_same_authorized_voice_source")
        draft_id = item["pause_fixture_sources"]["main"]
        saved = e03.d01.get_json(page, f"/jobs/{job}/drafts/{draft_id}")
        e01.reopen_draft(page, job, saved)
        source = {"kind": "draft", "id": draft_id, "revision": saved["revision"]}
        report["fixture_sha256"] = fixture_hash
        report["step"] = "e04_worker_real_analysis"
        review = e03.start_analysis(page, job, page.locator("#editorial-pauses"), source)
        portal.require(review["status"] in {"queued", "running"}, "e04_worker_analysis_is_fresh")
        root = e03.path(job) + "/" + review["id"]
        report["review_id"] = review["id"]
        page.locator("[data-pause-candidate]").first.wait_for(timeout=600_000)
        visible = time.monotonic()
        review = e03.d01.get_json(page, root)
        portal.require(review["status"] == "completed" and review["source"]["id"] == draft_id
                       and (review["source"]["start"], review["source"]["end"]) == e03.LATE_RANGE,
                       "e04_worker_analysis_source_is_exact")
        report["analysis"] = {"job_id": job, "receipt": review["processing_receipt"]}
        report["step"] = "e04_worker_review_and_post_preview"
        pause = review["candidates"][0]
        scene = {"job": job, "page": page, "review": review, "choices": [pause["id"]],
                 "render_path": root + "/renders"}
        report["pause"] = {key: pause[key] for key in ("start", "end")}
        page.locator(f'[data-pause-candidate="{pause["id"]}"]').check()
        report["ready_to_preview_post_seconds"] = round(time.monotonic() - visible, 6)
        render_trial(scene, report, "render")
        if phase == "reuse":
            report["step"] = "c05_worker_wait_past_window"
            portal.require(len(review["candidates"]) >= 2, "c05_worker_second_pause_is_available")
            page.wait_for_timeout(1000 * WAIT_AFTER_PREVIEW_SECONDS)
            after = review["candidates"][1]
            page.locator(f'[data-pause-candidate="{pause["id"]}"]').uncheck()
            page.locator(f'[data-pause-candidate="{after["id"]}"]').check()
            scene["choices"] = [after["id"]]
            report["expiry"] = {"pause": {key: after[key] for key in ("start", "end")},
                                "minimum_wait_seconds": WAIT_AFTER_PREVIEW_SECONDS}
            render_trial(scene, report["expiry"], "render", progress=report)
        report["step"] = "e04_worker_close_preview_and_logout"
        page.locator("#pause-close").click()
        page.locator("#pause-dialog").wait_for(state="hidden")
        portal.logout(page)
    portal.check(report, "e04_worker_creator_reviewed_candidate_and_observed_real_preview")


def render_trial(scene, report, key, *, progress=None):
    from scripts import int_hito_e03_browser as e03

    progress = report if progress is None else progress
    progress["step"] = "c05_worker_submit_distinct_preview"
    scene["render"] = e03.post_render(scene)
    e03.portal.require(scene["render"]["status"] in {"queued", "running"}, "e04_worker_render_is_fresh")
    report["render_id"] = scene["render"]["id"]
    e03.wait_previews([scene], report)
    render = scene["render"]
    report[key] = {"job_id": scene["job"], "receipt": render["processing_receipt"]}
    report["preview_duration_seconds"] = render["duration"]
    progress["step"] = "e04_worker_confirm_prepared_preview_in_editor"
    preview_url = scene["render_path"] + "/" + render["id"] + "/preview"
    e03.portal.require(render["preview_url"] == preview_url and render["saved_export"] is None,
                       "e04_worker_preview_matches_unapproved_render")
    # An inline video can preload while its layout has no measurable box yet.
    scene["page"].wait_for_function("""url => {
        const video = document.querySelector('#pause-preview');
        const approve = document.querySelector('#pause-approve');
        return document.querySelector('#pause-dialog')?.open
            && document.querySelector('#pause-result')?.hidden === false
            && video?.hidden === false && video.controls && video.getAttribute('src') === url
            && approve?.hidden === false && !approve.disabled;
    }""", arg=preview_url, timeout=30_000)
    report["prepared_in_editor"] = True


def get_json(token, host, path, data=None):
    if not token:
        return "credential_unavailable", {}
    connection = HTTPSConnection(host, timeout=12)
    try:
        connection.request("POST" if data is not None else "GET", path,
                           body=json.dumps(data).encode("utf-8") if data is not None else None,
                           headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with connection.getresponse() as response:
            if response.status != 200:
                return ("permission_denied" if response.status == 403 else f"http_{response.status}"), {}
            body = response.read(READ_LIMIT + 1)
        if len(body) > READ_LIMIT:
            return "invalid_response", {}
        payload = json.loads(body)
        if type(payload) is not dict:
            return "invalid_response", {}
        return "available", payload
    except (HTTPException, OSError, ValueError):
        return "unavailable", {}
    finally:
        connection.close()


def run_read(token, path, fields=None):
    return get_json(token, "run.googleapis.com", "/v2/" + path + ("?" + urlencode({"fields": fields}) if fields else ""))


def log_read(token, clauses, earliest, latest):
    lower, upper = (datetime.fromtimestamp(value, timezone.utc).isoformat()
                    for value in (earliest - 10, latest + 45))
    filters = [*clauses, f'timestamp>="{lower}"', f'timestamp<="{upper}"']
    query = {
        "resourceNames": ["projects/clipforgebeta2"], "filter": " AND ".join(filters), "pageSize": 100,
    }
    entries = []
    for _ in range(3):
        status, payload = get_json(token, "logging.googleapis.com", "/v2/entries:list", query)
        if status != "available":
            return status, entries
        page = payload.get("entries", [])
        if not isinstance(page, list):
            return "invalid_response", []
        entries.extend(page)
        if not payload.get("nextPageToken"):
            return "available", entries
        query["pageToken"] = payload["nextPageToken"]
    return "truncated", entries


def log_events(values):
    return "(" + " OR ".join(f'jsonPayload.event="{value}"' for value in sorted(values)) + ")"


def task_receipt(data, kind, job):
    checked = subject(data)
    row = checked["receipt"]
    identity = startup.identity(checked)
    stamp = row["timestamps"]
    began, claim = epoch(stamp["activated_epoch"]), epoch(stamp["claim_epoch"])
    published = epoch(stamp["upload_complete_observed_epoch"])
    if (checked["job_id"] != job or row["kind"] != kind or not identity["execution"]
            or None in (identity["task_index"], identity["task_attempt"], began, claim, published)
            or not began <= claim <= published):
        raise ValueError("Invalid real worker receipt")
    return {
        "job_id": job, "task_id": row["task_id"], "kind": kind, "fence": row["fence"],
        "worker": {key: identity[key] for key in ("execution", "task_index", "task_attempt")},
        "worker_task_ordinal": row["startup"].get("worker_task_ordinal"),
        "worker_idle_before_claim_seconds": row["startup"].get("monotonic_seconds", {}).get(
            "worker_idle_before_claim_seconds"),
        "outbox_attempt_observed_at_child_start": row["startup"].get("dispatch_attempt"),
        "dispatch_operation": identity["operation"] or None,
        "activated_epoch": began, "claim_epoch": claim, "published_epoch": published,
        "enqueue_to_claim_seconds": diff(began, claim), "claim_to_publication_seconds": diff(claim, published),
        "stage_seconds": row["stage_seconds"],
    }


def execution_profile(metadata):
    template = metadata.get("template", {})
    containers = template.get("containers", [])
    if not isinstance(containers, list) or len(containers) != 1 or not isinstance(containers[0], dict):
        return None
    container = containers[0]
    resources = container.get("resources", {}).get("limits", {})
    env = {item.get("name"): item.get("value") for item in container.get("env", [])}
    reuse = env.get("CLIPFORGE_INT_WORKER_REUSE_SECONDS", "0")
    image, revision = container.get("image"), env.get("CLIPFORGE_REVISION")
    if not (isinstance(image, str) and re.fullmatch(WORKER_IMAGE, image)
            and isinstance(revision, str) and re.fullmatch(REVISION, revision)
            and isinstance(reuse, str) and reuse in {"0", "12"}
            and resources == {"cpu": "4", "memory": "4Gi"}
            and metadata.get("taskCount") == metadata.get("parallelism") == 1
            and template.get("timeout") == "1200s" and template.get("maxRetries", 0) == 0
            and template.get("serviceAccount") == WORKER_ACCOUNT
            and env.get("CLIPFORGE_AI_MODEL") == "gpt-6-luna" and env.get("CLIPFORGE_AI_DAILY_LIMIT") == "100"):
        return None
    return {"source": "cloud_run_execution_template", "image": image, "revision": revision, "cpu": 4, "gib": 4,
            "task_count": 1, "parallelism": 1, "timeout_seconds": 1200, "max_retries": 0,
            "worker_account": WORKER_ACCOUNT, "provider_model": "gpt-6-luna", "provider_daily_limit": 100,
            "reuse_seconds": int(reuse)}


def execution_info(token, execution, recorded=None):
    path = startup.API_PARENT + "/executions/" + execution
    read, metadata = run_read(token, path, EXECUTION_FIELDS)
    if read == "available" and execution_name(metadata) != execution:
        read, metadata = "identity_mismatch", {}
    task_read, tasks = run_read(token, path + "/tasks", TASK_FIELDS)
    if recorded:
        task_name, task, _ = startup.listed_task(recorded, tasks)
    else:
        items = tasks.get("tasks", [])
        task = items[0] if isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict) else {}
        task_name = startup.task_name(task, execution)
    if not task_name:
        task = {}
    runtime = diff(task.get("startTime"), task.get("completionTime"))
    return {
        "read": read, "created_epoch": epoch(metadata.get("createTime")),
        "started_epoch": epoch(metadata.get("startTime")), "completed_epoch": epoch(metadata.get("completionTime")),
        "profile": execution_profile(metadata),
        "task": {"read": task_read, "resource": task_name or None,
                 "scheduled_to_start_seconds": diff(task.get("scheduledTime"), task.get("startTime")),
                 "observed_runtime_seconds": runtime if runtime is not None and runtime >= 0 else None},
    }


def is_matched_event(entry, executions):
    log = entry.get("jsonPayload", {})
    name = log.get("execution")
    return name in executions and entry.get("labels", {}).get("run.googleapis.com/execution_name") == name


def summarize_activity(logs, executions, rows):
    by_task = {row["task_id"]: row for row in rows}
    by_execution = {name: [] for name in executions}
    for entry in logs:
        if is_matched_event(entry, executions):
            by_execution[entry["jsonPayload"]["execution"]].append(entry)
    sightings = {key: {"claim": 0, "finish": 0, "matched_claim": 0, "matched_finish": 0} for key in by_task}
    for name, entries in by_execution.items():
        info = executions[name]
        claims, finishes = {}, {}
        for entry in entries:
            event = entry["jsonPayload"]
            kind, task_id, fence = event.get("event"), event.get("task_id"), event.get("fence")
            if kind == "worker_started":
                info["startup_window_seconds"] = event.get("reuse_window_seconds")
                info["idle_budget_seconds"] = event.get("reuse_idle_budget_seconds")
                info["reuse_max_age_seconds"] = event.get("reuse_max_age_seconds")
                continue
            if kind == "worker_execution_finished":
                info.update(terminal_status=event.get("status"), terminal_epoch=epoch(entry.get("timestamp")),
                            tasks_claimed=event.get("tasks_claimed"), idle_seconds=event.get("idle_seconds"),
                            supervisor_seconds=event.get("supervisor_seconds"))
                continue
            if not isinstance(task_id, str) or not IDENTITY.fullmatch(task_id) or type(fence) is not int:
                continue
            clock = epoch(event.get("claim_epoch") if kind == "worker_claim" else entry.get("timestamp"))
            if kind == "worker_claim":
                claims.setdefault((task_id, fence), []).append(clock)
            elif kind == "worker_finish":
                finishes.setdefault((task_id, fence), []).append(clock)
            row = by_task.get(task_id)
            if row is None or event.get("job_id") != row["job_id"]:
                continue
            matched = name == row["worker"]["execution"] and fence == row["fence"]
            seen = sightings[task_id]
            if kind == "worker_claim":
                seen["claim"] += 1
                if (matched and event.get("kind") == row["kind"]
                        and event.get("task_index") == row["worker"]["task_index"]
                        and event.get("task_attempt") == row["worker"]["task_attempt"] and clock == row["claim_epoch"]):
                    seen["matched_claim"] += 1
            elif kind == "worker_finish":
                seen["finish"] += 1
                if matched and event.get("status") == "succeeded":
                    seen["matched_finish"] += 1
        complete = claims.keys() == finishes.keys() and sum(map(len, claims.values())) == info.get("tasks_claimed")
        periods = []
        if complete:
            for key, began in claims.items():
                ended = finishes[key]
                elapsed = diff(began[0], ended[0]) if len(began) == len(ended) == 1 else None
                if elapsed is None or elapsed < 0:
                    complete = False
                    break
                periods.append(elapsed)
        info["scope_work"] = {
            "trial_tasks": sorted({key[0] for key in claims if key[0] in by_task}),
            "other_claims": sum(len(items) for key, items in claims.items() if key[0] not in by_task),
            "claim_to_finish_seconds": round(sum(periods), 6) if complete else None,
            "last_child_finished_epoch": max([stamp for values in finishes.values() for stamp in values if stamp],
                                             default=None) if complete else None,
        }
    return sightings


def native_counts(token, rows, recorded, expected_end):
    by_task = {row["task_id"]: row for row in rows}
    earliest = min(row["activated_epoch"] for row in rows)
    value = " OR ".join(f'jsonPayload.task_id="{identity}"' for identity in by_task)
    dispatch_read, dispatch_logs = log_read(token, [
        'resource.type="cloud_run_revision"', 'resource.labels.service_name="clipforge-int-beta-api"',
        "(" + value + ")", log_events(DISPATCH_EVENTS),
    ], earliest, expected_end)
    # Attempts in the durable task receipt are an observed lower bound if
    # logging is denied. ACK can map to an execution different from the claim.
    requests, delegated, failed = set(), set(), set()
    snapshots = {}
    operations = {row["dispatch_operation"]: row["task_id"] for row in rows if row["dispatch_operation"]}
    for entry in dispatch_logs:
        log = entry.get("jsonPayload", {})
        task_id, attempt, kind = log.get("task_id"), log.get("attempt"), log.get("event")
        if task_id not in by_task or log.get("job_id") != by_task[task_id]["job_id"]:
            continue
        queue = log.get("queue_at_dispatch")
        if (kind in {"worker_dispatch_request", "worker_dispatch_delegated"} and isinstance(queue, dict)
                and set(queue) == QUEUE_FIELDS and all(type(count) is int and count >= 0 for count in queue.values())):
            observed_at = epoch(entry.get("timestamp"))
            if observed_at is not None and (task_id not in snapshots or observed_at < snapshots[task_id]["epoch"]):
                snapshots[task_id] = {"epoch": observed_at, **queue}
        if kind == "worker_dispatch_delegated":
            delegated.add(task_id)
        elif type(attempt) is int and attempt > 0:
            key = task_id, attempt
            if kind == "worker_dispatch_request":
                requests.add(key)
            elif kind == "worker_dispatch_failed":
                failed.add(key)
            elif kind == "worker_dispatch_ack":
                operation = log.get("operation", "")
                if isinstance(operation, str) and OPERATION.fullmatch(operation):
                    operations[operation] = task_id
    identities = []
    for operation, task_id in sorted(operations.items()):
        read, data = run_read(token, operation)
        execution = startup.operation_execution(operation, data)
        identities.append({"task_id": task_id, "operation": operation, "read": read, "execution": execution or None,
                           "execution_matches_claim": execution == by_task[task_id]["worker"]["execution"] if execution else None})
    useful = {row["worker"]["execution"] for row in rows}
    evidence_names = useful | {row["execution"] for row in identities if row["execution"]}
    source = {row["worker"]["execution"]: original for row, original in zip(rows, recorded, strict=True)}
    executions = {execution: execution_info(token, execution, source.get(execution)) for execution in sorted(evidence_names)}
    for row in rows:
        row["cloud_run_task"] = executions[row["worker"]["execution"]]["task"]
        row["execution_profile"] = executions[row["worker"]["execution"]].get("profile")
    requested = {row["execution"]: row["task_id"] for row in identities if row["execution"]}
    for name, info in executions.items():
        created = info.get("created_epoch")
        info["creation_in_trial"] = (None if created is None else
                                     "before_enqueue" if created < earliest else
                                     "requested_for_trial_task" if name in requested else "other_execution_during_trial")
    value = " OR ".join(f'labels."run.googleapis.com/execution_name"="{execution}"'
                        for execution in executions)
    start_bound = min([earliest, *(info["created_epoch"] for info in executions.values() if info.get("created_epoch"))])
    end_bound = max([expected_end, *(info["completed_epoch"] for info in executions.values() if info.get("completed_epoch"))])
    event_read, worker_logs = log_read(token, [
        'resource.type="cloud_run_job"', 'resource.labels.job_name="clipforge-int-worker"',
        "(" + value + ")", log_events(WORKER_EVENTS),
    ], start_bound, end_bound)
    # Count claims for the trial IDs across the Job as well as activity within the linked workers.
    # Looking only at the winning worker could hide a duplicate claim by a different execution.
    task_filter = " OR ".join(f'jsonPayload.task_id="{identity}"' for identity in by_task)
    claim_read, claims = log_read(token, [
        'resource.type="cloud_run_job"', 'resource.labels.job_name="clipforge-int-worker"',
        "(" + task_filter + ")", log_events({"worker_claim", "worker_finish"}),
    ], earliest, end_bound)
    sightings = summarize_activity(worker_logs, executions, rows)
    for task_id, seen in sightings.items():
        # The linked terminal/work census is bounded to five names. Exclusivity has its own scope.
        scoped = [entry for entry in claims if entry.get("jsonPayload", {}).get("task_id") == task_id
                  and entry["jsonPayload"].get("job_id") == by_task[task_id]["job_id"]]
        seen["job_wide_claim"] = sum(entry["jsonPayload"]["event"] == "worker_claim" for entry in scoped)
        seen["job_wide_finish"] = sum(entry["jsonPayload"]["event"] == "worker_finish" for entry in scoped)
    empty = set()
    for name, info in executions.items():
        if type(info.get("tasks_claimed")) is int:
            if info["tasks_claimed"] == 0 and info.get("terminal_status") == "drained" and name not in useful:
                empty.add(name)
            elif info["tasks_claimed"] > 0:
                useful.add(name)
    unknown = evidence_names - useful - empty
    return {"dispatch_log_read": dispatch_read, "worker_finish_log_read": event_read, "trial_claim_log_read": claim_read,
            "unavailable_permission": ("logging.logEntries.list"
                                       if "permission_denied" in (dispatch_read, event_read, claim_read) else None),
            "observed_requests": [{"task_id": task_id, "attempt": attempt, "failed_response": (task_id, attempt) in failed}
                                  for task_id, attempt in sorted(requests)],
            "requests_observed_count": len(requests) if dispatch_read == "available" else None,
            "acknowledged_operations_count": len(operations), "delegated_task_ids": sorted(delegated),
            "queue_at_dispatch": snapshots, "trial_task_sightings": sightings,
            "operations": identities, "executions": executions, "confirmed_useful": sorted(useful),
            "confirmed_empty": sorted(empty), "activity_unclassified": sorted(unknown)}


def load_case(path, phase, commit, token):
    try:
        with path.open("rb") as source:
            case = json.loads(source.read(READ_LIMIT + 1))
        if case.get("commit") != commit or case.get("phase") != "e04-worker-" + phase:
            return {"status": "wrong_revision"}
        if case.get("status") != "passed":
            return {"status": "browser_incomplete", "browser_failure": case.get("failure")}
        job = case["synthetic_job"]
        if not isinstance(job, str) or not IDENTITY.fullmatch(job):
            return {"status": "invalid_identity"}
        recorded = [case[name] for name in ("analysis", "render")]
        analysis, render = [task_receipt(item, kind, job) for item, kind in
                            zip(recorded, ("pause_analysis", "pause_render"), strict=True)]
        rows = [analysis, render]
        expiry = case.get("expiry")
        if expiry:
            recorded.append(expiry["render"])
            rows.append(task_receipt(recorded[-1], "pause_render", job))
        ids = set()
        for row in rows:
            if row["task_id"] in ids:
                raise ValueError("Trial must contain separate tasks")
            ids.add(row["task_id"])
        result = {
            "status": "browser_verified", "analysis": analysis, "render": render,
            "fixture_sha256": case["fixture_sha256"], "pause": case["pause"],
            "preview_duration_seconds": case["preview_duration_seconds"],
            "ready_to_preview_post_seconds": case["ready_to_preview_post_seconds"],
            "analysis_publication_to_render_enqueue_seconds": diff(analysis["published_epoch"], render["activated_epoch"]),
            "same_execution": analysis["worker"] == render["worker"],
            "metadata": native_counts(token, rows, recorded, rows[-1]["published_epoch"]),
        }
        if expiry:
            result["expiry"] = {
                "pause": expiry["pause"], "prepared_in_editor": expiry["prepared_in_editor"],
                "minimum_wait_seconds": expiry["minimum_wait_seconds"], "render": rows[-1],
            }
        return result
    except FileNotFoundError:
        return {"status": "missing"}
    except (ValueError, TypeError, KeyError, AttributeError, OSError):
        return {"status": "invalid_receipt"}


def matched_fixture(cold, reuse):
    keys = ("fixture_sha256", "pause", "preview_duration_seconds")
    return all(cold.get(key) is not None and cold.get(key) == reuse.get(key) for key in keys)


def settings_without_window(profile):
    return {key: value for key, value in profile.items() if key != "reuse_seconds"}


def compatible(cold, reuse):
    anchor = cold["render"].get("execution_profile")
    if not anchor:
        return False
    for case, expected in ((cold, 0), (reuse, WINDOW_SECONDS)):
        for name in ("analysis", "render"):
            row = case[name]
            profile = row.get("execution_profile")
            if (not profile or settings_without_window(profile) != settings_without_window(anchor)
                    or profile.get("reuse_seconds") != expected or row.get("cloud_run_task", {}).get("read") != "available"
                    or not row.get("cloud_run_task", {}).get("resource")
                    or row["worker"]["task_index"] != 0 or row["worker"]["task_attempt"] != 0):
                return False
    return True


def scoped_exclusivity(case):
    metadata = case["metadata"]
    sightings = metadata.get("trial_task_sightings", {})
    if metadata.get("trial_claim_log_read") != "available" or metadata.get("worker_finish_log_read") != "available":
        return "durable_receipts_only"
    expected = {"claim": 1, "finish": 1, "matched_claim": 1, "matched_finish": 1,
                "job_wide_claim": 1, "job_wide_finish": 1}
    return "confirmed" if sightings and all(seen == expected for seen in sightings.values()) else "inconsistent"


def render_expiry(reuse):
    if not (expiry := reuse.get("expiry")):
        return None
    warm, late = reuse["render"], expiry["render"]
    prior = reuse["metadata"]["executions"][warm["worker"]["execution"]]
    elapsed = diff(warm["published_epoch"], late["activated_epoch"])
    off_after = diff(prior.get("terminal_epoch"), late["activated_epoch"])
    finished = prior.get("scope_work", {}).get("last_child_finished_epoch")
    last_work_to_new = diff(finished, late["activated_epoch"])
    last_work_to_close = diff(finished, prior.get("terminal_epoch"))
    worker = late.get("execution_profile")
    return {"publication_to_next_enqueue_seconds": elapsed, "previous_terminal_to_next_enqueue_seconds": off_after,
            "previous_last_finish_to_next_enqueue_seconds": last_work_to_new,
            "previous_last_finish_to_terminal_seconds": last_work_to_close,
            "closed_before_new_request": off_after is not None and off_after >= 0,
            "worker_changed": late["worker"] != warm["worker"],
            "verified": bool(expiry["prepared_in_editor"] and expiry["pause"] != reuse["pause"]
                             and elapsed is not None and elapsed >= WINDOW_SECONDS
                             and last_work_to_new is not None and last_work_to_new >= WINDOW_SECONDS
                             and last_work_to_close is not None and last_work_to_close >= WINDOW_SECONDS
                             and off_after is not None and off_after >= 0 and late["worker"] != warm["worker"]
                             and worker and settings_without_window(worker)
                             == settings_without_window(warm.get("execution_profile") or {})
                             and worker.get("reuse_seconds") == WINDOW_SECONDS)}


def compare(cold, reuse):
    if any(case["status"] != "browser_verified" for case in (cold, reuse)) or not matched_fixture(cold, reuse):
        return None
    all_tasks = [case[kind]["task_id"] for case in (cold, reuse) for kind in ("analysis", "render")]
    if len(set(all_tasks)) != len(all_tasks):
        return None
    cold_wait, reuse_wait = (case["render"]["enqueue_to_claim_seconds"] for case in (cold, reuse))
    settings_match = compatible(cold, reuse)
    exclusive = {phase: scoped_exclusivity(case) for phase, case in (("cold", cold), ("reuse", reuse))}
    warm = reuse["render"]
    name = warm["worker"]["execution"]
    warm_meta = reuse["metadata"]["executions"].get(name, {})
    idle = warm.get("worker_idle_before_claim_seconds")
    known_idle = None
    if type(idle) in (int, float):
        known_idle = diff(warm["claim_epoch"] - idle, warm["activated_epoch"])
    outbox = reuse["metadata"]
    pace = [case.get("ready_to_preview_post_seconds") for case in (cold, reuse)]
    interaction_pace = (all(type(value) in (int, float) and 0 <= value <= 2 for value in pace)
                        and abs(pace[0] - pace[1]) <= .5)
    cold_render = cold["render"]
    cold_native = cold["metadata"]["executions"].get(cold_render["worker"]["execution"], {})
    created = cold_native.get("created_epoch")
    cold_start = (created is not None and created >= cold_render["activated_epoch"]
                  and any(operation["task_id"] == cold_render["task_id"]
                          and operation["execution_matches_claim"] is True
                          for operation in cold["metadata"].get("operations", [])))
    warm_effect = (settings_match and exclusive == {"cold": "confirmed", "reuse": "confirmed"}
                   and interaction_pace and cold_start
                   and warm_meta.get("startup_window_seconds") == WINDOW_SECONDS
                   and known_idle is not None and known_idle >= 0
                   and 0 < idle <= WINDOW_SECONDS and warm["dispatch_operation"] is None
                   and warm["outbox_attempt_observed_at_child_start"] == 0
                   and outbox.get("dispatch_log_read") == "available"
                   and warm["task_id"] in outbox.get("delegated_task_ids", [])
                   and not any(row["task_id"] == warm["task_id"] for row in outbox.get("observed_requests", []))
                   and cold_wait > reuse_wait)
    durations = []
    for case in (cold, reuse):
        metadata = case["metadata"]
        periods = [item["task"].get("observed_runtime_seconds") for item in metadata["executions"].values()
                   if item.get("created_epoch") is not None and item["created_epoch"] <= case["render"]["published_epoch"]]
        durations.append(round(sum(periods), 6) if periods and None not in periods else None)
    return {
        "compatible_execution_profiles": settings_match, "exclusive_task_claims": exclusive,
        "comparable_interaction_pace": interaction_pace, "cold_render_started_its_worker": cold_start,
        "warm_window_effect_verified": warm_effect,
        "warm_idle_before_enqueue_seconds": known_idle,
        "expiry": render_expiry(reuse),
        "cold_enqueue_to_render_claim_seconds": cold_wait, "reuse_enqueue_to_render_claim_seconds": reuse_wait,
        "render_queue_wait_reduction_seconds": round(cold_wait - reuse_wait, 6),
        "reuse_observed_idle_before_render_claim_seconds": idle,
        "cold_observed_execution_seconds": durations[0], "reuse_observed_execution_seconds": durations[1],
        "observed_execution_seconds_difference": (round(durations[1] - durations[0], 6)
                                                  if None not in durations else None),
        "execution_seconds_source": "cloud_run_task_start_to_completion_in_linked_executions_includes_other_work",
        "billable_seconds_by_execution": None,
        "billing_scope": "cloud_run_job_metric_has_no_execution_label",
        "allocated_vcpu": 4, "allocated_gib": 4,
    }


def inventory(token, commit):
    observed = time.time()
    running = starting = 0
    cutoff = observed - INVENTORY_LOOKBACK_SECONDS
    params = {"fields": "executions(name,createTime,startTime,completionTime),nextPageToken", "pageSize": 100}
    status = "truncated"
    for _ in range(5):
        status, page = get_json(token, "run.googleapis.com", "/v2/" + startup.API_PARENT + "/executions?"
                                + urlencode(params))
        if status != "available":
            break
        executions = page.get("executions", [])
        if not isinstance(executions, list) or any(not execution_name(item) for item in executions):
            status = "invalid_response"
            break
        created = [epoch(item.get("createTime")) for item in executions]
        if None in created or created != sorted(created, reverse=True):
            status = "invalid_response"
            break
        # The native API returns executions newest first. Bound the initial inventory to recent
        # starts and retain that scope in the receipt instead of walking the entire job history.
        for item, began in zip(executions, created, strict=True):
            if began < cutoff:
                break
            if epoch(item.get("completionTime")) is None:
                if epoch(item.get("startTime")) is None:
                    starting += 1
                else:
                    running += 1
        if not page.get("nextPageToken") or any(began < cutoff for began in created):
            break
        params["pageToken"] = page["nextPageToken"]
        status = "truncated"
    return {"schema": "clipforge-int-worker-inventory-1", "status": status, "commit": commit, "epoch": observed,
            "execution_creation_lookback_seconds": INVENTORY_LOOKBACK_SECONDS,
            "not_yet_started": starting, "started_not_completed": running}


def read_inventory(path, case, commit):
    if not path or case["status"] != "browser_verified":
        return None
    try:
        result = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(result, dict):
        return None
    at = epoch(result.get("epoch"))
    lead = diff(at, case["analysis"]["activated_epoch"])
    if (result.get("schema") != "clipforge-int-worker-inventory-1" or result.get("commit") != commit
            or lead is None or not 0 <= lead <= 180):
        return None
    return result


def historical_pair(path, cold, reuse):
    if not path or cold["status"] != "browser_verified" or reuse["status"] != "browser_verified":
        return None
    try:
        payload = path.read_bytes()
        audit = json.loads(payload)
    except (OSError, ValueError):
        return None
    if not isinstance(audit, dict):
        return None
    if (audit.get("schema") != "clipforge-int-worker-comparison-2" or audit.get("commit") != HISTORICAL_COMMIT
            or audit.get("source") != HISTORICAL_SOURCE
            or not matched_fixture(audit.get("cold", {}), cold) or not matched_fixture(audit.get("reuse", {}), reuse)
            or not (audit.get("comparison") or {}).get("warm_window_effect_verified")):
        return None
    return {"commit": HISTORICAL_COMMIT, "audit_sha256": hashlib.sha256(payload).hexdigest(),
            "comparison": audit["comparison"]}


def promotion(result, historical, inventories, cold, reuse):
    if result is None:
        return {"status": "partial", "reason": "matched_browser_cases_required"}
    if "inconsistent" in result["exclusive_task_claims"].values():
        return {"status": "inconsistent", "reason": "claim_receipt_or_task_count_mismatch"}
    checks = {
        "historical_matched_pair": historical is not None,
        "current_pair_benefit": result["warm_window_effect_verified"],
        "next_interaction_survives_expiry": bool((result["expiry"] or {}).get("verified")),
        "initial_worker_inventory": all(item and item.get("status") == "available" for item in inventories),
        "initial_dispatch_queue": all(case["analysis"]["task_id"] in case["metadata"].get("queue_at_dispatch", {})
                                      for case in (cold, reuse)),
    }
    return {"status": "ready_for_release_checks" if all(checks.values()) else "partial", "checks": checks}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("collect", "inventory"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--cold", type=Path)
    parser.add_argument("--reuse", type=Path)
    parser.add_argument("--cold-inventory", type=Path)
    parser.add_argument("--reuse-inventory", type=Path)
    parser.add_argument("--historical-audit", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--access-token-stdin", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(REVISION, args.commit):
        parser.error("Expected exact commit SHA")
    token = sys.stdin.readline(4098).strip() if args.access_token_stdin else None
    if token is not None and not re.fullmatch(r"[A-Za-z0-9._-]{40,4096}", token):
        token = None
    if args.mode == "inventory":
        report = inventory(token, args.commit)
    else:
        if not args.cold or not args.reuse:
            parser.error("Expected both browser receipt paths")
        cold, reuse = (load_case(getattr(args, phase), phase, args.commit, token) for phase in CASES)
        result = compare(cold, reuse)
        inventories = [read_inventory(args.cold_inventory, cold, args.commit),
                       read_inventory(args.reuse_inventory, reuse, args.commit)]
        historical = historical_pair(args.historical_audit, cold, reuse)
        report = {"schema": "clipforge-int-worker-comparison-2", "commit": args.commit,
                  "status": "measured" if result else "partial", "cold": cold, "reuse": reuse, "comparison": result,
                  "initial_worker_inventory": inventories, "historical_pair": historical,
                  "promotion": promotion(result, historical, inventories, cold, reuse)}
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    main()
