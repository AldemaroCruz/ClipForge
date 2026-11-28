"""Compare a real E03 analysis-to-preview sequence with and without worker reuse."""

import argparse
from datetime import datetime, timezone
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
DISPATCH_EVENTS = {"worker_dispatch_request", "worker_dispatch_ack", "worker_dispatch_failed",
                   "worker_dispatch_delegated"}


def run_case(browser, args, report):
    from scripts import int_hito_e03_browser as e03
    from scripts import int_hito_e01_browser as e01

    portal = e03.portal
    actor = e03.actors(args, require_full=True)[CASES[args.mode.split("-")[-1]] - 1]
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
        page.locator(f'[data-pause-candidate="{pause["id"]}"]').check()
        scene = {"job": job, "page": page, "review": review, "choices": [pause["id"]],
                 "render_path": root + "/renders"}
        report["pause"] = {key: pause[key] for key in ("start", "end")}
        report["ready_to_preview_post_seconds"] = round(time.monotonic() - visible, 6)
        scene["render"] = e03.post_render(scene)
        portal.require(scene["render"]["status"] in {"queued", "running"}, "e04_worker_render_is_fresh")
        report["render_id"] = scene["render"]["id"]
        report["step"] = "e04_worker_preview_available"
        e03.wait_previews([scene], report)
        render = scene["render"]
        report["render"] = {"job_id": job, "receipt": render["processing_receipt"]}
        report["preview_duration_seconds"] = render["duration"]
        report["step"] = "e04_worker_confirm_prepared_preview_in_editor"
        preview_url = scene["render_path"] + "/" + render["id"] + "/preview"
        portal.require(render["preview_url"] == preview_url and render["saved_export"] is None,
                       "e04_worker_preview_matches_unapproved_render")
        # Inspect the exact authenticated media source and ready controls. An
        # inline video can preload while its layout has no measurable box yet.
        page.wait_for_function("""url => {
            const video = document.querySelector('#pause-preview');
            const approve = document.querySelector('#pause-approve');
            return document.querySelector('#pause-dialog')?.open
                && document.querySelector('#pause-result')?.hidden === false
                && video?.hidden === false && video.controls && video.getAttribute('src') === url
                && approve?.hidden === false && !approve.disabled;
        }""", arg=preview_url, timeout=30_000)
        report["prepared_in_editor"] = True
        report["step"] = "e04_worker_close_preview_and_logout"
        page.locator("#pause-close").click()
        page.locator("#pause-dialog").wait_for(state="hidden")
        portal.logout(page)
    portal.check(report, "e04_worker_creator_reviewed_candidate_and_observed_real_preview")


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
    status, payload = get_json(token, "logging.googleapis.com", "/v2/entries:list", {
        "resourceNames": ["projects/clipforgebeta2"], "filter": " AND ".join(filters), "pageSize": 100,
    })
    if status == "available" and payload.get("nextPageToken"):
        status = "truncated"
    entries = payload.get("entries", [])
    if not isinstance(entries, list):
        return "invalid_response", []
    return status, entries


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


def execution_info(token, execution, recorded=None):
    path = startup.API_PARENT + "/executions/" + execution
    read, metadata = run_read(token, path, "name,createTime,startTime,completionTime,taskCount")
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
        "task": {"read": task_read, "resource": task_name or None,
                 "scheduled_to_start_seconds": diff(task.get("scheduledTime"), task.get("startTime")),
                 "observed_runtime_seconds": runtime if runtime is not None and runtime >= 0 else None},
    }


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
    operations = {row["dispatch_operation"]: row["task_id"] for row in rows if row["dispatch_operation"]}
    for entry in dispatch_logs:
        log = entry.get("jsonPayload", {})
        task_id, attempt, kind = log.get("task_id"), log.get("attempt"), log.get("event")
        if task_id not in by_task or log.get("job_id") != by_task[task_id]["job_id"]:
            continue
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
    value = " OR ".join(f'labels."run.googleapis.com/execution_name"="{execution}"'
                        for execution in executions)
    end_read, finish_logs = log_read(token, [
        'resource.type="cloud_run_job"', 'resource.labels.job_name="clipforge-int-worker"',
        "(" + value + ")", log_events({"worker_execution_finished"}),
    ], earliest, expected_end)
    empty = set()
    for entry in finish_logs:
        log = entry.get("jsonPayload", {})
        name = log.get("execution")
        if (name not in executions or entry.get("labels", {}).get("run.googleapis.com/execution_name") != name
                or log.get("event") != "worker_execution_finished" or log.get("status") != "drained"):
            continue
        if type(log.get("tasks_claimed")) is int:
            executions[name]["tasks_claimed"] = log["tasks_claimed"]
            executions[name]["idle_seconds"] = log.get("idle_seconds")
            if log["tasks_claimed"] == 0 and name not in useful:
                empty.add(name)
            elif log["tasks_claimed"] > 0:
                useful.add(name)
    unknown = evidence_names - useful - empty
    return {"dispatch_log_read": dispatch_read, "worker_finish_log_read": end_read,
            "unavailable_permission": "logging.logEntries.list" if "permission_denied" in (dispatch_read, end_read) else None,
            "observed_requests": [{"task_id": task_id, "attempt": attempt, "failed_response": (task_id, attempt) in failed}
                                  for task_id, attempt in sorted(requests)],
            "requests_observed_count": len(requests) if dispatch_read == "available" else None,
            "acknowledged_operations_count": len(operations), "delegated_task_ids": sorted(delegated),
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
        analysis, render = rows = [task_receipt(item, kind, job) for item, kind in
                                   zip(recorded, ("pause_analysis", "pause_render"), strict=True)]
        return {
            "status": "browser_verified", "analysis": analysis, "render": render,
            "fixture_sha256": case["fixture_sha256"], "pause": case["pause"],
            "preview_duration_seconds": case["preview_duration_seconds"],
            "ready_to_preview_post_seconds": case["ready_to_preview_post_seconds"],
            "analysis_publication_to_render_enqueue_seconds": diff(analysis["published_epoch"], render["activated_epoch"]),
            "same_execution": analysis["worker"] == render["worker"],
            "metadata": native_counts(token, rows, recorded, render["published_epoch"]),
        }
    except FileNotFoundError:
        return {"status": "missing"}
    except (ValueError, TypeError, KeyError, AttributeError, OSError):
        return {"status": "invalid_receipt"}


def compare(cold, reuse):
    if (cold["status"] != "browser_verified" or reuse["status"] != "browser_verified"
            or cold["same_execution"] or not reuse["same_execution"]
            or cold["analysis"]["worker"] == reuse["analysis"]["worker"]
            or cold["fixture_sha256"] != reuse["fixture_sha256"] or cold["pause"] != reuse["pause"]
            or cold["preview_duration_seconds"] != reuse["preview_duration_seconds"]
            or cold["render"]["worker_task_ordinal"] != 1 or reuse["render"]["worker_task_ordinal"] != 2
            or not reuse["render"]["worker_idle_before_claim_seconds"]):
        return None
    cold_wait, reuse_wait = (case["render"]["enqueue_to_claim_seconds"] for case in (cold, reuse))
    durations = []
    for case in (cold, reuse):
        metadata = case["metadata"]
        periods = [item["task"]["observed_runtime_seconds"] for item in metadata["executions"].values()]
        durations.append(round(sum(periods), 6) if periods and None not in periods else None)
    return {
        "cold_enqueue_to_render_claim_seconds": cold_wait, "reuse_enqueue_to_render_claim_seconds": reuse_wait,
        "render_queue_wait_reduction_seconds": round(cold_wait - reuse_wait, 6),
        "reuse_observed_idle_before_render_claim_seconds": reuse["render"]["worker_idle_before_claim_seconds"],
        "cold_observed_execution_seconds": durations[0], "reuse_observed_execution_seconds": durations[1],
        "observed_execution_seconds_difference": (round(durations[1] - durations[0], 6)
                                                  if None not in durations else None),
        "execution_seconds_source": "sum_of_observed_cloud_run_task_start_to_completion_intervals",
        "allocated_vcpu": 4, "allocated_gib": 4,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("collect",))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--cold", type=Path, required=True)
    parser.add_argument("--reuse", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--access-token-stdin", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit):
        parser.error("Expected exact commit SHA")
    token = sys.stdin.readline(4098).strip() if args.access_token_stdin else None
    if token is not None and not re.fullmatch(r"[A-Za-z0-9._-]{40,4096}", token):
        token = None
    cold, reuse = (load_case(getattr(args, phase), phase, args.commit, token) for phase in CASES)
    result = compare(cold, reuse)
    report = {"schema": "clipforge-int-e04-worker-comparison-1", "commit": args.commit,
              "status": "measured" if result else "partial", "cold": cold, "reuse": reuse, "comparison": result}
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    main()
