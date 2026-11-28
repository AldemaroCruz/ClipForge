"""Correlate a fenced INT receipt with Cloud Run execution, task and log clocks."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re

from scripts.int_hito_e02_startup import (
    EXECUTION, JOB_PATH, OPERATION, diff, epoch, execution_name, read, subject,
)


PROJECT = "clipforgebeta2"
REGION = "us-central1"
JOB = "clipforge-int-worker"
API_PARENT = f"projects/{PROJECT}/locations/{REGION}/jobs/{JOB}"
CLOUD_LOG_LABEL = "run.googleapis.com/"
EVENTS = {
    "worker_wrapper_entry": "wrapper_entry_epoch",
    "worker_started": "module_entry_epoch",
    "worker_claim": "claim_epoch",
}
TIME_KEYS = {
    "createTime": "created", "scheduledTime": "scheduled", "startTime": "started",
    "completionTime": "completed",
}
MONOTONIC_KEYS = (
    "python_module_to_imports_complete", "imports_complete_to_drain", "drain_to_claim_return",
)
RESOURCE_READS = {
    "execution": "run.executions.get", "tasks": "run.tasks.list", "task": "run.tasks.get",
    "operation": "run.operations.get", "worker_log": "logging.logEntries.list",
    "dispatch_log": "logging.logEntries.list",
}
CURRENT_KIND = "pause_render"
REFERENCE_KIND = "export"


def identity(data):
    receipt = subject(data)["receipt"]
    startup = receipt.get("startup", {})
    execution = startup.get("execution") or ""
    operation = startup.get("dispatch_operation") or ""
    return {
        "execution": execution if isinstance(execution, str) and EXECUTION.fullmatch(execution) else "",
        "operation": operation if isinstance(operation, str) and OPERATION.fullmatch(operation) else "",
        "task_index": cloud_number(startup.get("task_index"), 9999),
        "task_attempt": cloud_number(startup.get("task_attempt"), 999),
    }


def cloud_number(value, maximum):
    if type(value) is int and 0 <= value <= maximum:
        return value
    if isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,3}", value) and int(value) <= maximum:
        return int(value)
    return None


def task_name(task, execution):
    """Accept both provider aliases for the parent and a task ID in its exact list."""
    name = task.get("name")
    if not execution or not isinstance(name, str):
        return ""
    scoped = re.fullmatch(JOB_PATH + r"/executions/" + re.escape(execution) + r"/tasks/([a-z0-9-]{1,100})", name)
    short = scoped.group(1) if scoped else name
    parent = task.get("execution")
    matching_parent = parent == execution or (isinstance(parent, str) and execution_name({"name": parent}) == execution)
    if parent and not matching_parent:
        return ""
    if scoped or (re.fullmatch(r"[a-z0-9-]{1,100}", short) and (matching_parent or short.startswith(execution + "-"))):
        return f"{API_PARENT}/executions/{execution}/tasks/{short}"
    return ""


def listed_task(data, payload, reference=False):
    ids = identity(data)
    index, attempt = (0, 0) if reference else (ids["task_index"], ids["task_attempt"])
    tasks = payload.get("tasks", [])
    if not isinstance(tasks, list) or index is None or attempt is None:
        return "", {}, 0
    found = [(task_name(task, ids["execution"]), task) for task in tasks if isinstance(task, dict)
             and cloud_number(task.get("index", 0), 9999) == index
             and cloud_number(task.get("retried", 0), 999) == attempt]
    matched = [(name, task) for name, task in found if name]
    return (*matched[0], len(matched)) if len(matched) == 1 else ("", {}, len(matched))


def log_filter(data, kind, reference=False):
    row = subject(data)["receipt"]
    ids = identity(data)
    if kind == "worker":
        if not ids["execution"] or (not reference and None in (ids["task_index"], ids["task_attempt"])):
            return ""
        index, attempt = (0, 0) if reference else (ids["task_index"], ids["task_attempt"])
        clauses = [
            'resource.type="cloud_run_job"', f'resource.labels.job_name="{JOB}"',
            f'labels."{CLOUD_LOG_LABEL}execution_name"="{ids["execution"]}"',
            f'labels."{CLOUD_LOG_LABEL}task_index"="{index}"', f'labels."{CLOUD_LOG_LABEL}task_attempt"="{attempt}"',
            "(" + " OR ".join(f'jsonPayload.event="{event}"' for event in EVENTS) + ")",
        ]
        center = epoch(row["timestamps"].get("worker_entry_epoch"))
    else:
        if not ids["operation"]:
            return ""
        clauses = [
            'resource.type="cloud_run_revision"', 'resource.labels.service_name="clipforge-int-beta-api"',
            'jsonPayload.event="worker_dispatch_ack"', f'jsonPayload.task_id="{row["task_id"]}"',
            f'jsonPayload.operation="{ids["operation"]}"',
        ]
        center = epoch(row["timestamps"].get("dispatch_ack_epoch"))
    if center is None:
        return ""
    date = datetime.fromtimestamp(center, timezone.utc)
    start, end = (date + timedelta(seconds=offset) for offset in (-45, 45))
    return " AND ".join([*clauses, f'timestamp>="{start.isoformat()}"', f'timestamp<="{end.isoformat()}"'])


def worker_log_times(data, rows, reference=False):
    receipt = data["receipt"]
    ids = identity(data)
    index, attempt = (0, 0) if reference else (ids["task_index"], ids["task_attempt"])
    if None in (index, attempt):
        return {}
    expected = {
        "worker_wrapper_entry": epoch(receipt.get("startup", {}).get("wrapper_entry_epoch")),
        "worker_started": epoch(receipt.get("startup", {}).get("module_entry_epoch")),
        "worker_claim": epoch(receipt["timestamps"].get("claim_epoch")),
    }
    matched = {event: [] for event in EVENTS}
    for row in rows:
        event = row.get("jsonPayload", {})
        labels = row.get("labels", {})
        kind = event.get("event")
        if (kind not in matched or labels.get(CLOUD_LOG_LABEL + "execution_name") != ids["execution"]
                or event.get("execution") != ids["execution"]
                or cloud_number(labels.get(CLOUD_LOG_LABEL + "task_index"), 9999) != index
                or cloud_number(labels.get(CLOUD_LOG_LABEL + "task_attempt"), 999) != attempt):
            continue
        if kind == "worker_claim" and (event.get("task_id"), event.get("job_id"), event.get("fence")) != (
                receipt["task_id"], data["job_id"], receipt["fence"]):
            continue
        evidence_key = "event_epoch" if kind == "worker_wrapper_entry" else EVENTS[kind]
        process_time = epoch(event.get(evidence_key))
        if process_time is None or expected[kind] is None or abs(process_time - expected[kind]) > 0.001:
            continue
        logged = epoch(row.get("timestamp"))
        received = epoch(row.get("receiveTimestamp"))
        matched[kind].append({
            "process_event_epoch": process_time, "log_event_epoch": logged, "log_received_epoch": received,
            "event_to_log_receipt_seconds": diff(logged, received),
        })
    return {key: values[0] for key, values in matched.items() if len(values) == 1}


def dispatch_log_times(data, rows):
    receipt = data["receipt"]
    operation = identity(data)["operation"]
    ack = epoch(receipt["timestamps"].get("dispatch_ack_epoch"))
    matching = []
    for row in rows:
        payload = row.get("jsonPayload", {})
        requested = epoch(payload.get("request_epoch"))
        if (not operation or payload.get("operation") != operation or payload.get("event") != "worker_dispatch_ack"
                or payload.get("task_id") != receipt["task_id"] or ack is None
                or requested is None or not 0 <= ack - requested <= 30):
            continue
        matching.append({"request_epoch": requested, "log_event_epoch": epoch(row.get("timestamp")),
                         "log_received_epoch": epoch(row.get("receiveTimestamp"))})
    return matching[0] if len(matching) == 1 else {}


def operation_execution(operation, payload):
    name = payload.get("name", "")
    if (not operation or not isinstance(name, str) or not OPERATION.fullmatch(name)
            or name.rsplit("/", 1)[-1] != operation.rsplit("/", 1)[-1]):
        return ""
    found = {name for field in ("metadata", "response")
             if (name := execution_name(payload.get(field) or {}))}
    return found.pop() if len(found) == 1 else ""


def intervals(stamps, matched_dispatch, task_attempt):
    pairs = (
        ("activation", "dispatch_ack"), ("dispatch_request", "dispatch_ack"),
        ("execution_created", "execution_started"), ("execution_created", "task_created"),
        ("execution_started", "wrapper_entry"), ("execution_started", "python_module_entry"),
        ("task_created", "task_scheduled"),
        ("task_scheduled", "task_started"), ("wrapper_entry", "python_exec_requested"),
        ("python_exec_requested", "python_module_entry"), ("wrapper_entry", "python_module_entry"),
        ("worker_supervisor_entry", "claim"),
    )
    if task_attempt == 0:
        pairs += (("task_started", "wrapper_entry"),)
    if matched_dispatch:
        pairs += (("dispatch_ack", "execution_created"), ("dispatch_ack", "wrapper_entry"))
    return {f"{start}_to_{end}": diff(stamps[start], stamps[end]) for start, end in pairs}


def summarize(data, inputs, reference=False):
    receipt = subject(data)["receipt"]
    ids = identity(data)
    startup = receipt.get("startup", {})
    times = receipt["timestamps"]
    execution = read(inputs / "execution.json", {})
    if execution_name(execution) != ids["execution"] or not ids["execution"]:
        execution = {}
    tasks = read(inputs / "tasks.json", {})
    task_resource, task, matching_tasks = listed_task(data, tasks, reference)
    direct = read(inputs / "task.json", {})
    task_attempt = 0 if reference else ids["task_attempt"]
    task_index = 0 if reference else ids["task_index"]
    task_source = "list" if task else None
    if (task_resource and task_name(direct, ids["execution"]) == task_resource
            and cloud_number(direct.get("index", 0), 9999) == task_index
            and cloud_number(direct.get("retried", 0), 999) == task_attempt):
        task = {**task, **direct}
        task_source = "get_and_list"
    operation = operation_execution(ids["operation"], read(inputs / "operation.json", {}))
    dispatch_match = operation == ids["execution"] if operation and ids["execution"] else None
    worker_logs = worker_log_times(data, read(inputs / "worker-log.json", []), reference)
    dispatch_log = dispatch_log_times(data, read(inputs / "dispatch-log.json", []))
    stamps = {
        "activation": epoch(times.get("activated_epoch")), "dispatch_request": dispatch_log.get("request_epoch"),
        "dispatch_ack": epoch(times.get("dispatch_ack_epoch")), "execution_created": epoch(execution.get("createTime")),
        "execution_started": epoch(execution.get("startTime")), "wrapper_entry": epoch(startup.get("wrapper_entry_epoch")),
        "python_exec_requested": epoch(startup.get("python_launch_epoch")),
        "python_module_entry": epoch(startup.get("module_entry_epoch")),
        "application_imports_complete": epoch(startup.get("imports_end_epoch")),
        "worker_supervisor_entry": epoch(times.get("worker_entry_epoch")), "claim": epoch(times.get("claim_epoch")),
    } | {f"task_{output}": epoch(task.get(provider)) for provider, output in TIME_KEYS.items()}
    observed = startup.get("monotonic_seconds", {})
    monotonic = {key: value for key in MONOTONIC_KEYS if type(value := observed.get(key)) in (int, float)
                 and 0 <= value <= 86400}
    reads = read(inputs / "http.json", {})
    permissions = {key: RESOURCE_READS[key] for key, value in reads.items()
                   if key in RESOURCE_READS and value in {"http_403", "permission_denied"}}
    listed = tasks.get("tasks", [])
    return {
        "job_id": data["job_id"], "task_id": receipt["task_id"], "fence": receipt["fence"],
        "kind": receipt["kind"], "execution": ids["execution"] or None,
        "task_resource": task_resource or None, "task_index": task_index, "task_attempt": task_attempt,
        "task_index_attempt_source": "prior_single_task_without_retries" if reference else "worker_environment",
        "task_source": task_source, "matching_tasks": matching_tasks,
        "listed_count": len(listed) if isinstance(listed, list) else None,
        "dispatch_operation": ids["operation"] or None, "operation_execution": operation or None,
        "dispatch_matches_claimed_execution": dispatch_match,
        "stamps_epoch": stamps, "wall_interval_seconds": intervals(stamps, dispatch_match, task_attempt),
        "process_monotonic_seconds": monotonic, "cloud_reads": reads, "read_permissions": permissions,
        "worker_logs": worker_logs, "dispatch_log": dispatch_log,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("execution", "operation", "task", "worker-filter", "dispatch-filter", "summarize"))
    parser.add_argument("subject", type=Path)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("--reference", action="store_true")
    args = parser.parse_args()
    data = subject(read(args.subject))
    if data["receipt"]["kind"] != (REFERENCE_KIND if args.reference else CURRENT_KIND):
        raise ValueError("Unexpected startup subject kind")
    if args.action in ("execution", "operation"):
        print(identity(data)[args.action])
    elif args.action == "task":
        print(listed_task(data, read(args.inputs / "tasks.json", {}), args.reference)[0])
    elif args.action.endswith("-filter"):
        print(log_filter(data, args.action.removesuffix("-filter"), args.reference))
    else:
        print(json.dumps(summarize(data, args.inputs, args.reference), ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
