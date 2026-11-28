from datetime import datetime, timezone
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from app.cloud import worker_measurements as measured
from scripts import int_hito_e03_startup as e03


EXECUTION = "clipforge-int-worker-ab123"
NATIVE = "projects/816643438938/locations/us-central1/jobs/clipforge-int-worker/executions/" + EXECUTION
OPERATION = "projects/clipforgebeta2/locations/us-central1/operations/" + "d" * 32
TASK_NAME = f"{EXECUTION}-0"


def iso(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat()


def subject(attempt=0, historical=False):
    data = {"job_id": "a" * 32, "receipt": {
        "schema": 1, "task_id": "b" * 32, "fence": 2, "kind": "export" if historical else "pause_render",
        "startup": {"execution": EXECUTION, "dispatch_operation": OPERATION,
                    "module_entry_epoch": 173.5, "imports_end_epoch": 175.5},
        "timestamps": {"activated_epoch": 100, "dispatch_ack_epoch": 101,
                       "worker_entry_epoch": 175.51, "claim_epoch": 176.2},
    }}
    if not historical:
        data["receipt"]["startup"].update(task_index=0, task_attempt=attempt, wrapper_entry_epoch=173.1,
                                          python_launch_epoch=173.25, monotonic_seconds={
                                              "python_module_to_imports_complete": 1.98,
                                              "imports_complete_to_drain": .009,
                                              "drain_to_claim_return": .702,
                                              "private": 8,
                                          })
    return data


def save(folder, name, data):
    (folder / name).write_text(json.dumps(data), encoding="utf8")


class E03StartupTests(TestCase):
    def test_completed_worker_receipt_persists_wrapper_task_identity_and_bounded_durations(self):
        environment = {
            "CLOUD_RUN_EXECUTION": EXECUTION, "CLOUD_RUN_TASK_INDEX": "0", "CLOUD_RUN_TASK_ATTEMPT": "0",
            measured.WRAPPER_ENTRY_ENV: "173.100000", measured.PYTHON_LAUNCH_ENV: "173.250000",
            measured.MODULE_ENTRY_ENV: "173.5", measured.IMPORTS_END_ENV: "175.5",
            measured.IMPORT_SECONDS_ENV: "1.98", measured.IMPORTS_TO_DRAIN_ENV: "nan",
            measured.DRAIN_TO_CLAIM_ENV: "0.702",
        }
        task = {"id": "a" * 32, "job_id": "b" * 32, "kind": "pause_render", "item_id": "c" * 32, "fence": 2,
                "created_at": datetime.fromtimestamp(100, timezone.utc), "dispatch_ack_epoch": 101,
                "dispatch_operation": OPERATION}
        with TemporaryDirectory() as name, patch.dict(os.environ, environment, clear=True):
            result = measured.completed_receipt(name, task, {"analyze": 2, "publish": 3})
        self.assertEqual(result["startup"], {
            "execution": EXECUTION, "task_index": 0, "task_attempt": 0,
            "wrapper_entry_epoch": 173.1, "python_launch_epoch": 173.25,
            "module_entry_epoch": 173.5, "imports_end_epoch": 175.5,
            "dispatch_operation": OPERATION, "monotonic_seconds": {
                "python_module_to_imports_complete": 1.98, "drain_to_claim_return": .702,
            },
        })
        self.assertEqual(result["stage_seconds"], {"analyze": 2, "publish": 3})

    def test_short_alias_and_exact_operation_recover_task_wall_and_local_monotonic_durations(self):
        with TemporaryDirectory() as name:
            inputs = Path(name)
            save(inputs, "execution.json", {"name": NATIVE, "createTime": iso(100.9), "startTime": iso(110)})
            save(inputs, "tasks.json", {"tasks": [{"name": TASK_NAME, "execution": EXECUTION,
                                                  "createTime": iso(101), "scheduledTime": iso(107)}]})
            save(inputs, "task.json", {"name": f"{NATIVE}/tasks/{TASK_NAME}", "execution": NATIVE,
                                      "startTime": iso(112)})
            save(inputs, "operation.json", {"name": OPERATION.replace("clipforgebeta2", "816643438938"),
                                           "metadata": {"name": NATIVE}})
            report = e03.summarize(subject(), inputs)
        self.assertTrue(report["dispatch_matches_claimed_execution"])
        self.assertEqual(report["task_source"], "get_and_list")
        self.assertEqual(report["task_index"], 0)
        elapsed = report["wall_interval_seconds"]
        self.assertEqual(elapsed["dispatch_ack_to_execution_created"], -.1)
        self.assertEqual(elapsed["task_created_to_task_scheduled"], 6)
        self.assertEqual(elapsed["task_started_to_wrapper_entry"], 61.1)
        self.assertEqual(elapsed["wrapper_entry_to_python_exec_requested"], .15)
        self.assertEqual(elapsed["python_exec_requested_to_python_module_entry"], .25)
        self.assertEqual(report["process_monotonic_seconds"]["python_module_to_imports_complete"], 1.98)
        self.assertNotIn("private", report["process_monotonic_seconds"])

    def test_wrong_parent_attempt_conflicting_operation_and_read_permissions_are_exact(self):
        with TemporaryDirectory() as name:
            inputs = Path(name)
            save(inputs, "execution.json", {"name": NATIVE, "startTime": iso(110)})
            other = NATIVE.replace("ab123", "zz789")
            save(inputs, "tasks.json", {"tasks": [{"name": f"{other}/tasks/other", "execution": other,
                                                  "retried": 1, "startTime": iso(111)},
                                                 {"name": TASK_NAME, "execution": EXECUTION,
                                                  "retried": 0, "startTime": iso(112)}]})
            save(inputs, "operation.json", {"name": OPERATION, "response": {"name": other}})
            save(inputs, "http.json", {"worker_log": "permission_denied", "task": "http_403",
                                       "operation": "available", "dispatch_log": "http_400"})
            report = e03.summarize(subject(attempt=1), inputs)
        self.assertFalse(report["dispatch_matches_claimed_execution"])
        self.assertIsNone(report["task_resource"])
        self.assertNotIn("task_started_to_wrapper_entry", report["wall_interval_seconds"])
        self.assertNotIn("dispatch_ack_to_wrapper_entry", report["wall_interval_seconds"])
        self.assertEqual(report["read_permissions"], {"worker_log": "logging.logEntries.list", "task": "run.tasks.get"})

    def test_logs_distinguish_worker_event_from_log_event_and_arrival(self):
        data = subject()
        labels = {e03.CLOUD_LOG_LABEL + "execution_name": EXECUTION,
                  e03.CLOUD_LOG_LABEL + "task_index": "0", e03.CLOUD_LOG_LABEL + "task_attempt": "0"}
        payload = {"event": "worker_claim", "execution": EXECUTION, "task_id": "b" * 32,
                   "job_id": "a" * 32, "fence": 2, "claim_epoch": 176.2}
        entry = {"timestamp": iso(176.25), "receiveTimestamp": iso(179), "labels": labels,
                 "jsonPayload": payload}
        wrong = {**entry, "jsonPayload": {**payload, "fence": 1}}
        measured = e03.worker_log_times(data, [entry, wrong])
        self.assertEqual(measured["worker_claim"], {"process_event_epoch": 176.2, "log_event_epoch": 176.25,
                                                    "log_received_epoch": 179, "event_to_log_receipt_seconds": 2.75})
        self.assertEqual(e03.worker_log_times(data, [entry, entry]), {})
        query = e03.log_filter(data, "worker")
        self.assertIn(f'labels."run.googleapis.com/execution_name"="{EXECUTION}"', query)
        self.assertIn('labels."run.googleapis.com/task_attempt"="0"', query)

    def test_older_receipt_has_no_wrapper_and_duplicate_list_rows_remain_unbound(self):
        with TemporaryDirectory() as name:
            inputs = Path(name)
            row = {"name": f"{NATIVE}/tasks/{TASK_NAME}", "startTime": iso(115)}
            save(inputs, "tasks.json", {"tasks": [row, row]})
            report = e03.summarize(subject(historical=True), inputs, reference=True)
        self.assertEqual(report["task_index_attempt_source"], "prior_single_task_without_retries")
        self.assertEqual(report["matching_tasks"], 2)
        self.assertIsNone(report["task_resource"])
        self.assertIsNone(report["stamps_epoch"]["wrapper_entry"])
        self.assertEqual(report["process_monotonic_seconds"], {})
