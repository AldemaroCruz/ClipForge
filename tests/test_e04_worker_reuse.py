"""Check that the E04 evidence keeps dispatch and worker identities distinct."""

from unittest import TestCase
from unittest.mock import patch

from scripts import int_hito_e04_worker as evidence


JOB = "1" * 32
COLD = "clipforge-int-worker-cold0"
WARM = "clipforge-int-worker-warm0"
OTHER = "clipforge-int-worker-othr0"
OPERATION = "projects/clipforgebeta2/locations/us-central1/operations/0123456789"


def receipt(kind, task, execution, *, operation=None, ordinal=1, idle=0, activated=100, claim=200):
    return {"job_id": JOB, "receipt": {
        "schema": 1, "task_id": task * 32, "kind": kind, "fence": 1,
        "timestamps": {"activated_epoch": activated, "claim_epoch": claim,
                       "upload_complete_observed_epoch": claim + 5},
        "startup": {"execution": execution, "task_index": 0, "task_attempt": 0,
                    "dispatch_operation": operation, "dispatch_attempt": int(operation is not None),
                    "worker_task_ordinal": ordinal, "monotonic_seconds": {"worker_idle_before_claim_seconds": idle}},
        "stage_seconds": {},
    }}


class WorkerReuseEvidenceTests(TestCase):
    def test_denied_logs_do_not_turn_the_separate_requested_execution_into_a_confirmed_empty(self):
        recorded = [receipt("pause_render", "2", COLD, operation=OPERATION)]
        row = evidence.task_receipt(recorded[0], "pause_render", JOB)
        parent = evidence.startup.API_PARENT
        with patch.object(evidence, "log_read", return_value=("permission_denied", [])), patch.object(
            evidence, "run_read", return_value=("available", {"name": OPERATION,
                                                              "metadata": {"name": parent + "/executions/" + OTHER}}),
        ), patch.object(evidence, "execution_info", return_value={"task": {}}):
            info = evidence.native_counts("fixture", [row], recorded, row["published_epoch"])
        self.assertEqual(row["enqueue_to_claim_seconds"], 100)
        self.assertEqual(info["confirmed_useful"], [COLD])
        self.assertEqual(info["confirmed_empty"], [])
        self.assertEqual(info["activity_unclassified"], [OTHER])
        self.assertIsNone(info["requests_observed_count"])
        self.assertFalse(info["operations"][0]["execution_matches_claim"])
        self.assertEqual(info["unavailable_permission"], "logging.logEntries.list")

    def test_comparison_requires_exact_matched_fixture_and_real_reuse(self):
        shared = {"status": "browser_verified", "fixture_sha256": "f" * 64, "pause": {"start": 2, "end": 3},
                  "preview_duration_seconds": 14, "metadata": {"executions": {}}}
        cold_analysis = evidence.task_receipt(receipt("pause_analysis", "2", COLD), "pause_analysis", JOB)
        cold_render = evidence.task_receipt(receipt("pause_render", "3", OTHER), "pause_render", JOB)
        cold = {**shared, "analysis": cold_analysis, "render": cold_render, "same_execution": False}
        warm_analysis = evidence.task_receipt(receipt("pause_analysis", "4", WARM), "pause_analysis", JOB)
        warm_render = evidence.task_receipt(
            receipt("pause_render", "5", WARM, ordinal=2, idle=2, activated=207, claim=208), "pause_render", JOB,
        )
        warm = {**shared, "analysis": warm_analysis, "render": warm_render, "same_execution": True}
        result = evidence.compare(cold, warm)
        self.assertEqual(result["render_queue_wait_reduction_seconds"], 99)
        self.assertEqual(result["reuse_observed_idle_before_render_claim_seconds"], 2)
        self.assertIsNone(result["observed_execution_seconds_difference"])
        self.assertIsNone(evidence.compare(cold, {**warm, "pause": {"start": 1, "end": 2}}))
        self.assertIsNone(evidence.compare(cold, {**warm, "same_execution": False}))
