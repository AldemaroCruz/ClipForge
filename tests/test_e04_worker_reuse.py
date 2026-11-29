"""Check that the E04 evidence keeps dispatch and worker identities distinct."""

from unittest import TestCase
from unittest.mock import patch

from scripts import int_hito_e04_worker as evidence


JOB = "1" * 32
COLD = "clipforge-int-worker-cold0"
WARM = "clipforge-int-worker-warm0"
OTHER = "clipforge-int-worker-othr0"
LATE = "clipforge-int-worker-late0"
OPERATION = "projects/clipforgebeta2/locations/us-central1/operations/0123456789"
EXCLUSIVE = {"claim": 1, "finish": 1, "matched_claim": 1, "matched_finish": 1,
             "job_wide_claim": 1, "job_wide_finish": 1}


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


def measured(kind, identity, execution, window, **times):
    row = evidence.task_receipt(receipt(kind, identity, execution, **times), kind, JOB)
    row["execution_profile"] = {"image": "fixture", "revision": "a" * 40, "reuse_seconds": window}
    row["cloud_run_task"] = {"read": "available", "resource": execution + "-task0"}
    return row


def pair():
    shared = {"status": "browser_verified", "fixture_sha256": "f" * 64,
              "pause": {"start": 2, "end": 3}, "preview_duration_seconds": 14,
              "ready_to_preview_post_seconds": .2}
    cold_analysis = measured("pause_analysis", "2", COLD, 0, claim=108)
    cold_render = measured("pause_render", "3", OTHER, 0, operation=OPERATION, activated=115, claim=215)
    warm_analysis = measured("pause_analysis", "4", WARM, 12, activated=210, claim=220)
    warm_render = measured("pause_render", "5", LATE, 12, ordinal=3, idle=2, activated=227, claim=228)

    def observation(analysis, render, executions, **details):
        seen = {task["task_id"]: EXCLUSIVE.copy() for task in (analysis, render)}
        return {**shared, "analysis": analysis, "render": render,
                "same_execution": analysis["worker"] == render["worker"],
                "metadata": {"executions": executions, "trial_task_sightings": seen,
                             "dispatch_log_read": "available", "trial_claim_log_read": "available",
                             "worker_finish_log_read": "available", **details}}

    cold = observation(cold_analysis, cold_render, {
        COLD: {"created_epoch": 100, "task": {"observed_runtime_seconds": 12}},
        OTHER: {"created_epoch": 116, "task": {"observed_runtime_seconds": 20}},
    }, operations=[{"task_id": cold_render["task_id"], "execution_matches_claim": True}])
    warm = observation(warm_analysis, warm_render, {
        WARM: {"created_epoch": 210, "task": {"observed_runtime_seconds": 25}},
        LATE: {"created_epoch": 213, "task": {"observed_runtime_seconds": 28},
               "startup_window_seconds": 12, "terminal_epoch": 246.5,
               "scope_work": {"last_child_finished_epoch": 233.5}},
    }, delegated_task_ids=[warm_render["task_id"]])
    return cold, warm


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

    def test_shared_worker_is_measured_even_when_analysis_finished_on_a_different_worker(self):
        cold, warm = pair()
        result = evidence.compare(cold, warm)
        self.assertFalse(warm["same_execution"])
        self.assertTrue(result["warm_window_effect_verified"])
        self.assertEqual(result["render_queue_wait_reduction_seconds"], 99)
        self.assertEqual(result["reuse_observed_idle_before_render_claim_seconds"], 2)
        self.assertEqual(result["warm_idle_before_enqueue_seconds"], 1)
        self.assertEqual(result["observed_execution_seconds_difference"], 21)
        self.assertIsNone(result["billable_seconds_by_execution"])
        self.assertIsNone(evidence.compare(cold, {**warm, "pause": {"start": 1, "end": 2}}))

    def test_durable_results_and_speed_are_observations_when_worker_compatibility_is_unverified(self):
        cold, warm = pair()
        warm["render"]["execution_profile"]["reuse_seconds"] = 0
        warm["metadata"]["trial_claim_log_read"] = "permission_denied"
        result = evidence.compare(cold, warm)
        self.assertFalse(result["compatible_execution_profiles"])
        self.assertFalse(result["warm_window_effect_verified"])
        self.assertEqual(result["render_queue_wait_reduction_seconds"], 99)
        self.assertEqual(result["exclusive_task_claims"]["reuse"], "durable_receipts_only")

    def test_expiry_uses_last_native_finish_and_terminal_of_the_worker_that_took_the_render(self):
        cold, warm = pair()
        late = measured("pause_render", "6", WARM, 12, activated=249, claim=300)
        warm["metadata"]["trial_task_sightings"][late["task_id"]] = EXCLUSIVE.copy()
        warm["expiry"] = {"render": late, "pause": {"start": 8, "end": 9}, "prepared_in_editor": True}
        result = evidence.compare(cold, warm)
        self.assertTrue(result["expiry"]["verified"])
        self.assertEqual(result["expiry"]["previous_last_finish_to_next_enqueue_seconds"], 15.5)
        warm["metadata"]["executions"][LATE]["terminal_epoch"] = 252
        self.assertFalse(evidence.compare(cold, warm)["expiry"]["verified"])

    def test_release_readiness_requires_prior_pair_queue_and_inventory(self):
        cold, warm = pair()
        after = measured("pause_render", "6", WARM, 12, activated=249, claim=300)
        warm["metadata"]["trial_task_sightings"][after["task_id"]] = EXCLUSIVE.copy()
        warm["expiry"] = {"render": after, "pause": {"start": 8, "end": 9}, "prepared_in_editor": True}
        result = evidence.compare(cold, warm)
        inventories = [{"status": "available"}] * 2
        self.assertEqual(evidence.promotion(result, None, inventories, cold, warm)["status"], "partial")
        for case in (cold, warm):
            case["metadata"]["queue_at_dispatch"] = {case["analysis"]["task_id"]: {}}
        self.assertEqual(evidence.promotion(result, {"known": True}, inventories, cold, warm)["status"],
                         "ready_for_release_checks")
        warm["metadata"]["trial_task_sightings"][after["task_id"]]["job_wide_claim"] = 2
        result = evidence.compare(cold, warm)
        self.assertEqual(evidence.promotion(result, {"known": True}, inventories, cold, warm)["status"], "inconsistent")
