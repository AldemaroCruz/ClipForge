"""Disposable PostgreSQL test of the worker lifecycle and dispatch outbox."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
import threading
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app.auth import create_user, register_project
from app.auth_db import reset_engine
from app.cloud import dispatch, repository, worker, worker_reuse
from app.cloud.config import settings
from app.cloud.migrate_beta import upgrade_beta
from auth_support import auth_environment, prepare_database


class WorkerReuseTests(unittest.TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_reuse_" + uuid4().hex
        self.enterContext(patch.dict(os.environ, {
            **auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
            "CLIPFORGE_INT_BETA": "1", "CLIPFORGE_CLOUD_LOCAL_TEST": "1",
            "CLIPFORGE_AUTH_PROFILE": "local-http", "CLIPFORGE_GCS_BUCKET": "clipforge-reuse-fixture",
            "CLIPFORGE_GCS_ENDPOINT": "http://gcs:4443", "CLIPFORGE_JOBS_DISPATCH_MODE": "local_manual",
        }, clear=True))
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.remove_schema)
        upgrade_beta(self.engine)
        config = settings()
        self.config = replace(config, dispatch_mode="cloud_run", project="clipforgebeta2",
                              region="us-central1", job="clipforge-int-worker")
        self.enterContext(patch.object(dispatch, "settings", return_value=self.config))
        response = Mock()
        response.json.return_value = {"name": "projects/clipforgebeta2/locations/us-central1/operations/test-execution"}
        self.request = self.enterContext(patch.object(dispatch, "request", return_value=response))
        self.enterContext(patch.object(dispatch, "close"))

    def remove_schema(self):
        if not self.schema.startswith("auth01_test_reuse_"):
            raise ValueError("Unexpected PostgreSQL test schema")
        with self.engine.begin() as c:
            c.execute(DropSchema(self.schema, cascade=True))

    def enqueue(self, principal=None):
        if principal is None:
            principal = create_user("reuse_" + uuid4().hex[:12], uuid4().hex)
        job, item = uuid4().hex, uuid4().hex
        register_project(job, principal)
        with self.engine.begin() as c:
            repository.insert_document(c, job, "job", {"id": job, "pilot": True, "status": "completed", "clips": []})
            repository.insert_document(c, job, "audio_render", {"id": item, "status": "queued"})
            return repository.enqueue(c, job, "audio_render", item)

    def lease_connection(self):
        return self.engine.connect().execution_options(isolation_level="AUTOCOMMIT")

    def outbox(self, task):
        with self.engine.connect() as c:
            return c.execute(text("SELECT attempts,dispatched_at FROM cloud_outbox WHERE task_id=:i"),
                             {"i": task}).one()

    def test_pending_audio_is_claimed_by_one_slot_at_the_idle_deadline(self):
        with self.lease_connection() as connection, self.lease_connection() as peer:
            reuse = worker_reuse.IdleWindow(12, time.monotonic())
            self.assertEqual(worker._claim(connection, reuse=reuse), "idle")
            task = self.enqueue()
            self.assertEqual(dispatch.reconcile(), {"status": "current", "dispatched": 0})
            self.request.assert_not_called()
            self.assertEqual(tuple(self.outbox(task)), (0, None))
            reuse.until = time.monotonic() - 0.01
            claim = worker._claim(connection, reuse=reuse)
            self.assertEqual((claim["id"], claim["status"], claim["fence"]), (task, "running", 1))
            self.assertIsNone(worker._claim(peer))
            self.assertEqual(worker_reuse.idle_slots(peer), 0)
            self.assertGreater(reuse.before_claim, 0)

    def test_enqueue_between_final_empty_query_and_close_starts_an_execution(self):
        # Pause the real close between the last empty queue read and the
        # slot unlock. The API's enqueue commits concurrently; reconcile
        # cannot observe the old slot under the same claim lock.
        reached_close, release_close = threading.Event(), threading.Event()
        reuse = worker_reuse.IdleWindow(12, time.monotonic())
        clear_slot = reuse.clear

        def clear(connection):
            reached_close.set()
            if not release_close.wait(8):
                raise AssertionError("Dispatcher did not reach the closure race")
            return clear_slot(connection)

        with self.lease_connection() as connection:
            self.assertEqual(worker._claim(connection, reuse=reuse), "idle")
            reuse.until = time.monotonic() - 0.01
            with patch.object(reuse, "clear", side_effect=clear), ThreadPoolExecutor(max_workers=2) as pool:
                closing = pool.submit(worker._claim, connection, reuse=reuse)
                try:
                    self.assertTrue(reached_close.wait(8))
                    task = self.enqueue()
                    reconciling = pool.submit(dispatch.reconcile)
                finally:
                    release_close.set()
                self.assertIsNone(closing.result(timeout=10))
                self.assertEqual(reconciling.result(timeout=10), {"status": "dispatched", "dispatched": 1})
        self.request.assert_called_once()
        self.assertEqual(self.outbox(task)[0], 1)

    def test_disconnect_releases_slot_and_durable_outbox_can_recover(self):
        reuse = worker_reuse.IdleWindow(12, time.monotonic())
        with self.lease_connection() as connection:
            self.assertEqual(worker._claim(connection, reuse=reuse), "idle")
            task = self.enqueue()
            self.assertEqual(dispatch.reconcile()["dispatched"], 0)
            connection.invalidate()
        self.assertEqual(tuple(self.outbox(task)), (0, None))
        self.assertEqual(dispatch.reconcile(), {"status": "dispatched", "dispatched": 1})
        self.request.assert_called_once()

    def test_three_distinct_owners_keep_three_real_leases_and_enforce_capacity(self):
        with self.lease_connection() as connection:
            reuse = worker_reuse.IdleWindow(12, time.monotonic())
            self.assertEqual(worker._claim(connection, reuse=reuse), "idle")
            expected = {self.enqueue() for _ in range(3)}
            self.assertEqual(dispatch.reconcile()["dispatched"], 2)
            first = worker._claim(connection, reuse=reuse)
            with ThreadPoolExecutor(max_workers=2) as pool:
                def claim():
                    with self.lease_connection() as peer:
                        return worker._claim(peer)
                peers = list(pool.map(lambda _: claim(), range(2)))
            self.assertEqual({task["id"] for task in [first, *peers]}, expected)
            self.assertEqual({task["fence"] for task in [first, *peers]}, {1})
            pending = self.enqueue()
            self.assertIsNone(worker._claim(connection, reuse=reuse))
            self.assertEqual(dispatch.reconcile()["dispatched"], 0)
            self.assertEqual(tuple(self.outbox(pending)), (0, None))

    def test_reuse_bounds_and_savepoint_releases_claim_lock_before_network(self):
        with self.lease_connection() as connection:
            age_exceeded = worker_reuse.IdleWindow(12, time.monotonic() - worker_reuse.REUSE_MAX_AGE_SECONDS)
            self.assertIsNone(worker._claim(connection, reuse=age_exceeded))
            spent = worker_reuse.IdleWindow(12, time.monotonic())
            spent.seconds_used = worker_reuse.IDLE_BUDGET_SECONDS
            self.assertIsNone(worker._claim(connection, reuse=spent))
        self.enqueue()

        def network(*args, **kwargs):
            response = self.request.return_value
            with self.engine.begin() as c:
                result = c.execute(text("SELECT pg_try_advisory_xact_lock(:lock)"),
                                   {"lock": worker_reuse.BETA_CLAIM_LOCK})
                self.assertTrue(result.scalar_one())
            return response

        self.request.side_effect = network
        self.assertEqual(dispatch.reconcile(), {"status": "dispatched", "dispatched": 1})


if __name__ == "__main__":
    unittest.main()
