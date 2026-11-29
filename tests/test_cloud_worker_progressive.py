"""One real PostgreSQL process task with isolated, synthetic media and GCS."""
from base64 import b64encode
from hashlib import md5, sha256
from io import BytesIO
import json
import os
import re
import secrets
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app import auth, main
from app.auth_db import reset_engine
from app.cloud import migrate_beta, pilot, progressive, project_deletion, repository as repo, storage, worker
from app.cloud.migrate_progressive import progressive_schema_ready
from app.presentation import Presentation
from app.subtitles import to_srt, to_vtt
from app.transcribe import PilotTranscript
from auth_support import auth_environment, prepare_database


class FixtureStorage:
    def __init__(self):
        self.objects = {}
        self.deleted = []
        self.generation = 0

    def upload(self, name, stream, mime, *, reuse_identical=True, verify_generation=True):
        if not (reuse_identical and verify_generation):
            raise ValueError("Fixture must exercise generation-verified staging")
        payload = stream.read()
        if name in self.objects:
            asset, existing = self.objects[name]
            if existing != payload:
                raise storage.StorageError("Fixture staged bytes differ")
            return asset
        self.generation += 1
        receipt = {"name": name, "generation": str(self.generation), "bytes": len(payload),
                   "sha256": sha256(payload).hexdigest(), "content_type": mime}
        self.objects[name] = receipt, payload
        return receipt

    def download(self, receipt, path, *, max_bytes=None):
        stored, payload = self.objects[receipt["name"]]
        if stored != receipt or max_bytes is not None and not 0 < len(payload) <= max_bytes:
            raise storage.StorageError("Fixture generation or size mismatch")
        path.write_bytes(payload)

    def list_staged(self, prefix):
        return [receipt for name, (receipt, _) in self.objects.items() if name.startswith(prefix)]

    def delete_staged(self, receipt, prefix, *, live_only):
        if not live_only or not receipt["name"].startswith(prefix):
            raise storage.StorageError("Fixture cleanup is outside this task")
        current, _ = self.objects[receipt["name"]]
        if current != receipt:
            raise storage.StorageError("Fixture cleanup generation mismatch")
        self.deleted.append(receipt)
        del self.objects[receipt["name"]]


class ProgressiveWorkerTests(TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_progressive_worker_" + secrets.token_hex(6)
        self.enterContext(patch.dict(os.environ, {
            **auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
            "CLIPFORGE_INT_BETA": "1", "CLIPFORGE_CLOUD_LOCAL_TEST": "1",
            "CLIPFORGE_AUTH_PROFILE": "local-http", "CLIPFORGE_GCS_BUCKET": "clipforge-progressive-fixture",
            "CLIPFORGE_GCS_ENDPOINT": "http://gcs:4443", "CLIPFORGE_JOBS_DISPATCH_MODE": "local_manual",
        }, clear=True))
        self.enterContext(patch.object(main, "ROOT", main.ROOT))
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.remove_schema)
        migrate_beta.upgrade_beta(self.engine)
        self.owner = auth.create_user("progressive_worker", secrets.token_urlsafe(24))
        self.job = secrets.token_hex(16)
        auth.register_project(self.job, self.owner)
        self.storage = FixtureStorage()
        original = f"workspaces/{self.owner.workspace_id}/jobs/{self.job}/original/input.mp4"
        original = self.storage.upload(original, BytesIO(b"synthetic project original"), "video/mp4")
        for method in ("upload", "download", "list_staged", "delete_staged"):
            self.enterContext(patch.object(storage, method, getattr(self.storage, method)))
        statements = [{"start": index * 62, "end": index * 62 + 24,
                       "text": f"Línea sintética de la parte número {index}."} for index in range(3)]
        self.transcribe = self.enterContext(patch.object(main, "transcribe_pilot",
                                               return_value=PilotTranscript(statements, None, "es", 148)))
        self.enterContext(patch.object(worker, "settings", return_value=SimpleNamespace(local_test=True)))
        self.enterContext(patch("app.cloud.progressive_worker.inspect_beta_media",
                                return_value={"duration_seconds": 148, "video_stream_index": 0}))
        self.rendered = []
        self.fail_clip = None
        self.on_render = None
        self.enterContext(patch.object(main, "render_clip", side_effect=self.render))
        options = Presentation(burn_subtitles=True).model_dump()
        with self.engine.begin() as connection:
            self.assertTrue(progressive_schema_ready(connection))
            repo.insert_document(connection, self.job, "job", {
                "id": self.job, "status": "queued", "pilot": True, "progressive_auto": True,
                "processing_mode": "automatic", "clips": [], "options": options,
            }, {"input.mp4": original})
            self.task_id = repo.enqueue(connection, self.job, repo.PROGRESSIVE_TASK, self.job)

    def remove_schema(self):
        if not re.fullmatch(r"auth01_test_progressive_worker_[a-f0-9]{12}", self.schema):
            raise ValueError("Unexpected fixture schema")
        with self.engine.begin() as connection:
            connection.execute(DropSchema(self.schema, cascade=True))

    def claim(self):
        with self.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            return worker._claim(connection, job_id=self.job)

    def render(self, source, target, *, start, end, cues, **kwargs):
        self.rendered.append(target.name)
        if self.on_render is not None:
            self.on_render(target.name)
        if target.name == self.fail_clip:
            raise RuntimeError("Controlled render failure")
        target.write_bytes(f"synthetic mp4 {start} {end}".encode())
        target.with_suffix(".srt").write_text(to_srt(cues), encoding="utf-8")
        target.with_suffix(".vtt").write_text(to_vtt(cues), encoding="utf-8")
        return False

    def retry(self):
        request = SimpleNamespace(state=SimpleNamespace(principal=self.owner))
        with patch.object(pilot, "_dispatch", side_effect=lambda item: item):
            result = pilot.retry_job(self.job, request)
        self.assertEqual(result["status"], "queued")
        return self.claim()

    def files(self):
        return set(repo.document(self.job)["manifest"])

    def expire(self, task):
        with self.engine.begin() as connection:
            connection.execute(text("""
                UPDATE cloud_tasks SET lease_until=clock_timestamp()-interval '1 second' WHERE id=:i
                """), {"i": task["id"]})

    def test_recovery_keeps_the_plan_publishes_in_order_and_preserves_editor_changes(self):
        self.fail_clip = "clip_02.mp4"
        task = self.claim()
        first_media = {}
        def observe(name):
            if name != "clip_02.mp4":
                return
            self.assertEqual(self.files(), {"input.mp4", "transcript.json",
                                           "clip_01.mp4", "clip_01.srt", "clip_01.vtt"})
            with self.engine.begin() as connection:
                doc = repo.beta_document(connection, self.owner, self.job)
                item = doc["payload"]
                self.assertEqual(item["status"], "rendering")
                self.assertEqual(item["clip_progress"]["available"], 1)
                self.assertEqual(item["clip_progress"]["pending"], 2)
                item["clip_caption_settings"] = {"clip_01.mp4": {"revision": 2}}
                repo.update_document(connection, self.job, "job", item, revision=doc["revision"])
                first_media.update({name: asset for name, asset in doc["manifest"].items() if name.startswith("clip_01")})
        self.on_render = observe
        self.assertEqual(worker.execute(task["id"], task["fence"]), "failed")
        initial = repo.document(self.job)["payload"]
        self.assertEqual(initial["status"], "completed")
        self.assertEqual(initial["clip_progress"]["outcome"], "partial")
        self.assertEqual(initial["clip_progress"]["items"][1]["error_code"], "CLIP_RENDER_FAILED")
        self.assertEqual([clip["file"] for clip in initial["clips"]], ["clip_01.mp4", "clip_03.mp4"])
        plan = progressive.read_plan(self.job)

        self.fail_clip = self.on_render = None
        replacement = self.retry()
        self.assertEqual(replacement["id"], task["id"])
        self.assertGreater(replacement["fence"], task["fence"])
        self.assertEqual(worker.execute(replacement["id"], replacement["fence"]), "succeeded")
        final = repo.document(self.job)
        self.assertEqual(self.rendered, ["clip_01.mp4", "clip_02.mp4", "clip_03.mp4", "clip_02.mp4"])
        self.assertEqual(final["payload"]["status"], "completed")
        self.assertEqual(final["payload"]["clip_progress"]["outcome"], "complete")
        self.assertEqual([clip["file"] for clip in final["payload"]["clips"]],
                         ["clip_01.mp4", "clip_02.mp4", "clip_03.mp4"])
        self.assertEqual(final["payload"]["clip_caption_settings"], {"clip_01.mp4": {"revision": 2}})
        self.assertEqual(first_media, {name: final["manifest"][name] for name in first_media})
        self.assertEqual(progressive.read_plan(self.job), plan)
        self.assertEqual(final["payload"]["clip_progress"]["transcript_sha256"],
                         plan["manifest"]["transcript.json"]["sha256"])
        self.transcribe.assert_called_once()

    def test_crash_after_verified_upload_and_late_attempt_keep_orphans_private(self):
        task = self.claim()
        confirm = progressive.confirm_clip
        orphan = {}
        late = []
        def lose_after_upload(task, plan, slot, clip, assets, *timing):
            if slot["id"] == "clip_02.mp4":
                orphan.update(assets)
                late.extend([task, plan, slot, clip, assets, *timing])
                raise RuntimeError("Controlled crash after all generation checks")
            committed = confirm(task, plan, slot, clip, assets, *timing)
            self.assertFalse(confirm(task, plan, slot, clip, assets, *timing))
            return committed
        with patch.object(progressive, "confirm_clip", side_effect=lose_after_upload):
            with self.assertRaisesRegex(RuntimeError, "Controlled crash"):
                worker.execute(task["id"], task["fence"])
        self.assertEqual(set(orphan), {"clip_02.mp4", "clip_02.srt", "clip_02.vtt"})
        self.assertTrue(set(orphan).isdisjoint(self.files()))
        self.assertEqual(worker._finish_child(task), "failed")
        replacement = self.retry()
        with self.assertRaisesRegex(RuntimeError, "token lost"):
            progressive.confirm_clip(*late)
        self.assertEqual(worker.execute(replacement["id"], replacement["fence"]), "succeeded")
        self.transcribe.assert_called_once()
        worker.cleanup_failed()
        self.assertEqual(set(item["generation"] for item in self.storage.deleted),
                         {item["generation"] for item in orphan.values()})
        final = repo.document(self.job)
        for asset in final["manifest"].values():
            self.assertEqual(self.storage.objects[asset["name"]][0], asset)
        with self.assertRaisesRegex(RuntimeError, "lease unavailable"):
            worker.execute(replacement["id"], replacement["fence"])

    def test_tombstone_during_upload_refuses_clip_confirmation_and_retry(self):
        task = self.claim()
        upload = self.storage.upload
        def delete_after_upload(name, *args, **kwargs):
            item = upload(name, *args, **kwargs)
            if name.endswith("/clip_02.srt"):
                project_deletion.begin(self.owner, self.job)
            return item
        with patch.object(storage, "upload", side_effect=delete_after_upload):
            with self.assertRaisesRegex(RuntimeError, "no longer permits"):
                worker.execute(task["id"], task["fence"])
        self.assertEqual(worker._finish_child(task), "cancelled")
        self.assertEqual(repo.document(self.job)["payload"]["status"], "deleted")
        self.assertEqual(self.files(), set())
        self.assertIsNone(progressive.read_plan(self.job))
        with self.engine.begin() as connection, self.assertRaises(HTTPException) as raised:
            repo.beta_document(connection, self.owner, self.job)
        self.assertEqual(raised.exception.status_code, 404)

    def test_rollback_freeze_refuses_live_tasks_and_retains_expired_plan_for_repromotion(self):
        with self.assertRaisesRegex(RuntimeError, "active or queued"):
            progressive.freeze_for_rollback()
        task = self.claim()
        with self.assertRaisesRegex(RuntimeError, "active or queued"):
            progressive.freeze_for_rollback()
        observe = progressive.confirm_clip
        def lose(task, plan, slot, clip, assets, *timing):
            if slot["id"] == "clip_01.mp4":
                observe(task, plan, slot, clip, assets, *timing)
                raise RuntimeError("Controlled shutdown after first clip")
        with patch.object(progressive, "confirm_clip", side_effect=lose):
            with self.assertRaisesRegex(RuntimeError, "Controlled shutdown"):
                worker.execute(task["id"], task["fence"])
        self.expire(task)
        with patch("builtins.print") as output:
            self.assertEqual(worker.main(["--freeze-progressive-for-rollback"]), 0)
        self.assertEqual(json.loads(output.call_args.args[0]), {"status": "frozen", "expired_attempts_fenced": 1})
        before = repo.document(self.job)
        self.assertEqual(before["payload"]["status"], "completed")
        self.assertEqual(before["payload"]["clip_progress"]["outcome"], "partial")
        self.assertEqual(before["payload"]["clips"][0]["file"], "clip_01.mp4")
        self.assertEqual(progressive.freeze_for_rollback(), {"expired_attempts_fenced": 0})
        replacement = self.retry()
        self.assertEqual(worker.execute(replacement["id"], replacement["fence"]), "succeeded")
        self.transcribe.assert_called_once()

    def test_worker_reaper_keeps_a_plan_when_no_clip_has_been_confirmed(self):
        task = self.claim()
        with patch.object(progressive, "confirm_clip", side_effect=RuntimeError("Controlled first clip crash")):
            with self.assertRaisesRegex(RuntimeError, "Controlled first clip crash"):
                worker.execute(task["id"], task["fence"])
        self.expire(task)
        self.assertIsNone(self.claim())
        failed = repo.document(self.job)
        self.assertEqual(failed["payload"]["status"], "failed")
        self.assertTrue(failed["payload"]["retryable"])
        self.assertEqual(failed["payload"]["clip_progress"]["outcome"], "partial")
        self.assertEqual(set(failed["manifest"]), {"input.mp4", "transcript.json"})
        replacement = self.retry()
        self.assertEqual(worker.execute(replacement["id"], replacement["fence"]), "succeeded")
        self.transcribe.assert_called_once()


class RollbackCommandTests(TestCase):
    def test_pending_drain_leaves_the_queue_and_reports_only_counts(self):
        with patch.dict(os.environ, {"CLIPFORGE_INT_BETA": "1"}), \
                patch.object(progressive, "freeze_for_rollback", side_effect=progressive.RollbackPending(queued=1, live=2)), \
                patch.object(worker.time, "monotonic",
                             side_effect=[0, worker.PROGRESSIVE_ROLLBACK_WAIT_SECONDS + 1]), \
                patch("builtins.print") as output:
            self.assertEqual(worker.main(["--freeze-progressive-for-rollback"]), 2)
        self.assertEqual(json.loads(output.call_args.args[0]), {"status": "pending", "queued": 1, "live": 2})


class VerifyObjectGenerationTests(TestCase):
    def test_upload_verifies_the_exact_generation_and_gcs_md5(self):
        content = b"synthetic caption"
        meta = {"name": "test/caption.srt", "generation": "17", "size": str(len(content)),
                "contentType": "application/x-subrip",
                "md5Hash": b64encode(md5(content, usedforsecurity=False).digest()).decode()}
        response = Mock()
        response.json.return_value = meta
        cfg = SimpleNamespace(endpoint="https://storage.googleapis.com", bucket="synthetic-fixture")
        with patch.object(storage, "settings", return_value=cfg), \
                patch.object(storage, "request", return_value=response) as request:
            verified = storage.upload(meta["name"], BytesIO(content), meta["contentType"], verify_generation=True)
        self.assertEqual(verified["generation"], "17")
        self.assertEqual(verified["sha256"], sha256(content).hexdigest())
        self.assertEqual([step.args[0] for step in request.call_args_list], ["POST", "GET"])
        self.assertEqual(request.call_args.kwargs["params"]["generation"], "17")

        different = Mock()
        different.json.return_value = {**meta, "generation": "18"}
        with patch.object(storage, "settings", return_value=cfg), \
                patch.object(storage, "request", side_effect=[response, different]), \
                self.assertRaisesRegex(storage.StorageError, "publication metadata mismatch"):
            storage.upload(meta["name"], BytesIO(content), meta["contentType"], verify_generation=True)
