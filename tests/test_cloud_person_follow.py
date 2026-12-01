"""F01 uses the native queue and publishes only an approved immutable render."""
import os
import re
import secrets
from unittest import TestCase
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app import auth
from app.auth_db import reset_engine
from app.cloud import clip_captions, clip_package, config, dispatch, migrate_beta, person_follow, project_deletion
from app.cloud import repository as repo
from app.cloud import storage
from app.cloud.worker import _claim
from app.presentation import Presentation
from auth_support import auth_environment, prepare_database


class FollowFlagTests(TestCase):
    def test_requires_explicit_beta_opt_in(self):
        with patch.dict(os.environ, {"CLIPFORGE_INT_BETA": "1", "CLIPFORGE_ENVIRONMENT": "INT"}, clear=True):
            self.assertFalse(config.person_follow_enabled())
            os.environ["CLIPFORGE_PERSON_FOLLOW"] = "1"
            self.assertTrue(config.person_follow_enabled())
            os.environ["CLIPFORGE_ENVIRONMENT"] = "PROD"
            self.assertFalse(config.person_follow_enabled())


class FollowDatabaseTests(TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_follow_" + secrets.token_hex(6)
        environment = patch.dict(os.environ, {**auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
                                             "CLIPFORGE_INT_BETA": "1"}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.drop_schema)
        migrate_beta.upgrade_beta(self.engine)
        self.owner = auth.create_user("follow_creator", secrets.token_urlsafe(24))
        self.outsider = auth.create_user("follow_outside", secrets.token_urlsafe(24))
        self.job = secrets.token_hex(16)
        auth.register_project(self.job, self.owner)
        self.source = {"file": "clip_01.mp4", "start": 21.2, "end": 29.2, "cues": [],
                       "options": Presentation().model_dump(), "caption_rendered": True}
        self.original = self.asset("input.mp4", "video/mp4", name=storage.beta_original(self.owner.workspace_id, self.job))
        with self.engine.begin() as connection:
            repo.insert_document(connection, self.job, "job", {
                "id": self.job, "pilot": True, "progressive_auto": True, "status": "rendering",
                "clips": [self.source], "media": {"duration_seconds": 50, "width": 960, "height": 540,
                                                    "video_stream_index": 0},
            }, {"input.mp4": self.original, self.source["file"]: self.asset(self.source["file"], "video/mp4")})
            repo.enqueue(connection, self.job, repo.PROGRESSIVE_TASK, self.job)
            document = repo.document(self.job, connection=connection)
            output = clip_captions.clip_context(document, self.source["file"], connection=connection)["output"]
            self.selection = f'{self.source["file"]}:1:{output["id"]}'
        self.request = person_follow.Prepare.model_validate({
            "selection": self.selection, "reference_time": 0.3,
            "region": {"x": 0.2, "y": 0.18, "width": 0.17, "height": 0.6}})

    def drop_schema(self):
        if not re.fullmatch(r"auth01_test_follow_[a-f0-9]{12}", self.schema):
            raise ValueError("Invalid disposable schema")
        with self.engine.begin() as connection:
            connection.execute(DropSchema(self.schema, cascade=True))

    def asset(self, filename, mime, *, name=None):
        return {"name": name or f"workspaces/{self.owner.workspace_id}/jobs/{self.job}/outputs/{filename}",
                "generation": "17", "sha256": "f" * 64, "content_type": mime, "bytes": 100}

    def test_pinned_queue_waits_for_automatic_and_approval_reuses_media(self):
        first = person_follow.prepare(self.job, self.request, self.owner)
        self.assertEqual(first["status"], "queued")
        self.assertEqual(person_follow.prepare(self.job, self.request, self.owner)["id"], first["id"])
        with self.assertRaises(HTTPException) as outsider:
            person_follow.read(self.job, first["id"], self.outsider)
        self.assertEqual(outsider.exception.status_code, 404)
        with self.engine.begin() as connection:
            selected, _, _ = dispatch._pending(connection, True, False)
            self.assertEqual(len(selected), 1)
            connection.execute(text("UPDATE cloud_tasks SET status='succeeded' WHERE kind='clip_process'"))
            selected, _, _ = dispatch._pending(connection, True, False)
            self.assertEqual(len(selected), 1)
            document = repo.document(self.job, person_follow.KIND, first["id"], connection)
            self.assertTrue(document["payload"]["after_process"])
            self.assertEqual(document["payload"]["snapshot"]["original"]["generation"], "17")
            item = document["payload"]
            item.update(status="completed", completed_at=100.0, word_highlight_rendered=False, trajectory_sha256="c" * 64,
                        trajectory={"requires_selection": True, "reference": {"at": 0.3},
                                    "losses": [{"start": 3.1, "end": 8.0, "reason": "shot_change"}]})
            prepared = self.asset("prepared.mp4", "video/mp4")
            repo.update_document(connection, self.job, person_follow.KIND, item, manifest={"clip.mp4": prepared})
        self.assertEqual(person_follow.preview_asset(self.job, first["id"], self.owner), prepared)
        with self.assertRaises(HTTPException) as explicit:
            person_follow.approve(self.job, first["id"], person_follow.Approval(), self.owner, "test")
        self.assertEqual(explicit.exception.status_code, 409)
        request = person_follow.Approval(accept_losses=True)
        approved = person_follow.approve(self.job, first["id"], request, self.owner, "test")
        self.assertEqual(approved["saved_export"], person_follow.approve(self.job, first["id"], request, self.owner, "test")[
            "saved_export"])
        self.assertEqual(approved["saved_export"], {"id": first["id"], "revision": 1})
        package = clip_package.prepare(self.job, [f'export:{first["id"]}:1'], self.owner)
        self.assertEqual(package.members[0].object, prepared)
        self.assertEqual(package.export_provenance[0]["person_follow"]["source_selection"], self.selection)
        project_deletion.begin(self.owner, self.job)
        with self.assertRaises(HTTPException):
            person_follow.preview_asset(self.job, first["id"], self.owner)

    def test_deletion_rejects_publication_from_a_claimed_follow(self):
        prepared = person_follow.prepare(self.job, self.request, self.owner)
        with self.engine.begin() as connection:
            connection.execute(text("UPDATE cloud_tasks SET status='succeeded' WHERE kind='clip_process'"))
        with self.engine.connect() as connection:
            task = _claim(connection, self.job)
        self.assertEqual((task["kind"], task["item_id"], task["status"]),
                         ("person_follow", prepared["id"], "running"))
        with project_deletion.publication(task):
            pass

        self.assertEqual(project_deletion.begin(self.owner, self.job)["status"], "deleted")
        with self.assertRaisesRegex(RuntimeError, "no longer permits publication"):
            with project_deletion.publication(task):
                self.fail("An invalidated task reached the storage upload")
        with self.assertRaisesRegex(RuntimeError, "no longer permits task publication"):
            repo.finish_task(task, {"status": "completed"}, {"clip.mp4": self.asset("late.mp4", "video/mp4")})

        with self.engine.begin() as connection:
            row = connection.execute(text("SELECT status,fence FROM cloud_tasks WHERE id=:i"),
                                     {"i": task["id"]}).one()
            self.assertEqual(row, ("cancelled", task["fence"] + 1))
            self.assertIsNone(repo.document(self.job, person_follow.KIND, prepared["id"], connection, required=False))
