"""Exercise exact clip and queue scopes while automatic processing is active."""

import os
import re
import secrets
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from fastapi import HTTPException, Response
from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app import auth
from app.auth_db import reset_engine
from app.cloud import clip_captions, clip_package, dispatch, migrate_beta, repository as repo, router
from app.presentation import Presentation
from auth_support import auth_environment, prepare_database


class ProgressiveApiTests(TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_progressive_api_" + secrets.token_hex(6)
        env = patch.dict(os.environ, {**auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
                                     "CLIPFORGE_INT_BETA": "1"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.remove_schema)
        migrate_beta.upgrade_beta(self.engine)
        self.owner = auth.create_user("progressive_owner", secrets.token_urlsafe(24))
        self.outsider = auth.create_user("progressive_outsider", secrets.token_urlsafe(24))
        self.job = secrets.token_hex(16)
        auth.register_project(self.job, self.owner)
        self.options = Presentation(burn_subtitles=True).model_dump()
        self.request = SimpleNamespace(state=SimpleNamespace(principal=self.owner), headers={})
        self.first = self.clip(1)
        job = {"id": self.job, "clips": [self.first], "status": "rendering", "pilot": True,
               "progressive_auto": True, "version": "test", "options": self.options,
               "media": {"duration_seconds": 80}, "created_at": 1,
               "clip_progress": {"total": 2, "available": 1, "pending": 1, "failed": 0,
                                 "outcome": "processing"}}
        with self.engine.begin() as connection:
            repo.insert_document(connection, self.job, "job", job, {
                "input.mp4": self.asset("input.mp4", "video/mp4"),
                "transcript.json": self.asset("transcript.json", "application/json"),
                **self.files(self.first["file"]),
            })
            repo.enqueue(connection, self.job, repo.PROGRESSIVE_TASK, self.job)
            connection.execute(text("""
                UPDATE cloud_tasks SET status='running',lease_until=clock_timestamp()+interval '60 seconds'
                WHERE job_id=:job AND kind=:kind
            """), {"job": self.job, "kind": repo.PROGRESSIVE_TASK})

    def remove_schema(self):
        if not re.fullmatch(r"auth01_test_progressive_api_[a-f0-9]{12}", self.schema):
            raise ValueError("Unexpected fixture schema")
        with self.engine.begin() as connection:
            connection.execute(DropSchema(self.schema, cascade=True))

    def clip(self, number):
        start = 26 * (number - 1)
        return {"file": f"clip_{number:02}.mp4", "start": start, "end": start + 25,
                "options": self.options, "caption_rendered": True,
                "cues": [{"start": 1, "end": 3, "text": f"Fragmento {number}."}]}

    def asset(self, name, mime):
        return {"name": f"workspaces/{self.owner.workspace_id}/jobs/{self.job}/fixture/{name}",
                "bytes": 12, "generation": "7", "sha256": "e" * 64, "content_type": mime}

    def files(self, filename):
        return {f"{filename[:-4]}.{kind}": self.asset(f"{filename[:-4]}.{kind}", mime)
                for kind, mime in clip_package.CONTENT_TYPES.items()}

    def add_second(self):
        with self.engine.begin() as connection:
            doc = repo.beta_document(connection, self.owner, self.job)
            clip = self.clip(2)
            doc["payload"]["clips"].append(clip)
            doc["payload"]["clip_progress"].update(available=2, pending=0)
            doc["manifest"].update(self.files(clip["file"]))
            repo.update_document(connection, self.job, "job", doc["payload"], manifest=doc["manifest"])

    def test_first_clip_can_be_edited_and_packaged_before_the_last_is_ready(self):
        with patch.object(router, "_doc", side_effect=repo.document):
            self.assertTrue(router.workspace(self.job)["transcript_available"])
            item = router.get_job(self.job, Response())
            self.assertEqual(item["status"], "rendering")
            first = item["clips"][0]
            self.assertEqual(router.editor(self.job, first["file"])["cues"], first["cues"])
            with self.assertRaises(HTTPException) as error:
                router.editor(self.job, "clip_02.mp4")
            self.assertEqual(error.exception.status_code, 404)
        state = first["captions"]
        token = f'{first["file"]}:{state["revision"]}:{state["output"]["id"]}'
        package = clip_package.prepare(self.job, [token], self.owner)
        self.assertEqual(package.progress["pending"], 1)
        self.assertEqual([member.filename for member in package.members],
                         ["clip_01.mp4", "clip_01.srt", "clip_01.vtt"])
        self.assertEqual(package.provenance[0]["source"]["generation"], "7")
        with self.assertRaises(HTTPException) as error:
            clip_package.prepare(self.job, [token], self.outsider)
        self.assertEqual(error.exception.status_code, 404)
        self.add_second()
        after = clip_package.prepare(self.job, [token], self.owner)
        self.assertEqual(after.members, package.members)
        self.assertEqual(after.progress["available"], 2)

    def test_apply_all_uses_only_the_confirmed_revisions(self):
        body = {"style": {"subtitle_font_size": 64}, "apply_to_all": True, "revision": 1, "render": False}
        with self.assertRaises(HTTPException) as error:
            clip_captions.save_project(self.job, clip_captions.ProjectCaptionUpdate.model_validate(body), self.owner)
        self.assertEqual(error.exception.status_code, 409)
        self.add_second()
        body["clips"] = [{"file": self.first["file"], "revision": 1}]
        result = clip_captions.save_project(self.job, clip_captions.ProjectCaptionUpdate.model_validate(body), self.owner)
        self.assertEqual(result["applied"], 1)
        doc = repo.document(self.job)
        self.assertEqual(set(doc["payload"]["clip_caption_settings"]), {self.first["file"]})
        self.assertEqual(doc["payload"]["options"], self.options)
        self.assertEqual(clip_captions.clip_context(doc, self.first["file"])["style"]["subtitle_font_size"], 64)
        self.assertEqual(clip_captions.clip_context(doc, "clip_02.mp4")["style"]["subtitle_font_size"],
                         self.options["subtitle_font_size"])

    def test_early_variant_waits_for_its_parent_and_consumes_one_owner_slot(self):
        data = {"id": secrets.token_hex(16), "status": "queued", "pilot": True, "clip_file": self.first["file"]}
        with patch.object(router, "_dispatch", side_effect=lambda item: item):
            first = router._submit_export(self.job, data, self.request, pilot=True)
            self.assertTrue(first["after_process"])
            with self.assertRaises(HTTPException) as error:
                router._submit_export(self.job, {**data, "id": secrets.token_hex(16)}, self.request, pilot=True)
            self.assertEqual(error.exception.status_code, 409)
        with self.engine.begin() as connection:
            wakeups, _, _ = dispatch._pending(connection, True, False)
            self.assertEqual(wakeups, [])
            connection.execute(text("""
                UPDATE cloud_tasks SET status='succeeded',lease_until=NULL WHERE job_id=:job AND kind=:kind
            """), {"job": self.job, "kind": repo.PROGRESSIVE_TASK})
            wakeups, _, _ = dispatch._pending(connection, True, False)
            self.assertEqual([row["job_id"] for row in wakeups], [self.job])
