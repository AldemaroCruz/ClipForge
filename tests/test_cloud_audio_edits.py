"""E04 portal boundary and immutable approval on disposable PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os
import re
import secrets
from unittest import TestCase
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app import auth, int_beta, int_beta_proxy
from app.auth_db import reset_engine
from app.cloud import audio_edits, clip_package, migrate_beta, project_deletion, publication, repository, worker
from auth_support import auth_environment, prepare_database


class AudioPortalTests(TestCase):
    def test_preview_routes_support_range_and_other_methods_stay_closed(self):
        root = "/jobs/{job_id}/audio-edits"
        item = root + "/{edit_id}"
        mounted = {(route.path, method) for route in int_beta.media_routes.routes if "/audio-edits" in route.path
                   for method in route.methods}
        self.assertEqual(mounted, {(root, "GET"), (root, "POST"), (item, "GET"),
                                   (item + "/preview", "GET"), (item + "/approve", "POST")})
        ids = {"job_id": "a" * 32, "edit_id": "b" * 32}
        for path, method in mounted:
            self.assertTrue(int_beta_proxy.allowed(method, path.format(**ids)))
        preview = (item + "/preview").format(**ids)
        self.assertTrue(int_beta_proxy.allowed("HEAD", preview))
        self.assertFalse(int_beta_proxy.allowed("POST", preview))
        self.assertIsNotNone(re.fullmatch(int_beta_proxy.MEDIA_ROUTE, preview))
        self.assertIn("audio-review.js", int_beta_proxy.ASSETS)


class AudioDatabaseTests(TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_e04_" + secrets.token_hex(8)
        environment = patch.dict(os.environ, {**auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
                                             "CLIPFORGE_INT_BETA": "1"}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.remove_schema)
        self.assertEqual(migrate_beta.upgrade_beta(self.engine)["audio_edit_status"], "applied")
        self.assertEqual(migrate_beta.upgrade_beta(self.engine)["audio_edit_status"], "current")
        self.owner = auth.create_user("audio_owner", secrets.token_urlsafe(24))
        self.outsider = auth.create_user("audio_outsider", secrets.token_urlsafe(24))
        self.job, self.source = secrets.token_hex(16), secrets.token_hex(16)
        self.prefix = f"workspaces/{self.owner.workspace_id}/jobs/{self.job}"
        auth.register_project(self.job, self.owner)
        self.plan = {"duration": 6, "kept": [[0, 2], [4, 7], [9, 10]]}
        self.originals = {"clip." + part: self.asset(part, "source") for part in clip_package.CONTENT_TYPES}
        with self.engine.begin() as connection:
            repository.insert_document(connection, self.job, "job",
                                       {"id": self.job, "status": "completed", "pilot": True, "language": "es",
                                        "media": {"duration_seconds": 120}},
                                       {"input.mp4": self.asset("mp4", "original")})
            repository.insert_document(connection, self.job, "export", {
                "id": self.source, "pilot": True, "status": "completed", "title": "Atlas",
                "start": 20, "end": 30, "audio_language": "es", "subtitle_language": "en",
                "options": {"framing": "crop"}, "word_highlight": {"active": True},
                "cues": [{"start": 0.2, "end": 1.5, "text": "She kept the atlas."}],
                "pause_origin": {"plan": self.plan, "source_content_sha256": "d" * 64, "source_generation": "7",
                                 "source": {"id": "a" * 32}, "subtitle_alignment": "static",
                                 "translation_source": {"id": "b" * 32}},
            }, self.originals)

    def remove_schema(self):
        if not re.fullmatch(r"auth01_test_e04_[a-f0-9]{16}", self.schema):
            raise ValueError("Unexpected QA schema")
        with self.engine.begin() as connection:
            connection.execute(DropSchema(self.schema, cascade=True))

    def asset(self, part, revision):
        identity = f"{revision}/clip.{part}"
        return {"name": f"{self.prefix}/{identity}", "content_type": clip_package.CONTENT_TYPES[part],
                "bytes": 12, "generation": "7", "sha256": sha256(identity.encode()).hexdigest()}

    def request(self, identity=None, revision=1, **options):
        return audio_edits.EditRequest(source_id=identity or self.source, revision=revision, **options)

    def denied(self, status, operation, *args):
        with self.assertRaises(HTTPException) as error:
            operation(*args)
        self.assertEqual(error.exception.status_code, status)

    def test_bypass_idempotence_approval_preserves_e03_d03_and_caption_assets(self):
        source_token = f"export:{self.source}:1"
        publication.save(self.job, publication.SaveRequest(
            selection=source_token, revision=0, title="Conservó el atlas", language="es"), self.owner)
        bypass = audio_edits.prepare(self.job, self.request(), self.owner)
        self.assertTrue(bypass["source_only"])
        self.assertEqual(bypass["saved_export"], {"id": self.source, "revision": 1})
        self.assertEqual(audio_edits.preview_asset(self.job, bypass["id"], self.owner), self.originals["clip.mp4"])

        settings = self.request(level_volume=True, reduce_noise=True)
        with ThreadPoolExecutor(max_workers=3) as threads:
            copies = list(threads.map(lambda _: audio_edits.prepare(self.job, settings, self.owner), range(3)))
        edit = copies[0]
        self.assertEqual(copies, [edit] * 3)
        self.denied(409, audio_edits.prepare, self.job, self.request(revision=2), self.owner)
        self.denied(404, audio_edits.prepare, self.job, settings, self.outsider)
        self.denied(409, audio_edits.approve, self.job, edit["id"], self.owner, "test")
        task = worker._claim(None, job_id=self.job)
        self.assertEqual((task["kind"], task["item_id"]), (audio_edits.KIND, edit["id"]))
        with self.engine.connect() as connection:
            self.assertEqual(connection.execute(text("SELECT count(*) FROM cloud_tasks")).scalar_one(), 1)
        payload = repository.document(self.job, audio_edits.KIND, edit["id"])["payload"]
        payload.update(status="completed", completed_at=1, processing_receipt={"task_id": task["id"]})
        media = {**self.originals, "clip.mp4": self.asset("mp4", "audio-preview")}
        repository.finish_task(task, payload, media)
        self.assertEqual(audio_edits.preview_asset(self.job, edit["id"], self.owner), media["clip.mp4"])
        self.denied(404, audio_edits.preview_asset, self.job, edit["id"], self.outsider)
        saved = audio_edits.approve(self.job, edit["id"], self.owner, "test")
        self.assertEqual(audio_edits.approve(self.job, edit["id"], self.owner, "test"), saved)
        export = repository.document(self.job, "export", edit["id"])
        self.assertEqual(export["manifest"], media)
        self.assertEqual(export["payload"]["pause_origin"]["plan"], self.plan)
        self.assertEqual(export["payload"]["word_highlight"], {"active": True})
        self.assertEqual(repository.document(self.job, "export", self.source)["manifest"], self.originals)
        self.assertEqual(audio_edits.prepare(self.job, self.request(edit["id"], level_volume=True, reduce_noise=True),
                                            self.owner), saved)
        token = f"export:{edit['id']}:1"
        available = publication.read(self.job, token, self.owner)["reusable"]
        self.assertTrue(available[0]["audio_edit"])
        copied = publication.reuse(self.job, publication.ReuseRequest(
            selection=token, revision=0, source_selection=source_token, source_revision=1), self.owner)
        self.assertTrue(copied["reused_from"]["audio_edit"])
        package = clip_package.prepare(self.job, [source_token, token], self.owner, [f"{token}~1"])
        [source, variant] = package.export_provenance
        self.assertEqual((source["kind"], variant["kind"], variant["plan"]), ("pauses", "audio", self.plan))
        self.assertEqual(variant["audio"]["source"]["selection"], source_token)
        self.assertEqual(variant["audio"]["settings"], edit["settings"])
        self.assertEqual(variant["publication_revision"], 1)

    def test_logical_deletion_fences_late_audio_work(self):
        edit = audio_edits.prepare(self.job, self.request(reduce_noise=True), self.owner)
        task = worker._claim(None, job_id=self.job)
        payload = repository.document(self.job, audio_edits.KIND, edit["id"])["payload"]
        project_deletion.begin(self.owner, self.job)
        self.denied(404, audio_edits.index, self.job, self.source, 1, self.owner)
        self.denied(404, audio_edits.approve, self.job, edit["id"], self.owner, "test")
        with self.assertRaises(RuntimeError):
            repository.finish_task(task, {**payload, "status": "completed"}, self.originals)
