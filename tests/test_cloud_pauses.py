"""E03 source, task, export, and archive contracts on disposable PostgreSQL."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
import os
import re
import secrets
from unittest import TestCase, main
from unittest.mock import Mock, patch
from zipfile import ZipFile

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app import auth, int_beta, int_beta_proxy
from app.auth_db import reset_engine
from app.cloud import clip_package, dispatch, migrate_beta, pauses, project_deletion, publication, repository as repo, storage, worker
from app.cloud.config import Settings
from app.presentation import Presentation
from auth_support import auth_environment, prepare_database


CUES = [{"start": .5, "end": 6, "text": "Elena no vendió el atlas."},
        {"start": 6.2, "end": 7.6, "text": "Conservó tres cajas."}]
CANDIDATES = [{"id": "p1", "start": 122.1, "end": 122.8},
              {"id": "p2", "start": 124.2, "end": 124.7}]


class PausePortalRoutesTests(TestCase):
    def test_int_mounts_only_the_pause_routes_and_streams_the_preview(self):
        root = "/jobs/{job_id}/pause-reviews"
        review = root + "/{review_id}"
        render = review + "/renders/{render_id}"
        mounted = {(route.path, method) for route in int_beta.media_routes.routes if "/pause-reviews" in route.path
                   for method in route.methods}
        self.assertEqual(mounted, {(root, "GET"), (root, "POST"), (review, "GET"), (review + "/renders", "POST"),
                                  (render, "GET"), (render + "/preview", "GET"), (render + "/approve", "POST")})
        values = {"job_id": "a" * 32, "review_id": "b" * 32, "render_id": "c" * 32}
        for route, method in mounted:
            with self.subTest(route=route, method=method):
                self.assertTrue(int_beta_proxy.allowed(method, route.format(**values)))
        actual_preview = (render + "/preview").format(**values)
        self.assertTrue(int_beta_proxy.allowed("HEAD", actual_preview))
        self.assertIsNotNone(re.fullmatch(int_beta_proxy.MEDIA_ROUTE, actual_preview))
        self.assertIsNone(re.fullmatch(int_beta_proxy.MEDIA_ROUTE, (render + "/approve").format(**values)))


class PauseDatabaseTests(TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_e03_" + secrets.token_hex(8)
        env = patch.dict(os.environ, {**auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
                                     "CLIPFORGE_INT_BETA": "1"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.remove_schema)
        self.assertEqual(migrate_beta.upgrade_beta(self.engine)["pause_status"], "applied")
        self.assertEqual(migrate_beta.upgrade_beta(self.engine)["pause_status"], "current")
        self.owner = auth.create_user("pause_owner", secrets.token_urlsafe(24))
        self.outsider = auth.create_user("pause_outsider", secrets.token_urlsafe(24))
        self.job = secrets.token_hex(16)
        auth.register_project(self.job, self.owner)
        self.scope = f"workspaces/{self.owner.workspace_id}/jobs/{self.job}"
        self.options = Presentation(burn_subtitles=True, subtitle_color="#00FFFF", framing="crop", crop_x=.7).model_dump()
        self.source = {"id": secrets.token_hex(16), "job_id": self.job, "revision": 1, "clip_file": None,
                       "title": "Proyecto Elena", "start": 120, "end": 128, "options": self.options, "cues": CUES,
                       "audio_language": "es", "subtitle_language": "es"}
        self.original = {"name": storage.beta_original(self.owner.workspace_id, self.job), "bytes": 123,
                         "generation": "11", "md5": "0" * 32, "content_type": "video/mp4"}
        self.fixture_objects = {}
        with self.engine.begin() as connection:
            repo.insert_document(connection, self.job, "job", {
                "id": self.job, "status": "completed", "pilot": True, "media": {"duration_seconds": 130},
                "options": self.options, "clips": [], "language": "es",
            }, {"input.mp4": self.original})
            repo.insert_document(connection, self.job, "draft", self.source)

    def remove_schema(self):
        if not self.schema.startswith("auth01_test_e03_"):
            raise ValueError("Unexpected QA schema")
        with self.engine.begin() as connection:
            connection.execute(DropSchema(self.schema, cascade=True))

    def ref(self, kind="draft", identity=None, revision=1):
        return pauses.ReviewRequest(source={"kind": kind, "id": identity or self.source["id"], "revision": revision})

    def denied(self, expected, action, *args):
        with self.assertRaises(HTTPException) as error:
            action(*args)
        self.assertEqual(error.exception.status_code, expected)

    def result(self, task, manifest=None, **updates):
        record = repo.document(self.job, task["kind"], task["item_id"])["payload"]
        record.update(status="completed", completed_at=1, processing_receipt={"task_id": task["id"]}, **updates)
        repo.finish_task(task, record, manifest or {})

    def complete_analysis(self, review):
        lease = worker._claim(None, job_id=self.job)
        self.assertEqual((lease["kind"], lease["item_id"]), (pauses.ANALYSIS, review["id"]))
        self.result(lease, candidates=CANDIDATES, alignment={"alignment_status": "not_prepared"})

    def legacy_process(self, *, active=False):
        principal = auth.create_user("pause_dispatch_" + secrets.token_hex(6), secrets.token_urlsafe(24))
        job = secrets.token_hex(16)
        auth.register_project(job, principal)
        with self.engine.begin() as connection:
            repo.insert_document(connection, job, "job", {"id": job, "pilot": True,
                                                           "status": "running" if active else "queued"})
            task = repo.enqueue(connection, job, "process", job)
            if active:
                connection.execute(text("""
                    UPDATE cloud_tasks SET status='running',fence=1,
                        lease_until=clock_timestamp()+interval '1 minute'
                    WHERE id=:task
                """), {"task": task})
        return job, task

    def test_dispatch_ack_for_both_pause_kinds_uses_the_existing_worker_capacity(self):
        for _ in range(dispatch.BETA_WORKER_CONCURRENCY - 1):
            self.legacy_process(active=True)
        review = pauses.analyze(self.job, self.ref(), self.owner)
        cfg = Settings("fixture-bucket", "https://storage.googleapis.com", False, "cloud_run",
                       "fixture-project", "fixture-region", "fixture-worker")
        for kind in (pauses.ANALYSIS, pauses.RENDER):
            with self.subTest(kind=kind):
                if kind == pauses.ANALYSIS:
                    item = review
                else:
                    item = pauses.make_preview(self.job, review["id"], pauses.RenderRequest(pause_ids=["p1"]), self.owner)
                legacy_job, waiting = self.legacy_process()
                operation = f"projects/fixture-project/locations/fixture-region/operations/{kind}"
                response = Mock()
                response.json.return_value = {"name": operation}
                with (patch.object(dispatch, "settings", return_value=cfg),
                      patch.object(dispatch, "request", return_value=response) as native_request):
                    self.assertEqual(dispatch.reconcile(cleanup_only=True), {"status": "current", "dispatched": 0})
                    self.assertEqual(dispatch.reconcile(), {"status": "dispatched", "dispatched": 1})
                    self.assertEqual(dispatch.reconcile(), {"status": "current", "dispatched": 0})
                    native_request.assert_called_once_with(
                        "POST", "https://run.googleapis.com/v2/projects/fixture-project/locations/fixture-region/"
                        "jobs/fixture-worker:run", json={}, timeout=(3, 5))
                    response.close.assert_called_once()
                with self.engine.begin() as connection:
                    acknowledged = connection.execute(text("""
                        SELECT t.status,t.fence,o.attempts,o.last_error,o.operation_name,o.dispatched_at IS NOT NULL
                        FROM cloud_tasks t JOIN cloud_outbox o ON o.task_id=t.id
                        WHERE t.job_id=:job AND t.kind=:kind AND t.item_id=:item
                    """), {"job": self.job, "kind": kind, "item": item["id"]}).one()
                    waiting_outbox = connection.execute(text(
                        "SELECT attempts,dispatched_at FROM cloud_outbox WHERE task_id=:task"),
                        {"task": waiting}).one()
                    self.assertEqual(tuple(acknowledged), ("queued", 0, 1, None, operation, True))
                    self.assertEqual(tuple(waiting_outbox), (0, None))
                    connection.execute(text("UPDATE cloud_tasks SET status='cancelled' WHERE id=:task"), {"task": waiting})
                    repo.update_document(connection, legacy_job, "job",
                                         {"id": legacy_job, "pilot": True, "status": "completed"})
                if kind == pauses.ANALYSIS:
                    self.complete_analysis(review)

    def manifest(self, identity):
        result = {}
        for suffix, mime in clip_package.CONTENT_TYPES.items():
            filename = f"clip.{suffix}"
            name = f"{self.scope}/tasks/{identity}/{filename}"
            contents = f"synthetic {identity} {filename}".encode()
            self.fixture_objects[name] = contents
            result[filename] = {"name": name, "bytes": len(contents), "sha256": sha256(contents).hexdigest(),
                                "generation": "21", "content_type": mime}
        return result

    def test_analysis_replay_is_exact_concurrent_and_respects_ownership_and_new_revision(self):
        request = self.ref()
        with ThreadPoolExecutor(max_workers=3) as workers:
            results = list(workers.map(lambda _: pauses.analyze(self.job, request, self.owner), range(3)))
        review = results[0]
        self.assertEqual(results, [review] * 3)
        self.assertEqual(review["source"]["id"], self.source["id"])
        self.denied(404, pauses.analyze, self.job, request, self.outsider)
        self.denied(404, pauses.read_review, self.job, review["id"], self.outsider)
        self.complete_analysis(review)
        with self.engine.begin() as connection:
            counts = connection.execute(text("SELECT kind,count(*) FROM cloud_tasks GROUP BY kind")).all()
            self.assertEqual(counts, [(pauses.ANALYSIS, 1)])
            repo.update_document(connection, self.job, "draft", {**self.source, "revision": 2, "title": "Corrección"})
        self.denied(409, pauses.analyze, self.job, request, self.owner)
        self.denied(409, pauses.make_preview, self.job, review["id"], pauses.RenderRequest(pause_ids=["p1"]), self.owner)
        self.assertNotEqual(pauses.analyze(self.job, self.ref(revision=2), self.owner)["id"], review["id"])

    def test_exact_preview_approval_keeps_assets_and_only_explicitly_reuses_d03_in_zip(self):
        original_export = {**self.source, "id": secrets.token_hex(16), "draft_id": self.source["id"],
                           "draft_revision": 1, "pilot": True, "status": "completed"}
        originals = self.manifest(original_export["id"])
        with self.engine.begin() as connection:
            repo.insert_document(connection, self.job, "export", original_export, originals)
        original_token = f"export:{original_export['id']}:1"
        publication.save(self.job, publication.SaveRequest(
            selection=original_token, revision=0, language="es", title="Elena y su atlas"), self.owner)
        review = pauses.analyze(self.job, self.ref("export", original_export["id"]), self.owner)
        self.complete_analysis(review)
        self.denied(422, pauses.make_preview, self.job, review["id"], pauses.RenderRequest(pause_ids=["p9"]), self.owner)
        selected = pauses.RenderRequest(pause_ids=["p2", "p1"])
        preview = pauses.make_preview(self.job, review["id"], selected, self.owner)
        self.assertEqual(preview["pause_ids"], ["p1", "p2"])
        self.assertEqual(preview["duration"], 6.8)
        self.assertEqual(pauses.make_preview(self.job, review["id"], selected, self.owner), preview)
        self.denied(409, pauses.approve, self.job, review["id"], preview["id"], self.owner, "test")
        lease = worker._claim(None)
        self.assertEqual((lease["kind"], lease["item_id"]), (pauses.RENDER, preview["id"]))
        assets = self.manifest(preview["id"])
        self.result(lease, assets, word_highlight_rendered=False)
        self.assertEqual(pauses.preview_asset(self.job, review["id"], preview["id"], self.owner), assets["clip.mp4"])
        self.denied(404, pauses.preview_asset, self.job, review["id"], preview["id"], self.outsider)
        saved = pauses.approve(self.job, review["id"], preview["id"], self.owner, "test")
        self.assertEqual(pauses.approve(self.job, review["id"], preview["id"], self.owner, "test"), saved)
        token = f"export:{preview['id']}:1"
        item = repo.document(self.job, "export", preview["id"])
        self.assertEqual(item["manifest"], assets)
        self.assertEqual(item["payload"]["pause_origin"]["plan"], preview["plan"])
        self.assertEqual(item["payload"]["cues"], [{"start": .5, "end": 4.8, "text": CUES[0]["text"]},
                                                   {"start": 5, "end": 6.4, "text": CUES[1]["text"]}])
        self.assertEqual(item["payload"]["options"], self.options)
        self.assertEqual(repo.document(self.job, "export", original_export["id"])["manifest"], originals)
        prepared = publication.read(self.job, token, self.owner)
        self.assertIsNone(prepared["saved"])
        self.assertEqual(prepared["reusable"][0]["selection"], original_token)
        copied = publication.reuse(self.job, publication.ReuseRequest(
            selection=token, revision=0, source_selection=original_token, source_revision=1), self.owner)
        self.assertTrue(copied["reused_from"]["pause_edit"])
        self.assertEqual((copied["language"], copied["title"]), ("es", "Elena y su atlas"))
        package = clip_package.prepare(self.job, [original_token, token], self.owner, [f"{token}~1"])
        provenance = package.export_provenance[-1]
        self.assertEqual((provenance["kind"], provenance["source_generation"], provenance["plan"]),
                         ("pauses", "11", preview["plan"]))

        def open_fixture(asset, **kwargs):
            response = Mock()
            response.iter_content.return_value = [self.fixture_objects[asset["name"]]]
            return response

        with patch.object(storage, "open_object", side_effect=open_fixture):
            zipped = b"".join(clip_package.chunks(package))
        with ZipFile(BytesIO(zipped)) as archive:
            listing = json.loads(archive.read("manifest.json"))
            self.assertEqual(listing["exports"][-1]["plan"], preview["plan"])
            package_file = provenance["files"][0]["file"]
            self.assertEqual(sha256(archive.read(package_file)).hexdigest(), provenance["files"][0]["sha256"])
            self.assertEqual(len(archive.namelist()), 8)
        with self.engine.connect() as connection:
            count = connection.execute(text("SELECT count(*) FROM cloud_tasks")).scalar_one()
            self.assertEqual(count, 2)

    def test_tombstone_fences_pending_worker_and_rejects_followup(self):
        review = pauses.analyze(self.job, self.ref(), self.owner)
        self.complete_analysis(review)
        preview = pauses.make_preview(
            self.job, review["id"], pauses.RenderRequest(pause_ids=["p1"]), self.owner)
        lease = worker._claim(None)
        self.assertEqual((lease["kind"], lease["item_id"]), (pauses.RENDER, preview["id"]))
        late = repo.document(self.job, pauses.RENDER, preview["id"])["payload"]
        project_deletion.begin(self.owner, self.job)
        self.denied(404, pauses.read_render, self.job, review["id"], preview["id"], self.owner)
        self.denied(404, pauses.approve, self.job, review["id"], preview["id"], self.owner, "test")
        with self.assertRaisesRegex(RuntimeError, "no longer permits"):
            repo.finish_task(lease, {**late, "status": "completed"}, self.manifest(preview["id"]))
        self.assertIsNone(repo.document(self.job, "export", preview["id"], required=False))


if __name__ == "__main__":
    main()
