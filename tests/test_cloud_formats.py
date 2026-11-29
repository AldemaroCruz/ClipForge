"""C05 variant ownership, provenance, queue and rollback compatibility."""

from hashlib import sha256
import os
import re
import secrets
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app import auth, int_beta, int_beta_proxy
from app.auth_db import reset_engine
from app.cloud import clip_package, format_edits, migrate_beta, project_deletion, publication, repository, router, storage, worker
from app.editorial import RevisionRequest
from app.presentation import OUTPUT_FORMATS, Presentation
from auth_support import auth_environment, prepare_database


class FormatPortalTests(TestCase):
    def test_only_post_exposes_the_authenticated_draft_action(self):
        path = "/jobs/{job_id}/exports/{export_id}/format-draft"
        methods = {method for route in int_beta.media_routes.routes if route.path == path for method in route.methods}
        self.assertEqual(methods, {"POST"})
        matched = path.format(job_id="f" * 32, export_id="e" * 32)
        self.assertTrue(int_beta_proxy.allowed("POST", matched))
        self.assertFalse(int_beta_proxy.allowed("GET", matched))
        self.assertFalse(int_beta_proxy.allowed("POST", matched + "/other"))


class FormatDatabaseTests(TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_c05_formats_" + secrets.token_hex(6)
        env = patch.dict(os.environ, {**auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
                                     "CLIPFORGE_INT_BETA": "1"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.remove_schema)
        self.assertEqual(migrate_beta.upgrade_beta(self.engine)["formats_status"], "applied")
        self.assertEqual(migrate_beta.upgrade_beta(self.engine)["formats_status"], "current")
        self.owner = auth.create_user("format_owner", secrets.token_urlsafe(24))
        self.outsider = auth.create_user("format_outsider", secrets.token_urlsafe(24))
        self.job, self.source = secrets.token_hex(16), secrets.token_hex(16)
        self.prefix = f"workspaces/{self.owner.workspace_id}/jobs/{self.job}"
        auth.register_project(self.job, self.owner)
        self.original = {**self.asset("mp4", "original"), "name": storage.beta_original(self.owner.workspace_id, self.job)}
        self.files = {f"clip.{part}": self.asset(part, "base") for part in clip_package.CONTENT_TYPES}
        self.plan = {"duration": 20, "start": 30, "end": 54, "kept": [
            {"source_start": 30, "source_end": 35, "output_start": 0, "output_end": 5},
            {"source_start": 39, "source_end": 54, "output_start": 5, "output_end": 20},
        ]}
        base_source = {"id": "9" * 32, "revision": 1, "selection": f"export:{'9' * 32}:1"}
        item = {
            "id": self.source, "job_id": self.job, "status": "completed", "pilot": True, "title": "Una prueba del atlas",
            "start": 30, "end": 54, "duration": 20, "options": Presentation(burn_subtitles=True).model_dump(),
            "cues": [{"text": "Guardó el mapa.", "start": 1, "end": 2}],
            "audio_language": "es", "subtitle_language": "es",
            "pause_origin": {"plan": self.plan, "source_generation": self.original["generation"],
                             "source_content_sha256": "9" * 64, "source": {"id": base_source["id"], "kind": "draft",
                                                                           "revision": 1}, "subtitle_alignment": {}},
            "audio_origin": {"edit_id": self.source, "source": base_source,
                             "settings": {"level_volume": True, "reduce_noise": True}, "profile": "clipforge-e04-v1"},
            "word_highlight": {"status": "ready"},
        }
        with self.engine.begin() as connection:
            repository.insert_document(connection, self.job, "job", {
                "id": self.job, "status": "completed", "pilot": True, "language": "es",
                "media": {"duration_seconds": 180, "video_stream_index": 0},
            }, {"input.mp4": self.original})
            repository.insert_document(connection, self.job, "export", item, self.files)

    def remove_schema(self):
        if not re.fullmatch(r"auth01_test_c05_formats_[a-f0-9]{12}", self.schema):
            raise ValueError("Unexpected QA schema")
        with self.engine.begin() as connection:
            connection.execute(DropSchema(self.schema, cascade=True))

    def asset(self, part, revision):
        identity = f"{revision}/clip.{part}"
        return {"name": f"{self.prefix}/{identity}", "content_type": clip_package.CONTENT_TYPES[part],
                "bytes": 12, "generation": "7", "sha256": sha256(identity.encode()).hexdigest()}

    def draft(self):
        return format_edits.create_draft(self.job, self.source, 1, self.owner, "test")

    def start(self, draft):
        principal = SimpleNamespace(state=SimpleNamespace(principal=self.owner), headers={})
        with (patch.object(router, "_doc", side_effect=repository.document),
              patch.object(router, "_workspace", return_value=(None, 180)),
              patch.object(router, "_dispatch", side_effect=lambda value: value)):
            return router.export_draft(self.job, draft["id"], RevisionRequest(revision=draft["revision"]), principal)

    def set_format(self, item, value):
        body = {key: item[key] for key in ("title", "revision", "clip_file", "start", "end", "cues")}
        body["options"] = {**item["options"], "format": value, "framing": "contain"}
        request = SimpleNamespace(state=SimpleNamespace(principal=self.owner))
        with patch.object(router, "_workspace", return_value=(None, 180)):
            return router.update_draft(self.job, item["id"], router.CloudDraftUpdate.model_validate(body), request)

    def test_reframes_original_and_remuxes_approved_audio_with_exact_captions_and_d03(self):
        draft = self.draft()
        self.assertEqual(draft, self.draft())
        self.assertEqual(draft["format_origin"]["timeline"], {"kind": "pauses", "plan": self.plan})
        self.assertEqual(draft["format_origin"]["original"], publication._asset(self.original))
        self.assertEqual(draft["format_origin"]["captions"]["revision"], 1)
        saved = self.set_format(draft, "16:9")
        self.assertEqual(saved["word_highlight"], draft["word_highlight"])
        with self.engine.connect() as connection:
            row = connection.execute(text("SELECT payload FROM cloud_documents WHERE id=:i"), {"i": draft["id"]}).scalar_one()
        self.assertEqual(row["output_format"], "16:9")
        self.assertNotIn("format", row["options"])
        self.assertEqual(repository.document(self.job, "draft", draft["id"])["payload"]["options"]["format"], "16:9")
        generated = self.start(saved)
        self.assertEqual(generated["id"], self.start(saved)["id"])
        self.assertFalse(generated["pilot"])
        self.assertTrue(generated["format_pending"])
        lease = worker._claim(None, job_id=self.job)
        self.assertEqual((lease["kind"], lease["item_id"]), (repository.FORMAT_TASK, generated["id"]))
        manifest_mp4 = self.asset("mp4", "reframed")

        def download(asset, path, **kwargs):
            path.write_text(asset["name"], encoding="utf-8")

        def render(source, output, **kwargs):
            self.assertEqual(source.read_text(encoding="utf-8"), self.original["name"])
            self.assertEqual(kwargs["approved_audio"].read_text(encoding="utf-8"), self.files["clip.mp4"]["name"])
            self.assertEqual(kwargs["options"].dimensions, OUTPUT_FORMATS["16:9"])
            self.assertEqual(kwargs["plan"], self.plan)
            output.write_bytes(b"format")
            return True

        with (patch.object(storage, "download", side_effect=download),
              patch.object(storage, "upload", return_value=manifest_mp4),
              patch.object(worker, "settings", return_value=SimpleNamespace(local_test=True)),
              patch("app.pause_review.render_plan", side_effect=render)):
            worker.execute(lease["id"], lease["fence"])
        export = repository.document(self.job, "export", generated["id"])
        self.assertEqual(export["manifest"], {**self.files, "clip.mp4": manifest_mp4})
        self.assertEqual(repository.document(self.job, "export", self.source)["manifest"], self.files)
        self.assertEqual(export["payload"]["audio_origin"], draft["audio_origin"])
        self.assertTrue(export["payload"]["word_highlight_rendered"])
        self.assertTrue(export["payload"]["pilot"])
        source_selection = f"export:{self.source}:1"
        new_selection = f"export:{generated['id']}:{export['revision']}"
        publication.save(self.job, publication.SaveRequest(
            selection=source_selection, revision=0, language="es", title="El mapa"), self.owner)
        copied = publication.reuse(self.job, publication.ReuseRequest(
            selection=new_selection, revision=0, source_selection=source_selection, source_revision=1), self.owner)
        self.assertTrue(copied["reused_from"]["format_edit"])
        package = clip_package.prepare(self.job, [source_selection, new_selection], self.owner, [f"{new_selection}~1"])
        rendition = package.export_provenance[-1]
        self.assertEqual(rendition["format"]["ratio"], "16:9")
        self.assertEqual(rendition["format"]["background"], "black")
        self.assertEqual(rendition["plan"], self.plan)
        self.assertEqual(rendition["audio"]["settings"], draft["audio_origin"]["settings"])
        self.assertTrue(rendition["files"][0]["file"].startswith("formato_16x9_"))
        other = format_edits.create_draft(self.job, generated["id"], export["revision"], self.owner, "test")
        self.assertEqual(other["format_origin"]["captions"], draft["format_origin"]["captions"])

    def test_scope_revision_and_deletion_fence_pending_formats(self):
        for revision, principal, status in ((1, self.outsider, 404), (2, self.owner, 409)):
            with self.assertRaises(HTTPException) as response:
                format_edits.create_draft(self.job, self.source, revision, principal, "test")
            self.assertEqual(response.exception.status_code, status)
        draft = self.draft()
        with self.assertRaises(HTTPException):
            format_edits.validate_update(draft, {**draft, "start": draft["start"] + 1})
        queued = self.start(self.set_format(draft, "1:1"))
        lease = worker._claim(None, job_id=self.job)
        project_deletion.begin(self.owner, self.job)
        with self.assertRaises(RuntimeError):
            repository.finish_task(lease, {**queued, "status": "completed"}, self.files)
        with self.assertRaises(HTTPException) as response:
            self.draft()
        self.assertEqual(response.exception.status_code, 404)
