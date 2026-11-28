"""The protected E02 replay keeps a real receipt separate from current usage."""
from base64 import urlsafe_b64encode
import json
import os
import secrets
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.schema import DropSchema

from app import auth, translation_fixture as sample
from app.auth_db import reset_engine
from app.cloud import migrate_beta, repository as repo, storage, translation, translation_fixture as fixture
from app.logo_placement import LogoPlacement
from app.presentation import Presentation
from auth_support import auth_environment, prepare_database


ENGLISH = ["Lucía did not sell the Atlas equipment.", "It weighed 14 kilograms.", "She delivered 3 boxes in Córdoba."]
SHA256 = sample.E02_REPLAY["video_sha256"]


def encode(texts=ENGLISH):
    return urlsafe_b64encode(json.dumps(texts, ensure_ascii=False, separators=(",", ":")).encode()).decode()


class ProtectedReplayTests(TestCase):
    def setUp(self):
        if os.getenv("CLIPFORGE_AUTH_TEST_DATABASE") != "1":
            self.skipTest("Requires explicitly disposable PostgreSQL")
        self.schema = "auth01_test_e02_replay_" + secrets.token_hex(8)
        env = patch.dict(os.environ, {**auth_environment(), "CLIPFORGE_DATABASE_SCHEMA": self.schema,
                                     "CLIPFORGE_INT_BETA": "1", "CLOUD_RUN_JOB": "clipforge-int-worker",
                                     "CLOUD_RUN_EXECUTION": "clipforge-int-worker-abcde"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        settings = patch.object(fixture, "settings", return_value=SimpleNamespace(
            local_test=False, project="clipforgebeta2", region="us-central1",
        ))
        settings.start()
        self.addCleanup(settings.stop)
        reset_engine()
        self.addCleanup(reset_engine)
        self.engine = prepare_database()
        self.addCleanup(self.remove_schema)
        migrate_beta.upgrade_beta(self.engine)
        self.owner = auth.create_user("qa_beta_" + secrets.token_hex(10), secrets.token_urlsafe(32))
        self.job = secrets.token_hex(16)
        self.draft = secrets.token_hex(16)
        auth.register_project(self.job, self.owner)

    def remove_schema(self):
        if not self.schema.startswith("auth01_test_e02_replay_"):
            raise ValueError("Unexpected QA schema")
        with self.engine.begin() as connection:
            connection.execute(DropSchema(self.schema, cascade=True))

    def seed_revision(self, *, marker=fixture.FIXTURE, cues=None):
        self.options = Presentation(burn_subtitles=True, subtitle_highlight_enabled=True,
                                    subtitle_color="#00FFFF", subtitle_highlight_color="#FF2800").model_dump()
        self.logo = LogoPlacement(id="a" * 32, revision=1).model_dump()
        self.template = {"id": "b" * 32, "revision": 1, "font": "DejaVu Sans Bold"}
        source = {"id": self.draft, "job_id": self.job, "revision": 1, "title": sample.TITLES["es"],
                  "clip_file": None, "start": 4, "end": 19, "options": self.options,
                  "cues": sample.cues("es") if cues is None else cues, "audio_language": "es", "subtitle_language": "es",
                  "style_template": self.template, "logo": self.logo}
        with self.engine.begin() as connection:
            repo.insert_document(connection, self.job, "job", {
                "id": self.job, "status": "completed", "pilot": True, "media": {"duration_seconds": sample.DURATION},
                "clips": [], "acceptance_fixture": marker, "fixture_sha256": SHA256,
                "translation_fixture_sources": {"es": self.draft},
            }, {"input.mp4": {"name": storage.beta_original(self.owner.workspace_id, self.job), "bytes": 1000,
                             "content_type": "video/mp4", "generation": "123", "md5": "a" * 32}})
            repo.insert_document(connection, self.job, "draft", source)
            repo.update_document(connection, self.job, "draft", {**source, "revision": 2})

    def assert_no_dispatch(self):
        with self.engine.connect() as connection:
            counts = connection.execute(text("""
                SELECT (SELECT count(*) FROM cloud_tasks), (SELECT count(*) FROM cloud_outbox),
                       (SELECT count(*) FROM cloud_deleted_selection_calls)
                """)).one()
        self.assertEqual(tuple(counts), (0, 0, 0))

    def test_exact_replay_stores_one_snapshot_and_creates_manual_variant_without_usage(self):
        self.seed_revision()
        args = (self.owner.id, self.job, SHA256, self.draft, 2, encode())
        with patch.object(translation, "request_selection") as provider:
            self.assertEqual(fixture.replay_english(*args), "replayed")
            with self.assertRaisesRegex(ValueError, "already contains a translation"):
                fixture.replay_english(*args)
            documents = repo.list_documents(self.job, translation.KIND)
            self.assertEqual(len(documents), 1)
            run = translation.read(self.job, documents[0]["payload"]["id"], self.owner)
            self.assertEqual(run["fixture_replay"], sample.E02_REPLAY)
            self.assertEqual((run["status"], run["source"]["revision"]), ("completed", 2))
            self.assertEqual([cue["text"] for cue in run["cues"]], ENGLISH)
            self.assertEqual([run[key] for key in ("provider_calls_planned", "provider_calls", "provider_responses")],
                             [0, 0, 0])
            corrected = [cue["text"] for cue in run["cues"]]
            corrected[0] = corrected[0].replace("Atlas", "ATLAS")
            draft = translation.save_draft(self.job, run["id"], translation.DraftRequest(cues=[
                {"id": cue["id"], "text": value} for cue, value in zip(run["source_cues"], corrected, strict=True)
            ]), self.owner, "test")
            self.assertEqual((draft["logo"], draft["style_template"]), (self.logo, self.template))
            self.assertEqual(draft["options"], {**self.options, "subtitle_highlight_enabled": False})
            self.assertEqual([cue["text"] for cue in draft["cues"]], corrected)
            self.assertEqual([cue["text"] for cue in translation.read(self.job, run["id"], self.owner)["cues"]], ENGLISH)
            provider.assert_not_called()
        self.assert_no_dispatch()

    def test_rejects_alternate_owner_fixture_revision_or_response_text(self):
        self.seed_revision(marker="another-fixture")
        args = (self.owner.id, self.job, SHA256, self.draft)
        with self.assertRaisesRegex(ValueError, "exact active synthetic project"):
            fixture.replay_english("f" * 32, *args[1:], 2, encode())
        with self.assertRaisesRegex(ValueError, "pinned synthetic source"):
            fixture.replay_english(*args, 1, encode())
        with self.assertRaisesRegex(ValueError, "protected receipt"):
            fixture.replay_english(*args, 2, encode(["Otro texto", *ENGLISH[1:]]))
        with self.assertRaisesRegex(ValueError, "exact prepared bilingual fixture"):
            fixture.replay_english(*args, 2, encode())
        self.assertEqual(repo.list_documents(self.job, translation.KIND), [])
        self.assert_no_dispatch()

    def test_rejects_current_revision_with_different_cue_text(self):
        first, *rest = sample.cues("es")
        self.seed_revision(cues=[{**first, "text": "Una fuente diferente."}, *rest])
        args = (self.owner.id, self.job, SHA256, self.draft)
        with self.assertRaisesRegex(ValueError, "Spanish revision differs"):
            fixture.replay_english(*args, 2, encode())
        with self.engine.begin() as connection:
            source = repo.document(self.job, "draft", self.draft, connection)["payload"]
            repo.update_document(connection, self.job, "draft", {**source, "revision": 3})
        with self.assertRaises(HTTPException) as stale:
            fixture.replay_english(*args, 2, encode())
        self.assertEqual(stale.exception.status_code, 409)
        self.assertEqual(repo.list_documents(self.job, translation.KIND), [])
        self.assert_no_dispatch()
