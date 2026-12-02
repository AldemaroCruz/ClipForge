"""Contract of the protected INT browser entry point on fresh scratch."""

from contextlib import nullcontext
import json
import os
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest import mock

from scripts import int_hito_b_browser as portal
from scripts import int_hito_progressive_browser as progressive


class BrowserRunnerTests(unittest.TestCase):
    def test_ux04_prepare_creates_private_state_before_upload(self):
        commit = "a" * 40
        owners = [digit * 32 for digit in "123"]
        fixture = {"sha256": "b" * 64, "storage_md5": "c" * 32, "bytes": 4}
        admin = {"username": "local_qa_admin", "password": secrets.token_urlsafe(24)}
        http = portal.shared_http

        def check_upload(browser, args, state, source, report, label):
            self.assertEqual(label, "progressive")
            self.assertEqual(source, fixture)
            checkpoint = progressive.load_state(args.state)
            self.assertEqual(checkpoint, state)
            self.assertEqual([actor["owner_id"] for actor in checkpoint["actors"]], owners)

        with TemporaryDirectory(prefix="ux04-prepare-") as directory:
            root = Path(directory)
            video = root / "progressive.mp4"
            video.write_bytes(b"clip")
            state, report = root / "browser-private.json", root / "browser-ux04-prepare.json"
            argv = ["browser", "ux04-prepare", "--commit", commit, "--frontend-revision", "clipforge-int-beta-test",
                    "--api-revision", "clipforge-int-beta-api-test", "--video", str(video),
                    "--state", str(state), "--report", str(report)]
            health = http.Response(200, {}, b'{"status":"ok","profile":"int-beta"}')
            playwright = ModuleType("playwright.sync_api")
            playwright.sync_playwright = mock.MagicMock()
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.dict(os.environ, {"INT_BOOTSTRAP_ADMIN_JSON": json.dumps(admin)}),
                mock.patch.dict(sys.modules, {"playwright.sync_api": playwright}),
                mock.patch.object(portal, "resolve_browser", return_value="chromium"),
                mock.patch.object(http, "HTTP") as transport,
                mock.patch.object(portal, "browser_page", return_value=nullcontext(mock.Mock())),
                mock.patch.object(portal, "login"),
                mock.patch.object(portal, "logout"),
                mock.patch.object(portal, "create_account", side_effect=[{"id": owner} for owner in owners]),
                mock.patch.object(progressive, "fixture", return_value=fixture),
                mock.patch.object(progressive, "prepare_upload", side_effect=check_upload) as upload,
            ):
                transport.return_value.request.side_effect = [http.Response(403, {}, b""), health]
                result = portal.main()
            self.assertEqual(0, result, json.loads(report.read_bytes()))
            upload.assert_called_once()
