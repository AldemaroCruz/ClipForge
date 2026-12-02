"""Chromium regression for the INT beta frontend with local synthetic responses."""
import base64
import json
import os
from pathlib import Path
import secrets
import unittest
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from scripts.int_hito_a_browser import resolve_browser
from scripts.int_hito_b_browser_ui import open_project_section, submit_quick_caption_correction


STATIC = Path(__file__).resolve().parent.parent / "app" / "static"
ORIGIN = "http://127.0.0.1:48129"
GCS = "https://storage.googleapis.com/clipforge-fixture/session"
JOB = "a" * 32
OTHER_JOB = "b" * 32
CLIP = "clip_01.mp4"
EXPORT = "c" * 32
DRAFT = "d" * 32
CAPTION = "f" * 32
STYLE = "9" * 32
LOGO = "7" * 32
FORMAT_SOURCE = "5" * 32
# A 4×2 transparent PNG with solid, translucent, and transparent columns.
LOGO_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAQAAAACCAYAAAB/qH1jAAAAFUlEQVR4nGP4qiv5H4obgJiBAV0AAA6HDtXs/EdoAAAAAElFTkSuQmCC"
)
FONT = "DejaVu Sans Bold"
CHUNK = 8 * 1024 * 1024
MAX_SIZE = 2 * CHUNK
CSP = "default-src 'self'; connect-src 'self' https://storage.googleapis.com; media-src 'self'; img-src 'self' data:"

# Three generated 128×72 frames at 5 fps, six RGB bands (red through cyan) encoded with
# FFmpeg VP8. Inline fixture keeps real Chromium decoding independent of host encoders.
FRAMING_WEBM = base64.b64decode(
    "GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQJChYECGFOAZwH/////////EU2bdKtNu4tT"
    "q4QVSalmU6yBoU27i1OrhBZUrmtTrIHLTbuMU6uEElTDZ1OsggEc7AEAAAAAAABoAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVSalmpSrXsYMPQkBNgIxMYXZm"
    "NjEuMS4xMDBXQYxMYXZmNjEuMS4xMDAWVK5rzK4BAAAAAAAAQ9eBAXPFiPp5vdwdWdGonIEAIrWc"
    "g3VuZIiBAIaFVl9WUDiDgQEj44OEC+vCAOCUsIGAuoFImoECVbCIVbeBAlW4gQISVMNn1nNzn2PA"
    "gGfImUWjh0VOQ09ERVJEh4xMYXZmNjEuMS4xMDBzc7FjwItjxYj6eb3cHVnRqGfIoEWjh0VOQ09E"
    "RVJEh5NMYXZjNjEuMy4xMDAgbGlidnB4H0O2dUHe54EAo0GJgQAAgPAOAJ0BKoAASAAARwiFhYiF"
    "hIgCAgKUxt/4D+DnLMYF4D+Bn6q8wzoL2c/UDEBfgP4A+yX+A/gD14H0A6kB/Af4D0gPAA/wH+Ie"
    "hP/DOoBdYD+AJTbxe4BhnGwemn3zz+sTHOovVkSbh3qhohDZ03tP1aYiAgtDM8T/fYZoxuBxAP79"
    "bs1Rwdt73auK6KMk5SQOr/4bAM0+3Rphd4cPrCjBO90YjhMGYZnzcR5/8f/Mv/9qI/+RYJPWoSlQ"
    "95FY/ENl3ei6e7X8wEydIS8cAy2WXbLAAAVf//fbD6lZhHPUUaRbOeiyGvkNLQiHNxSYXmQHTAbl"
    "+/9Osb/0sSub3KjPt+y9p+7g4b9MD81x2bks3yKpOIQfyNaqbmrzrSgAKz/6jpIpAmMCT9ya/58x"
    "J7/zcf/2+FzWl9Gr2pgYpyc6M/NILPjln0E05ogboEkkm4wPOnWZb518y2FblmG+IsOW6gBKbloF"
    "IgDiAKBJIAxgAAE3SKKnAHGAAAAvoAVEwAAAAAdAo66BAMgAMQIAARAQABgAGggv9AA/LsKpm4AA"
    "2g3XN/G0ABEA4gA4AxgAACbosAAAo52BAZAAEQIAARAQABgAGNAv9AAZQ8p4AAAAwh2QAA=="
)


class BrowserHitoBTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        driver = sync_playwright().start()
        cls.addClassCleanup(driver.stop)
        executable = resolve_browser({"INT_HITO_A_BROWSER_EXECUTABLE": os.getenv("INT_HITO_B_BROWSER_EXECUTABLE", "")})
        cls.browser = driver.chromium.launch(executable_path=str(executable), headless=True)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.state = {"admin": False, "status": None, "reservations": [], "starts": [],
                      "puts": [], "unexpected": [], "hide_range": False,
                      "manual": None, "manual_keys": [], "manual_retries": [],
                      "ai_configured": True, "analysis": None, "saved_analyses": {},
                      "selection_previews": [], "selection_posts": [], "draft": None,
                      "transcript_timeline": None, "transcript_prepare_posts": [], "transcript_draft_posts": [],
                      "range_posts": [], "draft_updates": [], "approved": {}, "format_posts": [], "format_fixture": None,
                      "caption": None, "project_caption": None, "caption_updates": [], "deletions": [],
                      "highlight_requests": [], "highlight_available": True,
                      "translation_sources": [], "translation_source_cues": [], "translation_runs": {},
                      "translation_previews": [], "translation_requests": [], "translation_writes": [],
                      "translated_drafts": {},
                      "publications": {}, "publication_writes": [], "publication_previews": [], "publication_requests": [],
                      "saved_style": None, "framing_source": None, "source_reads": 0,
                      "zip_requests": [], "zip_stale": False, "logo": None, "logo_versions": {},
                      "clip_plan": None, "clip_retries": []}
        recording = os.environ.get("CLIPFORGE_ACTIVITY_CAPTURES") if self._testMethodName.startswith("test_activity_") else None
        self.context = self.browser.new_context(service_workers="block", record_video_dir=recording,
                                                viewport={"width": 1280, "height": 800} if recording else None)
        self.addCleanup(self.context.close)
        self.context.route("**/*", self.handle)
        self.page = self.context.new_page()
        self.page.set_default_timeout(12_000)
        self.csrf = secrets.token_urlsafe(32)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))

    def handle(self, route):
        request = route.request
        parsed = urlsplit(request.url)
        if request.url == GCS:
            self.handle_gcs(route)
            return
        self.assertEqual(ORIGIN, f"{parsed.scheme}://{parsed.netloc}")
        path = parsed.path
        assets = {"activity.js": "text/javascript", "advanced-editor.js": "text/javascript", "beta.js": "text/javascript", "auth.js": "text/javascript", "logos.js": "text/javascript",
                  "mvp.js": "text/javascript", "editorial.js": "text/javascript", "mvp.css": "text/css",
                  "beta.css": "text/css", "account.css": "text/css", "account.js": "text/javascript", "transcript.js": "text/javascript",
                  "publication.js": "text/javascript", "translation.js": "text/javascript", "pauses.js": "text/javascript",
                  "audio-review.js": "text/javascript", "person-follow.js": "text/javascript"}
        if path == "/":
            route.fulfill(status=200, content_type="text/html", headers={"Content-Security-Policy": CSP},
                          body=(STATIC / "beta.html").read_bytes())
            return
        if path == "/login":
            route.fulfill(status=200, content_type="text/html", body=(STATIC / "login.html").read_bytes())
            return
        asset = path.removeprefix("/static/")
        if path.startswith("/static/") and asset in assets:
            route.fulfill(status=200, content_type=assets[asset], body=(STATIC / asset).read_bytes())
            return
        if path == "/static/caption-font.ttf":
            font = STATIC / "caption-font.ttf"
            if font.is_file():
                route.fulfill(status=200, content_type="font/ttf", body=font.read_bytes())
            else:
                route.fulfill(status=404)
            return
        if path.startswith(f"/creator-logos/{LOGO}/"):
            revision = int(path.rsplit("/", 1)[1])
            asset = self.state["logo_versions"].get(revision)
            if asset:
                route.fulfill(status=200, content_type="image/png", body=asset)
            else:
                route.fulfill(status=404)
            return
        if path in {f"/jobs/{JOB}/clips/{CLIP}", f"/jobs/{JOB}/source"}:
            if path.endswith("/source"):
                self.state["source_reads"] += 1
                if self.state["framing_source"] is not None:
                    self.serve_webm(route, self.state["framing_source"])
                    return
            elif self.state.get("caption_preview_media", False):
                self.serve_webm(route, FRAMING_WEBM)
                return
            route.fulfill(status=404 if self.state["status"] == "deleted" else 503, content_type="video/mp4")
            return
        if path == f"/jobs/{JOB}/clips.zip":
            params = parse_qs(parsed.query)
            self.state["zip_requests"].append(params)
            self.assertEqual(["1"], params.get("inspect"))
            stale = self.state["zip_stale"]
            count = len(params["selection"])
            result = ({"detail": "La edición cambió."} if stale
                      else {"clips": count, "bytes": count * 2048, "max_bytes": 128 * 1024**2})
            response = {"status": 409 if stale else 200, "content_type": "application/json", "body": json.dumps(result)}
            if self.state.pop("defer_zip", False):
                self.state["zip_response"] = (route, response)
                return
            route.fulfill(**response)
            return
        if path == f"/jobs/{JOB}/publication/file":
            params = parse_qs(parsed.query)
            saved = self.state["publications"][params["selection"][0]]["saved"]
            self.assertEqual([str(saved["revision"])], params["revision"])
            route.fulfill(status=200, content_type="text/plain; charset=utf-8",
                          headers={"content-disposition": 'attachment; filename="publicacion.txt"'},
                          body="\n".join((saved["title"], saved["description"], " ".join(saved["hashtags"]))))
            return
        if path == self.state.get("pause_fixture", {}).get("render", {}).get("preview_url"):
            self.serve_webm(route, FRAMING_WEBM)
            return
        follow = self.state.get("follow")
        if follow and path == follow["preview"]:
            self.serve_webm(route, FRAMING_WEBM)
            return
        audio = self.state.get("audio_fixture")
        if audio and path in audio["media"]:
            audio["media_requests"].append((path, request.headers.get("range")))
            self.serve_webm(route, FRAMING_WEBM)
            return
        data, status = self.api(path, request)
        route.fulfill(status=status, content_type="application/json", body=json.dumps(data))

    @staticmethod
    def serve_webm(route, data):
        headers = {"accept-ranges": "bytes"}
        requested = route.request.headers.get("range")
        status = 200
        if requested:
            start, end = requested.removeprefix("bytes=").split("-", 1)
            start = int(start)
            end = min(int(end), len(data) - 1) if end else len(data) - 1
            headers["content-range"] = f"bytes {start}-{end}/{len(data)}"
            data = data[start:end + 1]
            status = 206
        route.fulfill(status=status, content_type="video/webm", headers=headers, body=data)

    def handle_gcs(self, route):
        request = route.request
        headers = {"access-control-allow-origin": ORIGIN, "access-control-allow-methods": "PUT",
                   "access-control-allow-headers": "Content-Range, Content-Type",
                   "access-control-expose-headers": "Range"}
        if request.method == "OPTIONS":
            route.fulfill(status=204, headers=headers)
            return
        fields = request.all_headers()
        self.state["puts"].append((request.method, fields.get("content-range"),
                                  bool({"cookie", "x-csrf-token", "authorization", "referer"}.intersection(fields))))
        if self.state.get("short_upload"):
            self.state.setdefault("upload_mimes", []).append(fields.get("content-type"))
            route.fulfill(status=200, headers=headers)
            return
        index = len(self.state["puts"])
        if self.state.get("manual_resume"):
            if index in {1, 5}:
                headers["Range"] = "bytes=0-" + str(CHUNK - 1)
            route.fulfill(status={1: 308, 2: 503, 3: 503, 4: 503, 5: 308, 6: 200}.get(index, 500), headers=headers)
            return
        if self.state["hide_range"]:
            if index == 2:
                headers["Range"] = "bytes=0-" + str(CHUNK - 1)
            route.fulfill(status={1: 308, 2: 308, 3: 200}.get(index, 500), headers=headers)
            return
        if index in {1, 3}:
            headers["Range"] = "bytes=0-" + str(CHUNK - 1)
        route.fulfill(status={1: 308, 2: 503, 3: 308, 4: 200}.get(index, 500), headers=headers)

    def api(self, path, request):
        method = request.method
        if method in {"POST", "PUT", "DELETE"}:
            self.assertEqual(self.csrf, request.headers.get("x-csrf-token"))
        pause_root = f"/jobs/{JOB}/pause-reviews"
        if path == pause_root or path.startswith(pause_root + "/"):
            return self.pause_api(path.removeprefix(pause_root), request)
        audio_root = f"/jobs/{JOB}/audio-edits"
        if path == audio_root or path.startswith(audio_root + "/"):
            return self.audio_api(audio_root, path.removeprefix(audio_root), request)
        follow_root = f"/jobs/{JOB}/person-follow"
        if path == follow_root or path.startswith(follow_root + "/"):
            return self.person_follow_api(path.removeprefix(follow_root), request)
        if path == "/environment":
            return {"environment": "INT", "revision": "b" * 40}, 200
        if path == "/auth/me":
            return {"user": {"id": "2" * 32, "username": "fixture", "is_admin": self.state["admin"],
                             "permissions": ["users:manage"] if self.state["admin"] else []},
                    "csrf_token": self.csrf}, 200
        if path == "/creator-logos" and method == "GET":
            item = self.state["logo"]
            return {"logos": [item] if item else []}, 200
        if path in {"/creator-logos", f"/creator-logos/{LOGO}"}:
            item = self.state["logo"]
            params = parse_qs(urlsplit(request.url).query)
            if item and method in {"PUT", "DELETE"}:
                self.assertEqual(params["revision"], [str(item["revision"])])
            if method == "DELETE":
                self.state["logo"] = None
                saved = self.state["saved_style"]
                if saved and (saved.get("logo") or {}).get("id") == LOGO:
                    saved.update(logo=None, revision=saved["revision"] + 1)
                return {"retired": True}, 200
            self.assertEqual("image/png", request.headers.get("content-type"))
            self.assertEqual(LOGO_PNG, request.post_data_buffer)
            revision = item["revision"] + 1 if item else 1
            self.state["logo_versions"][revision] = request.post_data_buffer
            self.state["logo"] = {"id": LOGO, "revision": revision, "name": params["name"][0],
                                  "width": 4, "height": 2, "url": f"/creator-logos/{LOGO}/{revision}"}
            return self.state["logo"], 200 if method == "PUT" else 201
        if path == "/caption-styles":
            item = self.state["saved_style"]
            if method == "GET":
                return {"styles": [item] if item else [], "fonts": [{"id": FONT, "label": FONT}]}, 200
            self.assertIsNone(item)
            self.state["saved_style"] = {"id": STYLE, "revision": 1, "is_default": False, **request.post_data_json}
            return self.state["saved_style"], 201
        if path == "/caption-styles/default" and method == "PUT":
            item = self.state["saved_style"]
            update = request.post_data_json
            if update["id"] is not None:
                self.assertEqual({"id": item["id"], "revision": item["revision"]}, update)
            item["is_default"] = update["id"] is not None
            return {"default": item["id"] if item["is_default"] else None}, 200
        if path == f"/caption-styles/{STYLE}":
            item = self.state["saved_style"]
            if method == "PUT":
                update = request.post_data_json
                self.assertEqual(item["revision"], update["revision"])
                item.update({**update, "revision": item["revision"] + 1})
                return item, 200
            if method == "DELETE":
                self.assertEqual(f"revision={item['revision']}", urlsplit(request.url).query)
                self.state["saved_style"] = None
                return {"deleted": True}, 200
        if path == "/beta/limits":
            return {"max_bytes": MAX_SIZE, "min_duration_seconds": 20, "max_duration_seconds": 180,
                    "max_dimension": 1920, "formats": ["MP4 y MOV (H.264 + AAC)"], "worker_concurrency": 1,
                    "active_jobs_per_user": 1, "selection_mode": "heuristic_voice",
                    "person_follow_enabled": self.state.get("follow_enabled", False)}, 200
        if path == "/beta/uploads" and method == "POST":
            self.state["reservations"].append((request.headers.get("idempotency-key"), request.post_data_json))
            self.state["status"] = "awaiting_upload"
            return {"id": JOB, "status": self.state["status"], "upload_url": GCS}, 201
        if path == f"/beta/uploads/{JOB}/start" and method == "POST":
            self.state["starts"].append(path)
            if self.state.pop("fail_confirmation", False):
                return {"detail": "No se pudo confirmar la carga privada. Intenta nuevamente."}, 503
            self.state["status"] = "queued"
            return {"id": JOB, "status": "queued", "dispatch_status": "pending"}, 202
        if path == f"/beta/jobs/{JOB}/retry" and method == "POST" and self.state["clip_plan"]:
            progress = self.clip_progress()
            self.assertTrue(progress["retryable"])
            self.assertEqual({}, request.post_data_json)
            self.state["clip_retries"].append([item["id"] for item in progress["items"] if item["status"] == "failed"])
            self.state["clip_plan"] = {file: "pending" if state == "failed" else state
                                       for file, state in self.state["clip_plan"].items()}
            self.state["status"] = "rendering"
            return {"id": JOB, "status": "queued"}, 202
        if path == "/projects":
            if self.state.get("project_list_status"):
                return {"detail": "Fixture de biblioteca."}, self.state["project_list_status"]
            state = self.state["status"]
            projects = []
            if state not in {None, "deleted"}:
                projects.append({"id": JOB, "status": state, "title": "Video de prueba"})
                if self.state["clip_plan"]:
                    progress = self.clip_progress()
                    projects[-1]["clip_progress"] = {key: value for key, value in progress.items() if key != "items"}
            if self.state.get("other_project"):
                projects.append({"id": OTHER_JOB, "status": "completed", "title": "Otro video"})
            return {"projects": projects, "has_more": False}, 200
        if path == f"/jobs/{OTHER_JOB}" and self.state.get("other_project"):
            return {"id": OTHER_JOB, "status": "completed", "pilot": True, "clips": []}, 200
        if path == f"/jobs/{JOB}/deletion":
            if method == "POST":
                self.state["deletions"].append(path)
                if self.state.get("deletion_failed"):
                    return {"detail": "No se pudo eliminar el proyecto."}, 503
                self.state["status"] = "deleted"
            if self.state["status"] == "deleted":
                return {"id": JOB, "status": "deleted"}, 202 if method == "POST" else 200
            return {}, 404
        if self.state["status"] == "deleted" and (path == f"/jobs/{JOB}" or path.startswith(f"/jobs/{JOB}/")):
            return {}, 404
        if path == "/jobs/" + JOB:
            if self.state.get("project_read_status"):
                return {"detail": "Fixture de proyecto."}, self.state["project_read_status"]
            state = self.state["status"]
            clip = {"file": CLIP, "start": 0, "end": 22}
            if self.state["caption"]:
                caption = self.state["caption"]
                clip.update(start=caption["start"], end=caption["end"],
                            captions={key: caption[key] for key in ("status", "output", "revision", "after_process")
                                      if key in caption})
            clips = [clip] if state == "completed" else []
            if self.state.get("sibling_clip"):
                clips.append(self.state["sibling_clip"])
            progress = self.clip_progress()
            if progress:
                clips = [clip if item["id"] == CLIP else self.progressive_sibling(item["id"])
                         for item in progress["items"] if item["status"] == "available"]
            return {"id": JOB, "status": state, "pilot": True,
                    "media": {"duration_seconds": self.state.get("duration", 426.55)},
                    "clips": clips,
                    **({"clip_progress": progress, "retryable": progress["retryable"]} if progress else {}),
                    "caption_style": self.state["project_caption"]}, 200
        if path == f"/jobs/{JOB}/clips/{CLIP}/captions" and self.state["caption"]:
            caption = self.state["caption"]
            if method == "PUT":
                update = request.post_data_json
                self.assertEqual(caption["revision"], update["revision"])
                self.state["caption_updates"].append(update)
                caption.update(style=update["style"], cues=update["cues"], revision=caption["revision"] + 1,
                               status="queued" if update.get("render", True) else "draft", output=None)
                if self.state["clip_plan"] and self.state["status"] == "rendering" and caption["status"] == "queued":
                    caption["after_process"] = True
                self.apply_mock_style(caption, update, "style")
                return caption, 202
            return caption, 200
        if path == f"/jobs/{JOB}/captions" and method == "PUT" and self.state["project_caption"]:
            update = request.post_data_json
            self.assertTrue(update["apply_to_all"])
            self.assertNotIn("cues", update)
            self.state["caption_updates"].append(update)
            self.assertEqual(self.state["project_caption"]["revision"], update["revision"])
            state = {"style": update["style"], "revision": update["revision"] + 1}
            self.apply_mock_style(state, update, "style")
            self.state["project_caption"] = state
            caption = self.state["caption"]
            caption.update({**state, "revision": caption["revision"] + 1})
            if not update.get("render", True):
                caption.update(status="draft", output=None)
            return state, 200
        if path == f"/jobs/{JOB}/workspace":
            return {"source_duration": self.state.get("duration", 426.55)}, 200
        if path == f"/jobs/{JOB}/editor/range" and method == "POST":
            data = request.post_data_json
            self.state["range_posts"].append(data)
            return {**data, "cues": data.get("cues", self.cue_fixture())}, 200
        if path == f"/jobs/{JOB}/caption-highlight" and method == "POST":
            body = request.post_data_json
            self.state["highlight_requests"].append(body)
            words = {
                "voz voz": [("w1.1", 0, .1, 0, 3), ("w1.2", .2, .32, 4, 7)],
                "final": [("w2.1", .4, .58, 0, 5)],
            }
            available = self.state["highlight_available"]
            cues = []
            for index, cue in enumerate(body["cues"]):
                matches = words.get(cue["text"].casefold().strip(".!?"), []) if available else []
                cues.append({**cue, "index": index, "words": [
                    {"id": identity, "text": cue["text"][left:right], "start": start, "end": end,
                     "offset_start": left, "offset_end": right}
                    for identity, start, end, left, right in matches
                ]})
            count = sum(bool(cue["words"]) for cue in cues)
            return {"status": "ready" if count and count == len(cues) else "partial" if count else "unavailable",
                    "alignment_status": "ready" if available else "not_prepared", "timing": "centiseconds",
                    "reason": "unmatched_cues" if available else "not_prepared",
                    "version": "b" * 64 if available else None, "cues": cues}, 200
        if path == f"/jobs/{OTHER_JOB}/publication":
            return {"saved": []}, 200
        if path.startswith(f"/jobs/{JOB}/publication"):
            return self.publication_api(path.removeprefix(f"/jobs/{JOB}/publication"), request)
        if path.startswith(f"/jobs/{JOB}/subtitle-translations"):
            return self.translation_api(path.removeprefix(f"/jobs/{JOB}/subtitle-translations"), request)
        if path == f"/jobs/{JOB}/transcript-selection" and method == "GET":
            return self.state["transcript_timeline"], 200
        if path == f"/jobs/{JOB}/transcript-selection/prepare" and method == "POST":
            self.state["transcript_prepare_posts"].append(request.post_data_json)
            if self.state["transcript_timeline"] is None:
                self.state["highlight_available"] = True
                return {"status": "completed"}, 202
            self.state["transcript_timeline"]["alignment_status"] = "queued"
            return {"alignment_status": "queued"}, 202
        if path == f"/jobs/{JOB}/transcript-selection/drafts" and method == "POST":
            body = request.post_data_json
            key = request.headers.get("idempotency-key")
            self.state["transcript_draft_posts"].append((key, body))
            selected = next(version for version in self.state["transcript_timeline"]["versions"]
                            if version["id"] == body["version"])
            units = {unit["id"]: unit for segment in selected["segments"] for unit in (segment["words"] or [segment])}
            start, end = units[body["first"]]["start"], units[body["last"]]["end"]
            draft = self.store_draft(title="Recorte de la transcripción", start=start, end=end,
                                     cues=[{"start": .2, "end": .9, "text": "Voz de prueba."}],
                                     selection_origin={"mode": "transcript", "method": selected["method"],
                                                       "transcript_version": body["version"], "first": body["first"],
                                                       "last": body["last"], "start": start, "end": end})
            if len(self.state["transcript_draft_posts"]) == 1 and self.state.get("interrupt_transcript_receipt"):
                return {"detail": "Respuesta interrumpida."}, 503
            return draft, 201
        if path == f"/jobs/{JOB}/editor/exports" and method == "POST":
            self.state["manual_keys"].append(request.headers.get("idempotency-key"))
            if self.state["manual"] is None:
                self.state["manual"] = {"id": EXPORT, "clip_file": "manual.mp4", "status": "queued",
                                        **request.post_data_json}
            return self.state["manual"], 202
        if path == f"/jobs/{JOB}/exports/{EXPORT}/retry" and method == "POST":
            self.state["manual_retries"].append(path)
            self.state["manual"].update(status="queued", retryable=False)
            return self.state["manual"], 202
        if path == f"/jobs/{JOB}/exports/{FORMAT_SOURCE}/format-draft" and method == "POST":
            body = request.post_data_json
            self.state["format_posts"].append(body)
            fixture = self.state["format_fixture"]
            self.assertEqual({"revision": fixture["format_origin"]["source"]["revision"]}, body)
            return self.store_draft(**fixture["draft"], format_origin=fixture["format_origin"]), 201
        if path == f"/jobs/{JOB}/exports":
            manual = [self.state["manual"]] if self.state["manual"] else []
            fixture = [self.state["format_fixture"]["source"]] if self.state["format_fixture"] else []
            return {"exports": manual + fixture + list(self.state["approved"].values())}, 200
        if path == "/ai/config":
            if not self.state["ai_configured"]:
                return {"configured": False, "reason": "IA pendiente de configurar."}, 200
            return {"configured": True, "provider": "fixture", "model": "editorial-fixture"}, 200
        if path == f"/jobs/{JOB}/selections/context":
            return {"available": True, "duration": 426.55}, 200
        if path == f"/jobs/{JOB}/selections/preview" and method == "POST":
            spec = request.post_data_json
            self.state["selection_previews"].append(spec)
            return {"spec": spec, "preview_token": "e" * 64, "eligible_range_count": 3,
                    "provider": {"provider": "fixture", "model": "editorial-fixture", "destination": "fixture"},
                    "payload_text": {"topic": spec["topic"], "instructions": spec["instructions"],
                                     "transcript": "Una decisión útil"},
                    "system_instructions": "Escoge identificadores del catálogo."}, 200
        if path == f"/jobs/{JOB}/selections":
            if method == "GET":
                current = [self.state["analysis"]] if self.state["analysis"] else []
                items = current + list(self.state["saved_analyses"].values())
                query = parse_qs(urlsplit(request.url).query)
                offset = int(query.get("offset", ["0"])[0])
                limit = int(query.get("limit", ["50"])[0])
                return {"analyses": items[offset:offset + limit], "has_more": len(items) > offset + limit}, 200
            submitted = request.post_data_json
            self.state["selection_posts"].append(submitted)
            if previous := self.state["saved_analyses"].get(submitted.get("retry_of")):
                self.assertTrue(previous["retryable"])
                previous.update(retryable=False, retry_consumed=True)
                self.state["analysis"] = {
                    **previous, "id": "2" * 32, "status": "completed", "outcome": "no_matches",
                    "error": None, "error_code": None, "retry_of": previous["id"],
                }
                return self.state["analysis"], 202
            if self.state["analysis"] is None:
                spec = {key: submitted[key] for key in ("topic", "instructions", "max_clips")}
                self.state["analysis"] = {
                    "id": "1" * 32, "mode": "llm", "status": "completed", "created_at": 1,
                    "provider": "fixture", "model": "editorial-fixture", "summary": "Una idea práctica.",
                    "spec": spec, "outcome": "matches",
                    "candidates": [{"id": "1", "title": "Una decisión útil", "reason": "Explica un paso concreto.",
                                    "range_id": "r_392_421500", "start": 392, "end": 421.5,
                                    "evidence": {"text": "Así se hace.", "start": 395, "end": 399.65,
                                                 "segment_id": "s395", "truncated": False},
                                    "context_before": "La pregunta inicial.", "context_after": "El resultado."}],
                }
                return {"detail": "Respuesta interrumpida."}, 503
            return self.state["analysis"], 202
        if method == "GET" and path.startswith(f"/jobs/{JOB}/selections/"):
            if previous := self.state["saved_analyses"].get(path.rsplit("/", 1)[-1]):
                return previous, 200
        if self.state["analysis"]:
            selection = f"/jobs/{JOB}/selections/{self.state['analysis']['id']}"
            if path == selection:
                return self.state["analysis"], 200
            if path == selection + "/candidates/1/draft" and method == "POST":
                analysis = self.state["analysis"]
                candidate = analysis["candidates"][0]
                return self.store_draft(title=candidate["title"], start=candidate["start"], end=candidate["end"],
                                        cues=self.cue_fixture(), selection_origin={"mode": "llm",
                                            "analysis_id": analysis["id"], "candidate_id": candidate["id"],
                                            "search_topic": analysis["spec"]["topic"]}), 201
        if path == f"/jobs/{JOB}/drafts":
            if method == "GET":
                source = [self.state["draft"]] if self.state["draft"] else []
                return {"drafts": list(self.state["translated_drafts"].values()) + source}, 200
            self.assertTrue(request.headers.get("idempotency-key", "").startswith(("manual-draft-", "automatic-draft-")))
            return self.store_draft(**request.post_data_json), 201
        if path == f"/jobs/{JOB}/drafts/{DRAFT}":
            if method == "PUT":
                updated = request.post_data_json
                self.state["draft_updates"].append(updated)
                self.assertEqual(self.state["draft"]["revision"], updated["revision"])
                self.state["draft"].update({**updated, "revision": updated["revision"] + 1})
                self.apply_mock_style(self.state["draft"], updated, "options")
            return self.state["draft"], 200
        if path.startswith(f"/jobs/{JOB}/drafts/") and path.rsplit("/", 1)[-1] in self.state["translated_drafts"]:
            draft = self.state["translated_drafts"][path.rsplit("/", 1)[-1]]
            if method == "PUT":
                updated = request.post_data_json
                self.state["draft_updates"].append(updated)
                self.assertEqual(draft["revision"], updated["revision"])
                draft.update({**updated, "revision": updated["revision"] + 1})
                self.apply_mock_style(draft, updated, "options")
                draft["options"]["subtitle_highlight_enabled"] = False
            return draft, 200
        if path == f"/jobs/{JOB}/drafts/{DRAFT}/exports" and method == "POST":
            revision = request.post_data_json["revision"]
            self.assertEqual(f"approved-{DRAFT}-{revision}", request.headers.get("idempotency-key"))
            draft = self.state["draft"]
            item = self.state["approved"].setdefault(revision, {
                **draft, "id": str(revision) * 32, "draft_id": DRAFT,
                "draft_revision": revision, "status": "completed",
            })
            return item, 202
        self.state["unexpected"].append(path)
        return {}, 404

    def person_follow_api(self, suffix, request):
        fixture = self.state["follow"]
        source = fixture["source"]
        if not suffix and request.method == "GET":
            self.assertEqual({"selection": [source["selection"]]}, parse_qs(urlsplit(request.url).query))
            return {"source": source, "preparations": [fixture["item"]] if fixture["item"] else []}, 200
        if not suffix and request.method == "POST":
            body = request.post_data_json
            self.assertEqual(source["selection"], body["selection"])
            fixture["requests"].append(body)
            if not fixture["item"]:
                fixture["item"] = {"id": fixture["id"], "source": source, "status": "queued", "preview_url": None,
                                   "settings": {key: value for key, value in body.items() if key not in {"selection", "retry"}}}
            return fixture["item"], 202
        item = fixture["item"]
        if suffix == "/" + item["id"] and request.method == "GET":
            item.update(status="completed", preview_url=fixture["preview"], trajectory={"requires_selection": True,
                        "losses": [{"start": 0.25, "end": 0.4, "reason": "shot_change"}]})
            return item, 200
        if suffix == "/" + item["id"] + "/approve" and request.method == "POST":
            self.assertEqual({"accept_losses": True}, request.post_data_json)
            fixture["approvals"].append(request.post_data_json)
            item["saved_export"] = {"id": item["id"], "revision": 1}
            self.state["approved"]["follow"] = {
                "id": item["id"], "status": "completed", "title": "Seguimiento guardado", "start": 0.0, "end": 22.0,
                "options": {"format": item["settings"]["format"]}, "archive_selection": f"export:{item['id']}:1",
                "archive_files": ["mp4"], "person_follow_origin": {"preparation_id": item["id"],
                                                                  "source_selection": source["selection"]},
            }
            return item, 200
        self.fail(f"Unexpected person follow fixture request {request.method} {suffix}")

    def publication_api(self, suffix, request):
        records = self.state["publications"]
        if request.method == "GET":
            selection = parse_qs(urlsplit(request.url).query).get("selection")
            if selection:
                return records[selection[0]], 200
            return {"saved": [{"selection": key, "revision": value["saved"]["revision"]}
                              for key, value in records.items() if value.get("saved")]}, 200
        body = request.post_data_json
        selection = body["selection"]
        record = records[selection]
        if suffix == "/preview":
            self.state["publication_previews"].append(body)
            language = record["target"]["language"] if body["language"] == "auto" else body["language"]
            return {"preview_token": "d" * 64, "provider": record["provider"], "language": language,
                    "payload_text": {"content": "Recolectamos agua de lluvia para regar.", "language": language},
                    "system_instructions": "Usá el contenido del fragmento."}, 200
        if suffix == "/suggestions":
            self.state["publication_requests"].append(body)
            if self.state.get("interrupt_publication_receipt") and len(self.state["publication_requests"]) == 1:
                return {"detail": "Respuesta interrumpida."}, 503
            record["suggestion"] = {"id": "8" * 32, "status": "queued",
                                    "language": record["target"]["language"] if body["language"] == "auto" else body["language"]}
            return record["suggestion"], 202
        if suffix in {"", "/reuse"}:
            self.state["publication_writes"].append(body)
            revision = (record.get("saved") or {}).get("revision", 0)
            self.assertEqual(revision, body["revision"])
            source = records[body["source_selection"]]["saved"] if suffix == "/reuse" else body
            if suffix == "/reuse":
                self.assertEqual(source["revision"], body["source_revision"])
            saved = {key: source[key] for key in ("title", "description", "hashtags", "language", "suggestion_id")
                     if key in source}
            if suffix == "/reuse":
                saved["reused_from"] = {"selection": body["source_selection"], "revision": body["source_revision"]}
            record["saved"] = {**saved, "selection": selection, "revision": revision + 1}
            return record["saved"], 200
        self.state["unexpected"].append(suffix)
        return {}, 404

    def translation_api(self, suffix, request):
        runs = self.state["translation_runs"]
        sources = self.state["translation_sources"]
        cues = self.state["translation_source_cues"]
        if request.method == "GET":
            if suffix:
                return runs[suffix.removeprefix("/")], 200
            return {"sources": sources, "runs": list(runs.values()),
                    "provider": {"configured": True, "provider": "openai"}}, 200
        body = request.post_data_json
        if suffix == "/preview":
            self.state["translation_previews"].append(body)
            return {"preview_fingerprint": "a" * 64, "provider": "openai", "model": "fixture-model",
                    "endpoint": "https://example.test/translation", "system_instructions": "Conservá el orden.",
                    "text_to_send": json.dumps({"cues": [{key: cue[key] for key in ("id", "text")} for cue in cues]},
                                               ensure_ascii=False)}, 200
        if suffix == "":
            self.state["translation_requests"].append(body)
            key = "8" * 32
            source = next(source for source in sources if all(source[k] == v for k, v in body["source"].items()))
            run = runs.setdefault(key, {"id": key, "source": source, "source_cues": cues, "cues": [],
                                       "source_language": body["source_language"], "target_language": body["target_language"],
                                       "audio_language": source["audio_language"], "status": "queued", "saved_draft": None})
            if self.state.get("interrupt_translation") and len(self.state["translation_requests"]) == 1:
                return {"detail": "Respuesta interrumpida."}, 503
            return run, 202
        key = suffix.split("/")[1]
        run = runs[key]
        self.state["translation_writes"].append(body)
        self.assertEqual([cue["id"] for cue in cues], [cue["id"] for cue in body["cues"]])
        origin = {field: run[field] for field in ("source", "source_language", "target_language", "audio_language")}
        draft = {"id": key, "title": "Variante guardada", "revision": 1, "start": run["source"]["start"],
                 "end": run["source"]["end"], "options": {"burn_subtitles": True, "subtitle_highlight_enabled": False},
                 "cues": [{**{name: cue[name] for name in ("start", "end")}, "text": translated["text"]}
                          for cue, translated in zip(cues, body["cues"], strict=True)],
                 "translation_origin": {**origin, "run_id": key, "cue_ids": [cue["id"] for cue in cues]}}
        runs[key]["saved_draft"] = {"id": key, "revision": 1}
        self.state["translated_drafts"][key] = draft
        return draft, 201

    def apply_mock_style(self, destination, update, key):
        if "logo" in update:
            destination["logo"] = update["logo"]
        if reference := update.get("style_template"):
            item = self.state["saved_style"]
            self.assertEqual({"id": item["id"], "revision": item["revision"]}, reference)
            destination[key] = {**destination[key], **item["style"]}
            destination["style_template"] = {**reference, "font": item["font"]}
            destination["logo"] = item.get("logo")

    @staticmethod
    def cue_fixture():
        return [{"start": 1, "end": 3, "text": "Así se hace.\nEl siguiente paso."}]

    def store_draft(self, **draft):
        if self.state["draft"] is None:
            self.state["draft"] = {"id": DRAFT, "revision": 1, "options": {}, **draft}
        return self.state["draft"]

    def until_text(self, selector, contains):
        self.page.wait_for_function("""([selector, contains]) =>
            document.querySelector(selector).textContent.includes(contains)""", arg=[selector, contains])

    def editor_tool(self, form, tool):
        self.page.locator(f'#{form} button[data-tool="{tool}"]').click()

    def test_ux03_saves_before_export_and_reopens_a_persisted_automatic_revision(self):
        self.prepare_progressive_fixture({CLIP: "available", "clip_02.mp4": "pending"})
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.get_by_role("button", name="Editar subtítulos", exact=True).click()
        cue = self.page.locator("#clip-caption-cues textarea").first
        cue.fill("Texto persistido del recorte.")
        self.until_text("#clip-caption-revision", "Cambios sin guardar")
        expect(self.page.locator("#clip-caption-export-note")).to_be_visible()
        self.editor_tool("clip-caption-form", "format")
        expect(cue).to_be_hidden()
        self.editor_tool("clip-caption-form", "captions")
        expect(cue).to_have_value("Texto persistido del recorte.")
        held_save = []
        self.page.route(f"**/jobs/{JOB}/clips/{CLIP}/captions", lambda route: held_save.append(route), times=1)
        self.page.get_by_role("button", name="Guardar borrador", exact=True).click()
        expect(self.page.locator("#clip-caption-save-draft")).to_have_attribute("data-activity", "ring")
        self.handle(held_save.pop())
        expect(self.page.locator("#clip-caption-save-draft[data-activity]")).to_have_count(0)
        expect(self.page.locator("#clip-caption-revision")).to_have_text("Borrador guardado · Revisión guardada 4")
        self.assertEqual([False], [update.get("render", True) for update in self.state["caption_updates"]])
        self.page.reload()
        self.page.get_by_role("button", name="Editar subtítulos", exact=True).click()
        expect(cue).to_have_value("Texto persistido del recorte.")
        self.page.get_by_role("button", name="Exportar", exact=True).click()
        self.until_text("#clip-caption-status", "en cola")
        self.assertEqual([(3, False), (4, True)], [(item["revision"], item.get("render", True))
                                                  for item in self.state["caption_updates"]])
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def clip_progress(self):
        plan = self.state["clip_plan"]
        if not plan:
            return None
        counts = {status: list(plan.values()).count(status) for status in ("available", "pending", "failed")}
        outcome = "processing" if self.state["status"] != "completed" else "partial" if counts["failed"] else "complete"
        return {"total": len(plan), **counts, "outcome": outcome, "retryable": outcome == "partial",
                "items": [{"id": file, "order": order, "status": status}
                          for order, (file, status) in enumerate(plan.items(), 1)]}

    @staticmethod
    def progressive_sibling(file):
        order = int(file[5:7])
        return {"file": file, "start": 10 * order, "end": 25 * order,
                "captions": {"revision": 1, "status": "completed",
                             "output": {"id": f"{order:064x}", "mp4": f"/jobs/{JOB}/clips/{file}",
                                        "burn_subtitles": False}}}

    def prepare_progressive_fixture(self, plan):
        base = f"/jobs/{JOB}/clips/{CLIP}"
        style = {"burn_subtitles": True, "subtitle_font_size": 52, "subtitle_color": "#FFFFFF",
                 "subtitle_position": "bottom", "subtitle_outline": 3}
        self.state.update(status="rendering", clip_plan=plan, caption_preview_media=True,
                          project_caption={"style": style.copy(), "revision": 1},
                          caption={"start": 20, "end": 43, "duration": 23, "cues": self.cue_fixture(),
                                   "style": style.copy(), "revision": 3, "status": "completed",
                                   "output": {"id": "f" * 64, "mp4": base, "burn_subtitles": True,
                                              "srt": base + "/subtitles/srt", "vtt": base + "/subtitles/vtt"}})

    def test_automatic_clips_publish_without_resetting_playback_edits_or_zip(self):
        second = "clip_02.mp4"
        third = "clip_03.mp4"
        self.prepare_progressive_fixture({CLIP: "pending", second: "pending", third: "pending"})
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.until_text("#job-status", "Preparando clips · 0 de 3 clips disponibles")
        expect(self.page.locator('[data-clip-status="pending"] [data-activity="video"]')).to_have_count(3)
        expect(self.page.locator("#clip-list video")).to_have_count(0)
        self.state["clip_plan"][CLIP] = "available"
        self.until_text("#job-status", "1 de 3 clips disponibles; preparando los restantes")
        self.until_text("#project-list", "1 de 3 clips disponibles")
        first = self.page.locator(f'[data-clip-file="{CLIP}"]')
        expect(first).to_have_attribute("data-clip-status", "available")
        expect(first.get_by_role("link", name="Descargar Clip 1 en MP4")).to_have_attribute(
            "href", f"/jobs/{JOB}/clips/{CLIP}")
        expect(first.get_by_role("link", name="Descargar WebVTT")).to_be_visible()
        expect(self.page.locator("#editorial-heading")).to_have_text("Editar y exportar clips")
        expect(self.page.locator("#editorial-selection")).to_be_hidden()
        expect(self.page.locator('#project-sections a[href="#mvp-editor"]')).not_to_have_attribute("hidden", "")
        player = first.locator("video")
        player.evaluate("""async video => {
            window.firstClipPlayer = video;
            video.muted = true;
            video.loop = true;
            await video.play();
        }""")
        expect(player).to_have_js_property("paused", False)
        self.assertGreater(player.evaluate("video => video.videoWidth"), 0)
        selection = first.get_by_role("checkbox", name="Incluir Clip 1 en ZIP")
        selection.check()
        first.get_by_role("button", name="Editar subtítulos").click()
        text = self.page.locator("#clip-caption-cues textarea")
        text.fill("Edición en curso mientras se prepara el proyecto.")
        self.page.locator('#clip-caption-cues [data-field="start"]').fill("1.250")
        self.page.evaluate("""() => {
            document.addEventListener('click', event => {
                if (event.target instanceof HTMLAnchorElement && event.target.download === 'clipforge-clips.zip') {
                    event.preventDefault();
                    window.progressiveZip = event.target.href;
                }
            }, {capture: true});
        }""")
        self.state["defer_zip"] = True
        self.page.locator("#clip-zip-download").click()
        self.until_text("#clip-zip-status", "Comprobando los clips seleccionados")
        text.evaluate("""input => {
            window.firstCueInput = input;
            input.focus();
            input.setSelectionRange(3, 11);
        }""")
        self.state["clip_plan"][second] = "available"
        self.until_text("#job-status", "2 de 3 clips disponibles; preparando los restantes")
        self.assertEqual([CLIP, second, third], self.page.locator("#clip-list article").evaluate_all(
            "cards => cards.map(card => card.dataset.clipFile)"))
        self.assertTrue(player.evaluate("video => video === window.firstClipPlayer && !video.paused"))
        self.assertTrue(text.evaluate("input => input === window.firstCueInput && input === document.activeElement"))
        self.assertEqual([3, 11], text.evaluate("input => [input.selectionStart, input.selectionEnd]"))
        expect(text).to_have_value("Edición en curso mientras se prepara el proyecto.")
        expect(selection).to_be_checked()
        expect(self.page.get_by_role("checkbox", name="Incluir Clip 2 en ZIP")).not_to_be_checked()
        expect(self.page.locator(f'[data-clip-file="{third}"] video')).to_have_count(0)
        route, response = self.state.pop("zip_response")
        route.fulfill(**response)
        self.until_text("#clip-zip-status", "Descarga iniciada para 1 clip.")
        token = f"{CLIP}:3:" + "f" * 64
        self.assertEqual([{"selection": [token], "inspect": ["1"]}], self.state["zip_requests"])
        archive = urlsplit(self.page.evaluate("window.progressiveZip"))
        self.assertEqual((f"/jobs/{JOB}/clips.zip", {"selection": [token]}),
                         (archive.path, parse_qs(archive.query)))

        self.page.locator("#clip-caption-save").click()
        self.until_text("#clip-caption-status", "cuando se libere el turno de procesamiento")
        self.assertEqual({"start": 1.25, "end": 3, "text": "Edición en curso mientras se prepara el proyecto."},
                         self.state["caption"]["cues"][0])
        self.state["clip_plan"][third] = "failed"
        self.state["status"] = "completed"
        self.until_text("#job-status", "Procesamiento finalizado · 2 de 3 clips disponibles · 1 clip con error")
        expect(self.page.locator(f'[data-clip-file="{third}"]')).to_have_attribute("data-clip-status", "failed")
        self.page.get_by_role("button", name="Recuperar clips pendientes").click()
        self.until_text("#job-status", "2 de 3 clips disponibles; preparando los restantes")
        self.assertEqual([[third]], self.state["clip_retries"])
        self.state["clip_plan"][third] = "available"
        self.state["status"] = "completed"
        self.until_text("#job-status", "Procesamiento finalizado · 3 de 3 clips disponibles")
        expect(text).to_have_value("Edición en curso mientras se prepara el proyecto.")
        expect(self.page.get_by_role("button", name="Recuperar clips pendientes")).to_have_count(0)
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_partial_apply_all_confirms_only_available_revisions(self):
        second = "clip_02.mp4"
        self.prepare_progressive_fixture({CLIP: "available", second: "pending"})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.locator(f'[data-clip-file="{CLIP}"]').get_by_role("button", name="Editar subtítulos").click()
        self.page.locator("#clip-caption-size").fill("77")
        scope = []

        def confirm_snapshot(dialog):
            scope.append(dialog.message)
            self.state["clip_plan"][second] = "available"
            self.state["status"] = "completed"
            dialog.accept()

        self.page.once("dialog", confirm_snapshot)
        self.page.get_by_role("button", name="Aplicar al clip disponible", exact=True).click()
        self.until_text("#clip-caption-status", "Estilo guardado para los clips confirmados.")
        self.assertIn("el clip disponible", scope[0])
        self.assertIn("clips restantes conservarán sus ajustes iniciales", scope[0])
        self.assertEqual([{"file": CLIP, "revision": 3}], self.state["caption_updates"][0]["clips"])
        self.assertNotIn("cues", self.state["caption_updates"][0])
        self.until_text("#job-status", "Procesamiento finalizado · 2 de 2 clips disponibles")
        expect(self.page.locator('[data-clip-file="clip_02.mp4"]')).to_have_attribute("data-clip-status", "available")
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_ux42_switching_tools_keeps_the_open_editor_and_the_published_revision(self):
        sibling = "clip_02.mp4"
        self.prepare_progressive_fixture({CLIP: "available", sibling: "pending"})
        token = f"{CLIP}:3:" + "f" * 64
        base = f"/jobs/{JOB}/clips/{CLIP}"
        self.state.update(publications={token: self.publication_fixture(token)})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        clip = self.page.locator(f'[data-clip-file="{CLIP}"]')
        zip_selection = clip.get_by_role("checkbox", name="Incluir Clip 1 en ZIP")
        zip_selection.check()
        clip.get_by_role("button", name="Editar subtítulos").click()
        cue = self.page.locator("#clip-caption-cues textarea").first
        cue.fill("Una corrección sin guardar.")
        cue.evaluate("node => window.ux42Cue = node")
        prepare = self.page.locator("#clip-caption-advanced-tools")
        prepare.press("Enter")
        select = self.page.get_by_role("combobox", name="Herramienta activa")
        expect(self.page.locator("#advanced-unsaved")).to_be_visible()
        expect(self.page.locator("#advanced-source-version")).to_have_text("Versión guardada · revisión 3")
        select.press("End")
        publication = self.page.get_by_role("dialog", name="Preparar textos para publicar")
        expect(publication).to_be_visible()
        expect(select).to_be_focused()
        field = publication.locator("#publication-title")
        field.fill("Edición manual de publicación")
        self.page.route(f"**{base}?inline=true", lambda route: self.serve_webm(route, FRAMING_WEBM))
        player = self.page.locator("#advanced-source-video")
        player.evaluate("""async video => {
            window.ux42Player = video;
            video.muted = true;
            await video.play();
            video.currentTime = 0.2;
        }""")
        self.page.wait_for_function("() => window.ux42Player.readyState >= 2 && !window.ux42Player.seeking")
        player.evaluate("video => video.pause()")
        position = player.evaluate("video => video.currentTime")
        self.capture_activity("ux42-desktop")

        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.emulate_media(reduced_motion="reduce")
        select.select_option("audio")
        expect(publication).to_be_hidden()
        expect(self.page.locator("#advanced-unavailable")).to_contain_text("abrí el clip como borrador")
        self.state["clip_plan"][sibling] = "available"
        self.until_text("#job-status", "2 de 2 clips disponibles")
        select.press("End")
        expect(field).to_have_value("Edición manual de publicación")
        self.assertTrue(player.evaluate("video => video === window.ux42Player"))
        self.assertAlmostEqual(position, player.evaluate("video => video.currentTime"), places=2)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)
        player.scroll_into_view_if_needed()
        self.capture_activity("ux42-mobile")
        expect(self.page.locator("#advanced-controls dialog:visible")).to_have_count(1)
        self.page.locator("#advanced-back").press("Enter")
        expect(prepare).to_be_focused()
        expect(cue).to_have_value("Una corrección sin guardar.")
        self.assertTrue(cue.evaluate("node => node === window.ux42Cue"))
        expect(zip_selection).to_be_checked()
        self.assertEqual([], self.state["publication_requests"])
        self.assertEqual([], self.state["translation_requests"])

        prepare.press("Enter")
        select.press("End")
        expect(field).to_have_value("Edición manual de publicación")
        self.page.locator("#delete-project").click()
        self.page.locator("#project-delete-confirm").click()
        self.page.get_by_text("Proyecto eliminado de tu cuenta", exact=True).wait_for()
        expect(self.page.locator("#advanced-editor")).to_be_hidden()
        expect(self.page.locator("#advanced-controls dialog[open]")).to_have_count(0)
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_activity_library_queue_connection_and_reduced_motion(self):
        self.state.update(status="queued", other_project=True)
        held = []
        self.page.route("**/projects?*", lambda route: held.append(route), times=2)
        self.page.goto(ORIGIN + "/")
        placeholders = self.page.locator("#project-placeholders")
        expect(placeholders).to_be_visible()
        self.assertEqual("activity-shimmer", placeholders.locator("li").first.evaluate(
            "node => getComputedStyle(node).animationName"))
        self.capture_activity("library-desktop")
        self.handle(held.pop())

        project = self.page.get_by_role("link", name="Video de prueba")
        project.evaluate("node => window.projectLink = node")
        self.page.locator("#refresh-projects").click()
        expect(self.page.locator("#project-list")).to_have_attribute("aria-busy", "true")
        expect(placeholders).to_be_hidden()
        self.assertTrue(project.evaluate("node => node === window.projectLink"))
        self.handle(held.pop())
        project.focus()
        self.page.keyboard.press("Enter")
        queue = self.page.locator("#job-status")
        expect(queue).to_have_attribute("data-activity", "clock")
        expect(queue).to_have_text("Esperando para procesar…")
        expect(self.page.locator("#upload-progress")).to_be_hidden()
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.capture_activity("queue-mobile")
        self.page.emulate_media(reduced_motion="reduce")
        self.assertEqual("none", queue.evaluate("node => getComputedStyle(node, '::before').animationName"))
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)
        self.capture_activity("queue-reduced-motion")
        self.page.emulate_media(reduced_motion="no-preference")

        self.state["project_read_status"] = 503
        refresh = self.page.locator("#refresh-job")
        refresh.focus()
        self.page.keyboard.press("Enter")
        self.until_text("#job-connection", "último estado conocido")
        expect(queue).to_have_text("Esperando para procesar…")
        expect(self.page.locator("#job-error")).to_be_empty()
        expect(refresh).to_be_focused()
        self.assertEqual("none", queue.evaluate("node => getComputedStyle(node, '::before').animationName"))
        self.capture_activity("connection-mobile")

        self.state.pop("project_read_status")
        self.state["status"] = "transcribing"
        self.page.keyboard.press("Enter")
        expect(queue).to_have_attribute("data-activity", "audio")
        expect(self.page.locator("#job-connection")).to_be_empty()
        self.state["status"] = "completed"
        self.page.keyboard.press("Enter")
        self.until_text("#job-status", "Completado")
        expect(self.page.locator("#job-status[data-activity]")).to_have_count(0)
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_activity_upload_uses_confirmed_bytes_and_keeps_retry_identity(self):
        held = []
        size = CHUNK + 1024

        def hold_transfer(route):
            if route.request.method == "PUT" and route.request.headers["content-range"].startswith(f"bytes {CHUNK}-") and not held:
                held.append(route)
            else:
                route.fallback()

        self.page.route(GCS, hold_transfer)
        confirmation = []
        self.page.route("**/beta/uploads/*/start", lambda route: confirmation.append(route), times=1)
        self.state["fail_confirmation"] = True
        self.page.goto(ORIGIN + "/")
        self.until_text("#upload-limits", "MP4 y MOV")
        self.page.locator("#upload-video").set_input_files(
            {"name": "prueba.MOV", "mimeType": "video/quicktime", "buffer": bytes(size)})
        self.page.locator("#upload-submit").click()
        transfer = self.page.locator("#upload-progress")
        expect(transfer).to_be_visible()
        expect(transfer).to_have_attribute("value", str(CHUNK))
        expect(transfer).to_have_attribute("max", str(size))
        self.until_text("#upload-percent", "99 % transferido")
        self.assertEqual("P", self.page.locator("#upload-percent").evaluate("node => node.tagName"))
        self.capture_activity("transfer-desktop")
        self.page.get_by_role("link", name="Estilos y logos", exact=True).click()
        self.page.locator("#workspace-nav").get_by_role("link", name="Proyectos", exact=True).click()
        expect(transfer).to_have_attribute("value", str(CHUNK))

        self.handle_gcs(held[0])
        self.until_text("#upload-status", "Confirmando el video")
        expect(transfer).to_be_hidden()
        expect(self.page.locator("#upload-status")).to_have_attribute("data-activity", "ring")
        self.capture_activity("confirm-desktop")
        self.handle(confirmation.pop())
        self.until_text("#upload-status", "No se pudo confirmar la carga")
        expect(self.page.locator("#upload-status[data-activity]")).to_have_count(0)
        self.page.get_by_role("button", name="Reintentar confirmación").click()
        self.until_text("#job-status", "Esperando para procesar…")
        self.assertEqual(1, len(self.state["reservations"]))
        self.assertEqual(4, len(self.state["puts"]))
        self.assertEqual(2, len(self.state["starts"]))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_activity_late_list_preserves_newer_status_and_deleted_projects(self):
        self.state.update(status="queued", other_project=True)
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.until_text("#job-status", "Esperando para procesar")
        self.until_text("#project-list", "Video de prueba")
        held = []
        self.page.route("**/projects?*", lambda route: held.append(route), times=1)
        self.page.locator("#workspace-nav").get_by_role("link", name="Proyectos", exact=True).click()
        with self.page.expect_request("**/projects?*"):
            self.page.locator("#refresh-projects").click()
        stale = {"projects": [{"id": JOB, "status": "queued", "title": "Video de prueba"},
                              {"id": OTHER_JOB, "status": "completed", "title": "Otro video"}], "has_more": False}
        self.state["status"] = "completed"
        self.page.get_by_role("link", name="Video de prueba").click()
        self.until_text("#job-status", "Completado")
        held.pop().fulfill(json=stale)
        expect(self.page.locator("#project-list[aria-busy]")).to_have_count(0)
        expect(self.page.locator(f'[data-project-id="{JOB}"] p')).to_have_text("Completado")

        pending_detail = []
        self.page.route(f"**/jobs/{JOB}", lambda route: pending_detail.append(route), times=1)
        with self.page.expect_request(f"**/jobs/{JOB}"):
            self.page.locator("#refresh-job").click()
        self.page.locator("#delete-project").click()
        self.page.locator("#project-delete-confirm").click()
        self.page.get_by_text("Proyecto eliminado de tu cuenta", exact=True).wait_for()
        pending_detail.pop().fulfill(json={"id": JOB, "status": "completed", "clips": []})
        expect(self.page.locator("#workspace-detail")).to_be_hidden()
        expect(self.page.get_by_role("link", name="Video de prueba")).to_have_count(0)
        expect(self.page.get_by_role("link", name="Otro video")).to_be_visible()
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def capture_activity(self, name):
        folder = os.environ.get("CLIPFORGE_ACTIVITY_CAPTURES")
        if folder:
            self.page.screenshot(path=Path(folder) / (name + ".png"))

    def test_creator_resumable_upload_reactivation_and_reload(self):
        self.page.goto(ORIGIN + "/")
        self.until_text("#upload-limits", "16 MiB")
        self.assertEqual(0, self.page.locator("#feedback, #admin-feedback").count())
        field = self.page.locator("#upload-video")
        field.evaluate("""(input, maximum) => {
            const transfer = new DataTransfer();
            transfer.items.add(new File([new Uint8Array(maximum + 1)], 'grande.mp4', {type: 'video/mp4'}));
            input.files = transfer.files;
            input.dispatchEvent(new Event('change'));
        }""", MAX_SIZE)
        self.until_text("#upload-status", "supera el máximo")
        self.assertEqual([], self.state["reservations"])
        size = CHUNK + 10
        field.set_input_files({"name": "valido.mp4", "mimeType": "video/mp4", "buffer": bytes(size)})
        self.page.locator("#upload-submit").click()
        self.until_text("#upload-status", "Video guardado")
        self.until_text("#job-status", "Esperando para procesar")
        self.assertEqual([("PUT", "bytes 0-" + str(CHUNK - 1) + "/" + str(size), False),
                          ("PUT", "bytes " + str(CHUNK) + "-" + str(size - 1) + "/" + str(size), False),
                          ("PUT", "bytes */" + str(size), False),
                          ("PUT", "bytes " + str(CHUNK) + "-" + str(size - 1) + "/" + str(size), False)],
                         self.state["puts"])
        self.assertEqual(1, len(self.state["reservations"]))
        key, body = self.state["reservations"][0]
        self.assertRegex(key, r"^[a-f0-9-]{36}$")
        self.assertEqual({"filename": "valido.mp4", "bytes": size, "burn_subtitles": True}, body)
        self.assertTrue(self.page.evaluate("() => !JSON.stringify(localStorage).includes('storage.googleapis.com')"))

        self.page.locator("#start-existing").click()
        self.until_text("#job-status", "volver a intentar")
        self.assertEqual([f"/beta/uploads/{JOB}/start"] * 2, self.state["starts"])
        self.state["status"] = "completed"
        self.page.reload()
        self.until_text("#job-status", "Completado")
        self.assertEqual(f"/jobs/{JOB}/clips/{CLIP}?inline=true", self.page.locator("#clip-list video").get_attribute("src"))
        download = self.page.get_by_role("link", name="Descargar Clip 1 en MP4")
        self.assertEqual(f"/jobs/{JOB}/clips/{CLIP}", download.get_attribute("href"))
        self.assertEqual(0, self.page.locator("#feedback, #feedback-job, #admin-feedback").count())
        self.assertTrue(self.page.locator("#start-existing").is_hidden())
        self.assertTrue(self.page.locator("#retry-job").is_hidden())
        self.assertTrue(self.page.locator("#delete-project").is_visible())
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_manual_upload_resume_keeps_the_reserved_storage_session(self):
        self.state["manual_resume"] = True
        self.page.goto(ORIGIN + "/")
        self.until_text("#upload-limits", "16 MiB")
        size = CHUNK + 10
        self.page.locator("#upload-video").set_input_files(
            {"name": "reanudar.mp4", "mimeType": "video/mp4", "buffer": bytes(size)})
        self.page.locator("#upload-submit").click()
        self.until_text("#upload-status", "se interrumpió")
        self.page.get_by_role("button", name="Reanudar carga").click()
        self.until_text("#job-status", "Esperando para procesar")
        self.assertEqual(1, len(self.state["reservations"]))
        self.assertEqual(1, len(self.state["starts"]))
        self.assertEqual([f"bytes */{size}", f"bytes {CHUNK}-{size - 1}/{size}"],
                         [item[1] for item in self.state["puts"][-2:]])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_mov_selection_and_confirmation_retry_keep_the_original_transfer(self):
        for browser_mime in ("video/quicktime", ""):
            with self.subTest(browser_mime=browser_mime):
                self.state.update(short_upload=True, fail_confirmation=True, puts=[], starts=[], reservations=[], upload_mimes=[])
                self.page.goto(ORIGIN + "/")
                field = self.page.locator("#upload-video")
                self.until_text("#upload-limits", "MP4 y MOV")
                self.assertIn(".mov", field.get_attribute("accept"))
                field.set_input_files({"name": "otro.avi", "mimeType": "video/x-msvideo", "buffer": b"avi"})
                self.page.locator("#upload-submit").click()
                self.until_text("#upload-status", "Selecciona un MP4 o MOV")
                self.assertEqual([], self.state["reservations"])
                field.evaluate("""(input, mime) => {
                    const selection = new DataTransfer();
                    selection.items.add(new File(["fixture"], "Voz.MOV", {type: mime}));
                    input.files = selection.files;
                    input.dispatchEvent(new Event("change", {bubbles: true}));
                }""", browser_mime)
                self.assertEqual(browser_mime, field.evaluate("input => input.files[0].type"))
                self.until_text("#upload-file-name", "Voz.MOV")
                self.until_text("#upload-status", "Listo para subir")
                self.page.get_by_role("link", name="Estilos y logos").click()
                self.page.locator("#workspace-nav").get_by_role("link", name="Proyectos").click()
                self.until_text("#upload-file-name", "Voz.MOV")
                self.page.locator("#upload-submit").click()
                self.until_text("#upload-status", "No se pudo confirmar la carga")
                expect(self.page.locator("#upload-pending-project")).to_be_visible()
                self.page.get_by_role("button", name="Reintentar confirmación").click()
                self.until_text("#job-status", "Esperando para procesar")
                self.assertEqual(["video/quicktime"], self.state["upload_mimes"])
                self.assertEqual(1, len(self.state["reservations"]))
                self.assertEqual(2, len(self.state["starts"]))
                self.assertEqual("Voz.MOV", self.state["reservations"][0][1]["filename"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_storage_resume_without_range_header(self):
        self.state["hide_range"] = True
        self.page.goto(ORIGIN + "/")
        self.until_text("#upload-limits", "16 MiB")
        size = CHUNK + 10
        self.page.locator("#upload-video").set_input_files(
            {"name": "respaldo.mp4", "mimeType": "video/mp4", "buffer": bytes(size)}
        )
        self.page.locator("#upload-burn-subtitles").uncheck()
        self.page.locator("#upload-submit").click()
        self.until_text("#upload-status", "Video guardado")
        self.assertEqual([("PUT", f"bytes 0-{CHUNK - 1}/{size}", False),
                          ("PUT", f"bytes */{size}", False),
                          ("PUT", f"bytes {CHUNK}-{size - 1}/{size}", False)], self.state["puts"])
        self.assertEqual(1, len(self.state["reservations"]))
        self.assertFalse(self.state["reservations"][0][1]["burn_subtitles"])
        self.assertEqual(1, len(self.state["starts"]))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_automatic_clip_subtitle_download_and_saved_clip_style(self):
        style = {"burn_subtitles": True, "subtitle_font_size": 52, "subtitle_color": "#FFFFFF",
                 "subtitle_position": "bottom", "subtitle_outline": 3}
        base = f"/jobs/{JOB}/clips/{CLIP}"
        variant = f"/jobs/{JOB}/exports/{CAPTION}/files/clip"
        self.state.update(status="completed", caption={
            "start": 392.0, "end": 421.5, "duration": 29.5, "cues": self.cue_fixture(),
            "style": style.copy(), "revision": 0, "status": "completed",
            "output": {"id": "f" * 64, "mp4": base, "srt": base + "/subtitles/srt",
                       "vtt": base + "/subtitles/vtt", "burn_subtitles": True},
        }, project_caption={"style": style.copy(), "revision": 0})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        card = self.page.locator("#clip-list article")
        srt = card.get_by_role("link", name="Descargar SRT")
        srt.wait_for()
        self.assertEqual(base + "/subtitles/srt", srt.get_attribute("href"))
        self.assertEqual(base + "/subtitles/vtt",
                         card.get_by_role("link", name="Descargar WebVTT").get_attribute("href"))
        self.assertTrue(self.page.locator("#clip-caption-editor").is_hidden())
        card.get_by_role("button", name="Editar subtítulos").click()
        editor = self.page.locator("#clip-caption-form")
        editor.wait_for()
        self.until_text("#clip-caption-range", "392.000–421.500")
        self.assertEqual("1", editor.locator('[data-field="start"]').input_value())
        editor.locator('[data-field="start"]').fill("1.250")
        editor.locator("textarea").fill("Texto del recorte.")
        self.page.locator("#clip-caption-size").fill("76")
        self.page.locator("#clip-caption-color").fill("#edad42")
        self.page.locator("#clip-caption-position").select_option("top")
        self.page.locator("#clip-caption-edge").fill("6")
        self.page.locator("#clip-caption-save").click()
        self.until_text("#clip-caption-status", "en cola")
        saved = self.state["caption"]
        self.assertEqual((1.25, "Texto del recorte."), (saved["cues"][0]["start"], saved["cues"][0]["text"]))
        self.assertEqual((76, "#EDAD42", "top", 6), tuple(saved["style"][key] for key in
            ("subtitle_font_size", "subtitle_color", "subtitle_position", "subtitle_outline")))
        saved.update(status="completed", output={"id": CAPTION, "mp4": variant + ".mp4",
                                                 "srt": variant + ".srt", "vtt": variant + ".vtt",
                                                 "burn_subtitles": True})
        self.page.wait_for_function("""expected => document.querySelector('#clip-caption-preview')
                                     .getAttribute('src') === expected""", arg=variant + ".mp4?inline=true")
        self.assertEqual(base, card.get_by_role("link", name="MP4 inicial").get_attribute("href"))
        self.assertEqual(variant + ".srt", srt.get_attribute("href"))
        self.page.locator("#clip-caption-size").fill("88")
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.locator("#clip-caption-apply-all").click()
        self.until_text("#clip-caption-status", "Estilo del proyecto guardado")
        self.assertEqual(88, self.state["project_caption"]["style"]["subtitle_font_size"])
        self.assertEqual("Texto del recorte.", self.state["caption"]["cues"][0]["text"])
        self.page.reload()
        card.get_by_role("button", name="Editar subtítulos").click()
        editor.wait_for()
        self.assertEqual("88", self.page.locator("#clip-caption-size").input_value())
        self.assertEqual("Texto del recorte.", editor.locator("textarea").input_value())
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_zip_preflight_download_and_invalidate_only_selected_revision(self):
        base = f"/jobs/{JOB}/clips/{CLIP}"
        other = "clip_02.mp4"
        self.state.update(status="completed", caption={
            "start": 392, "end": 421.5, "duration": 29.5, "revision": 3, "status": "completed",
            "output": {"id": "f" * 64, "mp4": base, "burn_subtitles": True},
        }, sibling_clip={
            "file": other, "start": 10, "end": 30,
            "captions": {"revision": 1, "status": "completed",
                         "output": {"id": "e" * 64, "mp4": f"/jobs/{JOB}/clips/{other}", "burn_subtitles": True}},
        })
        self.page.goto(ORIGIN + "/?job=" + JOB)
        button = self.page.locator("#clip-zip-download")
        expect(button).to_be_disabled()
        self.page.get_by_role("checkbox", name="Incluir Clip 1 en ZIP", exact=True).check()
        expected = {"selection": [f"{CLIP}:3:" + "f" * 64]}
        self.state["zip_stale"] = True
        button.click()
        self.until_text("#clip-zip-status", "La edición cambió.")
        self.assertEqual([{**expected, "inspect": ["1"]}], self.state["zip_requests"])
        self.state["zip_stale"] = False
        self.page.evaluate("""() => {
            document.addEventListener('click', event => {
                if (event.target instanceof HTMLAnchorElement && event.target.download) {
                    event.preventDefault();
                    window.zipLink = {href: event.target.href, name: event.target.download};
                }
            }, {capture: true});
        }""")
        button.click()
        self.until_text("#clip-zip-status", "Descarga iniciada para 1 clip.")
        link = self.page.evaluate("window.zipLink")
        self.assertEqual("clipforge-clips.zip", link["name"])
        parsed = urlsplit(link["href"])
        self.assertEqual((f"/jobs/{JOB}/clips.zip", expected), (parsed.path, parse_qs(parsed.query)))
        self.assertEqual([expected | {"inspect": ["1"]}, expected | {"inspect": ["1"]}], self.state["zip_requests"])
        self.state["caption"]["revision"] = 4
        self.page.locator("#refresh-job").click()
        self.until_text("#clip-zip-status", "Un clip cambió de versión")
        expect(button).to_be_disabled()
        expect(self.page.get_by_role("checkbox", name="Incluir Clip 2 en ZIP", exact=True)).not_to_be_checked()
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_zip_joins_exact_automatic_manual_and_editorial_selections(self):
        automatic = f"{CLIP}:3:" + "f" * 64
        manual = f"export:{EXPORT}:7"
        old_export, current_export, pending_export = "4" * 32, "5" * 32, "6" * 32
        editorial = f"export:{current_export}:10"
        self.state.update(status="completed", other_project=True, caption={
            "start": 392, "end": 421.5, "duration": 29.5, "revision": 3, "status": "completed",
            "output": {"id": "f" * 64, "mp4": f"/jobs/{JOB}/clips/{CLIP}", "burn_subtitles": True},
        }, manual={"id": EXPORT, "clip_file": "manual.mp4", "status": "completed",
                   "start": 1, "end": 10, "archive_selection": manual, "archive_files": ["mp4", "srt"]})
        for revision, variant, status in ((1, old_export, "completed"), (2, current_export, "completed"),
                                          (3, pending_export, "queued")):
            self.state["approved"][revision] = {
                "id": variant, "title": "El mismo recorte", "draft_id": DRAFT, "draft_revision": revision,
                "status": status, "options": {"burn_subtitles": True}, "cues": self.cue_fixture(),
                "archive_selection": f"export:{variant}:10", "archive_files": ["mp4", "vtt"],
            }
        self.page.goto(ORIGIN + "/?job=" + JOB)
        automatic_box = self.page.get_by_role("checkbox", name="Incluir Clip 1 en ZIP", exact=True)
        automatic_box.check()
        open_project_section(self.page, "#mvp-editor")
        manual_panel = self.page.locator("#mvp-heading")
        manual_card = self.page.locator(f'#mvp-results [data-export-id="{EXPORT}"]')
        manual_box = manual_card.get_by_role("checkbox", name="Incluir clip manual 1.00–10.00 s en ZIP")
        manual_box.check()
        expect(manual_card.get_by_role("link", name="Subtítulos SRT")).to_be_visible()
        expect(manual_card.get_by_role("link", name="Subtítulos VTT")).to_have_count(0)
        open_project_section(self.page, "#editorial")
        results = self.page.locator("#editorial-exports")
        old_box = results.locator(f'[data-archive-id="{old_export}"]')
        current_card = results.locator(f'[data-export-id="{current_export}"]')
        current_box = current_card.get_by_role("checkbox", name="Incluir El mismo recorte · revisión 2 en ZIP")
        expect(old_box).to_be_visible()
        expect(results.locator(f'[data-archive-id="{pending_export}"]')).to_have_count(0)
        expect(current_card.get_by_role("link", name="Descargar SRT")).to_have_count(0)
        expect(current_card.get_by_role("link", name="Descargar VTT")).to_be_visible()
        current_box.check()
        expect(old_box).not_to_be_checked()
        open_project_section(self.page, "#project-clips")
        self.until_text("#clip-zip-status", "3 clips seleccionados.")

        self.page.evaluate("""() => {
            document.addEventListener('click', event => {
                if (event.target instanceof HTMLAnchorElement && event.target.download) {
                    event.preventDefault();
                    window.zipLink = event.target.href;
                }
            }, {capture: true});
        }""")
        self.page.locator("#clip-zip-download").click()
        self.until_text("#clip-zip-status", "Descarga iniciada para 3 clips.")
        expected = {"selection": [automatic, manual, editorial]}
        self.assertEqual([{**expected, "inspect": ["1"]}], self.state["zip_requests"])
        parsed = urlsplit(self.page.evaluate("window.zipLink"))
        self.assertEqual((f"/jobs/{JOB}/clips.zip", expected), (parsed.path, parse_qs(parsed.query)))

        self.state["manual"]["archive_selection"] = f"export:{EXPORT}:8"
        open_project_section(self.page, "#mvp-editor")
        manual_panel.click()
        expect(manual_card).to_have_count(0)
        manual_panel.click()
        expect(manual_box).not_to_be_checked()
        self.until_text("#clip-zip-status", "Un clip cambió de versión")
        expect(current_card.locator(f'input[data-archive-id="{current_export}"]')).to_be_checked()
        open_project_section(self.page, "#project-clips")
        expect(automatic_box).to_be_checked()
        self.page.locator("#clip-zip-download").click()
        self.until_text("#clip-zip-status", "Descarga iniciada para 2 clips.")
        self.assertEqual({"inspect": ["1"], "selection": [automatic, editorial]}, self.state["zip_requests"][-1])

        self.page.get_by_role("link", name="Volver a Proyectos").click()
        self.page.get_by_role("link", name="Otro video").click()
        expect(self.page.locator("#clip-zip-actions")).to_be_hidden()
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    @staticmethod
    def publication_fixture(selection, *, title="Agua de lluvia", kind="automatic", has_content=True):
        return {"selection": selection, "target": {"kind": kind, "title": title, "title_source": "export_title",
                                                    "start": 8, "end": 28, "language": "es",
                                                    "has_content": has_content, "context_source": "subtitles"},
                "provider": {"configured": True, "provider": "openai", "model": "fixture-model",
                             "destination": "https://example.test/responses"},
                "saved": None, "suggestion": None, "reusable": []}

    def test_publication_consent_replay_manual_edits_copy_download_and_reload(self):
        selection = f"{CLIP}:3:" + "f" * 64
        other = "clip_02.mp4"
        second = f"{other}:1:" + "e" * 64
        self.state.update(status="completed", interrupt_publication_receipt=True, caption={
            "start": 8, "end": 28, "duration": 20, "revision": 3, "status": "completed",
            "output": {"id": "f" * 64, "mp4": f"/jobs/{JOB}/clips/{CLIP}", "burn_subtitles": True},
        }, sibling_clip={"file": other, "start": 50, "end": 70, "captions": {
            "revision": 1, "status": "completed",
            "output": {"id": "e" * 64, "mp4": f"/jobs/{JOB}/clips/{other}", "burn_subtitles": True},
        }}, publications={selection: self.publication_fixture(selection),
                          second: self.publication_fixture(second, title="Freno de bicicleta")})
        self.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=ORIGIN)
        self.page.goto(ORIGIN + "/?job=" + JOB)
        card = self.page.locator(f'[data-clip-file="{CLIP}"]')
        action = card.get_by_role("button", name="Preparar textos para publicar", exact=True)
        action.click()
        form = self.page.locator("#publication-form")
        expect(form).to_be_visible()
        title = self.page.locator("#publication-title")
        description = self.page.locator("#publication-description")
        tags = self.page.locator("#publication-hashtags")
        expect(title).to_have_value("Agua de lluvia")
        language = self.page.get_by_role("combobox", name="Idioma de los textos")
        options = [("auto", "Idioma del clip"), ("es", "Español"), ("en", "Inglés"), ("pt", "Portugués"),
                   ("fr", "Francés"), ("it", "Italiano"), ("de", "Alemán")]
        self.assertEqual([list(option) for option in options], language.locator("option").evaluate_all(
            "options => options.map(option => [option.value, option.label])"))
        expect(language).to_have_value("es")
        expect(self.page.locator("#publication-language-help")).to_have_text(
            "Elegí el idioma de los títulos, la descripción y los hashtags.")
        description.fill("Texto manual antes de solicitar sugerencias.")
        self.page.locator("#publication-save").click()
        expect(self.page.locator("#publication-saved")).to_contain_text("Revisión 1")
        self.assertEqual([], self.state["publication_requests"])
        self.page.locator("#publication-preview").click()
        expect(self.page.locator("#publication-payload")).to_contain_text("agua de lluvia para regar.")
        expect(self.page.locator("#publication-destination")).to_contain_text("fixture-model")
        generate = self.page.locator("#publication-generate")
        expect(generate).to_be_disabled()
        consent = self.page.locator("#publication-consent")
        consent.check()
        self.page.locator("#publication-instructions").fill("Mencioná el riego.")
        expect(self.page.locator("#publication-consent-panel")).to_be_hidden()
        self.page.locator("#publication-preview").click()
        consent.check()
        language.press("ArrowDown")
        expect(language).to_have_value("en")
        expect(self.page.locator("#publication-language-note")).to_have_text(
            "Cambiar el idioma no traduce los textos actuales.")
        expect(self.page.locator("#publication-consent-panel")).to_be_hidden()
        expect(consent).not_to_be_checked()
        expect(description).to_have_value("Texto manual antes de solicitar sugerencias.")
        self.assertEqual([], self.state["publication_requests"])
        language.press("ArrowUp")
        expect(language).to_have_value("es")
        self.page.locator("#publication-preview").click()
        consent.check()
        expect(self.page.locator("#publication-destination")).to_contain_text("Español")
        generate.click()
        expect(self.page.locator("#publication-ai-status")).to_contain_text("Respuesta interrumpida")
        generate.click()
        expect(self.page.locator("#publication-ai-status")).to_contain_text("Preparando sugerencias")
        first, replay = self.state["publication_requests"]
        self.assertEqual(first, replay)
        self.assertTrue(first["consent"])
        self.assertFalse(first["new_attempt"])
        self.assertEqual(("es", "Mencioná el riego."), (first["language"], first["instructions"]))
        description.fill("Edición manual durante la generación.")
        language.press("ArrowDown")
        expect(language).to_have_value("en")
        expect(self.page.locator("#publication-ai-status")).to_contain_text("Preparando sugerencias en Español")
        self.page.locator("#publication-save").click()
        expect(self.page.locator("#publication-saved")).to_contain_text("Revisión 2")
        self.assertEqual("en", self.state["publication_writes"][-1]["language"])
        self.state["publications"][selection]["suggestion"].update(
            status="completed", titles=["Agua para el huerto", "Recolección de lluvia", "Riego sencillo"],
            description="Guardamos la lluvia para el huerto.", hashtags=["#Huerto", "#Lluvia"],
        )
        expect(self.page.locator("#publication-suggestion-language")).to_have_text(
            "Sugerencias generadas en Español. Elegí ese idioma para verlas.", timeout=8000)
        expect(self.page.locator("#publication-suggestions")).to_be_hidden()
        expect(description).to_have_value("Edición manual durante la generación.")
        expect(language).to_have_value("en")
        language.press("ArrowUp")
        expect(self.page.locator("#publication-suggestions")).to_be_visible()
        self.page.locator('[data-publication-title-option="1"]').click()
        expect(title).to_have_value("Recolección de lluvia")
        self.page.locator("#publication-use-description").click()
        self.page.locator("#publication-use-hashtags").click()
        description.fill("Recolectamos lluvia para el huerto.")
        expect(tags).to_have_value("#Huerto #Lluvia")
        self.page.locator("#publication-copy-title").click()
        expect(self.page.locator("#publication-status")).to_have_text("Texto copiado.")
        self.assertEqual("Recolección de lluvia", self.page.evaluate("navigator.clipboard.readText()"))
        self.page.locator("#publication-save").click()
        expect(self.page.locator("#publication-saved")).to_contain_text("Revisión 3")
        self.assertEqual("8" * 32, self.state["publication_writes"][-1]["suggestion_id"])
        download = self.page.locator("#publication-download")
        expect(download).to_have_attribute("download", "publicacion.txt")
        downloaded = download.evaluate("""async link => {
            const response = await fetch(link.href);
            return [response.status, response.headers.get('content-disposition'), await response.text()];
        }""")
        self.assertEqual([200, 'attachment; filename="publicacion.txt"',
                          "Recolección de lluvia\nRecolectamos lluvia para el huerto.\n#Huerto #Lluvia"], downloaded)
        self.page.reload()
        action.click()
        expect(title).to_have_value("Recolección de lluvia")
        expect(description).to_have_value("Recolectamos lluvia para el huerto.")
        expect(self.page.locator("#publication-saved")).to_contain_text("Revisión 3")
        expect(language).to_have_value("es")
        language.press("ArrowDown")
        expect(language).to_have_value("en")
        expect(title).to_have_value("Recolección de lluvia")
        expect(description).to_have_value("Recolectamos lluvia para el huerto.")
        expect(tags).to_have_value("#Huerto #Lluvia")
        self.page.locator("#publication-preview").click()
        consent.check()
        expect(self.page.locator("#publication-destination")).to_contain_text("Inglés")
        expect(self.page.locator("#publication-payload")).to_contain_text('"language": "en"')
        self.assertEqual("en", self.state["publication_previews"][-1]["language"])
        generate.click()
        expect(self.page.locator("#publication-ai-status")).to_contain_text("Preparando sugerencias en Inglés")
        self.assertEqual("en", self.state["publication_requests"][-1]["language"])
        self.page.locator("#publication-save").click()
        expect(self.page.locator("#publication-saved")).to_contain_text("Revisión 4")
        self.page.locator("#publication-close").click()
        action.click()
        expect(language).to_have_value("en")
        expect(tags).to_have_value("#Huerto #Lluvia")
        self.page.locator("#publication-close").click()
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.locator(f'[data-clip-file="{other}"]').get_by_role(
            "button", name="Preparar textos para publicar", exact=True).click()
        expect(title).to_have_value("Freno de bicicleta")
        expect(self.page.locator("#publication-download")).to_be_hidden()
        self.assertTrue(self.page.locator("#publication-dialog").evaluate(
            "dialog => dialog.clientWidth >= dialog.scrollWidth && dialog.getBoundingClientRect().right <= innerWidth"))
        language.press("Home")
        for index, (code, _) in enumerate(options):
            if index:
                language.press("ArrowDown")
            expect(language).to_have_value(code)
            expect(language).to_be_focused()
        self.assertEqual(3, len(self.state["publication_requests"]))
        self.assertEqual(4, len(self.state["publication_previews"]))
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.locator("#publication-close").click()
        self.state["publications"][second]["saved"] = {
            "revision": 1, "language": "pt-br", "title": "Freio", "description": "", "hashtags": [],
        }
        self.page.locator(f'[data-clip-file="{other}"]').get_by_role(
            "button", name="Preparar textos para publicar", exact=True).click()
        expect(language).to_have_value("pt-br")
        expect(language.locator("option:checked")).to_contain_text("(pt-br)")
        expect(language.locator("option")).to_have_count(8)
        expect(title).to_have_value("Freio")
        title.fill("Freios")
        self.page.locator("#publication-save").click()
        expect(self.page.locator("#publication-saved")).to_contain_text("Revisión 2")
        self.assertEqual("pt-br", self.state["publication_writes"][-1]["language"])
        self.assertEqual(3, len(self.state["publication_requests"]))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def pause_api(self, path, request):
        fixture = self.state["pause_fixture"]
        method = request.method
        review = fixture["review"]
        render = fixture["render"]
        review_path = "/" + review["id"]
        render_path = review_path + "/renders/" + render["id"]
        if not path and method == "GET":
            return {"sources": [review["source"]], "reviews": [review] if fixture["analysis_requests"] else []}, 200
        if not path and method == "POST":
            fixture["analysis_requests"].append(request.post_data_json)
            return {**review, "status": "queued", "candidates": []}, 202
        if path == review_path and method == "GET":
            return {**review, "renders": [render] if fixture["render_requests"] else []}, 200
        if path == review_path + "/renders" and method == "POST":
            fixture["render_requests"].append(request.post_data_json)
            return {**render, "status": "queued", "preview_url": None}, 202
        if path == render_path and method == "GET":
            return render, 200
        if path == render_path + "/approve" and method == "POST":
            fixture["approve_requests"].append(request.post_data_json)
            origin = {"source": review["source"], "review_id": review["id"], "render_id": render["id"], "plan": []}
            item = {"id": "a" * 32, "title": "Variante E03", "draft_revision": 1, "status": "completed",
                    "options": {}, "cues": [], "duration": render["duration"], "pause_origin": origin,
                    "archive_selection": "export:" + "a" * 32 + ":1", "archive_files": ["mp4", "srt", "vtt"]}
            self.state["approved"][1] = item
            render["saved_export"] = {"id": item["id"], "revision": 1}
            return render, 200
        self.fail("Unexpected E03 browser request " + method + " " + path)

    def test_review_pauses_pins_source_protects_original_and_reopens_exact_render(self):
        self.store_draft(title="Recorte guardado", start=0, end=8,
                         cues=[{"start": 0, "end": 2, "text": "Frase del original."}])
        source = {"kind": "draft", "id": DRAFT, "revision": 1, "title": "Recorte guardado", "start": 0, "end": 8}
        review_id, render_id = "9" * 32, "8" * 32
        preview = f"/jobs/{JOB}/pause-reviews/{review_id}/renders/{render_id}/preview"
        fixture = {"analysis_requests": [], "render_requests": [], "approve_requests": [],
                   "review": {"id": review_id, "source": source, "status": "completed", "candidates": [
                       {"id": "p1", "start": 1.2, "end": 1.8, "duration": .6, "listen_start": .2, "listen_end": 2.3},
                       {"id": "p2", "start": 3.0, "end": 3.4, "duration": .4, "listen_start": 2.7, "listen_end": 4},
                   ]},
                   "render": {"id": render_id, "status": "completed", "pause_ids": ["p1"],
                              "duration": 7.4, "preview_url": preview, "saved_export": None}}
        self.state.update(status="completed", framing_source=FRAMING_WEBM, pause_fixture=fixture)
        self.page.set_viewport_size({"width": 375, "height": 760})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        self.editor_tool("editorial-draft-form", "captions")
        source_text = self.page.locator("#editorial-cues textarea").first
        source_text.fill("Cambio sin guardar.")
        self.page.locator("#editorial-pauses").click()
        expect(self.page.locator("#pause-source-note")).to_contain_text("cambios sin guardar")
        self.page.locator("#pause-analyze").click()
        first = self.page.locator('[data-pause-candidate="p1"]')
        other = self.page.locator('[data-pause-candidate="p2"]')
        prepare = self.page.locator("#pause-render")
        expect(first).not_to_be_checked()
        expect(other).not_to_be_checked()
        expect(prepare).to_be_disabled()
        self.assertEqual([{"source": {"kind": "draft", "id": DRAFT, "revision": 1}}], fixture["analysis_requests"])
        self.page.locator('[data-pause-listen="p1"]').click()
        expect(self.page.locator("#pause-original")).to_have_attribute("src", f"/jobs/{JOB}/source")
        expect(self.page.locator("#pause-listen-range")).to_contain_text("del original")
        self.page.wait_for_function("""() => {
            const media = document.querySelector('#pause-original');
            return media.readyState >= 2 && !media.seeking && media.currentTime >= .19;
        }""", timeout=3500)
        first.check()
        expect(self.page.locator("#pause-duration")).to_have_text("Original · 8,00 s · Resultado · 7,40 s")
        prepare.click()
        approve = self.page.locator("#pause-approve")
        expect(self.page.locator("#pause-preview")).to_have_attribute("src", preview)
        expect(approve).to_be_visible()
        other.check()
        expect(approve).to_be_hidden()
        expect(self.page.locator("#pause-preview")).not_to_have_attribute("src", preview)
        other.uncheck()
        expect(self.page.locator("#pause-preview")).to_have_attribute("src", preview)
        self.assertTrue(self.page.locator("#pause-dialog").evaluate(
            "dialog => dialog.getBoundingClientRect().right <= innerWidth && dialog.scrollWidth <= dialog.clientWidth + 1"))
        approve.click()
        expect(self.page.locator("#pause-open")).to_be_visible()
        self.assertEqual([{"pause_ids": ["p1"]}], fixture["render_requests"])
        self.assertEqual([{}], fixture["approve_requests"])
        self.page.locator("#pause-open").click()
        expect(self.page.locator("[data-pause-variant]")).to_be_visible()
        expect(source_text).to_have_value("Cambio sin guardar.")
        self.page.reload()
        open_project_section(self.page, "#editorial")
        self.page.locator("[data-pause-settings]").click()
        expect(first).to_be_checked()
        expect(other).not_to_be_checked()
        expect(self.page.locator("#pause-open")).to_be_visible()
        self.page.locator("#pause-original-open").click()
        expect(source_text).to_have_value("Frase del original.")
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.state["publication_requests"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def audio_api(self, root, suffix, request):
        fixture = self.state["audio_fixture"]
        source = fixture["source"]
        method = request.method
        if not suffix and method == "GET":
            self.assertEqual({"source_id": [source["id"]], "revision": [str(source["revision"])]},
                             parse_qs(urlsplit(request.url).query))
            return {"source": source, "edits": list(fixture["edits"].values())}, 200
        if not suffix and method == "POST":
            body = request.post_data_json
            fixture["prepared"].append(body)
            self.assertEqual((source["id"], source["revision"]), (body["source_id"], body["revision"]))
            settings = {key: body[key] for key in ("level_volume", "reduce_noise")}
            index = int(settings["level_volume"]) + 2 * int(settings["reduce_noise"])
            edit_id = str(3 + index) * 32
            result = f"{root}/{edit_id}/preview"
            fixture["media"].add(result)
            unchanged = not any(settings.values())
            edit = {"id": edit_id, "source": source, "settings": settings, "status": "completed" if unchanged else "queued",
                    "preview_url": result if unchanged else None, "source_only": unchanged,
                    "saved_export": {"id": source["id"], "revision": source["revision"]} if unchanged else None}
            if body.get("retry"):
                self.assertEqual("failed", fixture["edits"][edit_id]["status"])
                fixture["edits"][edit_id] = edit
            fixture["edits"].setdefault(edit_id, edit)
            return fixture["edits"][edit_id], 202
        edit_id = suffix.split("/")[1]
        edit = fixture["edits"][edit_id]
        if suffix == "/" + edit_id and method == "GET":
            if edit["status"] == "queued" and fixture.pop("fail_next", False):
                edit.update(status="failed", error="No se pudo preparar la comparación.")
            elif edit["status"] == "queued":
                edit.update(status="running", stage="analyzing")
            elif edit.get("stage") == "analyzing":
                edit.update(stage="preparing")
            elif edit.get("stage") == "preparing":
                edit.update(status="completed", stage=None, preview_url=f"{root}/{edit_id}/preview")
            return edit, 200
        if suffix == "/" + edit_id + "/approve" and method == "POST":
            self.assertEqual({}, request.post_data_json)
            self.assertEqual("completed", edit["status"])
            fixture["approved"].append(edit_id)
            base = fixture["export"]
            self.state["approved"][edit_id] = {
                **base, "id": edit_id, "title": base["title"] + " · Audio", "archive_kind": "audio",
                "clip_file": "audio_" + edit_id[:8] + ".mp4",
                "archive_selection": f"export:{edit_id}:1",
                "audio_origin": {"edit_id": edit_id, "source": source, "settings": edit["settings"], "profile": "fixture"},
            }
            edit["saved_export"] = {"id": edit_id, "revision": 1}
            return edit, 200
        self.fail("Unexpected E04 browser request " + method + " " + suffix)

    def test_audio_compares_at_one_position_and_reopens_the_exact_paused_source(self):
        export_id = "2" * 32
        original_path = f"/jobs/{JOB}/exports/{export_id}/files/clip.mp4"
        source = {"id": export_id, "revision": 1, "title": "Versión con pausas recortadas", "duration": 1.2,
                  "media_url": original_path + "?inline=true"}
        source_export = {"id": export_id, "status": "completed", "draft_revision": 1,
                         "start": 12, "end": 72.5, "duration": source["duration"], "title": source["title"],
                         "archive_selection": f"export:{export_id}:1", "archive_files": ["mp4", "srt", "vtt"],
                         "pause_origin": {"source": {"kind": "draft", "id": DRAFT, "revision": 1}}}
        fixture = {"source": source, "export": source_export, "edits": {}, "prepared": [], "approved": [],
                   "media": {original_path}, "media_requests": []}
        self.state.update(status="completed", audio_fixture=fixture, approved={1: source_export})
        self.page.set_viewport_size({"width": 375, "height": 760})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        self.page.locator(f'[data-improve-audio="{export_id}"]').click()
        dialog = self.page.get_by_role("dialog", name="Mejorar audio")
        level = dialog.get_by_label("Nivelar volumen")
        noise = dialog.get_by_label("Reducir ruido suavemente")
        prepare = dialog.get_by_role("button", name="Preparar comparación", exact=True)
        expect(level).not_to_be_checked()
        expect(noise).not_to_be_checked()
        prepare.click()
        expect(dialog.locator("#audio-edit-status")).to_have_text(
            "Resultado disponible. Se reutiliza la fuente con sus ajustes originales.")
        expect(dialog.get_by_role("button", name="Guardar y exportar variante")).to_be_hidden()
        level.check()
        noise.check()
        self.assertEqual([{"source_id": export_id, "revision": 1, "level_volume": False, "reduce_noise": False}],
                         fixture["prepared"])
        prepare.click()
        status = dialog.locator("#audio-edit-status")
        for stage in ("En espera de procesamiento.", "Analizando audio.", "Preparando comparación."):
            expect(status).to_have_text(stage)
        expect(status).to_contain_text("Resultado disponible.")
        original, preview = dialog.locator("#audio-edit-original"), dialog.locator("#audio-edit-preview")
        play_original = dialog.get_by_role("button", name="Escuchar original")
        play_preview = dialog.get_by_role("button", name="Escuchar resultado")
        seek = dialog.get_by_role("slider", name="Posición en el clip")
        seek.evaluate("node => { node.value = 0.2; node.dispatchEvent(new Event('input', {bubbles: true})); }")
        play_original.click()
        self.page.wait_for_function("""() => {
            const video = document.querySelector('#audio-edit-original');
            return video.readyState >= 2 && !video.seeking && video.currentTime >= 0.19;
        }""")
        dialog.get_by_role("button", name="Pausar", exact=True).click()
        seek.evaluate("node => { node.value = 0.2; node.dispatchEvent(new Event('input', {bubbles: true})); }")
        play_preview.click()
        self.page.wait_for_function("""() => {
            const video = document.querySelector('#audio-edit-preview');
            return video.readyState >= 2 && !video.seeking && video.currentTime >= 0.19;
        }""")
        expect(original).to_be_hidden()
        expect(preview).to_be_visible()
        self.assertTrue(original.evaluate("video => video.paused"))
        self.assertTrue(any(header.startswith("bytes=") for _, header in fixture["media_requests"] if header))
        self.assertTrue(dialog.evaluate(
            "box => box.getBoundingClientRect().right <= innerWidth && box.scrollWidth <= box.clientWidth + 1"))
        approve = dialog.get_by_role("button", name="Guardar y exportar variante")
        noise.uncheck()
        expect(approve).to_be_hidden()
        noise.check()
        expect(approve).to_be_visible()
        edit_id = "6" * 32
        asset = f"/jobs/{JOB}/audio-edits/{edit_id}/preview"
        expect(preview).to_have_attribute("src", asset)
        approve.click()
        expect(preview).to_have_attribute("src", asset)
        dialog.get_by_role("button", name="Ver variante guardada").click()
        saved = self.page.locator("[data-audio-variant]")
        expect(saved).to_be_visible()
        expect(saved.get_by_role("link", name="Descargar MP4 editado")).to_have_attribute(
            "href", f"/jobs/{JOB}/exports/{edit_id}/files/clip.mp4")
        expect(saved.get_by_role("button", name="Reabrir ajustes de pausas")).to_have_count(0)
        self.page.set_viewport_size({"width": 1280, "height": 850})
        self.page.reload()
        open_project_section(self.page, "#editorial")
        saved.get_by_role("button", name="Reabrir ajustes de audio").click()
        expect(level).to_be_checked()
        expect(noise).to_be_checked()
        expect(original).to_be_visible()
        expect(dialog.get_by_role("button", name="Ver variante guardada")).to_be_visible()
        dialog.get_by_role("button", name="Volver a la fuente").click()
        expect(self.page.locator(f'[data-improve-audio="{export_id}"]')).to_be_focused()
        self.assertEqual(2, len(fixture["prepared"]))
        self.assertEqual([edit_id], fixture["approved"])
        fixture["fail_next"] = True
        self.page.locator(f'[data-improve-audio="{export_id}"]').click()
        noise.check()
        prepare.click()
        retry = dialog.get_by_role("button", name="Reintentar preparación")
        expect(retry).to_be_enabled()
        expect(status).to_have_text("No se pudo preparar la comparación.")
        self.assertEqual(3, len(fixture["prepared"]))
        retry.click()
        expect(status).to_have_text("En espera de procesamiento.")
        self.assertEqual({**fixture["prepared"][-2], "retry": True}, fixture["prepared"][-1])
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.state["publication_requests"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_audio_manual_variant_stays_with_its_source_even_if_project_failed(self):
        edit_id = "4" * 32
        original_path = f"/jobs/{JOB}/exports/{EXPORT}/files/clip.mp4"
        source = {"id": EXPORT, "revision": 7, "title": "Fragmento manual", "duration": 1.2,
                  "media_url": original_path + "?inline=true"}
        export = {"id": EXPORT, "status": "completed", "start": 1, "end": 2.2, "title": source["title"],
                  "clip_file": "manual.mp4", "archive_selection": f"export:{EXPORT}:7",
                  "archive_files": ["mp4", "srt", "vtt"]}
        fixture = {"source": source, "export": export, "edits": {}, "prepared": [], "approved": [],
                   "media": {original_path}, "media_requests": []}
        self.state.update(status="failed", manual=export, audio_fixture=fixture)
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#mvp-editor")
        improve = self.page.locator(f'#mvp-results [data-improve-audio="{EXPORT}"]')
        improve.click()
        expect(self.page.locator("#audio-edit-source-detail")).to_contain_text("revisión 7")
        self.page.locator("#audio-edit-level-volume").check()
        self.page.locator("#audio-edit-prepare").click()
        self.page.locator("#audio-edit-approve").click()
        self.page.locator("#audio-edit-open").click()
        card = self.page.locator(f'#mvp-results [data-audio-variant][data-export-id="{edit_id}"]')
        saved = card.locator(f'[data-audio-settings="{edit_id}"]')
        expect(saved).to_be_focused()
        expect(card.get_by_role("link", name="Descargar MP4 con audio mejorado")).to_have_attribute(
            "href", f"/jobs/{JOB}/exports/{edit_id}/files/clip.mp4")
        self.assertEqual([{"source_id": EXPORT, "revision": 7, "level_volume": True, "reduce_noise": False}],
                         fixture["prepared"])
        self.page.reload()
        open_project_section(self.page, "#mvp-editor")
        saved.click()
        expect(self.page.locator("#audio-edit-level-volume")).to_be_checked()
        self.page.locator("#audio-edit-source-open").click()
        expect(improve).to_be_focused()
        self.page.evaluate("""() => document.addEventListener('click', event => {
            if (event.target instanceof HTMLAnchorElement && event.target.download) event.preventDefault();
        }, {capture: true})""")
        card.locator(f'input[data-archive-id="{edit_id}"]').check()
        open_project_section(self.page, "#project-clips")
        self.page.locator("#clip-zip-download").click()
        self.until_text("#clip-zip-status", "Descarga iniciada para 1 clip.")
        self.assertEqual([{"selection": [f"export:{edit_id}:1"], "inspect": ["1"]}], self.state["zip_requests"])
        self.state["status"] = "completed"
        self.page.reload()
        open_project_section(self.page, "#mvp-editor")
        expect(saved).to_be_visible()
        with self.page.expect_request("**/ai/config"):
            open_project_section(self.page, "#editorial")
        expect(self.page.locator("[data-audio-variant]")).to_have_count(1)
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_translation_pins_saved_source_and_keeps_independent_manual_variant(self):
        cues = [{"start": .2, "end": 2, "text": "Eva no vio tres cajas."},
                {"start": 2.4, "end": 5.6, "text": "Cada caja pesaba cuatro kilos."}]
        self.store_draft(title="Fuente guardada", start=20, end=28, cues=cues,
                         options={"burn_subtitles": True, "subtitle_highlight_enabled": True})
        descriptor = {"kind": "draft", "id": DRAFT, "revision": 1, "title": "Fuente guardada",
                      "start": 20, "end": 28, "audio_language": "es", "subtitle_language": "es", "cue_count": 2}
        self.state.update(status="completed", translation_sources=[descriptor], interrupt_translation=True,
                          translation_source_cues=[{"id": f"c{i}", **cue} for i, cue in enumerate(cues, 1)])
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        source_text = self.page.locator("#editorial-cues textarea").first
        expect(source_text).to_have_value(cues[0]["text"])
        source_text.fill("Cambio sin guardar")
        self.page.locator("#editorial-translate").click()
        expect(self.page.locator("#translation-source-note")).to_contain_text("cambios sin guardar")
        expect(self.page.locator("#translation-source-detail")).to_contain_text("Revisión guardada 1")
        expect(self.page.locator("#translation-audio-language")).to_contain_text("Español")
        self.assertEqual([], self.state["translation_requests"])
        self.page.locator("#translation-preview").click()
        expect(self.page.locator("#translation-payload")).to_contain_text("Eva no vio tres cajas.")
        expect(self.page.locator("#translation-payload")).not_to_contain_text("Cambio sin guardar")
        run_button = self.page.locator("#translation-run")
        expect(run_button).to_be_disabled()
        consent = self.page.locator("#translation-consent")
        consent.check()
        self.page.locator("#translation-target-language").select_option("es")
        expect(self.page.locator("#translation-consent-panel")).to_be_hidden()
        expect(self.page.locator("#translation-preview")).to_be_disabled()
        expect(self.page.locator("#translation-language-note")).to_contain_text("distinto del idioma fuente")
        self.page.locator("#translation-target-language").select_option("en")
        self.page.locator("#translation-preview").click()
        consent.check()
        run_button.click()
        expect(self.page.locator("#translation-status")).to_contain_text("Respuesta interrumpida")
        run_button.click()
        expect(self.page.locator("#translation-run-summary")).to_contain_text("en cola")
        first, replay = self.state["translation_requests"]
        self.assertEqual(first, replay)
        self.assertEqual({"kind": "draft", "id": DRAFT, "revision": 1}, first["source"])
        self.assertEqual(("es", "en", True), (first["source_language"], first["target_language"], first["consent"]))
        self.page.locator("#translation-manual").click()
        fields = self.page.locator("#translation-cues textarea")
        fields.nth(0).fill("Eva did not see three boxes.")
        fields.nth(1).fill("Each box weighed four kilograms.")
        run = self.state["translation_runs"]["8" * 32]
        run.update(status="completed", cues=[{**cue, "text": "Sugerencia tardía."} for cue in run["source_cues"]])
        expect(self.page.locator("#translation-use-result")).to_be_visible(timeout=8000)
        expect(fields.nth(0)).to_have_value("Eva did not see three boxes.")
        self.page.locator("#translation-save").click()
        expect(self.page.locator("#translation-run-summary")).to_contain_text("Variante guardada")
        expect(self.page.locator("#translation-unapplied")).to_be_visible()
        expect(self.page.locator("#translation-unapplied-cues")).to_contain_text("Sugerencia tardía.")
        self.assertEqual([{"cues": [{"id": "c1", "text": "Eva did not see three boxes."},
                                    {"id": "c2", "text": "Each box weighed four kilograms."}]}],
                         self.state["translation_writes"])
        self.page.evaluate("""() => {
            const fetch = window.fetch.bind(window);
            window.fetch = async (url, options) => {
                const response = await fetch(url, options);
                if (String(url).endsWith('/drafts?limit=100')) {
                    await new Promise(resolve => { window.releaseTranslationDraftList = resolve; });
                    window.fetch = fetch;
                }
                return response;
            };
        }""")
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.locator("#translation-open").click()
        original = self.page.locator("#editorial-translation-origin")
        expect(original).to_contain_text("Audio original · Español · Subtítulos traducidos · Inglés")
        expect(self.page.locator("#editorial-highlight-limitation")).to_be_visible()
        highlight = self.page.locator("#editorial-highlight-enabled")
        expect(highlight).not_to_be_checked()
        expect(highlight).to_be_disabled()
        expect(self.page.locator("#editorial-highlight-prepare")).to_be_hidden()
        self.page.wait_for_function("() => typeof window.releaseTranslationDraftList === 'function'")
        draft_menu = self.page.locator("#editorial-drafts")
        self.assertEqual("8" * 32, draft_menu.input_value())
        expect(draft_menu).to_be_disabled()
        self.page.evaluate("() => window.releaseTranslationDraftList()")
        expect(draft_menu).to_be_enabled()
        expect(draft_menu).to_have_value("8" * 32)
        expect(self.page.locator("#editorial-start")).to_be_disabled()
        expect(self.page.locator('#editorial-cues [data-field="start"]').first).to_be_disabled()
        expect(source_text).to_have_value("Eva did not see three boxes.")
        source_text.fill("Eva did not see three crates.")
        self.page.locator("#editorial-save").click()
        expect(self.page.locator("#editorial-draft-status")).to_contain_text("Borrador guardado")
        self.page.reload()
        open_project_section(self.page, "#editorial")
        expect(source_text).to_have_value("Eva did not see three crates.")
        expect(highlight).to_be_disabled()
        self.page.locator("#editorial-translation-source").click()
        expect(source_text).to_have_value(cues[0]["text"])
        expect(highlight).to_be_checked()
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.state["publication_requests"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_translation_export_source_in_narrow_view_warns_without_truncating(self):
        export_id = "5" * 32
        cues = [{"start": 0, "end": 2, "text": "Riley did not order five liters."}]
        source = {"kind": "export", "id": export_id, "revision": 4, "title": "Saved English export",
                  "start": 222, "end": 229, "audio_language": "en", "subtitle_language": "en", "cue_count": 1}
        run_id = "8" * 32
        annotation = "La persona responsable no solicitó cinco litros para el inventario de esta semana."
        source_cues = [{"id": "c1", **cues[0]}]
        self.state.update(status="completed", translation_sources=[source], translation_source_cues=source_cues,
                          approved={4: {"id": export_id, "title": source["title"], "draft_id": DRAFT,
                                        "draft_revision": 1, "status": "completed", "options": {}, "cues": cues,
                                        "archive_selection": f"export:{export_id}:4", "archive_files": ["mp4", "srt", "vtt"]}},
                          translation_runs={run_id: {"id": run_id, "source": source, "status": "completed",
                                                     "source_language": "en", "target_language": "es",
                                                     "audio_language": "en", "saved_draft": None,
                                                     "source_cues": source_cues,
                                                     "cues": [{**source_cues[0], "text": annotation, "overflow": True}]}})
        self.page.set_viewport_size({"width": 375, "height": 760})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        card = self.page.locator(f'[data-export-id="{export_id}"]')
        card.get_by_role("button", name="Traducir subtítulos", exact=True).click()
        expect(self.page.locator("#translation-source-detail")).to_contain_text("Revisión guardada 4")
        expect(self.page.locator("#translation-audio-language")).to_contain_text("Inglés")
        expect(self.page.locator("#translation-target-language")).to_have_value("es")
        cue = self.page.locator('[data-translation-cue="c1"]')
        expect(cue).to_have_value(annotation)
        warning = self.page.locator(".translation-warning")
        expect(warning).to_be_visible()
        self.assertTrue(self.page.locator("#translation-dialog").evaluate(
            "panel => panel.getBoundingClientRect().right <= innerWidth && panel.scrollWidth <= panel.clientWidth + 1"))
        cue.fill("Riley no pidió cinco litros.")
        expect(warning).to_be_hidden()
        self.page.locator("#translation-save").click()
        expect(self.page.locator("#translation-open")).to_be_visible()
        self.assertEqual([], self.state["translation_requests"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_zip_publication_revisions_and_shared_completed_export_controls(self):
        automatic = f"{CLIP}:3:" + "f" * 64
        manual = f"export:{EXPORT}:7"
        variant = "5" * 32
        editorial = f"export:{variant}:10"
        records = {key: self.publication_fixture(key, kind=kind, has_content=kind != "manual")
                   for key, kind in ((automatic, "automatic"), (manual, "manual"), (editorial, "transcript"))}
        for key, version in ((automatic, 1), (editorial, 2)):
            records[key]["saved"] = {"selection": key, "revision": version, "title": "Texto guardado",
                                     "description": "", "hashtags": [], "language": "es"}
        single = f"/jobs/{JOB}/clips/{CLIP}"
        self.state.update(status="completed", publications=records, caption={
            "start": 8, "end": 28, "duration": 20, "revision": 3, "status": "completed",
            "output": {"id": "f" * 64, "mp4": single},
        }, manual={"id": EXPORT, "status": "completed", "clip_file": "manual.mp4",
                   "start": 1, "end": 10, "archive_selection": manual, "archive_files": ["mp4"]},
            approved={1: {"id": variant, "title": "Recorte de la transcripción", "draft_id": DRAFT, "draft_revision": 1,
                          "status": "completed", "options": {}, "archive_selection": editorial,
                          "archive_files": ["mp4", "vtt"]}})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        automatic_box = self.page.get_by_role("checkbox", name="Incluir Clip 1 en ZIP", exact=True)
        automatic_box.check()
        automatic_copy = self.page.locator(f'[data-publication-zip="{automatic}"]')
        automatic_copy.check()
        open_project_section(self.page, "#mvp-editor")
        manual_card = self.page.locator(f'#mvp-results [data-export-id="{EXPORT}"]')
        manual_card.get_by_role("button", name="Preparar textos para publicar", exact=True).click()
        expect(self.page.locator("#publication-availability")).to_contain_text("admite textos manuales")
        expect(self.page.locator("#publication-preview")).to_be_disabled()
        self.page.locator("#publication-close").click()
        manual_card.locator(f'[data-archive-id="{EXPORT}"]').check()
        open_project_section(self.page, "#editorial")
        editorial_card = self.page.locator(f'#editorial-exports [data-export-id="{variant}"]')
        editorial_card.locator(f'[data-archive-id="{variant}"]').check()
        editorial_copy = self.page.locator(f'[data-publication-zip="{editorial}"]')
        editorial_copy.check()
        expect(self.page.locator(f'[data-publication-zip="{manual}"]')).to_be_hidden()
        open_project_section(self.page, "#project-clips")
        expect(self.page.locator("#clip-zip-status")).to_contain_text("3 clips seleccionados · 2 con textos")
        self.page.evaluate("""() => document.addEventListener('click', event => {
            if (event.target instanceof HTMLAnchorElement && event.target.download) {
                event.preventDefault();
                window.zipLink = event.target.href;
            }
        }, {capture: true})""")
        self.page.locator("#clip-zip-download").click()
        expect(self.page.locator("#clip-zip-status")).to_contain_text("Descarga iniciada para 3 clips")
        expected = {"selection": [automatic, manual, editorial], "publication": [automatic + "~1", editorial + "~2"]}
        self.assertEqual({**expected, "inspect": ["1"]}, self.state["zip_requests"][-1])
        self.assertEqual(expected, parse_qs(urlsplit(self.page.evaluate("window.zipLink")).query))
        open_project_section(self.page, "#editorial")
        editorial_card.get_by_role("button", name="Preparar textos para publicar", exact=True).click()
        self.page.locator("#publication-title").fill("Versión de texto nueva")
        self.page.locator("#publication-save").click()
        expect(self.page.locator("#publication-saved")).to_contain_text("Revisión 3")
        self.page.locator("#publication-close").click()
        expect(editorial_copy).not_to_be_checked()
        expect(automatic_copy).to_be_checked()
        expect(self.page.locator("#clip-zip-status")).to_contain_text("Los textos de un clip cambiaron")
        records[manual]["reusable"] = [{"selection": automatic, "revision": 1, "title": "Texto guardado"}]
        open_project_section(self.page, "#mvp-editor")
        manual_card.get_by_role("button", name="Preparar textos para publicar", exact=True).click()
        self.page.get_by_role("button", name="Reutilizar revisión 1 · Texto guardado", exact=True).click()
        expect(self.page.locator("#publication-saved")).to_contain_text("Reutiliza la revisión 1")
        expect(self.page.locator("#publication-title")).to_have_value("Texto guardado")
        self.assertEqual({"selection": manual, "revision": 0, "source_selection": automatic, "source_revision": 1},
                         self.state["publication_writes"][-1])
        self.page.locator("#publication-close").click()
        expect(self.page.locator(f'[data-publication-zip="{manual}"]')).to_be_visible()
        expect(self.page.locator(f'[data-publication-zip="{manual}"]')).not_to_be_checked()
        self.assertEqual([], self.state["publication_requests"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_caption_preview_tracks_cue_and_export_style_at_both_widths(self):
        style = {"burn_subtitles": True, "subtitle_font_size": 52, "subtitle_color": "#FFFFFF",
                 "subtitle_position": "bottom", "subtitle_outline": 3}
        cues = [{"start": 1.2, "end": 3.25, "text": "Primera frase."},
                {"start": 8.25, "end": 10.5, "text": "Frase posterior."}]
        self.state.update(status="completed", caption={
            "start": 392.0, "end": 421.5, "duration": 29.5, "cues": cues, "style": style,
            "revision": 1, "status": "completed", "output": None,
        })
        self.page.set_viewport_size({"width": 1280, "height": 800})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_editor = self.page.get_by_role("button", name="Editar subtítulos", exact=True)
        open_editor.click()
        editor = self.page.locator("#clip-caption-form")
        fields = editor.get_by_role("textbox", name="Texto del subtítulo", exact=True)
        first, later = fields.nth(0), fields.nth(1)
        preview = editor.get_by_role("region", name="Vista previa del subtítulo")
        expect(preview.get_by_role("heading", name="Vista previa del subtítulo")).to_be_visible()
        frame = preview.locator(".caption-frame")
        sample = frame.locator("span")
        expect(sample).to_have_text(cues[0]["text"])
        self.assertEqual(0, preview.get_by_role("textbox").count())

        field_style = """node => {
            const style = getComputedStyle(node);
            return [style.font, style.backgroundColor, style.border, style.padding, style.minHeight];
        }"""
        first.fill("Primera frase editada.")
        expect(sample).to_have_text("Primera frase editada.")
        first_style = first.evaluate(field_style)
        expect(first).to_have_css("outline-width", "2px")
        later.fill("Frase posterior editada.")
        expect(sample).to_have_text("Frase posterior editada.")
        expect(later).to_have_css("outline-width", "2px")
        self.assertEqual(first_style, later.evaluate(field_style))
        later.evaluate("""node => {
            node.setSelectionRange(0, 5);
            node.dispatchEvent(new Event('input', {bubbles: true}));
        }""")
        self.assertEqual([0, 5], later.evaluate("node => [node.selectionStart, node.selectionEnd]"))

        editor.get_by_role("button", name="Añadir subtítulo").click()
        added = fields.nth(2)
        expect(added).to_be_focused()
        expect(added).to_have_css("outline-width", "2px")
        self.assertEqual(first_style, added.evaluate(field_style))
        added.fill("Segmento nuevo.")
        expect(sample).to_have_text("Segmento nuevo.")
        editor.get_by_role("button", name="Quitar subtítulo").nth(2).click()
        expect(fields).to_have_count(2)
        expect(sample).not_to_have_text("Segmento nuevo.")
        later.focus()
        expect(sample).to_have_text("Frase posterior editada.")

        geometry = """node => {
            const {width, height, y, left, right} = node.getBoundingClientRect();
            const text = node.querySelector('span');
            const style = getComputedStyle(text);
            return {width, height, y, left, right, scrollWidth: node.scrollWidth,
                    textY: text.getBoundingClientRect().y, size: parseFloat(style.fontSize),
                    stroke: parseFloat(style.webkitTextStrokeWidth)};
        }"""
        original = frame.evaluate(geometry)
        editor.get_by_label("Tamaño del texto").fill("76")
        editor.get_by_label("Color del texto").fill("#edad42")
        editor.get_by_label("Posición").select_option("top")
        editor.get_by_label("Grosor del contorno").fill("6")
        expect(sample).to_have_text("Frase posterior editada.")
        expect(sample).to_have_css("color", "rgb(237, 173, 66)")
        desktop = frame.evaluate(geometry)
        self.assertLess(desktop["textY"] - desktop["y"], original["textY"] - original["y"])
        self.assertAlmostEqual(desktop["size"] / original["size"], 76 / 52, delta=0.02)
        self.assertAlmostEqual(desktop["stroke"] / original["stroke"], 2, delta=0.05)

        self.page.set_viewport_size({"width": 320, "height": 720})
        narrow = frame.evaluate(geometry)
        for bounds, window in ((desktop, 1280), (narrow, 320)):
            self.assertAlmostEqual(bounds["width"] / bounds["height"], 9 / 16, delta=0.01)
            self.assertGreaterEqual(bounds["left"], 0)
            self.assertLessEqual(bounds["right"], window)
            self.assertLessEqual(bounds["scrollWidth"], bounds["width"] + 1)
        self.assertAlmostEqual(desktop["size"] / desktop["height"], narrow["size"] / narrow["height"], places=4)
        self.assertAlmostEqual(desktop["stroke"] / desktop["height"], narrow["stroke"] / narrow["height"], places=4)
        # A narrow editor can still reach the preview's desktop maximum width.
        frame.evaluate("node => node.style.maxWidth = '90px'")
        small_frame = frame.evaluate(geometry)
        frame.evaluate("node => node.style.removeProperty('max-width')")
        self.assertLess(small_frame["height"], narrow["height"])
        self.assertAlmostEqual(desktop["size"] / desktop["height"], small_frame["size"] / small_frame["height"], places=4)
        self.assertAlmostEqual(desktop["stroke"] / desktop["height"],
                               small_frame["stroke"] / small_frame["height"], places=4)

        editor.get_by_label("Incrustar subtítulos en el MP4").uncheck()
        expect(preview).to_be_visible()
        expect(preview.locator(".caption-export-note")).to_be_visible()
        editor.get_by_label("Incrustar subtítulos en el MP4").check()
        expect(sample).to_have_text("Frase posterior editada.")
        self.page.locator("#clip-caption-save").click()
        self.until_text("#clip-caption-status", "Subtítulos guardados")
        expect(sample).to_have_text("Frase posterior editada.")
        saved = self.state["caption_updates"][-1]
        self.assertEqual([(1.2, 3.25, "Primera frase editada."), (8.25, 10.5, "Frase posterior editada.")],
                         [(cue["start"], cue["end"], cue["text"]) for cue in saved["cues"]])
        self.assertEqual({"burn_subtitles": True, "subtitle_font_size": 76, "subtitle_color": "#EDAD42",
                          "subtitle_position": "top", "subtitle_outline": 6,
                          "subtitle_highlight_enabled": False, "subtitle_highlight_color": "#FFFF00"}, saved["style"])

        self.page.reload()
        open_editor.click()
        expect(first).to_have_value("Primera frase editada.")
        expect(later).to_have_value("Frase posterior editada.")
        self.assertEqual(["1.2", "8.25"], editor.get_by_label("Inicio desde el recorte (s)").evaluate_all(
            "fields => fields.map(field => field.value)"))
        self.assertEqual(["3.25", "10.5"], editor.get_by_label("Fin desde el recorte (s)").evaluate_all(
            "fields => fields.map(field => field.value)"))
        self.assertEqual("76", editor.get_by_label("Tamaño del texto").input_value())
        self.assertEqual("#edad42", editor.get_by_label("Color del texto").input_value())
        self.assertEqual("top", editor.get_by_label("Posición").input_value())
        self.assertEqual("6", editor.get_by_label("Grosor del contorno").input_value())
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    @staticmethod
    def seek_caption_video(player, time):
        player.evaluate("""async (video, time) => {
            video.pause();
            if (!video.readyState) {
                const metadata = new Promise(resolve => video.addEventListener('loadedmetadata', resolve, {once: true}));
                video.preload = 'auto';
                video.load();
                await metadata;
            }
            const sought = new Promise(resolve => video.addEventListener('seeked', resolve, {once: true}));
            video.currentTime = time;
            await sought;
        }""", time)

    def test_word_highlight_uses_video_clock_pause_seek_rate_and_valid_edit(self):
        cues = [{"start": 0, "end": .38, "text": "Voz voz"}, {"start": .38, "end": .6, "text": "Final"}]
        self.state.update(status="completed", caption_preview_media=True, caption={
            "start": 392, "end": 421.5, "duration": 29.5, "cues": cues, "revision": 1, "status": "completed",
            "style": {"burn_subtitles": True, "subtitle_color": "#FFFFFF"}, "output": None,
        })
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.get_by_role("button", name="Editar subtítulos", exact=True).click()
        toggle = self.page.locator("#clip-caption-highlight-enabled")
        expect(toggle).not_to_be_checked()
        expect(self.page.locator("#clip-caption-highlight-color")).to_be_hidden()
        self.assertEqual([], self.state["highlight_requests"])
        toggle.check()
        notice = self.page.locator("#clip-caption-highlight-status")
        expect(notice).to_have_attribute("data-version", "b" * 64)
        self.assertEqual({"start": 392, "end": 421.5, "cues": cues}, self.state["highlight_requests"][0])
        picker = self.page.locator("#clip-caption-highlight-color")
        color_hex = self.page.locator("#clip-caption-highlight-color-hex")
        picker.fill("#10c0de")
        expect(color_hex).to_have_value("#10C0DE")
        color_hex.fill("#ed00ab")
        expect(picker).to_have_value("#ed00ab")
        player = self.page.locator("#clip-caption-preview")
        sample = self.page.locator("#clip-caption-sample .caption-frame > span")
        active = sample.locator('[data-active="true"]')
        self.seek_caption_video(player, .05)
        expect(active).to_have_attribute("data-caption-word", "w1.1")
        expect(active).to_have_css("color", "rgb(237, 0, 171)")
        expect(sample.locator('[data-caption-word="w1.2"]')).to_have_css("color", "rgb(255, 255, 255)")
        bounds = sample.bounding_box()
        color_hex.fill("#00cc99")
        expect(active).to_have_css("color", "rgb(0, 204, 153)")
        self.assertEqual(bounds, sample.bounding_box())
        self.page.wait_for_timeout(150)
        expect(active).to_have_attribute("data-caption-word", "w1.1")
        self.assertAlmostEqual(.05, player.evaluate("video => video.currentTime"), places=3)
        self.seek_caption_video(player, .15)
        expect(active).to_have_count(0)
        expect(sample).to_have_text("Voz voz")
        self.seek_caption_video(player, .24)
        expect(active).to_have_attribute("data-caption-word", "w1.2")
        player.evaluate("video => { video.playbackRate = .5; return video.play(); }")
        expect(active).to_have_attribute("data-caption-word", "w2.1", timeout=5000)
        expect(sample).to_have_text("Final")
        player.evaluate("video => video.pause()")
        self.seek_caption_video(player, .24)
        editor = self.page.locator("#clip-caption-cues textarea").first
        editor.fill("VOZ voz!")
        expect(active).to_have_attribute("data-caption-word", "w1.2")
        expect(sample).to_have_text("VOZ voz!")
        editor.fill("Otra voz voz")
        expect(notice).to_contain_text("color base")
        expect(active).to_have_count(0)
        expect(sample).to_have_text("Otra voz voz")
        self.seek_caption_video(player, .45)
        expect(active).to_have_attribute("data-caption-word", "w2.1")
        self.page.set_viewport_size({"width": 375, "height": 760})
        self.assertTrue(sample.evaluate("element => element.getBoundingClientRect().right <= innerWidth"))
        toggle.uncheck()
        expect(active).to_have_count(0)
        expect(picker).to_be_hidden()
        editor.focus()
        expect(sample).to_have_text("Otra voz voz")
        self.assertTrue(sample.evaluate("node => node.getBoundingClientRect().height > 0 && node.offsetParent !== null"))
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.state["transcript_prepare_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_editorial_highlight_prepares_explicitly_and_reloads_saved_style(self):
        cues = [{"start": 0, "end": .38, "text": "Voz voz"}, {"start": .38, "end": .6, "text": "Final"}]
        self.state.update(status="completed", framing_source=FRAMING_WEBM, highlight_available=False)
        self.store_draft(title="Resaltado por palabra", start=.15, end=1.25, cues=cues,
                         options={"burn_subtitles": True},
                         selection_origin={"mode": "transcript", "start": .15, "end": 1.25,
                                           "transcript_version": "b" * 64, "method": "faster-whisper-word-timestamps",
                                           "first": "w1.1", "last": "w2.1"})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        toggle = self.page.locator("#editorial-highlight-enabled")
        expect(toggle).not_to_be_checked()
        toggle.check()
        notice = self.page.locator("#editorial-highlight-status")
        expect(notice).to_contain_text("color base")
        self.assertEqual([], self.state["transcript_prepare_posts"])
        self.assertEqual("b" * 64, self.state["highlight_requests"][0]["version"])
        self.page.locator("#editorial-highlight-prepare").click()
        expect(notice).to_have_attribute("data-version", "b" * 64)
        self.assertEqual([{"retry": False}], self.state["transcript_prepare_posts"])
        color = self.page.locator("#editorial-highlight-color-hex")
        color.fill("#123abc")
        self.seek_caption_video(self.page.locator("#editorial-source"), .39)
        active = self.page.locator('#editorial-sample [data-active="true"]')
        expect(active).to_have_attribute("data-caption-word", "w1.2")
        expect(active).to_have_css("color", "rgb(18, 58, 188)")
        self.page.locator("#editorial-save-style").click()
        styles = self.page.locator("#editorial-styles")
        styles.get_by_label("Nombre del estilo").fill("Resaltado del recorte")
        styles.get_by_role("button", name="Guardar como estilo nuevo").click()
        expect(styles.get_by_role("status")).to_have_text("Estilo guardado.")
        template = self.state["saved_style"]["style"]
        self.assertEqual((True, "#123ABC"),
                         (template["subtitle_highlight_enabled"], template["subtitle_highlight_color"]))
        styles.get_by_role("button", name="Aplicar estilo", exact=True).click()
        expect(styles.get_by_role("status")).to_have_text("Estilo aplicado.")
        draft = self.state["draft"]
        export = {**draft, "draft_id": DRAFT, "draft_revision": draft["revision"], "status": "completed",
                  "word_highlight": {"version": "b" * 64, "status": "partial"}}
        self.state["approved"] = {
            1: {**export, "id": "1" * 32, "word_highlight_rendered": True},
            2: {**export, "id": "2" * 32},
        }
        self.page.reload()
        open_project_section(self.page, "#editorial")
        expect(toggle).to_be_checked()
        expect(color).to_have_value("#123ABC")
        expect(self.page.locator("#editorial-highlight-color")).to_have_value("#123abc")
        cards = self.page.locator("#editorial-exports")
        rendered = cards.locator(f'[data-export-id="{"1" * 32}"] .caption-highlight-version')
        expect(rendered).to_contain_text("Resaltado #FFFFFF / #123ABC · parcial")
        expect(rendered).to_have_attribute("data-version", "b" * 64)
        static = cards.locator(f'[data-export-id="{"2" * 32}"] .caption-highlight-version')
        expect(static).to_have_text("Subtítulos estáticos · color base #FFFFFF")
        expect(static).not_to_have_attribute("data-version", "b" * 64)
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_saved_caption_style_manages_presets_and_applies_without_rendering(self):
        cues = self.cue_fixture()
        style = {"burn_subtitles": True, "subtitle_font_size": 52, "subtitle_color": "#FFFFFF",
                 "subtitle_position": "bottom", "subtitle_outline": 3}
        self.state.update(status="completed", project_caption={"style": style.copy(), "revision": 1},
                          sibling_clip={"file": "clip_02.mp4", "start": 401, "end": 426}, caption={
                              "start": 392, "end": 421.5, "duration": 29.5, "cues": cues,
                              "style": style.copy(), "revision": 1, "status": "completed", "output": None,
                          })
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.locator(f'[data-clip-file="{CLIP}"]').get_by_role("button", name="Editar subtítulos").click()
        panel = self.page.locator("#clip-caption-styles")
        expect(panel).to_have_js_property("open", False)
        save_style = self.page.get_by_role("button", name="Guardar como estilo", exact=True)
        expect(save_style).to_be_visible()
        save_style.click()
        select = panel.get_by_label("Estilo guardado")
        expect(select).to_be_enabled()
        name = panel.get_by_label("Nombre del estilo")
        expect(name).to_be_focused()
        expect(panel.get_by_label("Fuente")).to_have_value(FONT)
        self.page.locator("#clip-caption-size").fill("76")
        self.page.locator("#clip-caption-color").fill("#b8273d")
        self.page.locator("#clip-caption-position").select_option("top")
        name.fill("Estilo del portal")
        name.press("Enter")
        panel.get_by_role("button", name="Guardar como estilo nuevo").click()
        expect(panel.get_by_role("status")).to_have_text("Estilo guardado.")
        expect(select).to_have_value(STYLE)
        expect(select.locator("option:checked")).to_have_text("Estilo del portal")
        self.assertEqual("#B8273D", self.state["saved_style"]["style"]["subtitle_color"])
        self.assertEqual([], self.state["caption_updates"])
        panel.get_by_role("button", name="Usar en trabajos nuevos").click()
        expect(panel.get_by_role("status")).to_have_text("Estilo predeterminado para trabajos nuevos.")
        self.assertTrue(self.state["saved_style"]["is_default"])
        expect(select.locator("option:checked")).to_have_text("Estilo del portal · predeterminado")

        self.page.locator("#clip-caption-size").fill("61")
        text = self.page.locator("#clip-caption-cues textarea")
        text.fill("Edición todavía sin guardar.")
        self.page.locator('#clip-caption-cues [data-field="start"]').fill("1.25")
        panel.get_by_role("button", name="Aplicar estilo", exact=True).click()
        expect(panel.get_by_role("status")).to_have_text("Estilo aplicado.")
        expect(text).to_have_value("Edición todavía sin guardar.")
        expect(self.page.locator('#clip-caption-cues [data-field="start"]')).to_have_value("1.25")
        expect(self.page.locator("#clip-caption-sample .caption-frame span")).to_have_text("Edición todavía sin guardar.")
        expect(self.page.locator("#clip-caption-size")).to_have_value("76")
        saved = self.state["caption"]
        self.assertEqual(cues, saved["cues"])
        self.assertEqual("draft", saved["status"])
        self.assertFalse(self.state["caption_updates"][-1]["render"])
        self.assertEqual({"id": STYLE, "revision": 1, "font": FONT}, saved["style_template"])

        scope = []

        def confirm_all(dialog):
            scope.append(dialog.message)
            dialog.accept()

        self.page.once("dialog", confirm_all)
        panel.get_by_role("button", name="Aplicar estilo a todos").click()
        expect(panel.get_by_role("status")).to_have_text("Estilo aplicado.")
        self.assertIn("los 2 clips de este proyecto", scope[0])
        self.assertIn("reemplazará", scope[0])
        self.assertNotIn("cues", self.state["caption_updates"][-1])
        self.assertFalse(self.state["caption_updates"][-1]["render"])
        expect(text).to_have_value("Edición todavía sin guardar.")

        name.fill("Estilo renombrado")
        self.page.locator("#clip-caption-size").fill("89")
        panel.get_by_role("button", name="Renombrar estilo").click()
        expect(panel.get_by_role("status")).to_have_text("Estilo actualizado.")
        self.assertEqual(76, self.state["saved_style"]["style"]["subtitle_font_size"])
        panel.get_by_role("button", name="Actualizar con los ajustes del editor").click()
        expect(panel.get_by_role("status")).to_have_text("Estilo actualizado.")
        self.assertEqual(89, self.state["saved_style"]["style"]["subtitle_font_size"])
        self.assertEqual(76, self.state["caption"]["style"]["subtitle_font_size"])
        self.assertEqual(1, self.state["caption"]["style_template"]["revision"])
        self.page.once("dialog", lambda dialog: dialog.accept())
        panel.get_by_role("button", name="Eliminar estilo").click()
        expect(panel.get_by_role("status")).to_have_text("Estilo eliminado.")
        self.assertIsNone(self.state["saved_style"])
        self.assertEqual(2, len(self.state["caption_updates"]))
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_native_color_commit_and_hex_sync_in_both_caption_editors(self):
        cues = [{"start": 1.2, "end": 3.25, "text": "Primera frase."},
                {"start": 8.25, "end": 10.5, "text": "Frase posterior."}]
        style = {"burn_subtitles": True, "subtitle_font_size": 52, "subtitle_color": "#FFFFFF",
                 "subtitle_position": "bottom", "subtitle_outline": 3}
        self.state.update(status="completed", caption={
            "start": 392, "end": 421.5, "duration": 29.5, "cues": cues, "style": style,
            "revision": 1, "status": "completed", "output": None,
        })
        self.store_draft(title="Recorte para color", start=392, end=421.5, cues=cues,
                         options={**style, "burn_subtitles": False})

        def exercise(prefix):
            form = self.page.locator(f"#{prefix}-form" if prefix == "clip-caption" else "#editorial-draft-form")
            picker = self.page.locator(f"#{prefix}-color")
            hex_field = self.page.locator(f"#{prefix}-color-hex")
            sample = self.page.locator(f"#{prefix}-sample span")
            visible_save = self.page.locator(f"#{prefix}-save-style")
            panel = self.page.locator(f"#{prefix}-styles")
            expect(visible_save).to_be_visible()
            expect(panel).to_have_js_property("open", False)
            visible_save.click()
            expect(panel.get_by_label("Nombre del estilo")).to_be_focused()
            expect(panel.get_by_label("Estilo guardado")).to_have_value("")
            expect(panel.get_by_role("button", name="Actualizar con los ajustes del editor")).to_be_disabled()
            panel.locator("summary").click()
            expect(hex_field).to_have_value("#FFFFFF")
            picker.evaluate("""node => {
                node.value = "#ff0000";
                node.dispatchEvent(new Event("change", {bubbles: true}));
            }""")
            expect(hex_field).to_have_value("#FF0000")
            expect(sample).to_have_css("color", "rgb(255, 0, 0)")
            hex_field.fill("0000FF")
            expect(hex_field).to_have_attribute("aria-invalid", "true")
            expect(self.page.locator(f"#{prefix}-color-error")).to_be_visible()
            expect(picker).to_have_value("#ff0000")
            form.locator(f"#{prefix}-save").click()
            self.assertEqual([], self.state["caption_updates"])
            self.assertEqual([], self.state["draft_updates"])
            hex_field.fill("#0000ff")
            expect(picker).to_have_value("#0000ff")
            expect(sample).to_have_css("color", "rgb(0, 0, 255)")
            hex_field.press("Enter")
            self.assertEqual([], self.state["caption_updates"])
            self.assertEqual([], self.state["draft_updates"])
            form.get_by_role("textbox", name="Texto del subtítulo", exact=True).nth(1).focus()
            expect(hex_field).to_have_value("#0000FF")
            expect(sample).to_have_text("Frase posterior.")
            expect(sample).to_have_css("color", "rgb(0, 0, 255)")
            expect(self.page.locator(f"#{prefix}-color-error")).to_be_hidden()

        self.page.set_viewport_size({"width": 1280, "height": 900})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.get_by_role("button", name="Editar subtítulos", exact=True).click()
        exercise("clip-caption")
        self.page.locator("#clip-caption-close").click()

        self.page.set_viewport_size({"width": 390, "height": 844})
        open_project_section(self.page, "#editorial")
        self.editor_tool("editorial-draft-form", "captions")
        exercise("editorial")
        expect(self.page.locator("#editorial-sample .caption-export-note")).to_be_visible()
        self.page.locator("#editorial-save").click()
        expect(self.page.locator("#editorial-draft-status")).to_have_text("Borrador guardado.")
        updated = self.state["draft_updates"][-1]
        self.assertEqual("#0000FF", updated["options"]["subtitle_color"])
        self.assertEqual(cues, updated["cues"])
        self.assertFalse(updated["options"]["burn_subtitles"])

        self.page.reload()
        open_project_section(self.page, "#editorial")
        self.editor_tool("editorial-draft-form", "captions")
        expect(self.page.locator("#editorial-color-hex")).to_have_value("#0000FF")
        expect(self.page.locator("#editorial-color")).to_have_value("#0000ff")
        expect(self.page.locator("#editorial-sample span")).to_have_css("color", "rgb(0, 0, 255)")
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual({}, self.state["approved"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_saved_style_applies_to_editorial_draft_without_changing_pending_content(self):
        cues = self.cue_fixture()
        self.state.update(status="completed", saved_style={"id": STYLE, "name": "Estilo del portal",
                          "revision": 1, "font": FONT, "is_default": False, "style": {
                              "subtitle_font_size": 76, "subtitle_color": "#BA2988",
                              "subtitle_position": "top", "subtitle_outline": 6,
                          }})
        self.store_draft(title="Título guardado", start=392, end=421.5, cues=cues,
                         options={"burn_subtitles": True, "subtitle_font_size": 52})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        self.page.locator("#editorial-start").fill("393")
        text = self.page.locator("#editorial-cues textarea")
        text.fill("Edición después de abrir.")
        panel = self.page.locator("#editorial-styles")
        panel.locator("summary").click()
        panel.get_by_label("Estilo guardado").select_option(STYLE)
        panel.get_by_role("button", name="Aplicar estilo", exact=True).click()
        expect(panel.get_by_role("status")).to_have_text("Estilo aplicado.")
        expect(text).to_have_value("Edición después de abrir.")
        expect(self.page.locator("#editorial-start")).to_have_value("393")
        expect(self.page.locator("#editorial-sample .caption-frame span")).to_have_text("Edición después de abrir.")
        expect(self.page.locator("#editorial-size")).to_have_value("76")
        saved = self.state["draft"]
        self.assertEqual((392, 421.5, cues), (saved["start"], saved["end"], saved["cues"]))
        self.assertEqual(2, saved["revision"])
        self.assertEqual({"id": STYLE, "revision": 1, "font": FONT}, saved["style_template"])
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.state["range_posts"])
        self.assertEqual({}, self.state["approved"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_logo_template_pins_private_png_and_automatic_variant_download(self):
        base = f"/jobs/{JOB}/clips/{CLIP}"
        variant = f"/jobs/{JOB}/exports/{CAPTION}/files/clip"
        style = {"burn_subtitles": True, "subtitle_font_size": 52, "subtitle_color": "#FFFFFF",
                 "subtitle_position": "bottom", "subtitle_outline": 3}
        self.state.update(status="completed", caption={
            "start": 392, "end": 421.5, "duration": 29.5, "cues": self.cue_fixture(), "style": style,
            "revision": 1, "status": "completed", "output": {"id": "9" * 64, "mp4": base},
        })
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.get_by_role("link", name="Estilos y logos").click()
        library = self.page.locator("#creator-logo-library")
        file = {"name": "logo.png", "mimeType": "image/png", "buffer": LOGO_PNG}
        library.get_by_label("Nombre del logo").fill("Marca del canal")
        library.get_by_label("Archivo PNG").set_input_files(file)
        library.get_by_role("button", name="Cargar logo").click()
        expect(library.get_by_role("status")).to_have_text("Logo guardado.")
        self.page.go_back()

        card = self.page.locator(f'[data-clip-file="{CLIP}"]')
        card.get_by_role("button", name="Editar subtítulos").click()
        panel = self.page.locator("#clip-caption-logos")
        panel.locator("summary").click()
        panel.get_by_label("Incluir logo en el MP4").check()
        panel.get_by_label("Logo guardado").select_option(LOGO + ":1")
        panel.get_by_label("Esquina").select_option("bottom-left")
        panel.get_by_label("Tamaño (%)").fill("25")
        panel.get_by_label("Opacidad (%)").fill("60")
        panel.get_by_label("Margen (%)").fill("11")
        image = self.page.locator("#clip-caption-sample .creator-logo-preview")
        expect(image).to_be_visible()
        expect(image).to_have_attribute("src", f"/creator-logos/{LOGO}/1")
        expect(image).to_have_css("opacity", "0.6")
        geometry = image.evaluate("""image => {
            const box = image.getBoundingClientRect(), frame = image.parentElement.getBoundingClientRect();
            return [box.width / frame.width, (box.left - frame.left) / frame.width,
                    (frame.bottom - box.bottom) / frame.width, box.height / box.width];
        }""")
        for actual, wanted in zip(geometry, (0.25, 119 / 1080, 119 / 1080, 0.5)):
            self.assertAlmostEqual(actual, wanted, places=3)

        styles = self.page.locator("#clip-caption-styles")
        styles.locator("summary").click()
        styles.get_by_label("Nombre del estilo").fill("Mi canal")
        styles.get_by_role("button", name="Guardar como estilo nuevo").click()
        expect(styles.get_by_role("status")).to_have_text("Estilo guardado.")
        settings = {"id": LOGO, "revision": 1, "position": "bottom-left", "size": 25, "opacity": 60, "margin": 11}
        self.assertEqual(settings, self.state["saved_style"]["logo"])
        self.assertEqual([], self.state["caption_updates"])
        styles.get_by_role("button", name="Aplicar estilo", exact=True).click()
        expect(styles.get_by_role("status")).to_have_text("Estilo aplicado.")
        self.assertFalse(self.state["caption_updates"][-1]["render"])
        self.page.get_by_role("button", name="Exportar", exact=True).click()
        self.until_text("#clip-caption-status", "Subtítulos guardados")
        self.state["caption"].update(status="completed", output={
            "id": CAPTION, "mp4": variant + ".mp4", "srt": variant + ".srt", "vtt": variant + ".vtt",
            "logo": settings, "burn_subtitles": True,
        })
        link = self.page.locator("#clip-caption-downloads").get_by_role("link", name="Descargar MP4 con logo")
        expect(link).to_have_attribute("href", variant + ".mp4", timeout=15_000)
        expect(self.page.locator("#clip-zip-scope")).to_contain_text("clips automáticos")
        expect(self.page.locator("#clip-zip-scope")).to_contain_text("conserva el logo")

        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.get_by_role("link", name="Estilos y logos").click()
        library.get_by_label("Logo guardado").select_option(LOGO)
        library.get_by_label("Archivo PNG").set_input_files(file)
        self.page.once("dialog", lambda dialog: dialog.accept())
        library.get_by_role("button", name="Reemplazar seleccionado").click()
        expect(library.get_by_role("status")).to_contain_text("nueva revisión")
        self.page.once("dialog", lambda dialog: dialog.accept())
        library.get_by_role("button", name="Retirar seleccionado").click()
        expect(library.get_by_role("status")).to_contain_text("Los usos anteriores se conservan")
        self.assertEqual(settings, self.state["caption"]["logo"])
        self.assertIsNone(self.state["saved_style"]["logo"])
        self.assertEqual(2, self.state["saved_style"]["revision"])
        self.page.go_back()
        card.get_by_role("button", name="Editar subtítulos").click()
        styles.locator("summary").click()
        styles.get_by_label("Estilo guardado").select_option(STYLE)
        styles.get_by_role("button", name="Usar en trabajos nuevos").click()
        expect(styles.get_by_role("status")).to_have_text("Estilo predeterminado para trabajos nuevos.")
        expect(link).to_have_attribute("href", variant + ".mp4")

        self.page.reload()
        card.get_by_role("button", name="Editar subtítulos").click()
        self.editor_tool("clip-caption-form", "brand")
        panel.locator("summary").click()
        expect(panel.get_by_label("Logo guardado").locator("option:checked")).to_have_text("Logo de este clip · revisión 1 guardada")
        self.editor_tool("clip-caption-form", "captions")
        expect(image).to_be_visible()
        expect(link).to_have_attribute("href", variant + ".mp4")
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_manual_framing_previews_a_real_frame_and_versions_a_crop_only_edit(self):
        cues = [{"start": 0, "end": 1, "text": "Texto que se conserva."},
                {"start": 2, "end": 3, "text": "Segmento posterior."}]
        style = {"id": STYLE, "font": FONT, "revision": 1}
        self.state["status"] = "completed"
        self.store_draft(title="Encuadre de prueba", start=0, end=12, cues=cues,
                         style_template=style, options={"burn_subtitles": True, "subtitle_font_size": 76})
        self.state["framing_source"] = FRAMING_WEBM
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        form = self.page.locator("#editorial-draft-form")
        expect(form).to_be_visible()
        self.page.locator("#editorial-cues textarea").nth(1).focus()
        mode = form.get_by_label("Encuadre de la exportación")
        mode.select_option("crop")
        for suffix, value in (("x", "0"), ("y", "0"), ("zoom", "2.2")):
            self.set_framing_value(suffix, value)
        result = self.page.locator("#editorial-framing-result")
        expect(result).to_be_hidden()
        self.assertEqual(0, self.state["source_reads"])
        form.get_by_role("button", name="Ver encuadre en un fotograma").click()
        expect(result).to_have_attribute("data-mode", "crop")
        expect(result).to_have_attribute("data-time", "0.000")
        box = result.locator("#editorial-framing-box")
        self.assertEqual(["0", "0", "18", "32"], [box.get_attribute("data-" + name)
                         for name in ("x", "y", "width", "height")])
        frame = result.locator("#editorial-framing-canvas")
        pixel = "canvas => Array.from(canvas.getContext('2d').getImageData(135,240,1,1).data)"
        r, g, b, _ = frame.evaluate(pixel)
        self.assertTrue(r > 224 and g < 40 and b < 40)
        reads = self.state["source_reads"]
        self.assertGreater(reads, 0)
        self.set_framing_value("x", "100")
        self.set_framing_value("y", "100")
        self.assertEqual(["110", "40"], [box.get_attribute("data-x"), box.get_attribute("data-y")])
        r, g, b, _ = frame.evaluate(pixel)
        self.assertTrue(r < 40 and g > 224 and b > 224)
        mode.select_option("contain")
        self.page.locator("#editorial-background").select_option("blur")
        expect(result).to_have_attribute("data-mode", "blur")
        expect(box).to_be_hidden()
        self.page.locator("#editorial-background").select_option("solid")
        expect(result).to_have_attribute("data-mode", "contain")
        self.assertEqual([0, 0, 0], frame.evaluate(
            "canvas => Array.from(canvas.getContext('2d').getImageData(135,1,1,1).data).slice(0,3)"))
        mode.select_option("crop")
        self.assertEqual(reads, self.state["source_reads"])
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.editor_tool("editorial-draft-form", "format")
        layout = frame.bounding_box()
        self.assertAlmostEqual(9 / 16, layout["width"] / layout["height"], places=2)

        self.page.locator("#editorial-save").click()
        self.until_text("#editorial-draft-status", "Borrador guardado")
        saved = self.state["draft"]
        self.assertEqual(2, saved["revision"])
        self.assertEqual((0, 12, cues, style), (saved["start"], saved["end"], saved["cues"], saved["style_template"]))
        self.assertEqual(("crop", 1, 1, 2.2), tuple(saved["options"][name]
                         for name in ("framing", "crop_x", "crop_y", "crop_zoom")))
        self.editor_tool("editorial-draft-form", "captions")
        expect(self.page.locator("#editorial-sample .caption-frame span")).to_have_text("Segmento posterior.")
        self.assertEqual([], self.state["range_posts"])
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual({}, self.state["approved"])

        self.page.reload()
        open_project_section(self.page, "#editorial")
        expect(mode).to_have_value("crop")
        expect(self.page.locator("#editorial-crop-zoom")).to_have_value("2.2")
        expect(result).to_be_hidden()
        self.assertEqual(reads, self.state["source_reads"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_format_draft_preserves_approved_source_and_previews_the_three_canvas_shapes(self):
        text = "Una frase larga conserva su estilo.\nEste salto de línea se mantiene."
        cues = [{"start": 0, "end": 1.2, "text": text}]
        plan = {"kept": [{"source_start": 0, "source_end": .2, "output_start": 0, "output_end": .2},
                         {"source_start": 1, "source_end": 2, "output_start": .2, "output_end": 1.2}]}
        token = f"export:{FORMAT_SOURCE}:1"
        origin = {"source": {"id": FORMAT_SOURCE, "revision": 1, "selection": token},
                  "original": {"generation": "7"}, "timeline": {"kind": "pauses", "plan": plan}}
        logo = {"id": LOGO, "revision": 1, "position": "top-right", "size": 18, "opacity": 80, "margin": 4}
        highlight = {"status": "ready", "cues": [{**cues[0], "words": [
            {"id": "w1", "start": 0, "end": .1, "offset_start": 0, "offset_end": 3, "text": "Una"},
        ]}]}
        source = {"title": "Audio aprobado", "start": 0, "end": 2, "cues": cues, "logo": logo,
                  "options": {"burn_subtitles": True, "subtitle_position": "top", "subtitle_outline": 6,
                              "subtitle_highlight_enabled": True},
                  "word_highlight": highlight,
                  "pause_origin": {"plan": plan, "source": {"revision": 1}},
                  "audio_origin": {"edit_id": FORMAT_SOURCE, "source": {"id": "e" * 32, "revision": 1}}}
        export = {**source, "id": FORMAT_SOURCE, "status": "completed", "archive_selection": token,
                  "archive_files": ["mp4", "srt", "vtt"]}
        self.state.update(status="completed", framing_source=FRAMING_WEBM, logo_versions={1: LOGO_PNG},
                          format_fixture={"source": export, "draft": source, "format_origin": origin})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        previous = self.page.locator(f'#editorial-exports [data-export-id="{FORMAT_SOURCE}"]')
        expect(previous).to_have_attribute("data-format", "9:16")
        previous.get_by_role("button", name="Cambiar formato").click()
        chooser = self.page.get_by_label("Formato de exportación")
        expect(chooser).to_have_value("9:16")
        expect(self.page.locator("#editorial-start")).to_be_disabled()
        expect(self.page.locator("#editorial-end")).to_be_disabled()
        self.assertTrue(self.page.locator("#editorial-cues textarea").evaluate("field => field.readOnly"))
        expect(self.page.locator("#editorial-format-origin")).to_contain_text("Se conserva el audio aprobado.")
        self.assertEqual([{"revision": 1}], self.state["format_posts"])

        self.page.locator("#editorial-framing-preview").click()
        result = self.page.locator("#editorial-framing-result")
        frame = result.locator("canvas#editorial-framing-canvas")
        overlay = result.locator(".caption-overlay")
        expect(overlay).to_have_js_property("textContent", text)
        expect(overlay.locator('[data-caption-word="w1"]')).to_have_attribute("data-active", "true")
        reads = self.state["source_reads"]
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.editor_tool("editorial-draft-form", "format")
        for format_name, width, height in (("9:16", 1080, 1920), ("1:1", 1080, 1080), ("16:9", 1920, 1080)):
            chooser.select_option(format_name)
            expect(result).to_have_attribute("data-format", format_name)
            expect(self.page.locator("#editorial-format-resolution")).to_have_text(f"{width} × {height} px")
            self.assertEqual([width // 4, height // 4], frame.evaluate("canvas => [canvas.width, canvas.height]"))
            displayed = frame.bounding_box()
            self.assertAlmostEqual(width / height, displayed["width"] / displayed["height"], places=2)
            self.assertLessEqual(displayed["x"] + displayed["width"], 390)
        image = result.locator(".creator-logo-preview")
        expect(image).to_be_visible()
        expect(image).to_have_css("opacity", "0.8")
        margin, top, stroke = result.locator(".framing-composition").evaluate("""frame => {
            const box = frame.getBoundingClientRect();
            const logo = frame.querySelector('img').getBoundingClientRect();
            const caption = frame.querySelector('.caption-overlay');
            return [(box.right - logo.right) / box.width,
              (caption.getBoundingClientRect().top - box.top) / box.height,
              parseFloat(getComputedStyle(caption).webkitTextStrokeWidth) / box.width];
        }""")
        self.assertAlmostEqual(43 / 1920, margin, places=3)
        self.assertAlmostEqual(129 / 1080, top, places=3)
        self.assertAlmostEqual(12 / 1920, stroke, places=3)
        self.assertEqual(reads, self.state["source_reads"])
        self.page.locator("#editorial-framing").select_option("crop")
        self.set_framing_value("x", "100")
        self.set_framing_value("zoom", "2")
        expect(result.locator("#editorial-framing-box")).to_have_attribute("data-x", "64")
        self.page.locator("#editorial-export").click()
        generated = self.page.locator(f'#editorial-exports [data-export-id="{"2" * 32}"]')
        expect(generated).to_have_attribute("data-format", "16:9")
        expect(previous).to_have_attribute("data-format", "9:16")
        self.assertEqual((origin, cues), (self.state["draft"]["format_origin"], self.state["draft"]["cues"]))
        self.assertEqual([], self.state["range_posts"])
        self.assertEqual([], self.state["highlight_requests"])
        self.assertEqual([], self.state["transcript_prepare_posts"])
        self.assertEqual([], self.state["selection_posts"])

        self.page.reload()
        open_project_section(self.page, "#editorial")
        expect(chooser).to_have_value("16:9")
        expect(self.page.locator("#editorial-framing")).to_have_value("crop")
        expect(self.page.locator("#editorial-crop-x")).to_have_value("100")
        expect(self.page.locator("#editorial-crop-zoom")).to_have_value("2")
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_editorial_logo_overlays_the_vertical_crop_without_subtitles(self):
        logo = {"id": LOGO, "revision": 1, "position": "top-right", "size": 18, "opacity": 80, "margin": 4}
        self.state.update(status="completed", framing_source=FRAMING_WEBM, logo_versions={1: LOGO_PNG})
        self.store_draft(title="Recorte con logo", start=0, end=12, cues=[], logo=logo,
                         options={"burn_subtitles": False, "framing": "crop", "crop_zoom": 2})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        preview = self.page.locator("#editorial-sample")
        expect(preview.get_by_role("heading")).to_have_text("Vista previa del logo")
        expect(preview.locator(".creator-logo-preview")).to_be_visible()
        self.page.locator("#editorial-framing-preview").click()
        composite = self.page.locator("#editorial-framing-composition")
        image = composite.locator(".creator-logo-preview")
        expect(image).to_be_visible()
        expect(image).to_have_css("opacity", "0.8")
        margin = image.evaluate("""image => {
            const imageBox = image.getBoundingClientRect(), frame = image.parentElement.getBoundingClientRect();
            return (frame.right - imageBox.right) / frame.width;
        }""")
        self.assertAlmostEqual(margin, 43 / 1080, places=3)
        self.page.locator("#editorial-export").click()
        link = self.page.locator("#editorial-exports").get_by_role("link", name="Descargar MP4 con logo")
        expect(link).to_have_attribute("href", f"/jobs/{JOB}/exports/{'1' * 32}/files/clip.mp4")
        self.assertEqual([], self.state["draft_updates"])
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def set_framing_value(self, control, value):
        self.page.locator("#editorial-crop-" + control).evaluate("""(field, value) => {
            field.value = value;
            field.dispatchEvent(new Event('input', {bubbles: true}));
        }""", value)

    def test_person_follow_preserves_progressive_cards_and_reopens_the_saved_preview(self):
        caption_id, identity = "9" * 64, "4" * 32
        base = f"/jobs/{JOB}/clips/{CLIP}"
        source = {"selection": f"{CLIP}:1:{caption_id}", "title": "Clip fuente", "duration": 22,
                  "original_url": f"/jobs/{JOB}/source", "width": 128, "height": 72,
                  "options": {"format": "9:16", "framing": "contain"}, "segments": [
                      {"start": 0, "end": .15, "source_start": 0, "source_end": .15},
                      {"start": .15, "end": 22, "source_start": .35, "source_end": 22.2},
                  ]}
        fixture = {"id": identity, "preview": f"/jobs/{JOB}/person-follow/{identity}/preview", "source": source,
                   "item": None, "requests": [], "approvals": []}
        self.state.update(status="rendering", framing_source=FRAMING_WEBM, follow=fixture,
                          clip_plan={CLIP: "available", "clip_02.mp4": "pending"}, caption={
                              "start": 0, "end": 22, "status": "completed", "revision": 1,
                              "output": {"id": caption_id, "mp4": base, "srt": base + "/subtitles/srt",
                                         "vtt": base + "/subtitles/vtt", "burn_subtitles": True}})
        card = self.page.locator(f'[data-clip-file="{CLIP}"]')
        player = card.locator("video")
        follow = card.locator("[data-person-follow]")
        self.page.goto(ORIGIN + "/?job=" + JOB)
        expect(player).to_be_visible()
        expect(follow).to_be_hidden()
        self.state["follow_enabled"] = True
        self.page.reload()
        expect(follow).to_be_visible()
        player.evaluate("node => node.dataset.testKeep = 'yes'")
        chosen = card.get_by_role("checkbox", name="Incluir Clip 1 en ZIP", exact=True, include_hidden=True)
        chosen.check()
        follow.click()
        dialog = self.page.get_by_role("dialog", name="Seguir una persona")
        frame = dialog.get_by_role("button", name="Usar este fotograma")
        expect(frame).to_be_enabled()
        time_field = dialog.get_by_role("spinbutton", name="Tiempo de referencia (s)")
        time_field.fill("0.18")
        time_field.press("Tab")
        expect(dialog.locator("#person-follow-time-label")).to_have_text("0,18 s en el clip · 0,38 s en el original")
        frame.click()
        for label, value in (("Desde la izquierda (%)", "25"), ("Desde arriba (%)", "10"), ("Ancho (%)", "25"), ("Alto (%)", "65")):
            dialog.get_by_role("spinbutton", name=label).fill(value)
        prepare = dialog.get_by_role("button", name="Preparar seguimiento")
        expect(prepare).to_be_disabled()
        expect(dialog.locator("#person-follow-margin")).to_contain_text("Encajar completo")
        dialog.get_by_label("Encuadre del seguimiento").select_option("crop")
        dialog.get_by_label("Formato de seguimiento").select_option("1:1")
        self.assertEqual([270, 270], dialog.locator("#person-follow-crop-preview").evaluate("node => [node.width, node.height]"))
        self.state["clip_plan"]["clip_02.mp4"] = "available"
        prepare.click()
        preview = dialog.locator("#person-follow-preview")
        expect(preview).to_have_attribute("src", fixture["preview"])
        expect(dialog.get_by_role("button", name="0,25 s–0,4 s · Cambio de plano")).to_be_visible()
        approve = dialog.get_by_role("button", name="Guardar y exportar variante")
        expect(approve).to_be_disabled()
        self.page.set_viewport_size({"width": 375, "height": 760})
        self.assertTrue(dialog.evaluate(
            "node => node.getBoundingClientRect().right <= innerWidth && node.scrollWidth <= node.clientWidth + 1"))
        dialog.get_by_role("checkbox", name="Revisé y acepto conservar el encuadre alternativo en esos intervalos.").check()
        approve.click()
        dialog.get_by_role("button", name="Ver variante guardada").click()
        saved = self.page.locator("[data-person-follow-variant]")
        expect(saved.get_by_role("checkbox")).to_be_visible()
        expect(player).to_have_attribute("data-test-keep", "yes")
        expect(chosen).to_be_hidden()
        expect(chosen).to_be_checked()
        saved.get_by_role("button", name="Reabrir seguimiento").click()
        expect(preview).to_have_attribute("src", fixture["preview"])
        expect(dialog.get_by_role("button", name="Ver variante guardada")).to_be_visible()
        dialog.get_by_role("button", name="Elegir otra referencia").click()
        expect(preview).not_to_have_attribute("src", fixture["preview"])
        self.assertEqual(1, len(fixture["approvals"]))
        self.assertEqual([{"selection": source["selection"], "reference_time": .18,
                           "region": {"x": .25, "y": .1, "width": .25, "height": .65}, "format": "1:1",
                           "framing": "crop", "crop_x": .5, "crop_y": .5, "crop_zoom": 1, "retry": False}], fixture["requests"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_quick_caption_correction_preserves_intervals_style_and_the_other_clip(self):
        style = {"burn_subtitles": True, "subtitle_font_size": 76, "subtitle_color": "#EDAD42",
                 "subtitle_position": "top", "subtitle_outline": 6}
        cues = [{"start": 1.2, "end": 3.25, "text": "Edición de ClifForge."},
                {"start": 8.25, "end": 10.5, "text": "El siguiente paso."}]
        base = f"/jobs/{JOB}/clips/{CLIP}"
        sibling = f"/jobs/{JOB}/clips/clip_02.mp4"
        variant = f"/jobs/{JOB}/exports/{CAPTION}/files/clip"
        self.state.update(status="completed", caption={
            "start": 392.0, "end": 421.5, "duration": 29.5, "cues": cues, "style": style.copy(),
            "revision": 1, "status": "completed",
            "output": {"id": "9" * 64, "mp4": base, "srt": base + "/subtitles/srt",
                       "vtt": base + "/subtitles/vtt", "burn_subtitles": True},
        }, sibling_clip={"file": "clip_02.mp4", "start": 400, "end": 422, "captions": {
            "revision": 1, "status": "completed",
            "output": {"id": "8" * 64, "mp4": sibling, "srt": sibling + "/subtitles/srt",
                       "vtt": sibling + "/subtitles/vtt", "burn_subtitles": True},
        }})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        card = self.page.locator(f'#clip-list [data-clip-file="{CLIP}"]')
        other = self.page.locator('#clip-list [data-clip-file="clip_02.mp4"]')
        action = card.get_by_role("button", name="Corregir texto", exact=True)
        action.click()
        editor = self.page.locator('#clip-caption-editor[data-mode="quick"]')
        first = editor.get_by_role("textbox", name="Subtítulo 1 · 1.200–3.250 s")
        first.wait_for()
        self.assertTrue(first.evaluate("node => node === document.activeElement"))
        self.assertTrue(editor.locator("#clip-caption-advanced").is_hidden())
        self.assertEqual(0, editor.locator("#clip-caption-cues input").count())
        sample = editor.get_by_role("region", name="Vista previa del subtítulo").locator(".caption-frame span")
        expect(sample).to_have_text(cues[0]["text"])
        later = editor.get_by_role("textbox", name="Subtítulo 2 · 8.250–10.500 s")
        later.focus()
        expect(sample).to_have_text(cues[1]["text"])
        downloads = editor.locator("#clip-caption-downloads")
        self.assertEqual(base, downloads.get_by_role("link", name="Descargar MP4").get_attribute("href"))
        first.fill("Borrador sin guardar.")
        self.assertTrue(downloads.is_hidden())
        submit_quick_caption_correction(self.page, editor, 0, "Edición de ClipForge.", ORIGIN + base + "/captions")
        self.until_text("#clip-caption-status", "Corrección guardada")
        self.assertTrue(downloads.is_hidden())

        expected = [{**cues[0], "text": "Edición de ClipForge."}, cues[1]]
        self.assertEqual([{"style": style, "revision": 1, "cues": expected}], self.state["caption_updates"])
        self.assertEqual(([], [], []), (self.state["reservations"], self.state["starts"], self.state["selection_posts"]))
        self.state["caption"].update(status="completed", output={
            "id": CAPTION, "mp4": variant + ".mp4", "srt": variant + ".srt",
            "vtt": variant + ".vtt", "burn_subtitles": True,
        })
        self.until_text("#clip-caption-status", "Versión lista para descargar")
        for name, suffix in (("MP4", "mp4"), ("SRT", "srt"), ("WebVTT", "vtt")):
            self.assertEqual(variant + "." + suffix,
                             downloads.get_by_role("link", name="Descargar " + name).get_attribute("href"))
        self.assertEqual(sibling + "/subtitles/srt",
                         other.get_by_role("link", name="Descargar SRT").get_attribute("href"))

        self.page.reload()
        action.click()
        self.assertEqual(expected[0]["text"], first.input_value())
        self.assertEqual(expected[1]["text"], editor.get_by_role("textbox", name="Subtítulo 2 · 8.250–10.500 s").input_value())
        self.assertEqual(variant + ".mp4", downloads.get_by_role("link", name="Descargar MP4").get_attribute("href"))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_project_deletion_withdraws_only_confirmed_project_and_survives_reload(self):
        self.state.update(status="completed", other_project=True)
        self.page.goto(ORIGIN + "/?job=" + JOB)
        other_tab = self.context.new_page()
        other_tab.goto(ORIGIN + "/?job=" + JOB)
        other_tab.locator("#delete-project").wait_for()
        delete = self.page.locator("#delete-project")
        delete.click()
        dialog = self.page.locator("#project-delete-dialog")
        dialog.wait_for()
        self.until_text("#project-delete-title", "Video de prueba")
        self.until_text("#project-delete-scope", "la transcripción")
        self.page.locator("#project-delete-cancel").click()
        self.assertEqual([], self.state["deletions"])
        expect(delete).to_be_focused()

        self.state["deletion_failed"] = True
        delete.evaluate("""button => {
            button.click();
            document.querySelector('#project-delete-cancel').click();
            button.click();
        }""")
        self.page.locator("#project-delete-confirm").click()
        self.until_text("#project-delete-error", "No se pudo eliminar el proyecto.")
        self.assertTrue(dialog.is_visible())
        self.assertEqual(2, self.page.locator("#project-list a").count())
        self.assertEqual(1, self.page.locator("#clip-list article").count())

        self.state["deletion_failed"] = False
        self.page.locator("#project-delete-confirm").click()
        self.page.get_by_text("Proyecto eliminado de tu cuenta", exact=True).wait_for()
        self.assertEqual("Proyecto eliminado de tu cuenta", self.page.locator("#workspace-notice").inner_text())
        self.assertTrue(dialog.is_hidden())
        self.assertTrue(self.page.locator("#editorial").is_hidden())
        self.assertEqual(0, self.page.locator("#clip-list article").count())
        self.assertEqual(["/?job=" + OTHER_JOB], self.page.locator("#project-list a").evaluate_all(
            "links => links.map(link => link.getAttribute('href'))"))
        self.assertFalse(urlsplit(self.page.url).query)
        other_tab.get_by_text("Proyecto eliminado de tu cuenta", exact=True).wait_for(timeout=12_000)
        self.assertTrue(other_tab.locator("#editorial").is_hidden())
        self.assertEqual(0, other_tab.locator("#clip-list article").count())
        self.assertTrue(other_tab.get_by_role("link", name="Otro video").is_visible())

        self.page.reload()
        self.page.get_by_role("link", name="Otro video").wait_for()
        self.assertEqual(1, self.page.locator("#project-list a").count())
        for job, status in ((JOB, 404), (OTHER_JOB, 200)):
            self.assertEqual(status, self.page.evaluate("async path => (await fetch(path)).status", f"/jobs/{job}"))
        self.assertEqual([f"/jobs/{JOB}/deletion"] * 2, self.state["deletions"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_project_navigation_and_access_states_at_390(self):
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.state["project_list_status"] = 503
        self.page.goto(ORIGIN + "/")
        expect(self.page.locator("#projects-status")).to_have_attribute("data-state", "error")
        self.state["project_list_status"] = 403
        self.page.locator("#refresh-projects").press("Enter")
        expect(self.page.locator("#projects-status")).to_have_attribute("data-state", "forbidden")
        self.state["project_list_status"] = None
        self.page.locator("#refresh-projects").press("Enter")
        expect(self.page.locator("#projects-status")).to_have_attribute("data-state", "empty")
        self.page.get_by_role("link", name="Nuevo proyecto").press("Enter")
        expect(self.page.locator("#upload-heading")).to_be_focused()
        self.page.keyboard.press("Tab")
        expect(self.page.locator("#upload-video")).to_be_focused()
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)

        self.state["status"] = "completed"
        self.page.locator("#refresh-projects").press("Enter")
        card = self.page.get_by_role("link", name="Video de prueba")
        card.press("Enter")
        expect(self.page.locator("#job-title")).to_be_focused()
        expect(self.page.locator("#job-title")).to_have_text("Video de prueba")
        self.page.get_by_role("link", name="Volver a Proyectos").press("Enter")
        expect(card).to_be_focused()
        self.page.go_back()
        expect(self.page.locator("#clip-list video")).to_be_visible()
        self.page.go_forward()
        expect(card).to_be_visible()

        self.state["project_read_status"] = 403
        card.press("Enter")
        expect(self.page.locator("#job-status")).to_have_text("Acceso al proyecto rechazado.")
        expect(self.page.locator("#job-title")).to_have_text("Proyecto")
        expect(self.page.locator("#clip-list video")).to_have_count(0)
        self.state["project_read_status"] = 401
        self.page.get_by_role("link", name="Volver a Proyectos").press("Enter")
        stale_card = self.page.get_by_role("link", name="Video de prueba")
        stale_card.press("Enter")
        self.page.wait_for_url(ORIGIN + "/login?expired=1")
        expect(self.page.locator("#login-status")).to_have_text("Tu sesión venció. Volvé a iniciar sesión.")
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])


    def test_admin_workspace_has_no_feedback_controls_or_requests(self):
        self.state["admin"] = True
        self.page.goto(ORIGIN + "/")
        self.until_text("#upload-limits", "16 MiB")
        self.assertTrue(self.page.get_by_role("link", name="Mi cuenta fixture").is_visible())
        self.assertEqual(0, self.page.locator("#feedback, #admin-feedback, [href='#feedback']").count())
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_ux04_context_selects_one_section_and_preserves_the_project(self):
        self.state.update(status="completed", transcript_timeline=self.transcript_timeline(ready=True),
                          framing_source=FRAMING_WEBM, caption_preview_media=True, caption={
                              "start": 0, "end": 22, "duration": 22, "revision": 3, "status": "completed",
                              "output": {"id": "f" * 64, "mp4": f"/jobs/{JOB}/clips/{CLIP}", "burn_subtitles": True},
                          })
        self.store_draft(title="Borrador existente", start=3, end=10, cues=self.cue_fixture())
        project = ORIGIN + "/?job=" + JOB
        context = self.page.locator("#workspace-context")
        top = self.page.get_by_role("navigation", name="Principal")
        panels = {"#project-clips": "#heuristic-heading", "#transcript-editor": "#transcript-heading",
                  "#mvp-editor": "#mvp-heading", "#editorial": "#editorial-heading"}

        def active_section(fragment):
            expect(self.page).to_have_url(project + fragment)
            expect(self.page.locator('[data-project-section]:visible')).to_have_count(1)
            expect(self.page.locator(f'[data-project-section="{fragment}"]')).to_be_visible()
            expect(context.locator(f'#project-sections a[href="{fragment}"]')).to_have_attribute("aria-current", "location")
            expect(self.page.locator(panels[fragment])).to_be_focused()

        for width in (1366, 390):
            with self.subTest(width=width):
                self.page.set_viewport_size({"width": width, "height": 844})
                self.page.goto(project + "#transcript-editor")
                active_section("#transcript-editor")
                expect(top.get_by_role("link")).to_have_count(3)
                expect(top.get_by_role("button", name="Cerrar sesión")).to_be_visible()
                expect(self.page.locator("#clip-zip-actions")).to_be_hidden()
                self.page.get_by_role("link", name="Saltar al contenido").press("Enter")
                expect(self.page.locator("#workspace-content")).to_be_focused()
                expect(self.page).to_have_url(project + "#transcript-editor")
                open_project_section(self.page, "#project-clips")
                active_section("#project-clips")
                zip_box = self.page.get_by_role("checkbox", name="Incluir Clip 1 en ZIP", exact=True)
                zip_box.check()
                player = self.page.locator("#clip-list video")
                player.evaluate("""async video => {
                    window.sectionPlayer = video;
                    video.loop = true;
                    video.muted = true;
                    await video.play();
                    video.currentTime = .23;
                }""")
                open_project_section(self.page, "#mvp-editor")
                active_section("#mvp-editor")
                expect(self.page.locator("#clip-list")).to_be_hidden()
                self.page.locator("#mvp-start").fill("7")
                open_project_section(self.page, "#editorial")
                active_section("#editorial")
                title = self.page.locator("#editorial-title")
                expect(title).to_have_value("Borrador existente")
                title.fill("Título sin guardar")
                self.page.go_back()
                active_section("#mvp-editor")
                expect(self.page.locator("#mvp-start")).to_have_value("7")
                self.page.go_forward()
                active_section("#editorial")
                expect(title).to_have_value("Título sin guardar")
                open_project_section(self.page, "#project-clips")
                active_section("#project-clips")
                expect(zip_box).to_be_checked()
                expect(self.page.locator("#clip-zip-download")).to_be_enabled()
                self.assertTrue(player.evaluate("video => video === window.sectionPlayer && video.paused && video.currentTime > 0"))
                self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
                # Discard the test edit before navigating out of the project.
                open_project_section(self.page, "#editorial")
                title.fill("Borrador existente")

        top.get_by_role("link", name="Estilos y logos").press("Enter")
        expect(context.get_by_role("navigation", name="En Estilos y logos")).to_be_visible()
        expect(context.get_by_role("link", name="Mis logos")).to_be_visible()
        expect(self.page.locator("#project-sections")).to_be_hidden()
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.state["selection_previews"])
        self.assertEqual([], self.state["transcript_prepare_posts"])
        self.assertEqual([], self.state["draft_updates"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_validated_failed_original_can_generate_and_reopen_a_manual_clip(self):
        self.state["status"] = "failed"
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#mvp-editor")
        self.page.wait_for_function("() => !document.querySelector('#mvp-start').disabled")
        self.assertEqual(f"/jobs/{JOB}/source", self.page.locator("#mvp-source").get_attribute("src"))
        self.page.locator("#mvp-start").fill("392")
        self.page.locator("#mvp-end").fill("421.5")
        submit = self.page.get_by_role("button", name="Generar clip manual")
        submit.click()
        self.until_text("#mvp-results", "Clip en cola")
        submit.click()
        self.page.wait_for_function("() => !document.querySelector('#mvp-export').disabled")
        self.assertEqual(["manual-" + JOB + "-392000-421500"] * 2, self.state["manual_keys"])
        self.state["manual"]["status"] = "completed"
        download = self.page.get_by_role("link", name="Descargar clip manual")
        download.wait_for()
        self.assertEqual(f"/jobs/{JOB}/exports/{EXPORT}/files/clip.mp4", download.get_attribute("href"))
        self.page.reload()
        open_project_section(self.page, "#mvp-editor")
        download.wait_for()
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_failed_manual_variant_is_retried_by_identity_after_reload(self):
        self.state["status"] = "completed"
        self.state["manual"] = {"id": EXPORT, "clip_file": "manual.mp4", "status": "failed",
                                "retryable": True, "start": 392, "end": 421.5}
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.reload()
        open_project_section(self.page, "#mvp-editor")
        self.page.get_by_role("button", name="Reintentar clip manual").click()
        self.until_text("#mvp-results", "Clip en cola")
        self.assertEqual([f"/jobs/{JOB}/exports/{EXPORT}/retry"], self.state["manual_retries"])
        self.assertEqual([], self.state["manual_keys"])
        self.state["manual"]["status"] = "completed"
        download = self.page.get_by_role("link", name="Descargar clip manual")
        download.wait_for()
        self.assertEqual(f"/jobs/{JOB}/exports/{EXPORT}/files/clip.mp4", download.get_attribute("href"))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_editorial_consent_replay_and_versioned_subtitles(self):
        self.state["status"] = "completed"
        self.page.goto(ORIGIN + "/?job=" + JOB)
        self.page.get_by_role("link", name="Búsqueda por tema y borradores").press("Enter")
        expect(self.page.locator("#editorial-heading")).to_be_focused()
        topic = self.page.get_by_role("textbox", name="Tema", exact=True)
        guidance = self.page.get_by_role("textbox", name="Instrucciones adicionales (opcional)", exact=True)
        topic.fill("  Consejos concretos  ")
        self.assertEqual([], self.state["selection_previews"])
        self.assertEqual([], self.state["selection_posts"])
        self.page.locator("#editorial-preview-button").click()
        self.page.locator("#editorial-consent").wait_for()
        self.assertTrue(self.page.locator("#editorial-run").is_disabled())
        self.assertEqual([], self.state["selection_posts"])
        self.page.locator("#editorial-consent").check()
        guidance.fill("  Evitá promociones.  ")
        expect(self.page.locator("#editorial-consent-panel")).to_be_hidden()
        self.page.locator("#editorial-max-clips").select_option("2")
        self.page.locator("#editorial-preview-button").click()
        expect(self.page.locator("#editorial-destination")).to_contain_text("editorial-fixture")
        expect(self.page.locator("#editorial-payload")).to_contain_text('"instructions": "Evitá promociones."')
        expect(self.page.locator("#editorial-payload")).to_contain_text('"topic": "Consejos concretos"')
        self.assertTrue(self.page.locator("#editorial-run").is_disabled())
        self.page.locator("#editorial-consent").check()
        self.page.locator("#editorial-run").click()
        self.until_text("#editorial-status", "Respuesta interrumpida")
        self.page.locator("#editorial-run").click()
        self.until_text("#editorial-candidates", "Explica un paso concreto.")
        first, replay = self.state["selection_posts"]
        self.assertEqual(first, replay)
        self.assertTrue(first["consent"])
        self.assertEqual(("llm", 0, None), (first["mode"], first["window_start"], first["window_end"]))
        self.assertEqual(("Consejos concretos", "Evitá promociones."), (first["topic"], first["instructions"]))
        self.assertEqual(2, first["max_clips"])
        self.assertNotIn("brief", first)
        card = self.page.locator('#editorial-candidates article[data-range-id="r_392_421500"]')
        expect(card.locator(".editorial-interval")).to_have_text("06:32–07:01.5 del original")
        expect(card.locator(".editorial-reason")).to_contain_text("Explica un paso concreto.")
        expect(card.locator(".editorial-evidence blockquote")).to_have_text("Así se hace.")
        expect(card.get_by_role("button", name="Reproducir intervalo")).to_be_visible()
        self.page.get_by_role("button", name="Crear / abrir borrador").click()
        expect(self.page.locator("#editorial-identity")).to_be_focused()
        self.page.locator("#editorial-start").fill("393")
        self.page.locator("#editorial-cues textarea").fill("Decisión práctica.\nUna solución.")
        self.page.locator("#editorial-burn").check()
        self.assertEqual("52", self.page.locator("#editorial-size").input_value())
        self.page.locator("#editorial-export").click()
        self.page.locator("#editorial-exports").get_by_role("link", name="Descargar SRT").wait_for()
        saved = self.state["draft"]
        self.assertEqual(393, saved["start"])
        self.assertEqual("Decisión práctica.\nUna solución.", saved["cues"][0]["text"])
        self.assertEqual(392, self.state["range_posts"][-1]["previous_start"])

        self.page.reload()
        self.page.locator("#editorial-draft-form").wait_for()
        self.page.get_by_role("button", name="Ver la propuesta guardada").click()
        expect(card.get_by_role("button", name="Reproducir intervalo")).to_be_focused()
        expect(self.page.locator("#editorial-runs")).to_have_value("1" * 32)
        expect(self.page.locator("#editorial-search-topic")).to_contain_text("Consejos concretos")
        expect(self.page.locator("#editorial-search-guidance")).to_contain_text("Evitá promociones.")
        expect(self.page.locator("#editorial-search-limit")).to_contain_text("2")
        self.assertEqual("Decisión práctica.\nUna solución.", self.page.locator("#editorial-cues textarea").input_value())
        self.page.locator("#editorial-size").fill("96")
        self.page.locator("#editorial-color").fill("#ffca28")
        self.page.locator("#editorial-export").click()
        self.page.wait_for_function("() => document.querySelectorAll('#editorial-exports article').length === 2")
        self.assertEqual({2, 3}, set(self.state["approved"]))
        self.assertEqual((96, "#FFCA28"), (self.state["draft"]["options"]["subtitle_font_size"],
                                         self.state["draft"]["options"]["subtitle_color"]))
        self.assertEqual(2, len(self.state["draft_updates"]))
        self.assertEqual(2, len(self.state["selection_posts"]))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    @staticmethod
    def transcript_timeline(*, ready):
        segments = [
            {"id": "s1", "start": 0, "end": .6, "text": "Voz breve"},
            {"id": "s2", "start": 2, "end": 4, "text": "Voz al principio"},
            {"id": "s3", "start": 360, "end": 365, "text": "Voz al final"},
        ]
        marks = [
            [(0, .32, "Voz"), (.32, .6, "breve")],
            [(2, 2.6, "Voz"), (2.6, 2.8, "al"), (2.8, 4, "principio")],
            [(360, 360.7, "Voz"), (360.7, 361, "al"), (361, 365, "final")],
        ]
        base = {"id": "a" * 64, "method": "segments", "alternate": False,
                "segments": [{**row, "words": []} for row in segments]}
        words = {"id": "b" * 64, "method": "faster-whisper-word-timestamps", "alternate": False,
                 "segments": [{**row, "words": [{"id": f"w{i}.{j}", "start": start, "end": end, "text": text}
                                                for j, (start, end, text) in enumerate(cues, 1)]}
                              for i, (row, cues) in enumerate(zip(segments, marks), 1)]}
        return {"job_id": JOB, "source_url": f"/jobs/{JOB}/source", "source_duration": 426.55,
                "alignment_status": "ready" if ready else "not_prepared", "min_seconds": 1, "max_seconds": 60,
                "default_version": words["id"] if ready else base["id"], "versions": [base, words] if ready else [base]}

    def test_transcript_desktop_drag_playback_and_versioned_draft_recovery(self):
        self.state.update(status="completed", transcript_timeline=self.transcript_timeline(ready=True),
                          framing_source=FRAMING_WEBM, interrupt_transcript_receipt=True)
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#transcript-editor")
        create = self.page.locator("#transcript-create")
        expect(create).to_be_disabled()
        playback = self.page.locator("#transcript-source")
        self.page.locator('[data-transcript-segment="s1"]').click()
        self.page.wait_for_function("""() => {
            const video = document.querySelector('#transcript-source');
            return video.currentTime > 0 && document.querySelector('.transcript-playing') !== null;
        }""")
        playback.evaluate("video => video.pause()")
        list_box = self.page.locator("#transcript-text")
        first = list_box.locator('[data-transcript-unit="w1.2"]')
        last = list_box.locator('[data-transcript-unit="w2.2"]')
        last.scroll_into_view_if_needed()
        start, end = first.bounding_box(), last.bounding_box()
        self.page.mouse.move(start["x"] + 1, start["y"] + start["height"] / 2)
        self.page.mouse.down()
        self.page.mouse.move(end["x"] + end["width"] - 1, end["y"] + end["height"] / 2, steps=12)
        self.page.mouse.up()
        expect(self.page.locator("#transcript-selection-start")).to_have_text("00:00.32")
        expect(self.page.locator("#transcript-selection-end")).to_have_text("00:02.8")
        expect(list_box.locator(".transcript-selected")).to_have_count(3)
        expect(self.page.locator("#transcript-play-selection")).to_be_enabled()
        list_box.evaluate("list => list.scrollTop = list.scrollHeight")
        expect(first).to_have_class("transcript-selected")
        create.click()
        expect(self.page.locator("#transcript-status")).to_contain_text("Respuesta interrumpida.")
        expect(self.page.locator("#editorial-draft-form")).to_be_hidden()
        expect(create).to_be_enabled()
        with self.page.expect_response(lambda response: response.request.method == "POST"
                                       and response.url.endswith("/transcript-selection/drafts")) as recovered:
            create.click()
        self.assertEqual(201, recovered.value.status)
        accepted, replay = self.state["transcript_draft_posts"]
        self.assertEqual(accepted, replay)
        self.assertTrue(accepted[0])
        self.assertEqual({"version": "b" * 64, "first": "w1.2", "last": "w2.2"}, accepted[1])
        expect(self.page.locator("#editorial-preview-start")).to_be_enabled()
        expect(self.page.locator("#editorial-preview-end")).to_be_enabled()
        self.page.locator("#editorial-start").fill("0.42")
        self.page.locator("#editorial-apply-range").click()
        expect(self.page.locator("#editorial-draft-status")).to_contain_text("Recorte aplicado.")
        self.assertEqual("b" * 64, self.state["range_posts"][-1]["transcript_version"])
        self.page.locator("#editorial-save").click()
        expect(self.page.locator("#editorial-draft-status")).to_contain_text("Borrador guardado.")
        self.page.reload()
        expect(self.page.locator("#editorial-start")).to_have_value("0.42")
        expect(self.page.locator("#editorial-transcript-origin")).to_have_text(
            "Selección original de la transcripción · 00:00.32–00:02.8")
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.get_by_role("link", name="Volver a la selección en Transcripción").press("Enter")
        expect(self.page.locator("#transcript-heading")).to_be_focused()
        expect(self.page).to_have_url(ORIGIN + "/?job=" + JOB + "#transcript-editor")
        expect(self.page.locator("#workspace-context")).not_to_have_attribute("open", "")
        expect(list_box.locator(".transcript-selected")).to_have_count(3)
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_historical_transcript_preparation_keeps_coarse_selection_until_explicit_switch(self):
        self.state.update(status="completed", transcript_timeline=self.transcript_timeline(ready=False))
        self.page.set_viewport_size({"width": 375, "height": 760})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#transcript-editor")
        transcript = self.page.locator("#transcript-text")
        expect(transcript.locator('[data-granularity="segment"]')).to_have_count(3)
        expect(self.page.locator("#transcript-granularity")).to_contain_text("segmentos completos")
        transcript.press("Home")
        self.page.locator("#transcript-mark-start").press("Enter")
        transcript.press("End")
        self.page.locator("#transcript-mark-end").press("Space")
        expect(self.page.locator("#transcript-selection-duration")).to_have_text("365 s")
        expect(self.page.locator("#transcript-selection-note")).to_contain_text("máximo de 60 s")
        expect(self.page.locator("#transcript-create")).to_be_disabled()
        self.assertTrue(transcript.evaluate("list => list.getBoundingClientRect().right <= innerWidth"))
        self.page.locator("#transcript-prepare").click()
        expect(self.page.locator("#transcript-status")).to_contain_text("en cola")
        self.assertEqual([{"retry": False}], self.state["transcript_prepare_posts"])
        self.state["transcript_timeline"] = self.transcript_timeline(ready=True)
        self.state["transcript_timeline"]["versions"][1]["alternate"] = True
        self.state["transcript_timeline"]["default_version"] = "a" * 64
        menu = self.page.locator("#transcript-version")
        expect(menu).to_be_visible(timeout=8000)
        expect(menu).to_have_value("a" * 64)
        expect(self.page.locator("#transcript-selection-duration")).to_have_text("365 s")
        menu.select_option("b" * 64)
        expect(self.page.locator("#transcript-granularity")).to_contain_text("transcripción nueva")
        expect(self.page.locator("#transcript-selection-duration")).to_have_text("—")
        expect(transcript.locator('[data-transcript-unit="w2.1"]')).to_have_text("Voz")
        transcript.locator('[data-transcript-unit="w3.1"]').click()
        self.page.locator("#transcript-mark-start").press("Enter")
        transcript.press("End")
        self.page.locator("#transcript-mark-end").press("Enter")
        expect(self.page.locator("#transcript-selection-start")).to_have_text("06:00")
        expect(self.page.locator("#transcript-selection-end")).to_have_text("06:05")
        self.page.locator("#transcript-create").click()
        expect(self.page.locator("#editorial-transcript-origin")).to_contain_text("06:00–06:05")
        self.assertEqual({"version": "b" * 64, "first": "w3.1", "last": "w3.3"},
                         self.state["transcript_draft_posts"][0][1])
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_topic_history_no_match_and_explicit_technical_retry_in_narrow_view(self):
        empty_id, invalid_id, timeout_id = "3" * 32, "4" * 32, "5" * 32
        common = {"mode": "llm", "created_at": 1, "provider": "fixture", "model": "editorial-fixture"}
        earlier = {f"{i:032x}": {**common, "id": f"{i:032x}", "status": "completed"} for i in range(1, 50)}
        self.state.update(status="completed", saved_analyses={
            empty_id: {**common, "id": empty_id, "status": "completed", "outcome": "no_matches",
                       "spec": {"topic": "Astrofísica", "instructions": ""}},
            invalid_id: {**common, "id": invalid_id, "status": "failed", "error_code": "AI_INVALID_RANGE",
                         "error": "La respuesta contiene un intervalo fuera del catálogo autorizado.",
                         "spec": {"topic": "Intensidad de color", "instructions": ""}},
            **earlier,
            timeout_id: {**common, "id": timeout_id, "status": "failed", "error_code": "AI_TIMEOUT",
                         "error": "Se agotó el tiempo de espera del proveedor.", "retryable": True,
                         "spec": {"topic": "Consejos para principiantes", "instructions": "Evitá promociones.",
                                  "max_clips": 3}},
        })
        self.page.set_viewport_size({"width": 375, "height": 760})
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#editorial")
        empty = self.page.locator("#editorial-empty")
        expect(empty).to_contain_text("No encontramos momentos suficientemente relacionados con este tema.")
        expect(empty).to_be_visible()
        expect(self.page.locator("#editorial-candidates article")).to_have_count(0)
        expect(self.page.locator("#editorial-retry")).to_be_hidden()
        expect(self.page.locator("#editorial-search-topic")).to_contain_text("Astrofísica")
        typed = self.page.locator("#editorial-brief")
        typed.fill("Un tema por buscar")
        history = self.page.locator("#editorial-runs")
        expect(history.locator("option:checked")).to_contain_text("Sin coincidencias")
        history.select_option(invalid_id)
        expect(empty).to_be_hidden()
        expect(self.page.locator("#editorial-summary")).to_contain_text("fuera del catálogo autorizado.")
        expect(typed).to_have_value("Un tema por buscar")
        self.assertEqual([], self.state["selection_previews"])
        self.assertEqual([], self.state["selection_posts"])
        self.assertTrue(history.evaluate("list => list.getBoundingClientRect().right <= innerWidth"))

        self.page.get_by_role("button", name="Ver búsquedas anteriores").click()
        history.select_option(timeout_id)
        expect(self.page.locator("#editorial-summary")).to_contain_text("tiempo de espera")
        self.page.locator("#editorial-retry").click()
        expect(self.page.locator("#editorial-consent-panel")).to_be_visible()
        expect(typed).to_have_value("Consejos para principiantes")
        expect(self.page.locator("#editorial-guidance")).to_have_value("Evitá promociones.")
        expect(self.page.locator("#editorial-max-clips")).to_have_value("3")
        self.assertEqual([], self.state["selection_posts"])
        self.page.locator("#editorial-consent").check()
        self.page.locator("#editorial-run").click()
        expect(empty).to_be_visible()
        self.assertEqual(timeout_id, self.state["selection_posts"][0]["retry_of"])
        history.select_option(timeout_id)
        expect(self.page.locator("#editorial-retry")).to_be_hidden()
        self.assertEqual(1, len(self.state["selection_posts"]))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_unconfigured_ai_preserves_manual_subtitle_draft(self):
        self.state.update(status="completed", ai_configured=False)
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#mvp-editor")
        self.page.locator("#mvp-start").fill("392")
        self.page.locator("#mvp-end").fill("421")
        self.page.locator("#mvp-edit-draft").click()
        self.until_text("#editorial-config", "IA pendiente de configurar")
        self.assertTrue(self.page.locator("#editorial-preview-button").is_disabled())
        self.assertEqual("392", self.page.locator("#editorial-start").input_value())
        self.page.locator("#editorial-burn").check()
        form = self.page.locator("#editorial-draft-form")
        sample = form.get_by_role("region", name="Vista previa del subtítulo").locator(".caption-frame span")
        expect(sample).to_have_text(self.cue_fixture()[0]["text"])
        form.get_by_role("textbox", name="Texto del subtítulo", exact=True).fill("Desde el borrador manual.")
        expect(sample).to_have_text("Desde el borrador manual.")
        self.page.locator("#editorial-export").click()
        self.page.get_by_role("link", name="Descargar VTT").wait_for()
        self.assertEqual([], self.state["selection_posts"])
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])

    def test_late_manual_draft_keeps_editor_disabled_until_its_list_loads(self):
        self.state.update(status="completed", ai_configured=False, duration=1200)
        self.page.add_init_script("""(() => {
            const original = window.fetch.bind(window);
            let draftCreated = false;
            let listingHeld = false;
            window.editorialRequests = [];
            window.fetch = async (url, options) => {
                const path = String(url).replace(/^\\/jobs\\/[a-f0-9]{32}/, "");
                const method = options?.method || "GET";
                if (["/editor/range", "/drafts", "/drafts?limit=100", "/exports", "/ai/config",
                     "/selections?limit=50", "/selections/context"].includes(path)) {
                    window.editorialRequests.push(method + " " + path);
                }
                const hold = draftCreated && !listingHeld && path === "/drafts?limit=100";
                if (hold) listingHeld = true;
                const response = await original(url, options);
                if (path === "/drafts" && method === "POST" && response.ok) {
                    draftCreated = true;
                }
                if (hold) {
                    await new Promise(resolve => { window.releaseDraftList = resolve; });
                }
                return response;
            };
        })();""")
        self.page.goto(ORIGIN + "/?job=" + JOB)
        open_project_section(self.page, "#mvp-editor")
        self.page.locator("#mvp-start").fill("1166")
        self.page.locator("#mvp-end").fill("1195")
        self.page.evaluate("() => { window.editorialRequests.length = 0; }")
        self.page.locator("#mvp-edit-draft").click()
        self.page.wait_for_function("() => typeof window.releaseDraftList === 'function'")
        self.page.locator("#editorial-draft-form").wait_for()
        save = self.page.locator("#editorial-save")
        self.assertTrue(save.is_disabled())
        self.assertTrue(self.page.locator("#editorial-export").is_disabled())
        self.assertEqual([], self.state["draft_updates"])
        draft_requests = ["POST /editor/range", "POST /drafts", "GET /drafts?limit=100"]
        self.assertEqual(draft_requests, self.page.evaluate("() => window.editorialRequests"))

        self.page.evaluate("() => window.releaseDraftList()")
        self.page.wait_for_function("() => window.editorialRequests.includes('GET /selections?limit=50')")
        self.assertEqual(draft_requests + ["GET /exports", "GET /ai/config", "GET /selections?limit=50"],
                         self.page.evaluate("() => window.editorialRequests"))
        self.page.locator("#editorial-burn").check()
        self.page.locator("#editorial-color").fill("#ff0000")
        with self.page.expect_response(lambda item: item.url == f"{ORIGIN}/jobs/{JOB}/drafts/{DRAFT}"
                                       and item.request.method == "PUT") as saved:
            save.click()
        result = saved.value.json()
        self.assertEqual(200, saved.value.status)
        self.assertEqual((1166, 1195, 2), (result["start"], result["end"], result["revision"]))
        self.assertEqual("#FF0000", result["options"]["subtitle_color"])
        self.assertEqual(1, len(self.state["draft_updates"]))
        self.assertEqual([], self.errors)
        self.assertEqual([], self.state["unexpected"])


if __name__ == "__main__":
    unittest.main()
