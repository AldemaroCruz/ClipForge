"""Protected acceptance of the creator-selected follow flow using licensed footage."""
from dataclasses import dataclass
from hashlib import file_digest
import json
import math
from pathlib import Path
import re
import secrets
import shutil
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import parse_qs, urlencode, urlsplit
from zipfile import ZipFile

from app.render import run_ffmpeg
from scripts import int_hito_b_browser as portal
from scripts import int_hito_b_capacity_browser as capacity
from scripts import int_hito_b_deletion_browser as deletion
from scripts import int_hito_progressive_browser as checkpoint


SCHEMA = "clipforge-int-f01-private-1"
NAME = "follow.mp4"
TIMEOUT = 420
ACTIVE = {"queued", "running"}
REGION = ("x", "y", "width", "height")
CASES = {"motion", "two-people", "occlusion", "exit", "shot-cut", "edge", "late-origin", "approved-edits"}
SIZES = {"9:16": (1080, 1920), "1:1": (1080, 1080), "16:9": (1920, 1080)}
MAX_MEDIA_BYTES = 80 * 1024 * 1024


@dataclass
class Subject:
    page: object
    job: str
    case: dict
    selection: str
    payload: dict
    ui: bool = False
    id: str = ""
    view: dict | None = None

    def path(self):
        return f"/jobs/{self.job}/person-follow"


def fixture(video):
    receipt = video.with_name("follow-fixture.json")
    portal.require(video.name == NAME and video.is_file() and not video.is_symlink()
                   and receipt.is_file() and not receipt.is_symlink() and receipt.stat().st_size < 32768,
                   "f01_fixture_files")
    document = json.loads(receipt.read_text(encoding="utf-8"))
    actual = portal.probe_media(video, pilot=True)
    size = video.stat().st_size
    portal.require(document["source_sha256"] == portal.digest_of(video) and document["source_bytes"] == size
                   and 0 < size <= MAX_MEDIA_BYTES and actual["duration_seconds"] == document["source_duration"]
                   and actual["video_codec"] == "h264" and actual["audio_codec"] == "aac",
                   "f01_fixture_identity")
    cases = document["cases"]
    portal.require(len(cases) == len(CASES) and {case["id"] for case in cases} == CASES, "f01_fixture_cases")
    for case in cases:
        start, end, stamp, region = (case[key] for key in ("start", "end", "reference_time", "region"))
        portal.require(0 <= start < end <= actual["duration_seconds"] and 1 <= end - start <= 60
                       and 0 <= stamp < end - start and set(region) == set(REGION)
                       and .025 <= region["width"] <= 1 and .025 <= region["height"] <= 1
                       and 0 <= region["x"] <= 1 - region["width"] and 0 <= region["y"] <= 1 - region["height"],
                       "f01_fixture_reference")
    return document, capacity.Fixture(video, size, actual["duration_seconds"])


def state_file(path):
    state = json.loads(portal.shared_http.read_private(path))
    portal.require(state["schema"] == SCHEMA and portal.COMMIT.fullmatch(state["commit"])
                   and checkpoint.SHA.fullmatch(state["sha256"]) and type(state["bytes"]) is int
                   and 0 < state["bytes"] <= MAX_MEDIA_BYTES and len(state["actors"]) == 3, "f01_private_checkpoint")
    names, owners, jobs = set(), set(), set()
    for actor in state["actors"]:
        account = portal.shared_http.validate_admin(actor["account"])
        owner, job = actor["owner_id"], actor["job_id"]
        portal.require(portal.ACCOUNT.fullmatch(account["username"]) and account["username"] not in names
                       and type(actor["retired"]) is bool and (not actor["retired"] or job is not None)
                       and (owner is None or (portal.ID.fullmatch(owner) and owner not in owners))
                       and (job is None or (owner is not None and portal.ID.fullmatch(job) and job not in jobs)),
                       "f01_checkpoint_exact_synthetic_actor")
        names.add(account["username"])
        if owner:
            owners.add(owner)
        if job:
            jobs.add(job)
    return state


def create_accounts(browser, args, admin, info):
    actors = [{"account": {"username": "qa_beta_" + secrets.token_hex(10), "password": secrets.token_urlsafe(36)},
               "owner_id": None, "job_id": None, "retired": False} for _ in range(3)]
    state = {"schema": SCHEMA, "commit": args.commit, "sha256": info["source_sha256"],
             "bytes": info["source_bytes"], "actors": actors}
    portal.shared_http.write_new(args.state, state)
    with portal.browser_page(browser) as page:
        portal.login(page, admin, args.commit)
        page.goto(portal.PUBLIC + "/account", wait_until="domcontentloaded")
        for actor in actors:
            actor["owner_id"] = portal.create_account(page, actor["account"])["id"]
            checkpoint.save_state(args.state, state)
        portal.logout(page)
    return state


def post(page, path, payload, expected):
    response = page.evaluate("""async ({path, payload}) => {
      const auth = window.ClipForgeAuth;
      const response = await auth.fetch(path, auth.payload(payload));
      const type = response.headers.get('Content-Type') || '';
      return {status: response.status, body: type.includes('application/json') ? await response.json() : null};
    }""", {"path": path, "payload": payload})
    portal.require(response["status"] == expected and isinstance(response["body"], dict),
                   "f01_creator_post_http_" + str(response["status"]))
    return response["body"]


def exports(page, job):
    return capacity.facts(page, f"/jobs/{job}/exports")["exports"]


def manual_source(page, job, case):
    path = f"/jobs/{job}/editor/exports"
    start, end = case["start"], case["end"]
    key = f"f01-source-{case['id']}-{job}"
    result = portal.browser_post(page, path, {"start": start, "end": end}, key)
    portal.require(result["status"] == 202 and portal.ID.fullmatch(result["id"]), "f01_manual_source_requested")
    deadline = monotonic() + TIMEOUT
    while monotonic() < deadline:
        item = next((entry for entry in exports(page, job) if entry["id"] == result["id"]), None)
        if item and item["status"] == "completed":
            portal.require(item["archive_selection"].startswith(f"export:{item['id']}:")
                           and abs(item["start"] - start) < .002 and abs(item["end"] - end) < .002,
                           "f01_manual_source_pinned")
            return item
        portal.require(not item or item["status"] in {"queued", "validating", "rendering", "running"},
                       "f01_manual_source_failed")
        page.wait_for_timeout(900)
    raise portal.BrowserAcceptanceError("f01_manual_source_timeout")


def follow_payload(selection, case):
    formats = {"two-people": "1:1", "late-origin": "16:9"}
    format = formats.get(case["id"], "9:16")
    output_width, output_height = SIZES[format]
    zoom = 1.35 if format == "16:9" else 1
    ratio = output_width / output_height
    width, height = 960, 540
    crop_width = math.floor(min(width, height * ratio) / zoom / 2) * 2
    crop_height = math.floor(min(height, width / ratio) / zoom / 2) * 2
    box = case["region"]
    center_x, center_y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2

    def position(center, size, crop):
        return round(min(1, max(0, (center * size - crop / 2) / (size - crop))), 4) if size > crop else .5

    return {"selection": selection, "reference_time": case["reference_time"], "region": box,
            "format": format, "framing": "crop", "crop_x": position(center_x, width, crop_width),
            "crop_y": position(center_y, height, crop_height), "crop_zoom": zoom, "retry": False}


def subject(page, job, case, *, ui=False, source=None):
    source = source or manual_source(page, job, case)
    selection = source["archive_selection"]
    return Subject(page, job, case, selection, follow_payload(selection, case), ui)


def setup_controls(item, folder, viewport):
    page, data = item.page, item.payload
    page.set_viewport_size(viewport)
    page.locator("#mvp-heading").click()
    identity = item.selection.split(":")[1]
    page.locator(f'[data-export-id="{identity}"] [data-person-follow]').click(timeout=60_000)
    dialog = page.get_by_role("dialog", name="Seguir una persona")
    frame = dialog.locator("#person-follow-frame:enabled")
    frame.wait_for(timeout=60_000)
    seek = dialog.locator("#person-follow-time-number")
    seek.fill(str(data["reference_time"]))
    seek.press("Tab")
    page.wait_for_function("""time => {
        const slider = document.querySelector('#person-follow-time');
        const frame = document.querySelector('#person-follow-frame');
        return Math.abs(slider.valueAsNumber - time) < 1e-8 && !frame.disabled;
    }""", arg=data["reference_time"], timeout=60_000)
    frame.click()
    dialog.locator("#person-follow-framing").select_option("crop")
    dialog.locator("#person-follow-format").select_option(data["format"])
    for key in REGION:
        dialog.locator("#person-follow-region-" + key).fill(str(round(100 * data["region"][key], 8)))
    for key, field, scale in (("crop_x", "crop-x", 100), ("crop_y", "crop-y", 100), ("crop_zoom", "crop-zoom", 1)):
        dialog.locator("#person-follow-" + field).evaluate("""(field, value) => {
          field.value = value;
          field.dispatchEvent(new Event('input', {bubbles: true}));
        }""", data[key] * scale)
    portal.require(dialog.evaluate(
        "node => node.getBoundingClientRect().right <= innerWidth && node.scrollWidth <= node.clientWidth + 1"),
        "f01_reference_fits_viewport")
    dialog.screenshot(path=folder / f"f01-{item.case['id']}-reference.png")


def submit(item):
    if item.ui:
        button = item.page.locator("#person-follow-prepare")
        response = portal.click_response(item.page, button, item.path(), "POST", 202)
        observed = response.request.post_data_json
        portal.require(set(item.payload) == set(observed)
                       and all(abs(observed[key] - item.payload[key]) < 1e-8
                               for key in ("reference_time", "crop_x", "crop_y", "crop_zoom"))
                       and observed["selection"] == item.selection and observed["format"] == item.payload["format"]
                       and observed["framing"] == "crop" and observed["retry"] is False
                       and all(abs(observed["region"][key] - item.payload["region"][key]) < 1e-8 for key in REGION),
                       "f01_ui_request_pins_reference_and_settings")
        item.payload = observed
        result = response.json()
    else:
        result = post(item.page, item.path(), item.payload, 202)
    portal.require(portal.ID.fullmatch(result["id"]) and result["source"]["selection"] == item.selection
                   and result["status"] in ACTIVE, "f01_preparation_enqueued")
    item.id = result["id"]


def read(item):
    return capacity.facts(item.page, item.path() + "/" + item.id)


def wait_ready(items, report):
    deadline = monotonic() + TIMEOUT
    pending = {item.id: item for item in items}
    while pending and monotonic() < deadline:
        for identity, item in list(pending.items()):
            report["case"] = item.case["id"]
            result = read(item)
            if result["status"] == "failed":
                code = result.get("error_code")
                if isinstance(code, str) and re.fullmatch(r"[A-Z_]{1,40}", code):
                    report["worker_error_code"] = code
                raise portal.BrowserAcceptanceError("f01_worker_failed")
            if result["status"] == "completed":
                item.view = result
                del pending[identity]
            else:
                portal.require(result["status"] in ACTIVE, "f01_worker_state")
        if pending:
            items[0].page.wait_for_timeout(800)
    portal.require(not pending, "f01_worker_timed_out")


def trajectory(item):
    path = item.view["trajectory"]
    crop, source = path["crop"], path["source_size"]
    reference = path["reference"]
    points = path["samples"]
    duration = item.view["source"]["duration"]
    portal.require(path["schema"] == 1 and path["component"]["version"]
                   and 0 <= reference["at"] < duration and abs(reference["requested_at"] - item.payload["reference_time"]) < 1e-5
                   and len(points) > 2 and abs(points[0]["at"]) <= .001 and abs(points[-1]["at"] - duration) <= .001,
                   "f01_complete_pinned_trajectory")
    delta = path["parameters"]
    positions = (("x", "width"), ("y", "height"))
    for index, point in enumerate(points):
        portal.require(all(0 <= point[axis] <= source[dimension] - crop[dimension] for axis, dimension in positions),
                       "f01_crop_within_original")
        if index == 0:
            continue
        previous = points[index - 1]
        elapsed = point["at"] - previous["at"]
        portal.require(elapsed > 0, "f01_measured_timestamps_strict")
        if not point["jump"] and previous["segment"] == point["segment"]:
            for axis, dimension in positions:
                speed = max(crop[dimension] * delta["max_crop_fraction_per_second"],
                            source[dimension] * delta["max_source_fraction_per_second"])
                portal.require(abs(point[axis] - previous[axis]) <= speed * elapsed + 2.05, "f01_stable_motion_bound")
    relevant = [loss for loss in path["losses"] if loss["reason"] != "before_reference"]
    for loss in path["losses"]:
        portal.require(0 <= loss["start"] < loss["end"] <= duration and loss["mode"] in {"hold", "manual"},
                       "f01_loss_has_real_interval_and_mode")
    expected = item.case["expectation"]
    if expected.get("followed"):
        portal.require(path["tracked_samples"] > 2, "f01_subject_was_followed")
    if "loss" in expected:
        portal.require(bool(relevant) == expected["loss"], "f01_expected_fallback")
    if expected.get("shot_cut"):
        portal.require(any(loss["reason"] == "shot_change" for loss in relevant), "f01_shot_cut")
    if item.case["id"] == "approved-edits":
        portal.require(any(loss["reason"] == "splice" for loss in relevant), "f01_pause_splice_isolated")
    return {key: path[key] for key in ("component", "parameters", "reference", "source_size", "crop", "tracked_samples", "losses")}


def measurements(item):
    receipt = item.view["processing_receipt"]
    stamps, stages = receipt["timestamps"], receipt["stage_seconds"]
    activated, claim, published = (stamps[key] for key in (
        "activated_epoch", "claim_epoch", "upload_complete_observed_epoch",
    ))
    chosen = next((key for key in ("tracking", "analyze") if key in stages), None)
    portal.require(activated <= claim <= published and chosen is not None and {"render", "publish"} <= stages.keys()
                   and all(math.isfinite(stages[key]) and stages[key] >= 0 for key in (chosen, "render", "publish"))
                   and not {"transcription", "model_load"} & stages.keys()
                   and type(receipt["scratch_free_before_bytes"]) is int and receipt["scratch_free_before_bytes"] > 0
                   and type(receipt["scratch_free_after_bytes"]) is int and receipt["scratch_free_after_bytes"] >= 0,
                   "f01_native_stage_resource_receipts")
    return {"activated_epoch": activated, "claim_epoch": claim, "published_epoch": published,
            "queue_seconds": round(claim - activated, 3), "analysis_seconds": stages[chosen],
            "render_seconds": stages["render"], "publish_seconds": stages["publish"],
            "worker_child_peak_bytes": receipt.get("largest_child_peak_rss_bytes"),
            "worker_memory_peak_bytes": receipt.get("container_peak_bytes_through_upload"),
            "scratch_free_before_bytes": receipt["scratch_free_before_bytes"],
            "scratch_free_after_bytes": receipt["scratch_free_after_bytes"],
            "execution": receipt["startup"]["execution"],
            "worker_task_ordinal": receipt["startup"].get("worker_task_ordinal")}


def download(page, path, target, expected_type):
    response = page.context.request.get(portal.PUBLIC + path, max_redirects=0, timeout=120_000)
    try:
        data = response.body()
        portal.require(response.status == 200 and response.headers["content-type"].split(";", 1)[0] == expected_type
                       and 0 < len(data) <= MAX_MEDIA_BYTES, "f01_owned_media_download")
        target.write_bytes(data)
    finally:
        response.dispose()


def preview_receipt(item, folder, evidence):
    result = item.view
    preview = item.path() + "/" + item.id + "/preview"
    portal.require(result["preview_url"] == preview and not result["saved_export"], "f01_review_before_export")
    destination = folder / (item.case["id"] + "-prepared.mp4")
    download(item.page, preview, destination, "video/mp4")
    format = portal.probe_media(destination, pilot=True)
    width, height = SIZES[item.payload["format"]]
    duration = result["source"]["duration"]
    portal.require((format["width"], format["height"]) == (width, height) and format["video_codec"] == "h264"
                   and format["audio_codec"] == "aac" and abs(format["duration_seconds"] - duration) < .16,
                   "f01_preview_format_duration_audio")
    rate = f"{min(12 / duration, 12):.6f}"
    sheet = evidence / f"f01-{item.case['id']}-sequence.png"
    run_ffmpeg("-protocol_whitelist", "file,pipe", "-i", destination.resolve(), "-an",
               "-vf", f"fps={rate},scale=192:192:force_original_aspect_ratio=decrease,"
               "pad=192:192:(ow-iw)/2:(oh-ih)/2,tile=4x3:padding=2:margin=2",
               "-frames:v", 1, "-threads", 1, sheet.resolve())
    return destination, format


def verify_preparation_replay(item):
    view = item.view
    before = {export["id"] for export in exports(item.page, item.job)}
    replay = post(item.page, item.path(), item.payload, 202)
    portal.require(replay["id"] == item.id and replay["status"] == "completed"
                   and replay["settings"] == view["settings"] and replay["preview_url"] == view["preview_url"]
                   and replay["trajectory"] == view["trajectory"]
                   and replay["processing_receipt"] == view["processing_receipt"]
                   and replay.get("saved_export") == view.get("saved_export"),
                   "f01_repeat_preparation_reuses_track_and_render")
    listing = capacity.facts(item.page, item.path() + "?" + urlencode({"selection": item.selection}))
    portal.require(sum(entry["id"] == item.id for entry in listing["preparations"]) == 1
                   and {export["id"] for export in exports(item.page, item.job)} == before,
                   "f01_repeat_preparation_persists_one_review_without_implicit_export")


def approve(item, evidence):
    path = item.path() + "/" + item.id + "/approve"
    losses = bool(item.view["trajectory"]["losses"])
    if item.ui:
        page = item.page
        player = page.locator("#person-follow-preview")
        page.wait_for_function("""() => {
          const player = document.querySelector('#person-follow-preview');
          return player.readyState >= 1 && !player.error && player.videoWidth > 0;
        }""", timeout=60_000)
        page.locator("#person-follow-dialog").screenshot(path=evidence / f"f01-{item.case['id']}-review.png")
        portal.require(player.get_attribute("src") == item.view["preview_url"], "f01_review_uses_prepared_media")
        player.evaluate("video => { video.muted = true; return video.play(); }")
        page.wait_for_function("() => document.querySelector('#person-follow-preview').ended", timeout=60_000)
        if losses:
            portal.require(page.locator("#person-follow-approve").is_disabled()
                           and page.locator("#person-follow-losses li").count() == len(item.view["trajectory"]["losses"]),
                           "f01_loss_acknowledgment_shown")
            page.locator("#person-follow-accept").check()
        saved = portal.click_response(page, page.locator("#person-follow-approve"), path, "POST", 200).json()
    else:
        saved = post(item.page, path, {"accept_losses": losses}, 200)
    saved_export = saved["saved_export"]
    portal.require(saved_export == {"id": item.id, "revision": 1}
                   and saved["processing_receipt"] == item.view["processing_receipt"], "f01_approve_reuses_prepared_render")
    again = post(item.page, path, {"accept_losses": losses}, 200)
    portal.require(again["saved_export"] == saved_export
                   and again["processing_receipt"] == saved["processing_receipt"], "f01_repeat_approval_is_idempotent")
    return next(export for export in exports(item.page, item.job) if export["id"] == item.id)


def return_to_manual(item, export, evidence):
    page = item.page
    completed_before = {row["id"]: row.get("archive_selection") for row in exports(page, item.job)
                        if row["status"] == "completed"}
    response = portal.click_response(page, page.locator("#person-follow-manual"),
                                     f"/jobs/{item.job}/exports/{item.id}/format-draft", "POST", 201)
    draft = response.json()
    origin = draft["format_origin"]
    portal.require(response.request.post_data_json == {"revision": 1}
                   and origin["source"] == {"id": item.id, "revision": 1,
                                            "selection": export["archive_selection"]}
                   and origin["original"] == export["person_follow_origin"]["original"]
                   and origin["timeline"] == export["person_follow_origin"]["timeline"]
                   and all(draft[key] == export[key] for key in ("start", "end", "duration", "cues")),
                   "f01_manual_c05_pins_exact_export_original_and_timeline")
    page.wait_for_function("""() => !document.querySelector('#person-follow-dialog').open
      && !document.querySelector('#editorial-draft-form').hidden
      && document.activeElement?.id === 'editorial-format'""")
    location = urlsplit(page.url)
    portal.require(location.path == "/" and parse_qs(location.query).get("job") == [item.job]
                   and page.locator("#editorial-source").get_attribute("src") == f"/jobs/{item.job}/source"
                   and page.locator("#editorial-format").input_value() == item.payload["format"]
                   and page.locator("#editorial-framing").input_value() == "crop"
                   and page.locator("#editorial-framing").locator("option").evaluate_all(
                       "options => options.map(option => option.value)") == ["contain", "crop"]
                   and page.locator("#editorial-crop-zoom").is_enabled()
                   and page.locator("#editorial-start").is_disabled() and page.locator("#editorial-end").is_disabled(),
                   "f01_manual_c05_controls_and_original_in_same_project")
    page.locator("#editorial-draft-form").screenshot(path=evidence / f"f01-{item.case['id']}-manual-return.png")
    completed_after = {row["id"]: row.get("archive_selection") for row in exports(page, item.job)
                       if row["status"] == "completed"}
    portal.require(completed_after == completed_before and read(item)["saved_export"] == {"id": item.id, "revision": 1},
                   "f01_return_to_manual_keeps_ready_variants")
    return {"project": item.job, "source_export": origin["source"], "draft": draft["id"],
            "ready_variants_kept": len(completed_before), "format": item.payload["format"]}


def wait_for_reopened_preview(page, expected):
    # The saved button retains its own hidden flag while the dialog reloads.
    # Wait for the reopened review and the pinned video, including its metadata.
    page.wait_for_function("""expected => {
        const dialog = document.querySelector('#person-follow-dialog');
        const review = document.querySelector('#person-follow-review');
        const saved = document.querySelector('#person-follow-open');
        const video = document.querySelector('#person-follow-preview');
        return dialog.open && !review.hidden && !saved.hidden && video.getAttribute('src') === expected
          && video.currentSrc === new URL(expected, document.baseURI).href && video.readyState >= 1
          && video.videoWidth > 0 && !video.error;
    }""", arg=expected, timeout=60_000)


def export_receipt(item, export, prepared, folder, evidence):
    target = folder / (item.case["id"] + "-export.mp4")
    download(item.page, f"/jobs/{item.job}/exports/{item.id}/files/clip.mp4", target, "video/mp4")
    digest = portal.digest_of(target)
    portal.require(digest == portal.digest_of(prepared) and export["archive_selection"] == f"export:{item.id}:1"
                   and export["person_follow_origin"]["source_selection"] == item.selection,
                   "f01_preview_and_saved_mp4_are_identical")
    manual = None
    if item.ui:
        shutil.copyfile(target, evidence / f"f01-{item.case['id']}-export.mp4")
        item.page.locator("#person-follow-open").click()
        card = item.page.locator(f'[data-person-follow-variant][data-export-id="{item.id}"]')
        card.locator("[data-person-follow]").click()
        wait_for_reopened_preview(item.page, item.view["preview_url"])
        manual = return_to_manual(item, export, evidence)
    return digest, manual


def package(item, export, target, digest, *, sidecars=None):
    selection = export["archive_selection"]
    path = f"/jobs/{item.job}/clips.zip?" + urlencode({"selection": selection})
    download(item.page, path, target, "application/zip")
    with ZipFile(target) as archive:
        names = archive.namelist()
        videos = [name for name in names if name.endswith(".mp4")]
        manifests = [name for name in names if name.endswith(".json")]
        portal.require(len(videos) == len(manifests) == 1, "f01_zip_member_shape")
        info = json.loads(archive.read(manifests[0]))
        entries = info.get("exports", [])
        if not entries:
            entries = [entry for entry in info.get("clips", []) if isinstance(entry, dict)]
        chosen = next((entry for entry in entries if entry.get("export_id") == item.id), None)
        with archive.open(videos[0]) as stream:
            portal.require(file_digest(stream, "sha256").hexdigest() == digest and chosen
                           and chosen["person_follow"] == export["person_follow_origin"]
                           and chosen["person_follow"]["source_selection"] == item.selection,
                           "f01_zip_exact_saved_export_and_provenance")
        if sidecars:
            published = {entry["file"].rsplit(".", 1)[-1]: entry["sha256"] for entry in chosen["files"]}
            portal.require(published == {"mp4": digest, **sidecars}, "f01_zip_preserved_file_receipts")
            for suffix, expected in sidecars.items():
                files = [name for name in names if name.endswith("." + suffix)]
                portal.require(len(files) == 1, "f01_zip_preserved_subtitle_member")
                with archive.open(files[0]) as stream:
                    portal.require(file_digest(stream, "sha256").hexdigest() == expected,
                                   "f01_zip_preserved_subtitle_bytes")


def verify_isolation(items):
    for owner in items:
        for other in items:
            if owner is other:
                continue
            secret = other.path() + "/" + other.id
            portal.require(all(portal.browser_get(owner.page, path)["status"] in {403, 404}
                               for path in (secret, secret + "/preview")), "f01_foreign_follow_private")


def delete_pending(item, state, args):
    different = {**item.payload, "crop_zoom": 1.02 if item.payload["crop_zoom"] == 1 else 1.1}
    queued = post(item.page, item.path(), different, 202)
    portal.require(queued["status"] in ACTIVE and queued["id"] != item.id, "f01_delete_while_follow_pending")
    suffix = "/person-follow/" + queued["id"]
    latest = capacity.facts(item.page, f"/jobs/{item.job}" + suffix)
    portal.require(latest["status"] in ACTIVE, "f01_preparation_still_pending_at_deletion")
    removal = deletion.confirm_deletion(item.page, item.job)
    deletion.finish_deletion(item.page, item.job)
    export = "/exports/" + queued["id"] + "/files/clip.mp4"
    artifacts = (suffix, suffix + "/preview", export)
    deletion.check_removed(item.page, item.job, artifacts=artifacts)
    started = monotonic()
    samples = 0
    while True:
        portal.require(all(portal.browser_get(item.page, f"/jobs/{item.job}" + path)["status"] == 404
                           for path in artifacts), "f01_deleted_follow_media_reappeared")
        samples += 1
        if monotonic() - started >= 9:
            break
        item.page.wait_for_timeout(1500)
    deletion.check_removed(item.page, item.job, artifacts=artifacts)
    rejected = portal.browser_post(item.page, f"/jobs/{item.job}" + suffix + "/approve", {"accept_losses": True})
    portal.require(rejected["status"] == 404, "f01_deleted_follow_cannot_be_approved")
    watched = round(monotonic() - started, 3)
    owner = next(actor for actor in state["actors"] if actor["job_id"] == item.job)
    owner["retired"] = True
    checkpoint.save_state(args.state, state)
    return {"job_id": item.job, "prior_state": latest["status"], "click_to_removal_seconds": removal,
            "late_publication_observation_seconds": watched, "late_publication_status_probes": samples,
            "late_approval_http_status": rejected["status"]}


def acceptance(browser, args, admin, report):
    info, media = fixture(args.video)
    report["fixture"] = info
    report["step"] = "f01_create_synthetic_creators"
    state = create_accounts(browser, args, admin, info)
    actors = state["actors"]
    labels = tuple(f"creator_{index}" for index in range(1, 4))

    def remember(label, job):
        actor = actors[labels.index(label)]
        portal.require(portal.ID.fullmatch(job) and actor["job_id"] in {None, job}
                       and all(other is actor or other["job_id"] != job for other in actors), "f01_synthetic_upload_identity")
        actor["job_id"] = job
        checkpoint.save_state(args.state, state)

    with capacity.creator_pages(browser, args, [actor["account"] for actor in actors]) as (pages, transfers):
        for page, actor in zip(pages, actors, strict=True):
            who = capacity.facts(page, "/auth/me")["user"]
            limits = capacity.facts(page, "/beta/limits")
            portal.require(who["id"] == actor["owner_id"] and who["is_admin"] is False
                           and limits["person_follow_enabled"] is True and limits["worker_concurrency"] == 3,
                           "f01_real_normal_creators_and_slots")
        report["step"] = "f01_real_licensed_upload"
        uploads = [capacity.Case(label, media, page, transfer)
                   for label, page, transfer in zip(labels, pages, transfers, strict=True)]
        report["cases"] = {}
        report["upload_activation_skew_seconds"] = capacity.wait_for_uploads(uploads, report, remember_reservation=remember)
        capacity.wait_for_completion(uploads, report, TIMEOUT)
        for page, actor in zip(pages, actors, strict=True):
            portal.open_saved_job(page, actor["job_id"])
        portal.check(report, "f01_three_normal_creators_owned_licensed_originals")
        run_cases = {case["id"]: case for case in info["cases"]}
        evidence = args.report.parent
        with TemporaryDirectory(prefix="clipforge-f01-media-") as scratch:
            folder = Path(scratch)
            report["step"] = "f01_three_preparations"
            first = [subject(page, actor["job_id"], run_cases.pop(name), ui=index < 2)
                     for index, (page, actor, name) in enumerate(zip(pages, actors, ("motion", "two-people", "occlusion"), strict=True))]
            setup_controls(first[0], evidence, {"width": 1280, "height": 900})
            setup_controls(first[1], evidence, {"width": 390, "height": 844})
            for item in first:
                submit(item)
            wait_ready(first, report)
            verify_isolation(first)
            times = [measurements(item) for item in first]
            overlap = min(row["published_epoch"] for row in times) - max(row["claim_epoch"] for row in times)
            portal.require(all(row["execution"] for row in times), "f01_native_worker_identity")
            report["three_creator_overlap_seconds"] = round(max(0, overlap), 3)
            report["three_creator_native_measurements"] = times
            portal.check(report, "f01_three_creators_and_cross_account_isolation")
            report["subjects"] = {}

            def record(item, preserved_source=None):
                report["case"] = item.case["id"]
                report["step"] = "f01_review_and_approve"
                fields = trajectory(item)
                timing = measurements(item)
                verify_preparation_replay(item)
                prepared, media_receipt = preview_receipt(item, folder, evidence)
                export = approve(item, evidence)
                digest, manual = export_receipt(item, export, prepared, folder, evidence)
                result = {"trajectory": fields, "measurements": timing, "mp4_sha256": digest,
                          "media": {key: media_receipt[key] for key in ("width", "height", "duration_seconds")},
                          "same_prepared_and_exported_bytes": True, "preparation_replay": True,
                          "sequence": f"f01-{item.case['id']}-sequence.png"}
                if manual is not None:
                    result["manual_c05_return"] = manual
                sidecars = None
                if preserved_source:
                    from scripts.int_hito_f01_preservation import verify_preserved

                    original = folder / "approved-edits-original.mp4"
                    download(item.page, f"/jobs/{item.job}/source", original, "video/mp4")
                    original_sha = portal.digest_of(original)
                    portal.require(original_sha == info["source_sha256"], "f01_downloaded_original_matches_fixture")
                    result["preservation"] = verify_preserved(item.page, item.job, preserved_source, export, folder, evidence)
                    result["preservation"]["original_sha256"] = original_sha
                    sidecars = result["preservation"]["subtitles_sha256"]
                if item.ui or preserved_source:
                    package(item, export, evidence / f"f01-{item.case['id']}.zip", digest, sidecars=sidecars)
                report["subjects"][item.case["id"]] = result

            for item in first:
                record(item)
            for case in run_cases.values():
                page, owner = pages[0], actors[0]
                job = owner["job_id"]
                preserved_source = None
                if case["id"] == "approved-edits":
                    from scripts.int_hito_f01_preservation import approved_source

                    report.update(case=case["id"], step="f01_prepare_approved_source")
                    original = manual_source(page, job, case)
                    preserved_source, case = approved_source(page, job, original["archive_selection"], case)
                item = subject(page, job, case, source=preserved_source)
                submit(item)
                wait_ready([item], report)
                record(item, preserved_source)
            portal.check(report, "f01_same_preview_and_export_with_composition_losses_and_zip")
            report["step"] = "f01_delete_owned_pending_follow"
            report["deletion"] = delete_pending(first[-1], state, args)
            portal.require(all(read(item)["saved_export"]["id"] == item.id for item in first[:2]), "f01_unrelated_creators_unchanged")
            portal.check(report, "f01_own_pending_deletion_and_persistence")
        for page in pages:
            portal.logout(page)
    report.pop("case", None)


def cleanup(browser, args, admin, report):
    if not args.state.is_file():
        portal.check(report, "f01_no_synthetic_checkpoint_to_clean")
        return
    state = state_file(args.state)
    portal.require(state["commit"] == args.commit, "f01_cleanup_commit_identity")
    deactivated, removed, active_accounts = [], [], []
    with portal.browser_page(browser) as operator:
        portal.login(operator, admin, args.commit)
        users = {user["username"]: user for user in capacity.facts(operator, "/auth/users")["users"]}
        for actor in state["actors"]:
            user = users.get(actor["account"]["username"])
            if user is None and actor["owner_id"] is None:
                continue
            portal.require(user and user["is_admin"] is False and actor["owner_id"] in {None, user["id"]},
                           "f01_cleanup_only_synthetic_creator")
            job = actor["job_id"]
            if user["is_active"]:
                with portal.browser_page(browser) as page:
                    portal.login(page, actor["account"], args.commit)
                    if job:
                        found = portal.browser_get(page, f"/jobs/{job}")
                        if found["status"] == 200:
                            item = found["body"]
                            portal.require(item["id"] == job and item["source_filename"] == NAME
                                           and item["source_bytes"] == state["bytes"], "f01_cleanup_only_synthetic_original")
                            deletion.request_deletion(page, job)
                        deletion.check_removed(page, job)
                        actor["retired"] = True
                        checkpoint.save_state(args.state, state)
                    portal.logout(page)
                active_accounts.append(actor["account"])
            if job:
                portal.require(actor["retired"], "f01_cleanup_project_tombstone_verified")
                removed.append(job)
            deactivated.append(user["id"])
        if active_accounts:
            portal.deactivate_accounts(operator, active_accounts)
        final = {user["id"]: user for user in capacity.facts(operator, "/auth/users")["users"]}
        portal.require(all(final[identity]["is_active"] is False for identity in deactivated), "f01_cleanup_persisted")
        portal.logout(operator)
    report.update(synthetic_accounts_deactivated=deactivated, synthetic_projects_logically_deleted=removed)
    portal.check(report, "f01_exact_synthetic_accounts_and_projects_cleaned")
