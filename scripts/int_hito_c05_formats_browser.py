"""Protected C05 acceptance against the public portal with three synthetic creators."""

from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import tempfile
from time import monotonic
from types import SimpleNamespace
from urllib.parse import urlsplit
from zipfile import ZipFile

from app import audio_review, pause_fixture
from app.media import probe_media
from app.presentation import OUTPUT_FORMATS
from app.render import run_ffmpeg
from scripts import int_hito_b_browser as portal
from scripts import int_hito_c_caption_color_browser as fixture
from scripts import int_hito_d01_browser as d01
from scripts import int_hito_d02_browser as d02
from scripts import int_hito_d03_browser as d03
from scripts import int_hito_e01_browser as e01
from scripts import int_hito_e02_browser as e02
from scripts import int_hito_e03_browser as e03
from scripts import int_hito_e04_browser as e04
from scripts.int_hito_e03_browser import cleanup  # Reuse exact per-owner checkpoints.


PROTECTED_CREATOR_COUNT = 3
SOURCE_FORMATS = ("horizontal", "vertical", "horizontal")
PUBLICATION = {"title": "Historia breve narrada en español",
               "description": "El encuadre cambia y la narración conserva sus frases.",
               "hashtags": ["#Voz", "#Encuadre"]}
TRANSLATION_CAPTION = "From what he saw,\nfrom what was before his eyes at that moment."


def original_sources(args):
    return (args.video, args.c05_vertical_video, args.video)


def prepare(browser, args, admin, report):
    sources = original_sources(args)
    hashes = []
    for video, orientation in zip(sources, SOURCE_FORMATS, strict=True):
        portal.require(video.name == pause_fixture.NAME, "c05_authorized_fixture_name")
        media = probe_media(video, pilot=True)
        width, height = media["width"], media["height"]
        portal.require((width > height if orientation == "horizontal" else height > width)
                       and media["duration_seconds"] == pause_fixture.DURATION,
                       "c05_actual_original_orientation_and_duration")
        hashes.append(portal.digest_of(video))
    portal.require(hashes[0] == hashes[2] and hashes[0] != hashes[1], "c05_distinct_horizontal_and_vertical_fixtures")
    try:
        for index, path in enumerate(sources, start=1):
            report["step"] = f"c05_upload_synthetic_creator_{index}"
            specific = SimpleNamespace(**{**vars(args), "state": e03.slot(args, index), "video": path})
            fixture.prepare(browser, specific, admin, {"checks": []})
    finally:
        accounts = e03.actors(args)
        portal.shared_http.write_new(args.state, {"accounts": accounts})
        report.update(synthetic_owners=[actor["owner_id"] for actor in accounts],
                      synthetic_projects=[actor["job_id"] for actor in accounts if actor["job_id"]])
    portal.require(len(accounts) == PROTECTED_CREATOR_COUNT and all(actor["job_id"] for actor in accounts),
                   "c05_three_synthetic_projects_prepared")
    report["subjects"] = [
        {"slot": index, "owner_id": actor["owner_id"], "job_id": actor["job_id"], "source_sha256": digest,
         "orientation": orientation}
        for index, (actor, digest, orientation) in enumerate(zip(accounts, hashes, SOURCE_FORMATS, strict=True), start=1)
    ]
    portal.check(report, "c05_two_original_orientations_without_asr")


def route(scene, draft, suffix=""):
    return f'/jobs/{scene["job"]}/drafts/{draft["id"]}{suffix}'


def original_for(scene):
    return scene.get("archive", scene["export"]), scene.get("result_media", scene["source_media"])


def prepare_audio(scene, scratch, report):
    report["step"] = "c05_prepare_real_approved_e04_track"
    settings = e04.OPTIONS[0]
    e04.select_audio(scene, settings, check_unchanged=False)
    page, path = scene["page"], e04.path(scene)
    response = portal.click_response(page, page.locator("#audio-edit-prepare"), path, "POST", 202)
    body, item = e04.source_request(scene, settings), response.json()
    portal.require(response.request.post_data_json == body and item["settings"] == settings
                   and item["source"]["id"] == body["source_id"] and item["source"]["revision"] == body["revision"]
                   and portal.ID.fullmatch(item["id"]), "c05_e04_approved_audio_pins_exact_source")
    scene.update(route=path + "/" + item["id"], submitted=item, body=body)
    e04.wait_available([scene], report)
    e04.approve(scene, scratch)


def translated_source(page, actor, args, scratch, report):
    report["step"] = "c05_open_seeded_vertical_source_and_static_translation"
    fixture.owned_session(page, actor, args.commit)
    job = actor["job_id"]
    metadata = portal.open_saved_job(page, job)
    portal.require(metadata["fixture_sha256"] == portal.digest_of(args.c05_vertical_video),
                   "c05_vertical_source_is_generation_pinned_fixture")
    source = metadata["pause_fixture_sources"]["translated"]
    path = f"/jobs/{job}/drafts/{source}"
    draft = d01.get_json(page, path)
    e01.reopen_draft(page, job, draft)
    # Amend the synthetic translated revision before formatting. The formatter
    # subsequently keeps exactly this text/clock and these measurements.
    page.locator("#editorial-position").select_option("top")
    page.locator("#editorial-size").fill("80")
    page.locator("#editorial-edge").fill("7")
    page.locator("#editorial-cues textarea.caption-text").first.fill(TRANSLATION_CAPTION)
    response = portal.click_response(page, page.locator("#editorial-save"), path, "PUT", 200,
                                     retry_draft_capacity=True)
    saved = response.json()
    portal.require(saved["options"]["subtitle_position"] == "top" and saved["options"]["subtitle_outline"] == 7
                   and saved["cues"][0]["text"] == TRANSLATION_CAPTION
                   and saved["translation_origin"] == draft["translation_origin"]
                   and not saved["options"][e01.HIGHLIGHT],
                   "c05_translated_source_uses_exact_long_multiline_top_caption_and_outline")
    report["step"] = "c05_prepare_existing_translated_export_as_format_source"
    identity, _, _ = portal.start_editorial_export(page, job, saved)
    item = e02.export_item(page, job, identity)
    portal.require(item["cues"] == saved["cues"] and item["translation_origin"] == saved["translation_origin"],
                   "c05_translated_export_preserves_the_edited_source_text")
    return e04.saved_source(page, job, item, scratch)


def format_draft(scene):
    page, job = scene["page"], scene["job"]
    source, media = original_for(scene)
    scope = f'/jobs/{job}/exports/{source["id"]}/format-draft'
    response = portal.click_response(
        page, page.locator(f'[data-change-format="{source["id"]}"]'), scope, "POST", 201,
    )
    draft = response.json()
    origin = draft["format_origin"]
    source_ref = {"id": source["id"], "revision": media["revision"], "selection": media["token"]}
    expected_timeline = ({"kind": "pauses", "plan": source["pause_origin"]["plan"]} if source.get("pause_origin")
                         else {"kind": "continuous", "start": source["start"], "end": source["end"]})
    portal.require(response.request.post_data_json == {"revision": media["revision"]}
                   and portal.ID.fullmatch(draft["id"]) and origin["source"] == source_ref
                   and origin["timeline"] == expected_timeline
                   and draft["cues"] == source["cues"]
                   and str(origin["original"]["generation"]).isdigit(),
                   "c05_copies_exact_pinned_source_revision_and_timeline")
    portal.require(all(origin["media"][f"clip.{part}"]["sha256"] == media["files"][part]["sha256"]
                       for part in ("mp4", "srt", "vtt")), "c05_source_objects_match_exact_individual_downloads")
    page.wait_for_function("""id => document.querySelector('#editorial-drafts')?.value === id
        && document.querySelector('#editorial-save:enabled')
        && document.querySelector('#editorial-format-origin')?.hidden === false""", arg=draft["id"])
    portal.require(page.locator("#editorial-start").is_disabled() and page.locator("#editorial-end").is_disabled(),
                   "c05_splice_and_continuous_timeline_controls_are_pinned")
    replay = d02.browser_post_json(page, scope, {"revision": media["revision"]})
    portal.require(replay["status"] == 201 and replay["body"] == draft, "c05_create_draft_replays_exact_revision")
    return draft


def select_format(scene, draft, ratio, mode, evidence=None):
    page = scene["page"]
    width, height = OUTPUT_FORMATS[ratio]
    page.locator("#editorial-format").select_option(ratio)
    page.locator("#editorial-framing").select_option("crop" if mode == "crop" else "contain")
    if mode != "crop":
        page.locator("#editorial-background").select_option("blur" if mode == "blur" else "solid")
    else:
        for name, value in (("x", "75"), ("y", "35"), ("zoom", "1.2")):
            page.locator("#editorial-crop-" + name).evaluate("""(input, value) => {
                input.value = value;
                input.dispatchEvent(new Event('input', {bubbles: true}));
            }""", value)
    previews = []
    expected_source = f'/jobs/{scene["job"]}/source'

    def source_requested(request):
        if request.method == "GET" and urlsplit(request.url).path == expected_source:
            previews.append(expected_source)

    page.on("request", source_requested)
    try:
        page.locator("#editorial-framing-preview").click()
        page.wait_for_function("""([ratio, mode]) => {
            const result = document.querySelector('#editorial-framing-result');
            const original = document.querySelector('#editorial-framing-original');
            const canvas = document.querySelector('#editorial-framing-canvas');
            return result?.dataset.format === ratio && result?.dataset.mode === mode && !result.hidden
                && original?.width > 0 && original?.height > 0 && canvas?.width > 0 && canvas?.height > 0;
        }""", arg=[ratio, mode], timeout=30_000)
    finally:
        page.remove_listener("request", source_requested)
    source = page.locator("#editorial-framing-original").evaluate("canvas => [canvas.width, canvas.height]")
    portal.require((previews or scene.get("original_preview_verified") is True)
                   and (source[0] > source[1] if scene["orientation"] == "horizontal" else source[1] > source[0]),
                   "c05_preview_reads_correct_orientation_original_video")
    scene["original_preview_verified"] = True
    shape = page.locator("#editorial-framing-canvas").evaluate("""node => {
        const r = node.getBoundingClientRect();
        return {width: r.width, height: r.height, left: r.left,
                right: r.right, viewport: innerWidth};
    }""")
    portal.require(shape["width"] > 0 and shape["height"] > 0
                   and abs(shape["width"] / shape["height"] - width / height) <= .02
                   and 0 <= shape["left"] < shape["right"] <= shape["viewport"] + 1,
                   "c05_responsive_preview_matches_output_aspect")
    if evidence is not None:
        page.locator("#editorial-framing-result").screenshot(path=evidence, animations="disabled")
    response = portal.click_response(page, page.locator("#editorial-save"), route(scene, draft), "PUT", 200,
                                     retry_draft_capacity=True)
    saved = response.json()
    options = saved["options"]
    portal.require(saved["id"] == draft["id"] and saved["revision"] > draft["revision"]
                   and options.get("format", "9:16") == ratio and options["framing"] == mode
                   and saved["cues"] == draft["cues"] and saved["format_origin"] == draft["format_origin"]
                   and (mode != "crop" or all(options[key] == value for key, value in
                                             (("crop_x", .75), ("crop_y", .35), ("crop_zoom", 1.2)))),
                   "c05_saved_format_and_framing_leave_source_references_exact")
    return saved


def enqueue(entries):
    with ExitStack() as responses:
        waits = []
        for scene, draft in entries:
            page, path = scene["page"], route(scene, draft, "/exports")
            waits.append(responses.enter_context(page.expect_response(
                lambda response, url=portal.PUBLIC + path: response.request.method == "POST" and response.url == url)))
        for scene, _ in entries:
            scene["page"].locator("#editorial-export").click()
    for (scene, draft), waiting in zip(entries, waits, strict=True):
        page, path = scene["page"], route(scene, draft, "/exports")
        control, response = page.locator("#editorial-export"), waiting.value
        key = portal.approved_export_retry_key(response, path, draft["revision"])
        if portal.platform_throttled(response) and key:
            first = response
            for delay in (1500, 3000, 6000):
                response = portal.retry_editorial_request(page, control, first, approval_key=key, delay_ms=delay)
                if not portal.platform_throttled(response):
                    break
        portal.require(response.status == 202 and key == f'approved-{draft["id"]}-{draft["revision"]}',
                       f"c05_expected_fenced_export_submission_http_202_got_{response.status}")
        item = response.json()
        portal.require(portal.ID.fullmatch(item["id"]) and item["draft_id"] == draft["id"]
                       and item["draft_revision"] == draft["revision"]
                       and item["format_origin"] == draft["format_origin"],
                       "c05_export_submission_pins_approved_draft")
        scene.update(pending=item, draft=draft, approval_key=key)


def wait_for_exports(scenes, report, label):
    began = monotonic()
    subjects = [{"job_id": scene["job"], "id": scene["pending"]["id"], "transitions": []} for scene in scenes]
    report.setdefault("export_attempts", {})[label] = subjects
    while True:
        for scene, subject in zip(scenes, subjects, strict=True):
            route = f'/jobs/{scene["job"]}/exports'
            items = d01.get_json(scene["page"], route)["exports"]
            value = next((item for item in items if item["id"] == subject["id"]), None)
            if value is None:
                continue
            state = value["status"]
            history = subject["transitions"]
            if not history or history[-1]["status"] != state:
                history.append({"status": state, "seconds": round(monotonic() - began, 2)})
            if state == "failed":
                code = value.get("error_code", "")
                if code in {"SOURCE_UNAVAILABLE", "LOGO_UNAVAILABLE", "PROCESSING_FAILED", "TRANSCRIPTION_FAILED"}:
                    subject["error_code"] = code
                raise portal.BrowserAcceptanceError("c05_format_export_failed")
            portal.require(state in {"queued", "running", "rendering", "completed"}, "c05_export_expected_state")
            if state == "completed":
                subject["processing_receipt"] = value["processing_receipt"]
                scene["completed"] = value
        if all(scene.get("completed", {}).get("id") == scene["pending"]["id"] for scene in scenes):
            return
        portal.require(monotonic() - began < 600, "c05_format_exports_completed_before_timeout")
        scenes[0]["page"].wait_for_timeout(2300)


def download(scene, folder):
    page, job, item = scene["page"], scene["job"], scene["completed"]
    ratio = item["options"].get("format", "9:16")
    token = item["archive_selection"]
    identity = item["id"]
    stem = f'formato_{ratio.replace(":", "x")}_{identity}'
    media = {"identity": identity, "kind": "format", "token": token,
             "revision": int(token.rsplit(":", 1)[1]), "stem": stem, "files": {}}
    portal.require(item["archive_kind"] == "format" and set(item["archive_files"]) == {"mp4", "srt", "vtt"}
                   and token.startswith("export:" + identity + ":"), "c05_archive_variant_is_selectable_exactly")
    card = d03.card(page, media)
    portal.require(card.get_attribute("data-format") == ratio, "c05_card_advertises_actual_output_format")
    for suffix in ("mp4", "srt", "vtt"):
        path = folder / (stem + "." + suffix)
        link = card.locator(f'a[href="/jobs/{job}/exports/{identity}/files/clip.{suffix}"]')
        name = portal.save_download(page, link, path)
        portal.require(name == path.name, "c05_download_filename_distinguishes_format")
        media["files"][suffix] = {"bytes": path.stat().st_size, "sha256": portal.digest_of(path)}
    return media


def verify_render(scene, folder, evidence, report, label):
    source, original_media = original_for(scene)
    item, draft = scene["completed"], scene["draft"]
    media = download(scene, folder)
    rendered = folder / (media["stem"] + ".mp4")
    original = folder / (original_media["stem"] + ".mp4")
    details = probe_media(rendered, pilot=True)
    ratio = item["options"].get("format", "9:16")
    dimensions = OUTPUT_FORMATS[ratio]
    portal.require((details["width"], details["height"]) == dimensions
                   and details["sample_aspect_ratio"] == "1:1"
                   and (details["video_codec"], details["audio_codec"]) == ("h264", "aac")
                   and abs(details["duration_seconds"] - draft["duration"]) <= .05,
                   "c05_native_dimensions_orientation_square_pixels_and_duration")
    portal.require(all(item.get(key) == draft.get(key) for key in (
        "format_origin", "options", "pause_origin", "audio_origin", "translation_origin",
        "word_highlight", "logo", "style_template", "cues",
    )) and all(media["files"][part] == original_media["files"][part] for part in ("srt", "vtt")),
        "c05_persists_provenance_and_byte_identical_caption_sidecars")
    portal.require(item.get("word_highlight_rendered", False) == source.get("word_highlight_rendered", False),
                   "c05_preserves_active_or_static_word_highlight_policy")
    source_clock, render_clock = (e01.frame_clock(path, folder) for path in (original, rendered))
    portal.require(len(source_clock) == len(render_clock)
                   and max(abs(left - right) for left, right in zip(source_clock, render_clock, strict=True)) <= .002,
                   "c05_exact_same_visual_presentation_ticks_without_frame_rate_override")
    audio_identity = None
    if item.get("audio_origin"):
        probe = folder / "audio-stream.json"
        source_audio = audio_review._audio_packets(original, probe)
        rendered_audio = audio_review._audio_packets(rendered, probe)
        portal.require(source_audio == rendered_audio, "c05_e04_approved_aac_bytes_timestamps_and_priming_match")
        _, track, _ = audio_review._streams(rendered, probe)
        time_base, start, duration = audio_review._track_times(track)
        audio_identity = {"packet_count": len(rendered_audio), "time_base": str(time_base),
                          "start": float(start), "duration": float(duration)}
    receipt = item["processing_receipt"]
    stamps = receipt["timestamps"]
    report.setdefault("formats", {})[label] = {
        "output": {"ratio": ratio, "width": details["width"], "height": details["height"],
                   "framing": item["options"]["framing"], "video_frames": len(render_clock)},
        "media": media, "provenance": item["format_origin"], "retained_audio": audio_identity,
        "timing_seconds": {"enqueue_to_claim": round(stamps["claim_epoch"] - stamps["activated_epoch"], 3),
                           "render": receipt["stage_seconds"]["render"], "publish": receipt["stage_seconds"]["publish"]},
    }
    for suffix in ("mp4", "srt", "vtt"):
        shutil.copyfile(folder / (media["stem"] + "." + suffix), evidence / f"c05-{label}.{suffix}")
    run_ffmpeg("-ss", "1.2", "-i", rendered, "-map", "0:v:0", "-frames:v", 1,
               "-threads", 1, "-update", 1, evidence / f"c05-{label}-frame.png")
    return media


def sample_regions(rendered, folder, points):
    pixels = []
    for x, y in points:
        path = folder / f"c05-sample-{x}-{y}.rgb"
        run_ffmpeg("-ss", "1.2", "-i", rendered, "-map", "0:v:0", "-frames:v", 1,
                   "-vf", f"crop=2:2:{x}:{y},format=rgb24",
                   "-threads", 1, "-f", "rawvideo", path)
        pixels.append(list(path.read_bytes()[:3]))
    return pixels


def verify_landscape_original(scene, media, folder):
    width, height = OUTPUT_FORMATS["16:9"]
    rendered = folder / (media["stem"] + ".mp4")
    pixels = sample_regions(rendered, folder, ((100, height // 2), (width - 102, height // 2)))
    portal.require(all(len(sample) == 3 and sample[2] >= 45 and sample[2] > sample[0] for sample in pixels),
                   "c05_horizontal_restores_side_pixels_excluded_from_previous_vertical_variant")
    return {"edge_pixels": pixels, "source": scene["orientation"]}


def verify_caption_and_logo(vertical, paused, folders):
    translated = folders[1] / (vertical["download"]["stem"] + ".mp4")
    square = folders[1] / "c05-square-rgb"
    run_ffmpeg("-ss", "1.2", "-i", translated, "-map", "0:v:0", "-frames:v", 1,
               "-vf", "scale=270:270", "-pix_fmt", "rgb24", "-threads", 1, "-f", "rawvideo", square)
    frame = square.read_bytes()
    portal.require(len(frame) == 270 * 270 * 3, "c05_native_square_frame_pixel_count")
    cyan_rows = []
    for row in range(270):
        start = row * 270 * 3
        active = sum(frame[pixel] < 65 and frame[pixel + 1] > 155 and frame[pixel + 2] > 155
                     for pixel in range(start, start + 270 * 3, 3))
        if active >= 4:
            cyan_rows.append(row)
    bands = sum(index == 0 or row > cyan_rows[index - 1] + 1 for index, row in enumerate(cyan_rows))
    fit_edge, fit_center = sample_regions(translated, folders[1], ((32, 540), (540, 540)))
    portal.require(bands >= 2 and 8 < min(cyan_rows) < max(cyan_rows) < 135
                   and max(fit_edge) <= 8 and max(fit_center) > 45,
                   "c05_square_fit_and_native_top_multiline_static_subtitles")
    branded = folders[2] / (paused["download"]["stem"] + ".mp4")
    solid, background = sample_regions(branded, folders[2], ((1804, 140), (1850, 140)))
    logo = paused["completed"]["logo"]
    portal.require(logo == paused["archive"]["logo"] and logo["position"] == "top-right"
                   and solid[0] - background[0] >= 70 and solid[2] - background[2] >= 70,
                   "c05_preserved_logo_renders_at_the_new_top_right_edge")
    return {"square_caption_bands": bands, "square_caption_rows": [min(cyan_rows), max(cyan_rows)],
            "square_fit_edge_rgb": fit_edge, "square_fit_center_rgb": fit_center,
            "landscape_logo_rgb": solid, "landscape_outside_logo_rgb": background}


def verify_idempotence(scene):
    page, draft, completed = scene["page"], scene["draft"], scene["completed"]
    replay = portal.browser_post(page, route(scene, draft, "/exports"),
                                 {"revision": draft["revision"]}, key=scene["approval_key"])
    portal.require(replay["status"] == 202 and replay["id"] == completed["id"],
                   "c05_approved_retry_returns_the_same_export_id")
    exports = d01.get_json(page, f'/jobs/{scene["job"]}/exports')["exports"]
    matches = [item for item in exports if (item.get("draft_id"), item.get("draft_revision"))
               == (draft["id"], draft["revision"])]
    portal.require(len(matches) == 1 and matches[0]["id"] == completed["id"]
                   and matches[0]["archive_selection"] == completed["archive_selection"]
                   and matches[0]["processing_receipt"] == completed["processing_receipt"],
                   "c05_approved_retry_reuses_the_exact_finished_artifact")


def publication_zip(scene, formats, folder, evidence):
    page, job = scene["page"], scene["job"]
    _, original = original_for(scene)
    d03.open_panel(page, original)
    page.locator("#publication-language").fill("es")
    d03.save_manual(page, job, original, PUBLICATION)
    saved = d03.require_saved(d03.publication(page, job, original), PUBLICATION, 1)
    d03.close_panel(page)
    revisions = {original["token"]: d03.reopen_saved(page, folder, job, original, saved)}
    for media in formats:
        target = d03.publication(page, job, media)
        portal.require(target["saved"] is None and target["suggestion"] is None
                       and any(row["selection"] == original["token"] and row["revision"] == saved["revision"]
                               for row in target["reusable"]), "c05_explicit_d03_reuse_on_unchanged_content")
        d03.open_panel(page, media)
        reuse = page.locator(f'[data-publication-reuse="{original["token"]}"]')
        portal.click_response(page, reuse, d03.publication_path(job, "/reuse"), "POST", 200)
        copied = d03.require_saved(d03.publication(page, job, media), PUBLICATION, 1)
        portal.require(copied["reused_from"]["selection"] == original["token"],
                       "c05_publication_reuse_keeps_the_exact_source_selection")
        d03.close_panel(page)
        revisions[media["token"]] = d03.reopen_saved(page, folder, job, media, copied)
    result = d03.package(page, job, [original, *formats], revisions, folder, folder)
    archive_source = folder / "d03-selected.zip"
    with ZipFile(archive_source) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        archived = {row["export_id"]: row for row in manifest["exports"]}
        for binding, ratio in zip(formats, ("9:16", "1:1", "16:9"), strict=True):
            entry = archived[binding["identity"]]
            format = entry["format"]
            portal.require(format["ratio"] == ratio
                           and (format["width"], format["height"]) == OUTPUT_FORMATS[ratio]
                           and entry["format_source"]["source"]["selection"] == original["token"],
                           "c05_mixed_zip_names_dimensions_and_source_match_precise_variants")
    shutil.copyfile(archive_source, evidence / "c05-mixed-formats.zip")
    shutil.copyfile(folder / "d03-mixed-zip.png", evidence / "c05-zip.png")
    return result


def check_boundaries(others, scene, draft):
    page, job = scene["page"], scene["job"]
    original, media = original_for(scene)
    outsider = others["page"]
    path = f'/jobs/{job}/exports/{original["id"]}/format-draft'
    portal.require(d02.browser_post_json(outsider, path, {"revision": media["revision"]})["status"] == 404
                   and portal.browser_get(outsider, route(scene, draft))["status"] == 404,
                   "c05_outsider_cannot_open_source_or_any_saved_draft")
    portal.require(d02.browser_post_json(page, path, {"revision": media["revision"] + 1})["status"] == 409,
                   "c05_rejects_a_stale_or_wrong_export_revision")
    current = format_draft(scene)
    pending = select_format(scene, current, "16:9", "crop")
    enqueue([(scene, pending)])
    item = scene["pending"]
    portal.require(item["status"] in {"queued", "running", "rendering"}
                   and portal.browser_post(page, f"/jobs/{job}/deletion", {})["status"] == 202,
                   "c05_delete_while_format_export_remains_pending")
    portal.require(portal.browser_get(page, f"/jobs/{job}/exports")["status"] == 404
                   and portal.browser_get(page, f'/jobs/{job}/exports/{item["id"]}/files/clip.mp4')["status"] == 404
                   and portal.browser_get(outsider, f'/jobs/{others["job"]}/exports')["status"] == 200,
                   "c05_pending_render_cannot_publish_in_deleted_project_and_other_owner_unaffected")


def acceptance(browser, args, admin, report):
    del admin
    actors = e03.actors(args, require_full=True)
    report.update(synthetic_owners=[actor["owner_id"] for actor in actors],
                  synthetic_projects=[actor["job_id"] for actor in actors])
    evidence = args.report.parent
    provider_posts = []

    def note(request):
        path = urlsplit(request.url).path
        if request.method == "POST" and path.endswith(("/selections", "/subtitle-translations", "/publication/suggestions")):
            provider_posts.append(path)

    with tempfile.TemporaryDirectory(prefix="c05-proof-", dir=args.state.parent) as directory, ExitStack() as stack:
        pages = [stack.enter_context(portal.browser_page(browser)) for _ in actors]
        folders = [Path(directory) / str(index) for index in range(3)]
        for index, (page, folder) in enumerate(zip(pages, folders, strict=True)):
            folder.mkdir()
            page.set_viewport_size({"width": 390, "height": 844} if index == 1 else {"width": 1280, "height": 900})
            page.on("request", note)
        horizontal = e04.continuous(pages[0], actors[0], args, folders[0], report, translated=False)
        vertical = translated_source(pages[1], actors[1], args, folders[1], report)
        paused = e04.paused(pages[2], actors[2], args, folders[2], report)
        prepare_audio(paused, folders[2], report)
        scenes = [horizontal, vertical, paused]
        for scene, orientation in zip(scenes, SOURCE_FORMATS, strict=True):
            scene["orientation"] = orientation
        portal.require(horizontal["export"].get("word_highlight_rendered") is True
                       and vertical["export"].get("translation_origin")
                       and paused["archive"].get("logo") and len(paused["archive"]["pause_origin"]["plan"]["kept"]) >= 3,
                       "c05_selected_e01_e02_and_real_e03_e04_sources")
        entries = []
        selections = (("9:16", "crop"), ("1:1", "contain"), ("16:9", "contain"))
        for index, (scene, (ratio, mode)) in enumerate(zip(scenes, selections, strict=True), start=1):
            report["step"] = f"c05_save_creator_{index}_format"
            draft = format_draft(scene)
            initial = select_format(scene, draft, ratio, mode, evidence / f"c05-preview-{index}.png")
            e01.reopen_draft(scene["page"], scene["job"], initial)
            portal.require(scene["page"].locator("#editorial-format").input_value() == ratio
                           and scene["page"].locator("#editorial-framing").input_value() == mode,
                           "c05_reopened_saved_output_and_framing")
            entries.append((scene, initial))
        report["step"] = "c05_three_creators_submit_distinct_formats_before_waiting"
        enqueue(entries)
        wait_for_exports(scenes, report, "three_creators")
        receipts = [scene["completed"]["processing_receipt"] for scene in scenes]
        stamps = [receipt["timestamps"] for receipt in receipts]
        portal.require(len({receipt["task_id"] for receipt in receipts}) == len(scenes)
                       and max(row["activated_epoch"] for row in stamps) < min(
                           row["upload_complete_observed_epoch"] for row in stamps),
                       "c05_three_overlapping_creator_requests_keep_distinct_task_fences")
        report["overlapping_native_claims"] = max(row["claim_epoch"] for row in stamps) < min(
            row["upload_complete_observed_epoch"] for row in stamps)
        for index, (scene, folder) in enumerate(zip(scenes, folders, strict=True), start=1):
            report["step"] = f"c05_creator_{index}_verify_individual_media"
            scene["download"] = verify_render(scene, folder, evidence, report, f"creator-{index}")
            report["step"] = f"c05_creator_{index}_verify_same_export_after_retry"
            verify_idempotence(scene)
        report["step"] = "c05_native_caption_logo_and_fit_witnesses"
        report["visual_witnesses"] = verify_caption_and_logo(vertical, paused, folders)
        portal.check(report, "c05_three_owned_creators_render_real_formats_and_preserve_e01_e02_e03_e04")
        formats = [horizontal["download"]]
        for label, ratio, mode in (("same-square", "1:1", "blur"), ("same-landscape", "16:9", "contain")):
            report["step"] = "c05_same_original_render_" + label
            draft = format_draft(horizontal)
            saved = select_format(horizontal, draft, ratio, mode)
            enqueue([(horizontal, saved)])
            wait_for_exports([horizontal], report, label)
            formats.append(verify_render(horizontal, folders[0], evidence, report, label))
        report["step"] = "c05_landscape_restores_original_regions"
        report["original_framing_witness"] = verify_landscape_original(horizontal, formats[-1], folders[0])
        report["step"] = "c05_verify_mixed_format_zip_and_reused_publication"
        report["package"] = publication_zip(horizontal, formats, folders[0], evidence)
        current = d01.get_json(horizontal["page"], f'/jobs/{horizontal["job"]}/exports')["exports"]
        portal.require(any(row == horizontal["export"] for row in current),
                       "c05_original_export_still_available_after_three_new_variants")
        report["step"] = "c05_verify_owner_isolation_and_tombstone_pending_work"
        check_boundaries(horizontal, vertical, vertical["draft"])
        portal.require(not provider_posts, "c05_no_new_provider_calls")
        report["provider_usage"] = {"calls": 0, "reservations": 0, "responses": 0}
        portal.check(report, "c05_mixed_zip_source_retention_explicit_d03_and_project_boundaries")
