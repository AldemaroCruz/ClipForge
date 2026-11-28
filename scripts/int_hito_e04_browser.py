"""Verify audio comparison and exact export reuse with three normal creators in INT."""

from contextlib import ExitStack
import json
import math
from pathlib import Path
import shutil
import struct
import tempfile
from time import monotonic
from urllib.parse import urlsplit
import wave
from zipfile import ZipFile

from app import audio_review, pause_fixture
from scripts import int_hito_b_browser as portal
from scripts import int_hito_c_caption_color_browser as fixture
from scripts import int_hito_d01_browser as d01
from scripts import int_hito_d02_browser as d02
from scripts import int_hito_d03_browser as d03
from scripts import int_hito_e01_browser as e01
from scripts import int_hito_e02_browser as e02
from scripts import int_hito_e03_browser as e03
from scripts.int_hito_e03_browser import cleanup, prepare  # Shared, exact synthetic checkpoints.


OPTIONS = (
    {"level_volume": True, "reduce_noise": True},
    {"level_volume": True, "reduce_noise": False},
    {"level_volume": False, "reduce_noise": True},
)
PUBLICATION = {"title": "Historia breve narrada en español",
               "description": "Una edición que conserva las frases en el orden original.",
               "hashtags": ["#Voz", "#Edición"]}


def path(scene):
    return f'/jobs/{scene["job"]}/audio-edits'


def source_request(scene, settings):
    source = scene["source_media"]
    return {"source_id": source["identity"], "revision": source["revision"], **settings}


def saved_source(page, job, item, directory):
    media = e03.download_export({"page": page, "job": job}, item, directory)
    return {"page": page, "job": job, "export": item, "source_media": media}


def continuous(page, actor, args, scratch, report, *, translated):
    source_kind = "e02" if translated else "e01"
    step = f"e04_{source_kind}_source"
    report["step"] = step + "_owner_login"
    fixture.owned_session(page, actor, args.commit)
    job = actor["job_id"]
    report["step"] = step + "_open_seeded_project"
    metadata = portal.open_saved_job(page, job)
    sources = metadata["pause_fixture_sources"]
    portal.require(metadata["fixture_sha256"] == portal.digest_of(args.video), "e04_authorized_natural_voice")
    if translated:
        report["step"] = step + "_open_exact_translated_draft"
        draft = d01.get_json(page, f'/jobs/{job}/drafts/{sources["translated"]}')
        e01.reopen_draft(page, job, draft)
        report["step"] = step + "_approve_translated_export"
        identity, _, _ = portal.start_editorial_export(page, job, draft)
        report["step"] = step + "_wait_for_translated_export"
        item = e02.export_item(page, job, identity)
        portal.require(item["translation_origin"] == draft["translation_origin"]
                       and not item["options"][e01.HIGHLIGHT] and item["subtitle_language"] == "en",
                       "e04_real_static_e02_export_source")
    else:
        report["step"] = step + "_open_editorial_panel"
        portal.open_editorial(page)
        report["step"] = step + "_read_completed_export"
        identity = sources["original_export"]
        item = e02.export_item(page, job, identity)
    report["step"] = step + "_download_pinned_files"
    return saved_source(page, job, item, scratch)


def paused(page, actor, args, scratch, report):
    scene = e03.prepare_scene(page, args, actor, scratch, 1)
    e03.analyze_selection(scene, args.report.parent, 1, report)
    scene["render"] = e03.post_render(scene)
    e03.wait_previews([scene], report)
    e03.approve(scene, scratch, 1, report)
    e03.validate_plan(scene)
    portal.require(len(scene["export"]["pause_origin"]["plan"]["kept"]) >= 3, "e04_real_e03_multi_seam_source")
    report["pause_tasks"] = {"job_id": scene["job"], "review_id": scene["review"]["id"],
                             "render_id": scene["render"]["id"], "analysis": scene["review"]["processing_receipt"],
                             "render": scene["render"]["processing_receipt"]}
    return saved_source(page, scene["job"], scene["export"], scratch)


def select_audio(scene, settings, *, check_unchanged):
    page, source = scene["page"], scene["source_media"]
    page.locator(f'[data-improve-audio="{source["identity"]}"]').click()
    level = page.locator("#audio-edit-level-volume")
    noise = page.locator("#audio-edit-reduce-noise")
    level.wait_for()
    portal.require(not level.is_checked() and not noise.is_checked(), "e04_both_controls_initially_off")
    button = page.locator("#audio-edit-prepare")
    if check_unchanged:
        result = portal.click_response(page, button, path(scene), "POST", 202).json()
        portal.require(result["source_only"] and result["status"] == "completed"
                       and result["processing_receipt"] is None
                       and result["saved_export"] == {"id": source["identity"], "revision": source["revision"]},
                       "e04_no_settings_reuse_source_without_processing")
    level.set_checked(settings["level_volume"])
    noise.set_checked(settings["reduce_noise"])
    portal.require(button.is_enabled(), "e04_controls_wait_for_explicit_prepare")


def submit(scenes):
    with ExitStack() as responses:
        waiters = [responses.enter_context(scene["page"].expect_response(
            lambda response, route=portal.PUBLIC + path(scene): response.request.method == "POST" and response.url == route))
            for scene in scenes]
        for scene in scenes:
            scene["page"].locator("#audio-edit-prepare").click()
    for scene, settings, response in zip(scenes, OPTIONS, (waiter.value for waiter in waiters), strict=True):
        portal.require(response.status == 202, f"e04_prepare_expected_http_202_got_{response.status}")
        item = response.json()
        body = source_request(scene, settings)
        portal.require(response.request.post_data_json == body and item["settings"] == settings
                       and item["source"]["id"] == body["source_id"] and item["source"]["revision"] == body["revision"]
                       and portal.ID.fullmatch(item["id"]) and item["status"] in {"queued", "running", "completed"},
                       "e04_explicit_prepare_pins_source_and_selected_audio_options")
        scene.update(route=path(scene) + "/" + item["id"], submitted=item, body=body)


def wait_available(scenes, report):
    began = monotonic()
    traces = [{"job_id": scene["job"], "edit_id": scene["submitted"]["id"], "transitions": []} for scene in scenes]
    report["audio_tasks"] = traces
    while True:
        done = []
        for scene, trace in zip(scenes, traces, strict=True):
            item = d01.get_json(scene["page"], scene["route"])
            state = [item["status"], item["stage"]]
            changes = trace["transitions"]
            if not changes or changes[-1]["state"] != state:
                changes.append({"state": state, "elapsed_seconds": round(monotonic() - began, 3)})
            portal.require(item["id"] == trace["edit_id"] and item["status"] in {"queued", "running", "completed"},
                           "e04_native_comparison_failed_" + str(item.get("error_code") or "unexpected_status"))
            if item["status"] == "completed":
                trace["receipt"] = item["processing_receipt"]
                trace["verification"] = item["verification"]
                scene["edit"] = item
            done.append(item["status"] == "completed")
        if all(done):
            return
        portal.require(monotonic() - began < 600, "e04_native_comparison_wait_exceeded_600_seconds")
        scenes[0]["page"].wait_for_timeout(2500)


def play_comparison(scene, evidence, index):
    page = scene["page"]
    dialog = page.locator("#audio-edit-dialog")
    page.locator("#audio-edit-approve").wait_for(timeout=30_000)
    portal.require(dialog.evaluate("el => el.getBoundingClientRect().right <= innerWidth + 1"
                                   " && el.scrollWidth <= el.clientWidth + 1"),
                   "e04_comparison_dialog_fits_creators_viewport")
    page.locator("#audio-edit-timeline").evaluate("""slider => {
        slider.value = 4;
        slider.dispatchEvent(new Event('input', {bubbles: true}));
    }""")
    streams = []
    for name in ("original", "preview"):
        player = page.locator("#audio-edit-" + name)
        expected = scene["edit"]["source"]["media_url"] if name == "original" else scene["edit"]["preview_url"]
        portal.require(player.get_attribute("src") == expected, "e04_auth_native_media_urls")
        page.locator("#audio-edit-" + name + "-select").click()
        page.wait_for_function("""name => {
            const player = document.querySelector('#audio-edit-' + name);
            return player.readyState >= 2 && !player.seeking && !player.paused && player.currentTime >= 3.95
                && player.videoWidth > 0 && !player.error && !player.muted
                && (player.webkitAudioDecodedByteCount === undefined || player.webkitAudioDecodedByteCount > 0);
        }""", arg=name, timeout=120_000)
        page.locator("#audio-edit-pause").click()
        streams.append(player.evaluate("video => ({time: video.currentTime, duration: video.duration})"))
    portal.require(abs(streams[1]["time"] - streams[0]["time"]) <= 1.0
                   and abs(streams[1]["duration"] - streams[0]["duration"]) <= .10,
                   "e04_browser_decodes_both_versions_at_same_position")
    if index <= 2:
        label = "desktop" if index == 1 else "narrow"
        dialog.screenshot(path=evidence / f"e04-comparison-{label}.png", animations="disabled")
    return streams


def approve(scene, scratch):
    page, item = scene["page"], scene["edit"]
    route = scene["route"]
    latest = page.request.get(portal.PUBLIC + item["preview_url"], max_redirects=0, timeout=120_000)
    data = latest.body()
    portal.require(latest.status == 200 and latest.headers["content-type"].startswith("video/mp4")
                   and 0 < len(data) <= portal.MAX_CLIP_BYTES, "e04_bounded_authenticated_preapproval_mp4")
    preview = scratch / "comparison.mp4"
    preview.write_bytes(data)
    approved = portal.click_response(page, page.locator("#audio-edit-approve"), route + "/approve", "POST", 200).json()
    portal.require(approved["saved_export"] == {"id": item["id"], "revision": 1}
                   and approved["processing_receipt"] == item["processing_receipt"]
                   and approved["preview_url"] == item["preview_url"], "e04_approval_does_not_rerender")
    again = e03.request(page, route + "/approve", {}, status=200)
    replay = e03.request(page, path(scene), scene["body"], status=202)
    portal.require(approved == again == replay, "e04_approval_and_prepare_are_idempotent")
    page.locator("#audio-edit-open").click()
    page.locator(f'[data-audio-settings="{item["id"]}"]').wait_for()
    exports = e03.library(page, scene["job"], "exports")["exports"]
    archived = next(row for row in exports if row["id"] == item["id"])
    original = next(row for row in exports if row["id"] == scene["export"]["id"])
    origin = archived["audio_origin"]
    portal.require(original == scene["export"] and archived["archive_kind"] == "audio"
                   and origin["source"] == item["source"] and origin["settings"] == item["settings"]
                   and origin["profile"] == item["profile"] and origin["edit_id"] == item["id"],
                   "e04_source_preserved_and_saved_variant_pins_full_provenance")
    for key in ("pause_origin", "translation_origin", "word_highlight", "word_highlight_rendered", "options",
                "cues", "logo", "style_template", "audio_language", "subtitle_language"):
        portal.require(archived.get(key) == original.get(key), "e04_retained_provenance_" + key)
    saved = e03.download_export(scene, archived, scratch)
    assets = saved["files"]
    portal.require(assets["mp4"]["sha256"] == portal.digest_of(preview)
                   and all(assets[ext] == scene["source_media"]["files"][ext] for ext in ("srt", "vtt")),
                   "e04_saved_mp4_matches_preview_and_subtitles_match_source_byte_for_byte")
    portal.require(saved["stem"] == "audio_" + item["id"], "e04_downloadable_audio_variant_named_by_identity")
    scene.update(result_media=saved, archive=archived)


def verify_receipt(scene):
    edit = scene["edit"]
    report, receipt = edit["verification"], edit["processing_receipt"]
    decoded = report["final_aac"]["true_peak_dbtp"]
    portal.require(report["profile"] == edit["profile"] and report["sample_rate_hz"] == audio_review.SAMPLE_RATE
                   and report["video_packet_count"] > 0 and portal.SHA256.fullmatch(report["video_packets_sha256"])
                   and abs(report["source_duration_seconds"] - report["result_duration_seconds"]) <= .10
                   and abs(report["audio_start_delta_ms"]) <= 100 and abs(report["audio_duration_delta_ms"]) <= 100
                   and (decoded is None or decoded <= audio_review.PEAK_LIMIT_DBTP)
                   and report["static_gain_db"] <= audio_review.MAX_GAIN_DB
                   and (report["denoise_db"] > 0) == edit["settings"]["reduce_noise"],
                   "e04_downloadable_aac_clock_and_peaks_and_unchanged_video_verified")
    stamps = receipt["timestamps"]
    portal.require(stamps["claim_epoch"] >= stamps["activated_epoch"]
                   and receipt["stage_seconds"]["audio_processing"] > 0 and receipt["stage_seconds"]["publish"] >= 0,
                   "e04_wait_processing_and_upload_measured_separately")
    return {"enqueue_to_claim": round(stamps["claim_epoch"] - stamps["activated_epoch"], 3),
            "audio_processing": receipt["stage_seconds"]["audio_processing"], "publication": receipt["stage_seconds"]["publish"]}


def listen_pair(scene, scratch, evidence, index):
    result, source = scene["result_media"], scene["source_media"]
    before = scratch / (source["stem"] + ".mp4")
    after = scratch / (result["stem"] + ".mp4")
    mapping = scene["export"].get("pause_origin")

    def source_time(offset):
        return e03.output_time(mapping["plan"], e03.LATE_RANGE[0] + offset) if mapping else offset

    start = source_time(pause_fixture.WEAK)
    length = min(6, scene["edit"]["source"]["duration"] - start)
    a = d02.pcm(evidence / f"e04-{index}-original.wav", before, start, length)
    b = d02.pcm(evidence / f"e04-{index}-result.wav", after, start, length)
    portal.require(a and b, "e04_real_natural_speech_audio_pairs")
    if scene["edit"]["settings"]["reduce_noise"]:
        energy_a, energy_b = (sum(value * value for value in track) / len(track) for track in (a, b))
        portal.require(energy_a > 0 and energy_b > 0, "e04_level_matched_noise_comparison_has_audible_signal")
        level = math.sqrt(energy_a / energy_b)
        gain = min(level, 32760 / max(abs(value) for value in b))
        with wave.open(str(evidence / f"e04-{index}-result-nivel-comparable.wav"), "wb") as stream:
            stream.setparams((1, 2, d02.SAMPLE_RATE, 0, "NONE", "not compressed"))
            stream.writeframes(struct.pack(f"<{len(b)}h", *(round(value * gain) for value in b)))
    anchors = tuple(source_time(pause_fixture.VOICE[index] + .15) for index in (0, 4, 6))
    positions = [round(stamp * d02.SAMPLE_RATE) for stamp in anchors]
    original, observed = (d02.pcm(scratch / name, video, 0, scene["edit"]["source"]["duration"])
                          for name, video in (("original.wav", before), ("result.wav", after)))
    scores = [d02.audio_score(original, observed, stamp, round(.040 * d02.SAMPLE_RATE), round(.20 * d02.SAMPLE_RATE))
              for stamp in positions]
    portal.require(all(score >= .60 and abs(offset) <= .025 * d02.SAMPLE_RATE for score, offset in scores),
                   "e04_decoded_voice_alignment_at_weak_speech_anchor")
    return {"start_seconds": round(start, 3), "duration_seconds": round(length, 3),
            "voice_anchors_seconds": list(anchors),
            "decoded_voice_correlation": [round(score, 4) for score, _ in scores],
            "audio_offset_ms": [round(offset * 1000 / d02.SAMPLE_RATE, 2) for _, offset in scores]}


def package(scene, scratch, evidence):
    page, job = scene["page"], scene["job"]
    original, result = scene["source_media"], scene["result_media"]
    d03.open_panel(page, original)
    page.locator("#publication-language").fill("es")
    d03.save_manual(page, job, original, PUBLICATION)
    source = d03.require_saved(d03.publication(page, job, original), PUBLICATION, 1)
    d03.close_panel(page)
    target = d03.publication(page, job, result)
    portal.require(target["saved"] is None and target["suggestion"] is None and any(
        row["selection"] == original["token"] and row["revision"] == source["revision"] and row["audio_edit"] is True
        for row in target["reusable"]), "e04_d03_reuse_requires_explicit_creator_action")
    d03.open_panel(page, result)
    reuse = page.locator(f'[data-publication-reuse="{original["token"]}"]')
    portal.click_response(page, reuse, d03.publication_path(job, "/reuse"), "POST", 200)
    saved = d03.require_saved(d03.publication(page, job, result), PUBLICATION, 1)
    portal.require(saved["reused_from"]["audio_edit"] is True and saved["reused_from"]["selection"] == original["token"],
                   "e04_d03_reuse_pins_correct_source_and_keeps_its_text")
    d03.close_panel(page)
    texts = {item["token"]: d03.reopen_saved(page, scratch, job, item, publication)
             for item, publication in ((original, source), (result, saved))}
    verified = d03.package(page, job, [original, result], texts, scratch, scratch)
    target_zip = scratch / "d03-selected.zip"
    with ZipFile(target_zip) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        row = next(value for value in manifest["exports"] if value["export_id"] == result["identity"])
        origin = scene["archive"]["audio_origin"]
        portal.require(row["audio"] == {key: origin[key] for key in ("edit_id", "source", "settings", "profile")}
                       and row["plan"] == scene["export"]["pause_origin"]["plan"],
                       "e04_zip_has_exact_source_settings_and_e03_splice_map")
    shutil.copyfile(target_zip, evidence / "e04-variantes.zip")
    shutil.copyfile(scratch / "d03-mixed-zip.png", evidence / "e04-zip.png")
    return verified


def reopen(scene, actor, commit, report):
    page, item = scene["page"], scene["edit"]
    report["step"] = "e04_saved_variant_owner_relogin"
    portal.logout(page)
    fixture.owned_session(page, actor, commit)
    portal.open_saved_job(page, scene["job"])
    report["step"] = "e04_saved_variant_reopen_exact_settings"
    portal.open_editorial(page)
    page.locator(f'[data-audio-settings="{item["id"]}"]').click()
    page.locator("#audio-edit-open").wait_for()
    settings = {key: page.locator(f'#audio-edit-{key.replace("_", "-")}').is_checked() for key in OPTIONS[0]}
    portal.require(settings == item["settings"]
                   and page.locator("#audio-edit-original").get_attribute("src") == item["source"]["media_url"],
                   "e04_saved_audio_options_and_exact_source_reopen_after_relogin")
    report["step"] = "e04_saved_variant_return_to_source"
    page.locator("#audio-edit-source-open").click()
    page.wait_for_function("id => document.activeElement?.dataset.improveAudio === id", arg=item["source"]["id"])


def check_boundaries(scenes):
    first, target = scenes[0], scenes[2]
    actor, outsider = target["page"], first["page"]
    route = target["route"]
    portal.require(portal.browser_get(outsider, route)["status"] == 404
                   and portal.browser_get(outsider, route + "/preview")["status"] == 404
                   and d02.browser_post_json(outsider, route + "/approve", {})["status"] == 404,
                   "e04_other_creators_cannot_read_preview_or_approve")
    pending = e03.request(actor, path(target), source_request(target, OPTIONS[0]), status=202)
    portal.require(pending["status"] in {"queued", "running"} and pending["id"] != target["edit"]["id"],
                   "e04_distinct_work_pending_before_synthetic_deletion")
    portal.require(portal.browser_post(actor, f'/jobs/{target["job"]}/deletion', {})["status"] == 202,
                   "e04_deletes_only_the_exact_synthetic_project")
    identity = path(target) + "/" + pending["id"]
    portal.require(portal.browser_get(actor, identity + "/preview")["status"] == 404
                   and d02.browser_post_json(actor, identity + "/approve", {})["status"] == 404
                   and portal.browser_get(first["page"], first["route"])["status"] == 200,
                   "e04_deleted_project_cannot_publish_pending_audio_and_other_creator_still_operates")


def acceptance(browser, args, admin, report):
    del admin
    actors = e03.actors(args, require_full=True)
    report.update(synthetic_owners=[actor["owner_id"] for actor in actors],
                  synthetic_projects=[actor["job_id"] for actor in actors],
                  provider_usage={"reservations": 0, "calls": 0, "responses": 0})
    evidence = args.report.parent
    provider_posts = []
    submissions = []

    def note(request):
        endpoint = urlsplit(request.url).path
        if request.method == "POST" and endpoint.endswith(("/selections", "/subtitle-translations", "/publication/suggestions")):
            provider_posts.append(endpoint)
        if request.method == "POST" and endpoint.endswith("/audio-edits"):
            submissions.append(endpoint)

    with tempfile.TemporaryDirectory(prefix="e04-proof-", dir=args.state.parent) as directory, ExitStack() as contexts:
        pages = [contexts.enter_context(portal.browser_page(browser)) for _ in actors]
        for index, page in enumerate(pages, 1):
            page.set_viewport_size({"width": 390, "height": 844} if index == 2 else {"width": 1280, "height": 900})
            page.on("request", note)
        cases = [Path(directory) / str(i) for i in range(1, 4)]
        for case in cases:
            case.mkdir()
        level = continuous(pages[1], actors[1], args, cases[1], report, translated=False)
        denoise = continuous(pages[2], actors[2], args, cases[2], report, translated=True)
        report["step"] = "e04_e01_open_audio_and_check_unmodified_source"
        select_audio(level, OPTIONS[1], check_unchanged=True)
        report["step"] = "e04_e02_open_audio_and_choose_denoise"
        select_audio(denoise, OPTIONS[2], check_unchanged=False)
        report["step"] = "e04_prepare_real_multiseam_e03_source"
        combine = paused(pages[0], actors[0], args, cases[0], report)
        select_audio(combine, OPTIONS[0], check_unchanged=False)
        portal.require(len(submissions) == 1, "e04_checkbox_changes_never_submit_a_comparison")
        scenes = [combine, level, denoise]
        report["step"] = "e04_submit_three_normal_creators_before_waiting"
        submit(scenes)
        report["step"] = "e04_wait_for_real_audio_results"
        wait_available(scenes, report)
        completed = [scene["edit"]["processing_receipt"] for scene in scenes]
        periods = [receipt["timestamps"] for receipt in completed]
        portal.require(len({receipt["task_id"] for receipt in completed}) == 3, "e04_three_distinct_fenced_worker_claims")
        report["overlapping_requests"] = max(period["activated_epoch"] for period in periods) < min(
            period["upload_complete_observed_epoch"] for period in periods)
        report["overlapping_claims"] = max(period["claim_epoch"] for period in periods) < min(
            period["upload_complete_observed_epoch"] for period in periods)
        report["startup_subject"] = {"job_id": combine["job"], "receipt": completed[0]}
        report["creators"] = []
        for index, (scene, scratch) in enumerate(zip(scenes, cases, strict=True), 1):
            report["step"] = f"e04_creator_{index}_compare_approve_and_verify_download"
            streams = play_comparison(scene, evidence, index)
            approve(scene, scratch)
            report["creators"].append({"job_id": scene["job"], "audio": scene["archive"]["audio_origin"],
                                       "files": scene["result_media"]["files"], "playback": streams,
                                       "timing_seconds": verify_receipt(scene),
                                       "listening_samples": listen_pair(scene, scratch, evidence, index)})
        portal.check(report, "e04_three_concurrent_creators_compared_and_saved_exact_verified_exports")
        reopen(combine, actors[0], args.commit, report)
        report["step"] = "e04_reuse_d03_and_download_exact_zip"
        report["package"] = package(combine, cases[0], evidence)
        report["step"] = "e04_verify_owner_isolation_and_pending_deletion"
        check_boundaries(scenes)
        portal.require(not provider_posts, "e04_audio_and_zip_never_call_openai")
        report["perceptual_review"] = "E04 técnicamente comprobado; evaluación perceptiva pendiente"
        portal.check(report, "e04_source_preserved_d03_exact_zip_and_project_boundaries_confirmed")
