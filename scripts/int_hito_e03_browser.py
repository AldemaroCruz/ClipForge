"""Exercise pause analysis, contextual listening and exact preview reuse in INT."""

from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import tempfile
from time import monotonic
from types import SimpleNamespace
from zipfile import ZipFile

from app import pause_fixture as sample
from app.media import probe_media
from app.render import run_ffmpeg
from app.subtitles import to_srt, to_vtt
from scripts import int_hito_b_browser as portal
from scripts import int_hito_c_caption_color_browser as fixture
from scripts import int_hito_c_logos_browser as logos
from scripts import int_hito_d01_browser as d01
from scripts import int_hito_d02_browser as d02
from scripts import int_hito_d03_browser as d03
from scripts import int_hito_e01_browser as e01


LATE_RANGE = sample.SPAN
VOICE_TIMES = tuple(round(LATE_RANGE[0] + onset, 3) for onset in sample.VOICE)
PROTECTED_AUDIO = tuple(tuple(round(LATE_RANGE[0] + stamp, 3) for stamp in row)
                        for row in ((sample.WEAK, sample.WEAK + .87), sample.BACKGROUND))
PUBLICATION = {"title": "Una historia contada en ocho frases",
               "description": "Una edición breve que conserva el orden de las frases.",
               "hashtags": ["#Voz", "#Edición"]}
OWNERS = range(1, 4)
PENDING_RENDER = {"queued", "running", "validating", "rendering"}
RENDER_ERRORS = {
    "Cambió el original o su transcripción. Volvé a elegir la revisión fuente.",
    "No se pudo preparar la vista previa. El clip original se conserva.",
    "Se interrumpió el procesamiento. El clip original se conserva.",
}
RENDER_FAILURE_CODES = {"PAUSE_SOURCE_CHANGED", "PAUSE_RENDER_FAILED", "WORKER_INTERRUPTED"}
RENDER_FAILURE_STAGES = {"verify_source", "download", "render", "publish"}


def path(job):
    return f"/jobs/{job}/pause-reviews"


def slot(args, index):
    return args.state.parent / f"browser-e03-private-{index}.json"


def actors(args, *, require_full=False):
    accounts = [fixture.read_state(slot(args, index), prepared=require_full)
                for index in OWNERS if slot(args, index).exists()]
    if require_full:
        archived = json.loads(portal.shared_http.read_private(args.state, 12_000))
        portal.require(archived == {"accounts": accounts} and len(accounts) == len(OWNERS),
                       "e03_exact_prepared_owner_checkpoints")
    portal.require(len({actor["owner_id"] for actor in accounts}) == len(accounts), "e03_unique_normal_owners")
    return accounts


def prepare(browser, args, admin, report):
    portal.require(args.video.name == sample.NAME, "e03_authorized_voice_fixture_name")
    try:
        for index in OWNERS:
            report["step"] = f"e03_upload_synthetic_owner_{index}"
            specific = SimpleNamespace(**{**vars(args), "state": slot(args, index)})
            fixture.prepare(browser, specific, admin, {"checks": []})
    finally:
        accounts = actors(args)
        portal.shared_http.write_new(args.state, {"accounts": accounts})
        report["synthetic_owners"] = [actor["owner_id"] for actor in accounts]
        report["synthetic_projects"] = [actor["job_id"] for actor in accounts if actor["job_id"]]
    portal.require(len(accounts) == len(OWNERS) and all(actor["job_id"] for actor in accounts),
                   "e03_three_distinct_reserved_projects")
    report["fixture"] = {"sha256": portal.digest_of(args.video), "duration": probe_media(args.video, pilot=True)["duration_seconds"],
                         "source": "authorized_natural_voice_rehearsal", "late_interval": LATE_RANGE}
    portal.check(report, "e03_uploaded_without_default_transcription")


def cleanup(browser, args, admin, report):
    accounts = actors(args)
    projects = [actor["job_id"] for actor in accounts if actor["job_id"]]
    report.update(synthetic_owners=[actor["owner_id"] for actor in accounts], synthetic_projects=projects)
    retired = []
    try:
        for actor in accounts:
            if not actor["job_id"]:
                continue
            job_path = f'/jobs/{actor["job_id"]}'
            with portal.browser_page(browser) as page:
                fixture.owned_session(page, actor, args.commit)
                if portal.browser_get(page, job_path)["status"] == 200:
                    portal.require(portal.browser_post(page, job_path + "/deletion", {})["status"] == 202,
                                   "e03_fixture_project_deletion")
                if portal.browser_get(page, job_path)["status"] == 404:
                    retired.append(actor["job_id"])
                portal.logout(page)
    finally:
        report["synthetic_projects_logically_deleted"] = len(retired)
        if accounts:
            with portal.browser_page(browser) as page:
                portal.login(page, admin, args.commit)
                portal.deactivate_accounts(page, [actor["account"] for actor in accounts])
                portal.logout(page)
        report["synthetic_accounts_deactivated"] = len(accounts)
    portal.require(set(retired) == set(projects), "e03_only_exact_synthetic_projects_cleaned")


def library(page, job, section):
    return d01.get_json(page, f"/jobs/{job}/{section}")


def request(page, body_path, body, *, status):
    result = d02.browser_post_json(page, body_path, body)
    portal.require(result["status"] == status, f"e03_expected_http_{status}")
    return result["body"]


def start_analysis(page, job, control, source_ref):
    control.click()
    page.locator("#pause-source-detail").wait_for()
    with page.expect_response(lambda item: item.request.method == "POST" and item.url == portal.PUBLIC + path(job)) as response:
        page.locator("#pause-analyze").click()
    accepted = response.value
    portal.require(accepted.status == 202 and accepted.request.post_data_json == {"source": source_ref},
                   "e03_analysis_pins_saved_source_reference")
    item = accepted.json()
    portal.require(portal.ID.fullmatch(item["id"]) and item["status"] in {"queued", "running", "completed"},
                   "e03_analysis_scheduled")
    return item


def listen_context(page, job, chosen, evidence, report):
    report["step"] = "e03_creator_1_open_original_context"
    source_path = f"/jobs/{job}/source"
    trace = report["original_context"] = {"interval": [chosen["listen_start"], chosen["listen_end"]], "responses": []}

    def source_response(response):
        if response.url != portal.PUBLIC + source_path or len(trace["responses"]) == 8:
            return
        trace["responses"].append({"status": response.status, "range_requested": "range" in response.request.headers,
                                   "content_range": response.headers.get("content-range") is not None})

    page.on("response", source_response)
    try:
        page.locator(f'[data-pause-listen="{chosen["id"]}"]').click()
        source = page.locator("#pause-original")
        source.wait_for()
        portal.require(source.get_attribute("src") == source_path, "e03_playback_uses_auth_original")
        report["step"] = "e03_creator_1_decode_and_seek_original_context"
        page.wait_for_function("""([start, end]) => {
            const video = document.querySelector('#pause-original');
            return video?.readyState >= 2 && !video.seeking
              && video.currentTime >= start - .06 && video.currentTime < end + .1;
        }""", arg=trace["interval"], timeout=120_000)
        report["step"] = "e03_creator_1_capture_original_context"
        page.locator("#pause-dialog").screenshot(path=evidence / "e03-listen-context-desktop.png", animations="disabled")
        report["step"] = "e03_creator_1_pause_after_original_context"
        page.wait_for_function("""end => {
            const video = document.querySelector('#pause-original');
            return video?.paused && video.currentTime >= end - .08 && video.currentTime <= end + .5;
        }""", arg=chosen["listen_end"], timeout=30_000)
    finally:
        page.remove_listener("response", source_response)
        trace["media"] = page.evaluate("""() => {
            const video = document.querySelector('#pause-original');
            return video && {
              ready_state: video.readyState, network_state: video.networkState, paused: video.paused,
              seeking: video.seeking, current_time: video.currentTime, error_code: video.error?.code ?? null
            };
        }""")


def analyze_selection(scene, evidence, index, report):
    page, job = scene["page"], scene["job"]
    report["step"] = f"e03_creator_{index}_wait_for_analysis_result"
    page.locator("#pause-review").wait_for(timeout=600_000)
    root = path(job) + "/" + scene["review"]["id"]
    review = d01.get_json(page, root)
    report.setdefault("analyses", []).append({"job_id": job, "review_id": review["id"], "status": review["status"],
                                              "candidate_count": len(review["candidates"]),
                                              "receipt": review["processing_receipt"]})
    report["step"] = f"e03_creator_{index}_verify_unselected_candidates_and_protected_audio"
    portal.require(review["status"] == "completed" and review["source"]["id"] == scene["source"]["id"]
                   and (review["source"]["start"], review["source"]["end"]) == LATE_RANGE,
                   "e03_late_analysis_source_pinned")
    candidates = review["candidates"]
    portal.require(len(candidates) >= 3 and all(
        LATE_RANGE[0] <= row["listen_start"] <= row["start"] < row["end"] <= row["listen_end"] <= LATE_RANGE[1]
        and not any(max(row["start"], start) < min(row["end"], end) for start, end in PROTECTED_AUDIO)
        for row in candidates), "e03_weak_voice_and_background_conservatively_retained")
    clear = [row for row in candidates if row["end"] <= 1110.40]
    portal.require(len(clear) >= 2, "e03_two_distinct_clear_silences_before_weak_speech")
    chosen = clear[:2] if index == 1 else clear[:1]
    choices = [row["id"] for row in chosen]
    boxes = page.locator("[data-pause-candidate]")
    portal.require(boxes.count() == len(candidates) and page.locator("#pause-render").is_disabled()
                   and page.locator("[data-pause-candidate]:checked").count() == 0, "e03_candidates_initially_unselected")
    if index == 1:
        listen_context(page, job, chosen[0], evidence, report)
    report["step"] = f"e03_creator_{index}_select_pause_plan"
    for identity in choices:
        page.locator(f'[data-pause-candidate="{identity}"]').check()
    portal.require(page.locator("#pause-duration").is_visible() and page.locator("#pause-render").is_enabled()
                   and page.locator("[data-pause-candidate]:not(:checked)").count() >= 1,
                   "e03_explicit_choice_keeps_another_pause")
    if index == 2:
        portal.require(review["source"]["translated"] is True and "estáticos" in page.locator("#pause-source-note").inner_text()
                       and page.locator("#pause-dialog").evaluate(
                           "dialog => dialog.getBoundingClientRect().right <= innerWidth + 1 && dialog.scrollWidth <= dialog.clientWidth + 1"),
                       "e03_static_translated_preview_flow_fits_narrow")
        page.locator("#pause-dialog").screenshot(path=evidence / "e03-review-narrow.png", animations="disabled")
    scene.update(review=review, render_path=root + "/renders", choices=choices)


def post_render(scene):
    page, route = scene["page"], scene["render_path"]
    response = portal.click_response(page, page.locator("#pause-render"), route, "POST", 202)
    item = response.json()
    portal.require(portal.ID.fullmatch(item["id"]) and response.request.post_data_json == {"pause_ids": scene["choices"]}
                   and item["pause_ids"] == scene["choices"] and item["status"] in {"queued", "running", "completed"},
                   "e03_preview_submitted_exact_pause_selection")
    return item


def track_preview(scene, tracker, began):
    page = scene["page"]
    route = scene["render_path"] + "/" + tracker["render_id"]
    snapshot = {"elapsed_seconds": round(monotonic() - began, 3)}
    try:
        response = portal.browser_get(page, route)
    except Exception as error:
        snapshot["status"] = "unreadable"
        snapshot["failure_type"] = type(error).__name__
        tracker["latest"] = snapshot
        return None
    item = response["body"] if isinstance(response["body"], dict) else {}
    state = item.get("status")
    valid = (response["status"] == 200 and item.get("id") == tracker["render_id"]
             and isinstance(state, str) and state in PENDING_RENDER | {"completed", "failed"})
    snapshot.update(http=response["status"], status=state if valid else "invalid",
                    expected_preview=item.get("preview_url") == route + "/preview",
                    saved_export=item.get("saved_export") is not None)
    if item.get("dispatch_status") == "pending":
        snapshot["dispatch_status"] = "pending"
    error = item.get("error")
    if isinstance(error, str) and error in RENDER_ERRORS:
        snapshot["error"] = error
    if valid and state == "failed":
        for field, allowed in (("error_code", RENDER_FAILURE_CODES), ("failure_stage", RENDER_FAILURE_STAGES)):
            value = item.get(field)
            if isinstance(value, str) and value in allowed:
                snapshot[field] = value
    if isinstance(receipt := item.get("processing_receipt"), dict):
        snapshot["receipt"] = {key: receipt[key] for key in (
            "schema", "task_id", "fence", "kind", "timestamps", "startup", "stage_seconds"
        ) if key in receipt}
    changes = tracker["transitions"]
    if not changes or snapshot["status"] != changes[-1]["status"]:
        changes.append({"status": snapshot["status"], "elapsed_seconds": snapshot["elapsed_seconds"]})
    tracker["latest"] = snapshot
    return item if valid else None


def wait_previews(scenes, report):
    report["step"] = "e03_wait_for_three_native_previews"
    trackers = [{"job_id": scene["job"], "review_id": scene["review"]["id"],
                 "render_id": scene["render"]["id"], "pause_ids": scene["choices"], "transitions": []}
                for scene in scenes]
    report["native_previews"] = trackers
    began = monotonic()
    while True:
        items = [track_preview(scene, tracker, began) for scene, tracker in zip(scenes, trackers, strict=True)]
        portal.require(all(item is not None for item in items), "e03_exact_native_preview_status_unavailable")
        portal.require(all(item["status"] != "failed" for item in items), "e03_native_preview_worker_failed")
        if all(item["status"] == "completed" for item in items):
            for scene, item in zip(scenes, items, strict=True):
                scene["render"] = item
            return
        portal.require(monotonic() - began < 600, "e03_native_previews_still_pending_after_600_seconds")
        scenes[0]["page"].wait_for_timeout(2400)


def approve(scene, scratch, index, report):
    page, job = scene["page"], scene["job"]
    item = scene["render"]
    route = scene["render_path"] + "/" + item["id"]
    report["step"] = f"e03_creator_{index}_show_ready_preview_in_editor"
    preview = page.locator("#pause-preview")
    preview.wait_for(timeout=30_000)
    portal.require(item["status"] == "completed" and item["saved_export"] is None
                   and item["preview_url"] == preview.get_attribute("src") == route + "/preview",
                   "e03_preview_player_uses_real_generated_file")
    report["step"] = f"e03_creator_{index}_download_exact_preview_before_approval"
    response = page.request.get(portal.PUBLIC + item["preview_url"], max_redirects=0, timeout=120_000)
    portal.require(response.status == 200 and response.headers["content-type"].startswith("video/mp4"),
                   "e03_authenticated_generated_preview_download")
    original_preview = scratch / f"preview-{index}.mp4"
    original_preview.write_bytes(response.body())
    portal.require(0 < original_preview.stat().st_size <= portal.MAX_CLIP_BYTES, "e03_bounded_preview_bytes")
    report["step"] = f"e03_creator_{index}_approve_without_rerender"
    saved = portal.click_response(page, page.locator("#pause-approve"), route + "/approve", "POST", 200).json()
    portal.require(saved["saved_export"] == {"id": item["id"], "revision": 1}
                   and saved["processing_receipt"] == item["processing_receipt"]
                   and saved["plan"] == item["plan"], "e03_approval_reuses_exact_render_task_and_plan")
    report["step"] = f"e03_creator_{index}_verify_idempotent_approval_and_render"
    portal.require(request(page, route + "/approve", {}, status=200)["saved_export"] == saved["saved_export"],
                   "e03_repeat_approval_reuses_exact_export")
    repeated = request(page, scene["render_path"], {"pause_ids": list(reversed(scene["choices"]))}, status=202)
    portal.require(repeated["id"] == item["id"] and repeated["processing_receipt"] == item["processing_receipt"],
                   "e03_repeat_render_reuses_task_regardless_of_pause_id_order")
    report["step"] = f"e03_creator_{index}_open_saved_variant_card"
    page.locator("#pause-open").click()
    page.locator(f'#editorial-exports [data-export-id="{item["id"]}"] [data-pause-settings]').wait_for()
    exports = library(page, job, "exports")["exports"]
    matching = [export for export in exports if export["id"] == item["id"]]
    portal.require(len(matching) == 1 and matching[0]["pause_origin"]["plan"] == item["plan"],
                   "e03_saved_single_export_pins_exact_temporal_plan")
    scene.update(render=item, export=matching[0], preview_sha256=portal.digest_of(original_preview))


def download_export(scene, item, scratch):
    page, job = scene["page"], scene["job"]
    identity = item["id"]
    kind = item.get("archive_kind", "editorial")
    stem = kind + "_" + identity
    token = item["archive_selection"]
    media = {"identity": identity, "kind": kind, "stem": stem, "token": token,
             "revision": int(token.rsplit(":", 1)[1]), "files": {}}
    card = d03.card(page, media)
    location = f"/jobs/{job}/exports/{identity}/files/"
    for suffix in ("mp4", "srt", "vtt"):
        destination = scratch / (stem + "." + suffix)
        filename = portal.save_download(page, card.locator(f'a[href="{location}clip.{suffix}"]'), destination)
        portal.require(kind != "pauses" or filename == destination.name, "e03_pause_download_identifies_exact_variant")
        media["files"][suffix] = {"bytes": destination.stat().st_size, "sha256": portal.digest_of(destination)}
    return media


def validate_plan(scene):
    plan = scene["render"]["plan"]
    selected = [row for row in scene["review"]["candidates"] if row["id"] in scene["choices"]]
    portal.require(plan["removed"] == [{key: row[key] for key in ("id", "start", "end", "duration")} for row in selected]
                   and (plan["start"], plan["end"]) == LATE_RANGE and len(plan["kept"]) == len(selected) + 1
                   and round(plan["end"] - plan["start"] - sum(row["duration"] for row in selected), 3) == plan["duration"],
                   "e03_exact_removed_ranges_and_duration_match_approval")
    previous = None
    for row in plan["kept"]:
        portal.require(round(row["source_end"] - row["source_start"], 3) == round(row["output_end"] - row["output_start"], 3)
                       and (previous is None or previous["output_end"] == row["output_start"] and previous["source_end"] < row["source_start"]),
                       "e03_shared_audio_video_map_is_ordered_and_gapless")
        previous = row


def media_check(scene, scratch, evidence, index):
    item, source, plan = scene["export"], scene["source"], scene["render"]["plan"]
    validate_plan(scene)
    media = download_export(scene, item, scratch)
    file = scratch / (media["stem"] + ".mp4")
    probed = probe_media(file, pilot=True)
    portal.require(media["files"]["mp4"]["sha256"] == scene["preview_sha256"]
                   and (probed["width"], probed["height"]) == (1080, 1920)
                   and (probed["video_codec"], probed["audio_codec"]) == ("h264", "aac")
                   and abs(probed["duration_seconds"] - plan["duration"]) <= .065
                   and abs(probed["audio_duration_seconds"] - probed["duration_seconds"]) <= .065,
                   "e03_preview_final_bytes_and_synchronized_audio_video_duration")
    cues = item["cues"]
    portal.require([cue["text"] for cue in cues] == [cue["text"] for cue in source["cues"]]
                   and all(0 <= cue["start"] < cue["end"] <= plan["duration"] for cue in cues)
                   and (scratch / (media["stem"] + ".srt")).read_text(encoding="utf-8") == to_srt(cues)
                   and (scratch / (media["stem"] + ".vtt")).read_text(encoding="utf-8") == to_vtt(cues),
                   "e03_export_remaps_corrected_cues_once_with_exact_sidecars")
    portal.require(item["options"] == source["options"]
                   and item.get("logo") == source.get("logo") and item.get("style_template") == source.get("style_template"),
                   "e03_exact_original_colors_position_outline_style_logo_and_framing")
    words = item.get("word_highlight", {})
    if index == 1:
        original_words = [word["id"] for cue in source["word_highlight"]["cues"] for word in cue["words"]]
        pairs = [(cue["index"], word) for cue in words["cues"] for word in cue["words"]]
        kept_words = [word["id"] for _, word in pairs]
        portal.require(bool(original_words) and kept_words == original_words and words["status"] == "ready"
                       and item["word_highlight_rendered"] is True, "e03_e01_original_word_ids_still_match_after_multiple_seams")
        reference = e01.reference_frames(item, pairs, e01.frame_clock(file, scratch))
        scene["highlight_frames"] = e01.measure_frames(file, None, reference, scratch, scratch, "e03")
        for edge in ("first", "last"):
            shutil.copyfile(scratch / f"e01-e03-{edge}.png", evidence / f"e03-e01-after-cuts-{edge}.png")
        scene["logo_frame"] = logos.frame_pixels(file, scratch, screenshot=evidence / "e03-logo.png")
    if index == 2:
        portal.require(item["pause_origin"]["translation_source"] == source["translation_origin"]
                       and not words and not item["options"][e01.HIGHLIGHT],
                       "e03_e02_static_translation_and_its_source_provenance_remain_exact")
    for suffix in media["files"]:
        shutil.copyfile(scratch / (media["stem"] + "." + suffix), evidence / f"e03-creator-{index}.{suffix}")
    return media, probed


def output_time(plan, stamp):
    segment = next(row for row in plan["kept"] if row["source_start"] <= stamp < row["source_end"])
    return round(stamp - segment["source_start"] + segment["output_start"], 3)


def visual_sync(output, plan, scratch):
    targets = [(output_time(plan, stamp + .28), True) for stamp in VOICE_TIMES]
    for segment in plan["kept"][1:]:
        seam = segment["output_start"]
        targets.extend([(seam - .06, False), (seam + .06, False)])
    measured = []
    for index, (stamp, speaking) in enumerate(targets):
        pixel = scratch / f"e03-sync-pixel-{index}.rgb"
        run_ffmpeg("-ss", stamp, "-i", output, "-map", "0:v:0", "-frames:v", 1,
                   "-vf", "crop=2:2:iw/2-1:ih/2-1,format=rgb24", "-threads", 1, "-f", "rawvideo", pixel)
        raw = pixel.read_bytes()
        portal.require(len(raw) == 12 and (raw[1] - raw[2] >= 12 if speaking else raw[2] - raw[1] >= 12),
                       "e03_picture_markers_match_original_audio_timing_map")
        measured.append({"output_seconds": round(stamp, 3), "speech_marker": speaking, "rgb": list(raw[:3])})
    return measured


def audio_check(video, output, plan, scratch, evidence):
    rate = d02.SAMPLE_RATE
    observed = d02.pcm(scratch / "e03-observed.wav", output, 0, plan["duration"])
    original = d02.pcm(scratch / "e03-source.wav", video, plan["start"], plan["end"] - plan["start"])
    expected = []
    for row in plan["kept"]:
        first = round((row["source_start"] - plan["start"]) * rate)
        last = round((row["source_end"] - plan["start"]) * rate)
        expected.extend(original[first:last])
    margin = int(.043 * rate)
    piece = int(.35 * rate)
    positions = []
    for onset in VOICE_TIMES:
        positions.append(round(output_time(plan, onset + .10) * rate))
    scores = [d02.audio_score(expected, observed, position, margin, piece) for position in positions]
    portal.require(all(score >= .78 and abs(offset) <= .024 * rate for score, offset in scores),
                   "e03_acoustic_correlation_matches_same_temporal_map_on_both_sides")
    for index, removed in enumerate(plan["removed"], 1):
        join_at = plan["kept"][index]["output_start"]
        d02.pcm(evidence / f"e03-cut-{index}-original.wav", video, removed["start"] - .55, removed["duration"] + 1.1)
        d02.pcm(evidence / f"e03-cut-{index}-result.wav", output, join_at - .55, 1.1)
    return {"normalised_correlation": [round(score, 4) for score, _ in scores],
            "offset_ms": [round(offset * 1000 / rate, 2) for _, offset in scores],
            "method": "decoded_pcm_around_each_natural_voice_anchor", "perceptual_review": "pending",
            "seams_output_seconds": [row["output_start"] for row in plan["kept"][1:]]}


def package(scene, final_media, scratch, evidence):
    page, job = scene["page"], scene["job"]
    source = next(item for item in library(page, job, "exports")["exports"] if item["id"] == scene["original_export"])
    original = download_export(scene, source, scratch)
    portal.require(original["files"] == scene["original_before"], "e03_previous_export_unchanged_byte_for_byte")
    d03.open_panel(page, original)
    page.locator("#publication-language").fill("es")
    d03.save_manual(page, job, original, PUBLICATION)
    saved = d03.require_saved(d03.publication(page, job, original), PUBLICATION, 1)
    d03.close_panel(page)
    current = d03.publication(page, job, final_media)
    portal.require(current["saved"] is None and current["suggestion"] is None and any(
        row["selection"] == original["token"] and row["revision"] == saved["revision"] and row["pause_edit"] is True
        for row in current["reusable"]), "e03_publication_is_explicitly_reusable_for_the_temporal_variant")
    d03.open_panel(page, final_media)
    reuse = page.locator(f'[data-publication-reuse="{original["token"]}"]')
    portal.click_response(page, reuse, d03.publication_path(job, "/reuse"), "POST", 200)
    copied = d03.require_saved(d03.publication(page, job, final_media), PUBLICATION, 1)
    portal.require(copied["language"] == saved["language"] == "es" and copied["reused_from"]["pause_edit"] is True
                   and copied["reused_from"]["selection"] == original["token"], "e03_publication_reuse_pins_source_and_language")
    d03.close_panel(page)
    files = {media["token"]: d03.reopen_saved(page, scratch, job, media, text)
             for media, text in ((original, saved), (final_media, copied))}
    result = d03.package(page, job, [original, final_media], files, scratch, scratch)
    with ZipFile(scratch / "d03-selected.zip") as archive:
        manifest = json.loads(archive.read("manifest.json"))
        entry = next(row for row in manifest["exports"] if row["export_id"] == final_media["identity"])
        origin = scene["export"]["pause_origin"]
        portal.require(entry["plan"] == origin["plan"] and entry["source"] == origin["source"],
                       "e03_zip_manifest_pins_kept_ranges_and_source_revision")
    shutil.copyfile(scratch / "d03-selected.zip", evidence / "e03-mixed.zip")
    shutil.copyfile(scratch / "d03-mixed-zip.png", evidence / "e03-mixed-zip.png")
    return result


def prepare_scene(page, args, actor, scratch, index):
    fixture.owned_session(page, actor, args.commit)
    job = actor["job_id"]
    current = portal.open_saved_job(page, job)
    sources = current["pause_fixture_sources"]
    portal.require(current["fixture_sha256"] == portal.digest_of(args.video)
                   and current["media"]["duration_seconds"] == sample.DURATION
                   and all(portal.ID.fullmatch(sources[key]) for key in ("main", "translated", "original_export")),
                   "e03_pinned_long_original_and_exact_seeded_sources")
    chosen = "translated" if index == 2 else "main"
    source = d01.get_json(page, f"/jobs/{job}/drafts/{sources[chosen]}")
    e01.reopen_draft(page, job, source)
    if index == 1:
        source, _ = e01.save_active_template(page, job, source, scratch)
    source_ref = {"kind": "draft", "id": source["id"], "revision": source["revision"]}
    review = start_analysis(page, job, page.locator("#editorial-pauses"), source_ref)
    context = {"page": page, "job": job, "source": source, "review": review,
               "original_export": sources["original_export"], "source_ref": source_ref}
    if index == 1:
        before = next(item for item in library(page, job, "exports")["exports"] if item["id"] == context["original_export"])
        before_dir = scratch / "original-before"
        before_dir.mkdir()
        page.locator("#pause-close").click()
        context["original_before"] = download_export(context, before, before_dir)["files"]
        page.locator("#editorial-pauses").click()
    return context


def check_deletion(scenes):
    target, other = scenes[2], scenes[0]
    job = target["job"]
    route = target["render_path"]
    done = target["render"]["pause_ids"]
    other_cut = next(row["id"] for row in target["review"]["candidates"] if row["id"] not in done)
    portal.require(portal.browser_get(other["page"], path(job))["status"] == 404
                   and d02.browser_post_json(other["page"], route, {"pause_ids": [other_cut]})["status"] == 404,
                   "e03_owner_isolation_for_analysis_and_render")
    pending = request(target["page"], route, {"pause_ids": [other_cut]}, status=202)
    portal.require(pending["status"] in {"queued", "running"} and pending["id"] != target["render"]["id"],
                   "e03_distinct_render_was_pending_before_deletion")
    portal.require(portal.browser_post(target["page"], f"/jobs/{job}/deletion", {})["status"] == 202,
                   "e03_tombstone_during_render")
    identity = route + "/" + pending["id"]
    portal.require(portal.browser_get(target["page"], identity)["status"] == 404
                   and portal.browser_get(target["page"], identity + "/preview")["status"] == 404
                   and d02.browser_post_json(target["page"], identity + "/approve", {})["status"] == 404
                   and portal.browser_get(other["page"], path(other["job"]))["status"] == 200,
                   "e03_deleted_operation_cannot_be_published_and_other_project_remains_accessible")
    return {"render_id": pending["id"], "status_before_deletion": pending["status"]}


def acceptance(browser, args, admin, report):
    del admin
    accounts = actors(args, require_full=True)
    report.update(synthetic_owners=[actor["owner_id"] for actor in accounts],
                  synthetic_projects=[actor["job_id"] for actor in accounts],
                  provider_usage={"reservations": 0, "calls": 0, "responses": 0})
    evidence = args.report.parent
    provider_mutations = []
    with tempfile.TemporaryDirectory(prefix="e03-proof-", dir=args.state.parent) as directory, ExitStack() as contexts:
        scratch = Path(directory)
        scenes = []
        report["step"] = "e03_open_three_normal_accounts_and_submit_analyses"
        for index, actor in enumerate(accounts, 1):
            page = contexts.enter_context(portal.browser_page(browser))
            page.set_viewport_size({"width": 390, "height": 844} if index == 2 else {"width": 1280, "height": 900})
            page.on("request", lambda item: provider_mutations.append(item.method)
                    if item.method == "POST" and any(item.url.endswith(value) for value in
                        ("/subtitle-translations", "/selections", "/publication/suggestions")) else None)
            scenes.append(prepare_scene(page, args, actor, scratch, index))
        for index, context in enumerate(scenes, 1):
            analyze_selection(context, evidence, index, report)
        for index, context in enumerate(scenes, 1):
            report["step"] = f"e03_creator_{index}_post_real_preview"
            context["render"] = post_render(context)
            report.setdefault("preview_submissions", []).append({"job_id": context["job"], "render_id": context["render"]["id"],
                                                                  "status": context["render"]["status"]})
        wait_previews(scenes, report)
        media = []
        for index, context in enumerate(scenes, 1):
            approve(context, scratch, index, report)
            report["step"] = f"e03_creator_{index}_validate_exported_media"
            downloaded, probed = media_check(context, scratch, evidence, index)
            media.append(downloaded)
            report.setdefault("creators", []).append({
                "job_id": context["job"], "review_id": context["review"]["id"], "render_id": context["render"]["id"],
                "source": context["review"]["source"], "candidates": context["review"]["candidates"],
                "plan": context["render"]["plan"], "analysis_receipt": context["review"]["processing_receipt"],
                "render_receipt": context["render"]["processing_receipt"], "media": media[-1]["files"], "probe": probed,
                "highlight_frames": context.get("highlight_frames"), "logo_frame": context.get("logo_frame")})
        periods = [item["render_receipt"]["timestamps"] for item in report["creators"]]
        portal.require(max(period["activated_epoch"] for period in periods)
                       < min(period["upload_complete_observed_epoch"] for period in periods)
                       and len({item["render_receipt"]["task_id"] for item in report["creators"]}) == 3,
                       "e03_three_unique_real_render_tasks_overlap_in_int")
        report["startup_subject"] = {"job_id": scenes[0]["job"], "receipt": scenes[0]["render"]["processing_receipt"]}
        report["audio_review"] = audio_check(args.video, evidence / "e03-creator-1.mp4",
                                             scenes[0]["render"]["plan"], scratch, evidence)
        report["visual_sync"] = visual_sync(evidence / "e03-creator-1.mp4", scenes[0]["render"]["plan"], scratch)
        portal.check(report, "e03_three_concurrent_previews_preserve_audio_export_identity_and_existing_features")
        report["step"] = "e03_persisted_reopening_explicit_d03_reuse_and_exact_zip"
        first = scenes[0]
        page = first["page"]
        portal.logout(page)
        fixture.owned_session(page, accounts[0], args.commit)
        portal.open_saved_job(page, first["job"])
        page.locator("#editorial-heading").click()
        page.locator(f'[data-pause-settings="{first["render"]["id"]}"]').click()
        page.locator("#pause-open").wait_for()
        portal.require(page.locator("[data-pause-candidate]:checked").evaluate_all("boxes => boxes.map(box => box.value)")
                       == first["choices"], "e03_reopens_exact_temporal_choices_after_relogin")
        page.locator("#pause-original-open").click()
        page.wait_for_function("id => document.querySelector('#editorial-drafts:enabled')?.value === id",
                               arg=first["source"]["id"])
        portal.require(d01.get_json(page, f'/jobs/{first["job"]}/drafts/{first["source"]["id"]}') == first["source"],
                       "e03_original_draft_and_revision_unchanged")
        report["package"] = package(first, media[0], scratch, evidence)
        report["step"] = "e03_other_creator_cannot_operate_and_deletion_prevents_publication"
        report["deleted_pending"] = check_deletion(scenes)
        portal.require(not provider_mutations, "e03_review_render_zip_never_request_model")
        portal.check(report, "e03_isolation_pending_deletion_and_no_automatic_provider_calls")
