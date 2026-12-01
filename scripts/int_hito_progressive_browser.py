"""Protected INT acceptance of early automatic clip publication through the creator portal."""
import hashlib
import json
import math
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from time import monotonic, time
from zipfile import ZipFile

from scripts import int_hito_b_browser as portal
from scripts import int_hito_b_capacity_browser as capacity
from scripts import int_hito_b_deletion_browser as deletion
from scripts.int_hito_b_browser_ui import submit_quick_caption_correction


CHECKPOINT = "clipforge-int-progressive-owners-v2"
SHA = re.compile(r"[0-9a-f]{64}")
MD5 = re.compile(r"[0-9a-f]{32}")
CLIP = re.compile(r"clip_[0-9]{2}\.mp4")
ACTIVE = {"validating", "transcribing", "rendering"}
TIMEOUT = 540
FIXTURE_NAME = "progressive.mp4"
EDIT = "Frase corregida en la revisión de publicación progresiva."
PREPARED_UPLOAD_LABELS = {"batch", "progressive", "fault", "delete"}
HELD = "Carga preparada para la comprobación de publicación progresiva."
FAULT_CLIP = "clip_02.mp4"


def save_state(path, state):
    if not path.exists():
        portal.shared_http.write_new(path, state)
        return
    portal.shared_http.private_file(path)
    with TemporaryDirectory(prefix="progressive-checkpoint-", dir=path.parent) as directory:
        replacement = Path(directory) / "private.json"
        portal.shared_http.write_new(replacement, state)
        replacement.replace(path)


def load_state(path):
    state = json.loads(portal.shared_http.read_private(path))
    portal.require(state["schema"] == CHECKPOINT and SHA.fullmatch(state["fixture_sha256"])
                   and MD5.fullmatch(state["fixture_md5"])
                   and type(state["fixture_bytes"]) is int and state["fixture_bytes"] > 0
                   and portal.COMMIT.fullmatch(state["baseline_commit"]) and len(state["actors"]) == 3,
                   "progressive_checkpoint")
    owners, names, jobs = set(), set(), set()
    for actor in state["actors"]:
        account = portal.shared_http.validate_admin(actor["account"])
        user, owner, projects, uploads = account["username"], actor["owner_id"], actor["projects"], actor["uploads"]
        portal.require(portal.ACCOUNT.fullmatch(user) and user not in names and isinstance(projects, dict)
                       and set(projects) <= PREPARED_UPLOAD_LABELS | {"parallel"}
                       and isinstance(uploads, dict) and set(uploads) <= PREPARED_UPLOAD_LABELS & projects.keys()
                       and set(actor["retired"]) <= set(projects.values()), "progressive_checkpoint_actor")
        for timing in uploads.values():
            portal.require(set(timing) == {"upload_started_epoch", "storage_upload_completed_epoch"}
                           and all(type(value) in {int, float} and math.isfinite(value) for value in timing.values())
                           and 0 < timing["upload_started_epoch"] <= timing["storage_upload_completed_epoch"],
                           "progressive_checkpoint_upload_timing")
        names.add(user)
        if owner is None:
            portal.require(not projects, "progressive_checkpoint_owner_missing")
            continue
        portal.require(portal.ID.fullmatch(owner) and owner not in owners, "progressive_checkpoint_owner")
        owners.add(owner)
        for job in projects.values():
            portal.require(portal.ID.fullmatch(job) and job not in jobs, "progressive_checkpoint_job")
            jobs.add(job)
    return state


def fixture(path):
    portal.require(path.is_file() and not path.is_symlink() and path.name == FIXTURE_NAME,
                   "progressive_fixture_path")
    media = portal.probe_media(path, pilot=True)
    portal.require(45 <= media["duration_seconds"] <= 240
                   and media["video_codec"] == "h264" and media["audio_codec"] == "aac",
                   "progressive_moderate_h264_aac_fixture")
    with path.open("rb") as original:
        md5 = hashlib.file_digest(original, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
    return {"sha256": portal.digest_of(path), "storage_md5": md5,
            "duration": media["duration_seconds"], "bytes": path.stat().st_size}


def remember_job(args, state, actor, label, job):
    if actor["projects"].get(label) == job:
        return
    portal.require(portal.ID.fullmatch(job) and actor["owner_id"] and label not in actor["projects"]
                   and all(job not in other["projects"].values() for other in state["actors"]),
                   "progressive_synthetic_reservation")
    actor["projects"][label] = job
    save_state(args.state, state)


def owned(page, actor, commit):
    portal.login(page, actor["account"], commit)
    user = capacity.facts(page, "/auth/me")["user"]
    portal.require(user["id"] == actor["owner_id"] and user["username"] == actor["account"]["username"]
                   and user["is_admin"] is False, "progressive_normal_owner")


def upload_reserved(page, args, state, actor, label, *, interrupt=False):
    """Upload normally and stop this browser's request just before activation."""
    timestamps = {}
    held, failed = [], []
    transfers = {"interrupted": False, "resumed": False, "session": None}
    start_route = re.compile(re.escape(portal.PUBLIC) + r"/beta/uploads/([a-f0-9]{32})/start$")

    def response(item):
        if portal.origin(item.url) == portal.STORAGE and item.request.method == "PUT":
            if item.status in {200, 201}:
                timestamps.setdefault("storage_upload_completed_epoch", time())
        elif item.url == portal.PUBLIC + "/beta/uploads" and item.request.method == "POST" and item.status == 201:
            try:
                payload = item.json()
                portal.require(payload["status"] == "awaiting_upload", "progressive_reservation_state")
                remember_job(args, state, actor, label, payload["id"])
            except Exception:
                failed.append("progressive_reservation_checkpoint")

    def hold_start(route):
        match = start_route.fullmatch(route.request.url)
        if route.request.method != "POST" or not match:
            route.abort()
            return
        held.append(match.group(1))
        route.fulfill(status=409, json={"detail": HELD})

    def interrupt_second_block(route):
        content_range = route.request.headers.get("content-range", "")
        if content_range.startswith("bytes 8388608-") and not transfers["interrupted"]:
            transfers.update(interrupted=True, session=route.request.url)
            route.abort()
        else:
            if content_range.startswith("bytes */") and route.request.url == transfers["session"]:
                transfers["resumed"] = True
            route.fallback()

    page.route(start_route, hold_start)
    if interrupt:
        page.route(portal.STORAGE + "/**", interrupt_second_block)
    page.on("response", response)
    try:
        page.locator("#upload-video").set_input_files(str(args.video))
        portal.require(page.locator("#upload-burn-subtitles").is_checked(), "progressive_default_subtitles")
        timestamps["upload_started_epoch"] = time()
        page.locator("#upload-submit").click()
        page.get_by_text(HELD, exact=True).wait_for(timeout=360_000)
        portal.require(not failed and label in actor["projects"] and "storage_upload_completed_epoch" in timestamps,
                       "progressive_browser_upload_receipts")
        if interrupt:
            portal.require(transfers["interrupted"] and transfers["resumed"], "ux02_multiblock_same_session")
        job = actor["projects"][label]
        item = capacity.facts(page, f"/jobs/{job}")
        portal.require(held == [job] and item["id"] == job and item["status"] == "awaiting_upload"
                       and item["source_filename"] == FIXTURE_NAME and item["source_bytes"] == state["fixture_bytes"]
                       and not item["clips"] and not item.get("clip_progress"), "progressive_exact_upload_waiting_for_fixture")
        actor["uploads"][label] = timestamps
        save_state(args.state, state)
        return job, timestamps
    finally:
        page.remove_listener("response", response)
        page.unroute(start_route, hold_start)
        if interrupt:
            page.unroute(portal.STORAGE + "/**", interrupt_second_block)


def observe_terminal(page):
    page.evaluate("""() => {
        const status = document.querySelector('#job-status');
        const observer = new MutationObserver(() => {
            if (!new URL(location.href).searchParams.has('job')
                || !/^(Completado|Procesamiento finalizado|Fallido)/.test(status.textContent)) return;
            window.progressiveTerminalSeen = Date.now() / 1000;
            observer.disconnect();
        });
        window.progressiveTerminalSeen = null;
        observer.observe(status, {childList: true});
    }""")


def open_prepared_job(page, args, actor, label):
    job, timestamps = actor["projects"][label], actor["uploads"][label]
    project = page.locator(f'#project-list a[href="/?job={job}"]')
    project.click()
    page.locator("#start-existing").wait_for(state="visible")
    portal.require(capacity.facts(page, f"/jobs/{job}")["status"] == "awaiting_upload",
                   "progressive_fixture_started_before_browser_observer")
    observe_terminal(page)
    ready = portal.shared_http.private_file(args.state.parent / (args.mode + "-ready.json"), must_exist=False)
    with TemporaryDirectory(prefix="progressive-browser-ready-", dir=ready.parent) as directory:
        prepared = Path(directory) / ready.name
        portal.shared_http.write_new(prepared, {"job_id": job, "owner_id": actor["owner_id"]})
        prepared.replace(ready)
    # The portal does not refresh awaiting_upload automatically. Wait for the
    # independently launched fixture to claim it, then refresh once in the UI.
    deadline = monotonic() + TIMEOUT
    while True:
        item = capacity.facts(page, f"/jobs/{job}")
        if item["status"] != "awaiting_upload":
            break
        portal.require(monotonic() < deadline, "progressive_prepared_fixture_never_started")
        page.wait_for_timeout(1000)
    portal.require(item["id"] == job, "progressive_prepared_job_identity")
    loaded = {**timestamps, "fixture_activation_seen_epoch": time()}
    refresh = page.locator("#refresh-job")
    if refresh.is_visible():
        refresh.click()
    else:
        project.click()
    return job, loaded


def terminal(page, job, *, progressive):
    page.wait_for_function("""() => /^(Completado|Procesamiento finalizado|Fallido)/
        .test(document.querySelector('#job-status').textContent)""", timeout=TIMEOUT * 1000)
    observed = page.evaluate("() => window.progressiveTerminalSeen || null")
    result = capacity.facts(page, f"/jobs/{job}")
    portal.require(result["id"] == job and result["status"] == "completed"
                   and result["selection_mode"] == "heuristic_voice" and len(result["clips"]) >= 2
                   and observed is not None
                   and (not progressive or result["clip_progress"]["outcome"] == "complete"),
                   "progressive_automatic_processing_complete")
    return result, observed


def first_card(page, *, progressive):
    first = page.wait_for_function("""() => {
        const root = document.querySelector('#clip-list');
        const usable = [...root.querySelectorAll('[data-clip-file]')].filter(card => card.querySelector('video'));
        if (!usable.length) return false;
        return {file: usable[0].dataset.clipFile, available: usable.length,
          pending: root.querySelectorAll('[data-clip-status="pending"]').length, seen_epoch: Date.now() / 1000};
    }""", timeout=TIMEOUT * 1000).json_value()
    portal.require(CLIP.fullmatch(first["file"]) and (not progressive or first["pending"] > 0),
                   "progressive_first_portal_clip_before_last")
    card = page.locator(f'[data-clip-file="{first["file"]}"]')
    player = card.locator("video")
    player.evaluate("""video => {
        window.progressiveFirstPlayer = video;
        video.muted = true;
        video.loop = true;
        video.play().catch(() => {});
    }""")
    first["playing_epoch"] = page.wait_for_function("""() => {
        const player = window.progressiveFirstPlayer;
        return player && !player.paused && player.currentTime > 0 && player.videoWidth > 0 && Date.now() / 1000;
    }""").json_value()
    with page.expect_download(timeout=portal.TIMEOUT) as pending:
        card.get_by_role("link", name=re.compile(r" en MP4")).click()
    first["download_started_epoch"] = time()
    return first, card, pending.value


def store_download(download, path):
    try:
        download.save_as(path)
        portal.require(0 < path.stat().st_size, "progressive_empty_browser_download")
        return portal.digest_of(path)
    finally:
        download.delete()


def media_downloads(page, card, first, mp4, directory, name):
    files = {}
    path = directory / f"progressive-{name}-first.mp4"
    files["mp4"] = store_download(mp4, path)
    media = portal.probe_media(path, pilot=True)
    portal.require(media["video_codec"] == "h264" and media["audio_codec"] == "aac", "progressive_download_media")
    for extension, caption in (("srt", "SRT"), ("vtt", "WebVTT")):
        target = path.with_suffix("." + extension)
        portal.save_download(page, card.get_by_role("link", name="Descargar " + caption), target)
        files[extension] = portal.digest_of(target)
    first.update(media={key: media[key] for key in ("duration_seconds", "width", "height", "video_codec", "audio_codec")},
                 files=files)


def verified_project(job):
    receipt = job["processing_receipt"]
    timing = receipt["timestamps"]
    activation, claim, stage = timing["activated_epoch"], timing["claim_epoch"], receipt["stage_seconds"]
    portal.require(activation <= claim and {"transcription", "render", "publish"} <= stage.keys()
                   and "model_load" not in stage
                   and all(type(value) in {int, float} and math.isfinite(value) and value >= 0
                           for value in stage.values()), "progressive_worker_stage_receipts")
    ranges = [{key: clip[key] for key in ("file", "start", "end")} for clip in job["clips"]]
    portal.require(len({item["file"] for item in ranges}) == len(ranges), "progressive_unique_clip_plan")
    progress = job.get("clip_progress", {})
    transcript = progress.get("transcript_sha256") or job["transcript_alignment"]["source_fingerprint"]["transcript_sha256"]
    portal.require(SHA.fullmatch(transcript), "progressive_transcript_digest")
    options = hashlib.sha256(json.dumps(job["options"], sort_keys=True).encode("utf-8")).hexdigest()
    return {"id": job["id"], "ranges": ranges, "transcript_sha256": transcript, "options_sha256": options,
            "progress": progress, "processing_receipt": receipt, "wait_for_claim_seconds": round(claim - activation, 3)}


def observed_case(job, first, timestamps, terminal_epoch):
    case = verified_project(job)
    upload = timestamps["storage_upload_completed_epoch"]
    timing_receipt = case["processing_receipt"]["timestamps"]
    activated, claim = timing_receipt["activated_epoch"], timing_receipt["claim_epoch"]
    timing = {**timestamps, "terminal_seen_epoch": terminal_epoch,
              "upload_to_fixture_enqueue_seconds": round(activated - upload, 3),
              "upload_to_first_seen_seconds": round(first["seen_epoch"] - upload, 3),
              "upload_to_first_playing_seconds": round(first["playing_epoch"] - upload, 3),
              "upload_to_terminal_seen_seconds": round(terminal_epoch - upload, 3),
              "claim_to_first_playing_seconds": round(first["playing_epoch"] - claim, 3),
              "claim_to_terminal_seen_seconds": round(terminal_epoch - claim, 3)}
    if progress := case["progress"]:
        portal.require(progress["transcript_ready_at"] <= progress["plan_ready_at"] <= progress["first_available_at"]
                       <= progress["last_available_at"] <= progress["finished_at"], "progressive_media_event_order")
        portal.require(first["playing_epoch"] < progress["finished_at"],
                       "progressive_first_playing_before_worker_terminal")
    return {**case, "first": first, "portal_timing": timing}


def validate_fixture(state, source):
    portal.require((state["fixture_sha256"], state["fixture_md5"], state["fixture_bytes"])
                   == (source["sha256"], source["storage_md5"], source["bytes"]),
                   "progressive_exact_fixed_fixture")


def prepare_owners(browser, args, admin, report):
    report["step"] = "progressive_create_synthetic_owners"
    source = fixture(args.video)
    state = {"schema": CHECKPOINT, "baseline_commit": args.commit, "fixture_sha256": source["sha256"],
             "fixture_md5": source["storage_md5"], "fixture_bytes": source["bytes"],
             "actors": [{"account": account, "owner_id": None, "projects": {}, "uploads": {}, "retired": []}
                        for account in capacity.new_accounts()]}
    save_state(args.state, state)
    with portal.browser_page(browser) as admin_page:
        portal.login(admin_page, admin, args.commit)
        admin_page.goto(portal.PUBLIC + "/account", wait_until="domcontentloaded")
        for actor in state["actors"]:
            actor["owner_id"] = portal.create_account(admin_page, actor["account"])["id"]
            save_state(args.state, state)
        portal.logout(admin_page)
    return state, source


def prepare_batch(browser, args, admin, report):
    state, source = prepare_owners(browser, args, admin, report)
    prepare_upload(browser, args, state, source, report, "batch")


def prepare_upload(browser, args, state, source, report, label, *, interrupt=False):
    report["step"] = f"progressive_reserve_{label}_without_activation"
    validate_fixture(state, source)
    portal.require(all(actor["owner_id"] for actor in state["actors"]), "progressive_three_checkpointed_owners")
    actor = state["actors"][0]
    with portal.browser_page(browser, storage=True) as page:
        owned(page, actor, args.commit)
        job, timestamps = upload_reserved(page, args, state, actor, label, interrupt=interrupt)
        portal.logout(page)
    report.update(fixture=source, upload_timing=timestamps,
                  subject={"owner_id": actor["owner_id"], "job_id": job, "source_sha256": source["sha256"],
                           "source_md5": source["storage_md5"], "source_bytes": source["bytes"]},
                  synthetic_owners=[item["owner_id"] for item in state["actors"]], synthetic_projects=[job])
    portal.check(report, "progressive_exact_source_uploaded_without_automatic_activation")
    if interrupt:
        portal.check(report, "ux02_multiblock_transfer_resumed_same_storage_session")


def prepare(browser, args, admin, report):
    prepare_upload(browser, args, load_state(args.state), fixture(args.video), report, "progressive")


def prepare_fault(browser, args, admin, report):
    prepare_upload(browser, args, load_state(args.state), fixture(args.video), report, "fault")


def baseline(browser, args, admin, report):
    report["step"] = "progressive_batch_baseline"
    state, source = load_state(args.state), fixture(args.video)
    validate_fixture(state, source)
    portal.require(args.commit == state["baseline_commit"], "progressive_baseline_commit")
    actor = state["actors"][0]
    with portal.browser_page(browser) as page:
        owned(page, actor, args.commit)
        report["step"] = "progressive_observe_prepared_batch"
        job, timestamps = open_prepared_job(page, args, actor, "batch")
        report["observed"] = {"job_id": job, "upload_and_activation": timestamps}
        report["step"] = "progressive_batch_first_portal_clip"
        first, card, mp4 = first_card(page, progressive=False)
        terminal_job, ended = terminal(page, job, progressive=False)
        portal.require(not terminal_job.get("clip_progress") and first["pending"] == 0
                       and first["available"] == len(terminal_job["clips"]), "progressive_batch_all_at_once")
        media_downloads(page, card, first, mp4, args.report.parent, "batch")
        report.update(fixture=source, case=observed_case(terminal_job, first, timestamps, ended),
                      synthetic_owners=[item["owner_id"] for item in state["actors"]], synthetic_projects=[job])
        portal.logout(page)
    portal.check(report, "progressive_batch_baseline_creator_portal")


def request_zip(page):
    with page.expect_download(timeout=portal.TIMEOUT) as pending:
        page.locator("#clip-zip-download").click()
    return pending.value


def verify_zip(download, target, first, source, *, partial):
    store_download(download, target)
    expected = {first["file"].replace(".mp4", "." + extension): digest
                for extension, digest in first["files"].items()}
    with ZipFile(target) as archive:
        portal.require(sorted(archive.namelist()) == sorted([*expected, "manifest.json"]), "progressive_exact_zip_members")
        manifest = json.loads(archive.read("manifest.json"))
        portal.require(manifest.get("scope") == "selected_revisions" and len(manifest["clips"]) == 1,
                       "progressive_zip_selection_scope")
        item, snapshot = manifest["clips"][0], manifest["processing_at_request"]
        generation = str(item["source"]["generation"])
        transcript = item["transcript"]["sha256"]
        portal.require(item["clip"] == first["file"] and item["caption_revision"] == first["revision"]
                       and item["output_id"] == first["output_id"] and item["source"]["md5"] == source["storage_md5"]
                       and generation.isdecimal() and int(generation) > 0 and SHA.fullmatch(transcript)
                       and (not partial or snapshot["pending"] > 0 and snapshot["outcome"] == "processing"),
                       "progressive_zip_revision_and_snapshot")
        for name, digest in expected.items():
            with archive.open(name) as entry:
                portal.require(hashlib.file_digest(entry, "sha256").hexdigest() == digest,
                               "progressive_zip_download_byte_identity")
    return {**snapshot, "source_generation": generation, "transcript_sha256": transcript}


def observe_progressive(page, args, actor, source, report, *, ux02=False):
    report["step"] = "progressive_observe_prepared_candidate"
    job, timestamps = open_prepared_job(page, args, actor, "progressive")
    observations = report["observed"] = {"job_id": job, "upload_and_activation": timestamps}
    report["step"] = "progressive_first_portal_play_and_download"
    first, card, mp4 = first_card(page, progressive=True)
    before = capacity.facts(page, f"/jobs/{job}")
    progress = before["clip_progress"]
    observations["first_clip"] = {**first, "phase": before["status"],
                                  "plan": {key: progress[key] for key in ("available", "pending", "total")}}
    portal.require(before["status"] == "rendering" and 0 < progress["available"] < progress["total"]
                   and progress["pending"] > 0, "progressive_browser_play_and_download_while_work_pending")
    first["plan_while_usable"] = {key: progress[key] for key in ("available", "pending", "total")}
    initial = portal.read_caption(page, job, first["file"])
    first.update(revision=initial["revision"], output_id=initial["output"]["id"])
    selection = card.get_by_role("checkbox", name=re.compile(r"Incluir Clip [0-9]+ en ZIP"))
    selection.check()
    report["step"] = "progressive_zip_while_pending"
    early_zip = request_zip(page)
    report["step"] = "progressive_open_first_caption_editor"
    card.get_by_role("button", name="Corregir texto", exact=True).click()
    editor = page.locator('#clip-caption-editor[data-mode="quick"]')
    text = editor.locator("#clip-caption-cues textarea").first
    text.fill(EDIT)
    text.evaluate("""input => {
        window.progressiveCue = input;
        input.setSelectionRange(2, 9);
    }""")
    shown = page.locator('#clip-list [data-clip-status="available"]').count()
    observations["clips_available_when_editor_opened"] = shown
    portal.require(shown < progress["total"], "progressive_edit_before_last_clip")
    page.screenshot(path=args.report.parent / "progressive-editor-desktop.png")
    report["step"] = "progressive_poll_next_clip_with_dirty_editor"
    page.wait_for_function("""previous =>
        document.querySelectorAll('#clip-list [data-clip-status="available"]').length > previous
    """, arg=shown, timeout=TIMEOUT * 1000)
    portal.require(text.evaluate("""input => input === window.progressiveCue && input === document.activeElement
                   && input.selectionStart === 2 && input.selectionEnd === 9""") and text.input_value() == EDIT
                   and card.locator("video").evaluate("video => video === window.progressiveFirstPlayer && !video.paused")
                   and selection.is_checked(), "progressive_preserved_player_editor_and_zip_selection")
    portal.check(report, "progressive_poll_preserves_player_editor_and_zip")
    if ux02:
        verify_multiple_selection(page, args, job, first, report)

    report["step"] = "progressive_verify_fixed_zip_members"
    second_zip = request_zip(page)
    directory = args.report.parent
    media_downloads(page, card, first, mp4, directory, "early")
    first["zip_snapshots"] = [
        verify_zip(early_zip, directory / "progressive-early.zip", first, source, partial=True),
        verify_zip(second_zip, directory / "progressive-later.zip", first, source, partial=False),
    ]
    early, later = first["zip_snapshots"]
    portal.require(later["available"] > early["available"] and early["source_generation"] == later["source_generation"]
                   and early["transcript_sha256"] == later["transcript_sha256"] == progress["transcript_sha256"],
                   "progressive_zip_same_selection_after_more_clips")
    report["step"] = "progressive_save_creator_caption_revision"
    response = submit_quick_caption_correction(page, editor, 0, EDIT, portal.PUBLIC + f"/jobs/{job}/clips/{first['file']}/captions")
    saved = response.json()
    portal.require(saved["revision"] == initial["revision"] + 1 and saved["cues"][0] == {**initial["cues"][0], "text": EDIT}
                   and saved["cues"][1:] == initial["cues"][1:] and saved["status"] in {"queued", "rendering", "completed"},
                   "progressive_creator_revision_saved")
    terminal_job, ended = terminal(page, job, progressive=True)
    edited = portal.caption_output(page, job, first["file"], initial["output"]["id"], timeout=TIMEOUT)
    portal.require(edited["revision"] == saved["revision"] and edited["cues"] == saved["cues"],
                   "progressive_creator_revision_persisted")
    first["correction"] = {"revision": edited["revision"], "status_after_save": saved["status"],
                           "after_process": saved.get("after_process") is True}
    report["step"] = "progressive_reopen_saved_caption_in_narrow_view"
    portal.logout(page)
    owned(page, actor, args.commit)
    portal.open_saved_job(page, job)
    page.set_viewport_size({"width": 390, "height": 844})
    card.get_by_role("button", name="Editar subtítulos" if ux02 else "Corregir texto", exact=True).click()
    if ux02:
        text = page.locator("#clip-caption-cues textarea").first
    text.wait_for()
    portal.require(text.input_value() == EDIT, "progressive_saved_correction_after_relogin")
    page.screenshot(path=directory / "progressive-editor-narrow.png")
    portal.check(report, "progressive_first_available_play_download_and_saved_edit")
    portal.check(report, "progressive_zip_exact_before_and_after_later_publications")
    return observed_case(terminal_job, first, timestamps, ended)


def verify_multiple_selection(page, args, job, first, report):
    cards = page.locator('#clip-list [data-clip-status="available"]')
    file = cards.nth(1).get_attribute("data-clip-file")
    if file == first["file"]:
        file = cards.first.get_attribute("data-clip-file")
    portal.require(CLIP.fullmatch(file) and file != first["file"], "ux02_distinct_clip_selected")
    second = page.locator(f'#clip-list [data-clip-file="{file}"]').get_by_role(
        "checkbox", name=re.compile(r"^Incluir Clip [0-9]+ en ZIP$"))
    second.check()
    target = args.report.parent / "ux02-selected.zip"
    store_download(request_zip(page), target)
    expected = {}
    for name in [first["file"], file]:
        card = page.locator(f'#clip-list [data-clip-file="{name}"]')
        for extension, label in [("mp4", "en MP4"), ("srt", "Descargar SRT"), ("vtt", "Descargar WebVTT")]:
            with page.expect_download() as download:
                card.get_by_role("link", name=re.compile(re.escape(label))).click()
            filename = name.replace(".mp4", "." + extension)
            expected[filename] = store_download(download.value, args.report.parent / ("ux02-" + filename))
    with ZipFile(target) as archive:
        portal.require(sorted(archive.namelist()) == sorted([*expected, "manifest.json"]), "ux02_exact_zip_members")
        manifest = json.loads(archive.read("manifest.json"))
        for item in manifest["clips"]:
            caption = portal.read_caption(page, job, item["clip"])
            portal.require(item["caption_revision"] == caption["revision"] and item["output_id"] == caption["output"]["id"],
                           "ux02_exact_zip_version")
        for filename, digest in expected.items():
            with archive.open(filename) as stream:
                portal.require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "ux02_exact_zip_bytes")
    second.uncheck()
    report["selected_exports"] = expected
    portal.check(report, "ux02_multi_clip_zip_matches_individual_downloads")


def ux02_prepare(browser, args, admin, report):
    state, source = prepare_owners(browser, args, admin, report)
    prepare_upload(browser, args, state, source, report, "progressive", interrupt=True)


def ux02_acceptance(browser, args, admin, report):
    state = load_state(args.state)
    actor, outsider, _ = state["actors"]
    source = fixture(args.video)
    validate_fixture(state, source)
    with portal.browser_page(browser) as page:
        owned(page, actor, args.commit)
        page.get_by_role("heading", name="Proyectos", exact=True).wait_for()
        page.screenshot(path=args.report.parent / "ux02-library-desktop.png")
        report["case"] = observe_progressive(page, args, actor, source, report, ux02=True)
        job = actor["projects"]["progressive"]
        replay_path = f"/beta/uploads/{job}/start"
        for _ in range(2):
            replay = portal.browser_post(page, replay_path, {})
            portal.require(replay["status"] == 202 and replay["id"] == job, "ux02_finalization_keeps_project")
        page.get_by_role("link", name="Volver a Proyectos", exact=True).press("Enter")
        project = page.locator(f'#project-list a[href="/?job={job}"]')
        portal.require(project.count() == 1 and project.evaluate("link => link === document.activeElement"),
                       "ux02_library_focus_restored")
        page.go_back()
        page.locator("#clip-list video").first.wait_for()
        page.go_forward()
        project.wait_for()
        page.reload()
        project.wait_for()
        portal.check(report, "ux02_owned_library_link_history_reload_and_confirm_replay")
        portal.logout(page)
        owned(page, outsider, args.commit)
        page.locator('#projects-status[data-state="empty"]').wait_for()
        page.screenshot(path=args.report.parent / "ux02-library-390.png")
        portal.require(project.count() == 0, "ux02_outsider_library_separation")
        page.goto(portal.PUBLIC + "/?job=" + job)
        page.get_by_text("Trabajo no disponible.", exact=True).wait_for()
        first = report["case"]["first"]["file"]
        for suffix in ("", f"/clips/{first}", f"/clips/{first}/subtitles/srt", f"/clips/{first}/subtitles/vtt"):
            portal.require(portal.browser_get(page, f"/jobs/{job}" + suffix)["status"] in {404, 403},
                           "ux02_outsider_project_and_artifacts_rejected")
        portal.logout(page)
    portal.check(report, "ux02_other_account_has_no_private_project_or_artifacts")
    report.update(fixture=source, openai_provider_calls=0)


def ux02_delete(browser, args, admin, report):
    state = load_state(args.state)
    actor = state["actors"][1]
    with portal.browser_page(browser, storage=True) as page:
        owned(page, actor, args.commit)
        job, _ = upload_reserved(page, args, state, actor, "delete")
        page.reload()
        project = page.locator(f'#project-list a[href="/?job={job}"]')
        project.press("Enter")
        start = page.locator("#start-existing")
        path = f"/beta/uploads/{job}/start"
        portal.click_response(page, start, path, "POST", 202)
        report["phase_before_deletion"] = deletion.wait_active(page, job)
        remove = page.locator("#delete-project")
        remove.press("Enter")
        dialog = page.locator("#project-delete-dialog")
        dialog.wait_for()
        page.keyboard.press("Escape")
        portal.require(remove.evaluate("button => button === document.activeElement"), "ux02_dialog_focus")
        remove.press("Enter")
        portal.click_response(page, page.locator("#project-delete-confirm"), f"/jobs/{job}/deletion", "POST", 202)
        page.get_by_text("Proyecto eliminado de tu cuenta", exact=True).wait_for()
        portal.require(page.url == portal.PUBLIC + "/" and project.count() == 0, "ux02_delete_withdraws_view_and_url")
        page.reload()
        page.locator('#projects-status[data-state="empty"]').wait_for()
        deletion.check_removed(page, job, artifacts=("/clips/clip_01.mp4",))
        actor["retired"].append(job)
        save_state(args.state, state)
        portal.logout(page)
    portal.check(report, "ux02_active_work_logically_deleted_and_stays_absent")


def compare_batch(baseline_receipt, case, report):
    baseline_case = baseline_receipt["case"]
    first, batch_first = case["first"], baseline_case["first"]
    for key in ("transcript_sha256", "options_sha256", "ranges"):
        portal.require(case[key] == baseline_case[key], "progressive_identical_batch_plan_and_transcript")
    for extension in ("srt", "vtt"):
        portal.require(first["files"][extension] == batch_first["files"][extension],
                       "progressive_identical_batch_subtitles")
    portal.require(first["file"] == batch_first["file"] and first["media"] == batch_first["media"],
                   "progressive_comparable_batch_output")
    old, new = baseline_case["portal_timing"], case["portal_timing"]
    baseline_worker = baseline_case["processing_receipt"]["timestamps"]
    progressive_worker = case["processing_receipt"]["timestamps"]
    progress = case["progress"]
    report["performance_comparison"] = {
        "baseline_commit": baseline_receipt["commit"],
        "scope": "fixed_transcript_render_publication_and_portal",
        "upload_to_fixture_enqueue_seconds": {"batch": old["upload_to_fixture_enqueue_seconds"],
                                              "progressive": new["upload_to_fixture_enqueue_seconds"]},
        "claim_to_first_playable_seconds": {"batch": old["claim_to_first_playing_seconds"],
                                          "progressive": new["claim_to_first_playing_seconds"]},
        "claim_to_all_seen_seconds": {"batch": old["claim_to_terminal_seen_seconds"],
                                     "progressive": new["claim_to_terminal_seen_seconds"]},
        "claim_to_first_confirmed_seconds": {
            "batch": None,
            "progressive": round(progress["first_available_at"] - progressive_worker["claim_epoch"], 3),
        },
        "claim_to_last_confirmed_seconds": {
            "batch": None,
            "progressive": round(progress["last_available_at"] - progressive_worker["claim_epoch"], 3),
        },
        "batch_claim_to_files_uploaded_seconds": round(
            baseline_worker["upload_complete_observed_epoch"] - baseline_worker["claim_epoch"], 3),
        "worker_wait_seconds": {"batch": baseline_case["wait_for_claim_seconds"], "progressive": case["wait_for_claim_seconds"]},
        "first_mp4_sha256_equal": first["files"]["mp4"] == batch_first["files"]["mp4"],
    }
    portal.check(report, "progressive_same_original_transcript_ranges_style_and_subtitles")


def parallel_acceptance(browser, args, state, source, report):
    actors = state["actors"]
    with capacity.creator_pages(browser, args, [actor["account"] for actor in actors]) as (pages, transfers):
        cases, owner_by_label = [], {}
        for index, (actor, page, transfer) in enumerate(zip(actors, pages, transfers, strict=True), 1):
            user = capacity.facts(page, "/auth/me")["user"]
            portal.require(user["id"] == actor["owner_id"] and user["is_admin"] is False, "progressive_concurrent_normal_owner")
            label = f"creator_{index}"
            owner_by_label[label] = actor
            cases.append(capacity.Case(label, capacity.Fixture(args.video, source["bytes"], source["duration"]), page, transfer))
        report["cases"] = {}
        skew = capacity.wait_for_uploads(
            cases, report, remember_reservation=lambda label, job: remember_job(args, state, owner_by_label[label], "parallel", job)
        )
        deadline = monotonic() + TIMEOUT
        while True:
            snapshot = capacity.sample(cases, report)
            report["parallel_last_observation"] = snapshot
            if all(case.last_job.get("processing_claim_at") and case.last_job["status"] in ACTIVE for case in cases):
                break
            portal.require(not any(case.completed_at for case in cases) and monotonic() < deadline,
                           "progressive_three_active_owners_overlap")
            pages[0].wait_for_timeout(capacity.POLL_MS)
        for owner in cases:
            for other in cases:
                if owner is not other:
                    base = f"/jobs/{other.job_id}"
                    portal.require(all(portal.browser_get(owner.page, base + suffix)["status"] in {403, 404}
                                       for suffix in ("", "/source", "/clips/clip_01.mp4", "/deletion")),
                                   "progressive_other_owners_isolated")
        target = cases[-1]
        activity = capacity.facts(target.page, f"/jobs/{target.job_id}")
        portal.require(activity["status"] in ACTIVE, "progressive_delete_while_work_active")
        removal = deletion.confirm_deletion(target.page, target.job_id)
        deletion.finish_deletion(target.page, target.job_id)
        capacity.wait_for_completion(cases[:-1], report, TIMEOUT)
        for case in cases[:-1]:
            portal.require(case.last_job["clip_progress"]["outcome"] == "complete" and case.last_job["clips"],
                           "progressive_other_creators_remain_operational")
        deletion.check_removed(target.page, target.job_id, artifacts=("/clips/clip_01.mp4",))
        report["parallel"] = {
            "activation_skew_seconds": skew, "portal_observation": snapshot,
            "jobs": [case.job_id for case in cases],
            "claims": [case.last_job.get("processing_claim_at") for case in cases],
            "deleted": {"id": target.job_id, "while": activity["status"], "click_to_removal_seconds": removal,
                        "remained_unavailable_after_other_projects_finished": True},
        }
        for page in pages:
            portal.logout(page)
    portal.check(report, "progressive_three_claimed_creators_isolation_and_active_removal")


def unfinished_portal(page):
    try:
        return page.evaluate("""() => ({
            job_status: document.querySelector('#job-status')?.textContent?.slice(0, 200) || '',
            card_states: [...document.querySelectorAll('#clip-list article')].map(card => ({
                clip: card.dataset.clipFile,
                state: card.dataset.clipStatus || null,
                player: Boolean(card.querySelector('video')),
            })),
            editor_open: document.querySelector('#clip-caption-editor')?.hidden === false,
            zip_visible: document.querySelector('#clip-zip-actions')?.hidden === false,
        })""")
    except Exception:
        return {"snapshot_available": False}


def acceptance(browser, args, admin, report):
    report["step"] = "progressive_comparable_creator"
    state = load_state(args.state)
    source = fixture(args.video)
    validate_fixture(state, source)
    actor = state["actors"][0]
    baseline_receipt = json.loads(portal.shared_http.read_private(args.report.parent / "browser-progressive-baseline.json"))
    portal.require(baseline_receipt["phase"] == "progressive-baseline" and baseline_receipt["status"] == "passed"
                   and baseline_receipt["commit"] == state["baseline_commit"] and args.commit != state["baseline_commit"]
                   and baseline_receipt["fixture"] == source and state["fixture_sha256"] == source["sha256"]
                   and baseline_receipt["case"]["id"] == actor["projects"]["batch"],
                   "progressive_successful_baseline_same_fixture_and_owner")
    with portal.browser_page(browser) as page:
        owned(page, actor, args.commit)
        try:
            case = observe_progressive(page, args, actor, source, report)
        except Exception:
            report["unfinished_portal"] = unfinished_portal(page)
            raise
        report.update(fixture=source, case=case)
        compare_batch(baseline_receipt, case, report)
        portal.logout(page)
    report["step"] = "progressive_three_creators"
    parallel_acceptance(browser, args, state, source, report)
    report["synthetic_owners"] = [actor["owner_id"] for actor in state["actors"]]
    report["synthetic_projects"] = [job for actor in state["actors"] for job in actor["projects"].values()]
    report["openai_provider_calls"] = 0


def clip_bytes(page, job, slot, directory):
    filename = slot["id"]
    portal.require(slot["status"] == "available" and CLIP.fullmatch(filename),
                   "progressive_recovery_only_reads_available_clips")
    card = page.locator(f'#clip-list [data-clip-file="{filename}"]')
    state = portal.read_caption(page, job, filename)
    hashes = {}
    for extension, name in (("mp4", re.compile(r" en MP4")), ("srt", "Descargar SRT"), ("vtt", "Descargar WebVTT")):
        target = directory / filename.replace(".mp4", "." + extension)
        portal.save_download(page, card.get_by_role("link", name=name), target)
        hashes[extension] = portal.digest_of(target)
    return {"published_epoch": slot["available_at"], "revision": state["revision"],
            "output_id": state["output"]["id"], "sha256": hashes}


def partial_project(page, job):
    page.wait_for_function("""() => /^Procesamiento finalizado/
        .test(document.querySelector('#job-status').textContent)""", timeout=TIMEOUT * 1000)
    item = capacity.facts(page, f"/jobs/{job}")
    progress = item["clip_progress"]
    failed = [slot for slot in progress["items"] if slot["status"] == "failed"]
    available = [slot for slot in progress["items"] if slot["status"] == "available"]
    portal.require(item["status"] == "completed" and item["retryable"] is True
                   and progress["outcome"] == "partial" and progress["retryable"] is True
                   and progress["pending"] == 0 and progress["failed"] == len(failed) == 1
                   and len(available) == progress["available"] == progress["total"] - 1 >= 2
                   and failed[0]["id"] == FAULT_CLIP and failed[0]["error_code"] == "CLIP_UPLOAD_FAILED",
                   "progressive_single_controlled_intermediate_upload_failure")
    for route in ("", "/captions", "/subtitles/srt", "/subtitles/vtt"):
        portal.require(portal.browser_get(page, f"/jobs/{job}/clips/{FAULT_CLIP}" + route)["status"] == 404,
                       "progressive_failed_clip_exposes_no_partial_files")
    card = page.locator(f'#clip-list [data-clip-file="{FAULT_CLIP}"]')
    portal.require(card.get_attribute("data-clip-status") == "failed" and card.locator("video").count() == 0,
                   "progressive_failed_clip_visible_without_player")
    return item, available


def wait_fixture_done(page, args):
    done = args.state.parent / "progressive-fault-fixture-done"
    deadline = monotonic() + TIMEOUT
    while not done.is_file():
        portal.require(monotonic() < deadline, "progressive_failure_fixture_receipt_not_ready")
        page.wait_for_timeout(1000)
    portal.require(not done.is_symlink(), "progressive_failure_fixture_receipt_unsafe")


def observe_recovery(page, args, actor, report):
    report["step"] = "progressive_observe_controlled_partial_upload_failure"
    job, timestamps = open_prepared_job(page, args, actor, "fault")
    partial, available = partial_project(page, job)
    progress = partial["clip_progress"]
    portal.check(report, "progressive_controlled_intermediate_failure_keeps_siblings_available")
    page.screenshot(path=args.report.parent / "progressive-fault-partial.png")
    with TemporaryDirectory(prefix="clipforge-progressive-recovery-") as scratch:
        directory = Path(scratch)
        preserved = {slot["id"]: clip_bytes(page, job, slot, directory) for slot in available}
        report["fault_recovery"] = {"job_id": job, "upload": timestamps, "failed_clip": FAULT_CLIP,
                                    "before": progress, "original_available": preserved}
        wait_fixture_done(page, args)
        report["step"] = "progressive_retry_partial_from_creator_portal"
        button = page.get_by_role("button", name="Recuperar clips pendientes", exact=True)
        observe_terminal(page)
        path = f"/beta/jobs/{job}/retry"
        retry = portal.click_response(page, button, path, "POST", 202).json()
        portal.require(retry["id"] == job and retry["retry_count"] == partial["retry_count"] + 1,
                       "progressive_retry_keeps_the_same_project")
        page.locator(f'#clip-list [data-clip-file="{FAULT_CLIP}"][data-clip-status="available"] video').wait_for(
            timeout=TIMEOUT * 1000
        )
        final, ended = terminal(page, job, progressive=True)
        after = final["clip_progress"]
        timing = final["processing_receipt"]
        original_attempt = partial["processing_receipt"]
        portal.require(after["total"] == progress["total"] == after["available"] and not (after["pending"] or after["failed"])
                       and after["finished_at"] >= progress["finished_at"]
                       and all(after[key] == progress[key] for key in ("transcript_sha256", "transcript_ready_at", "plan_ready_at"))
                       and timing["task_id"] == original_attempt["task_id"] and timing["fence"] > original_attempt["fence"]
                       and not {"transcription", "model_load"} & timing["stage_seconds"].keys(),
                       "progressive_retry_reuses_the_same_plan_without_transcription")
        final_bytes = {slot["id"]: clip_bytes(page, job, slot, directory) for slot in after["items"]}
        portal.require(all(final_bytes[filename] == saved for filename, saved in preserved.items())
                       and final_bytes[FAULT_CLIP]["published_epoch"] > progress["finished_at"],
                       "progressive_recovery_does_not_republish_existing_revisions")
        replay = portal.browser_post(page, path, {})
        replay_state = capacity.facts(page, f"/jobs/{job}")
        portal.require(replay["status"] == 202 and replay["id"] == job
                       and replay_state["retry_count"] == final["retry_count"]
                       and replay_state["clip_progress"] == after and replay_state["processing_receipt"] == timing,
                       "progressive_completed_recovery_retry_is_idempotent")
        report["fault_recovery"].update(after=after, after_first_retry_files=final_bytes,
                                        initial_attempt=original_attempt, retry_attempt=timing, terminal_seen_epoch=ended)
    page.screenshot(path=args.report.parent / "progressive-fault-recovered.png")
    portal.check(report, "progressive_partial_retry_preserves_files_and_reuses_plan_without_transcription")


def fault(browser, args, admin, report):
    state = load_state(args.state)
    actor = state["actors"][0]
    with portal.browser_page(browser) as page:
        owned(page, actor, args.commit)
        try:
            observe_recovery(page, args, actor, report)
        except Exception:
            report["unfinished_portal"] = unfinished_portal(page)
            raise
        portal.logout(page)


def cleanup(browser, args, admin, report):
    report["step"] = "progressive_cleanup"
    state = load_state(args.state)
    actors = state["actors"]
    with portal.browser_page(browser) as administrator:
        portal.login(administrator, admin, args.commit)
        users = {user["username"]: user for user in capacity.facts(administrator, "/auth/users")["users"]}
        retired, deactivated, active_accounts = [], [], []
        for actor in actors:
            name, owner = actor["account"]["username"], actor["owner_id"]
            user = users.get(name)
            if user is None and owner is None:
                continue
            portal.require(user is not None and user["is_admin"] is False and owner in {None, user["id"]},
                           "progressive_cleanup_exact_synthetic_owner")
            if user["is_active"]:
                actor["owner_id"] = user["id"]
                save_state(args.state, state)
                with portal.browser_page(browser) as page:
                    owned(page, actor, args.commit)
                    for job in actor["projects"].values():
                        response = portal.browser_get(page, f"/jobs/{job}")
                        if response["status"] == 200:
                            body = response["body"]
                            portal.require(body["id"] == job and body["source_filename"] == FIXTURE_NAME
                                           and body["source_bytes"] == state["fixture_bytes"],
                                           "progressive_cleanup_exact_synthetic_fixture")
                            deletion.request_deletion(page, job)
                        deletion.check_removed(page, job, artifacts=("/clips/clip_01.mp4",))
                        if job not in actor["retired"]:
                            actor["retired"].append(job)
                            save_state(args.state, state)
                    portal.logout(page)
                active_accounts.append(actor["account"])
            portal.require(set(actor["retired"]) == set(actor["projects"].values()),
                           "progressive_cleanup_tombstones_verified")
            retired.extend(actor["retired"])
            deactivated.append(user["id"])
        if active_accounts:
            portal.deactivate_accounts(administrator, active_accounts)
        after = {user["id"]: user for user in capacity.facts(administrator, "/auth/users")["users"]}
        portal.require(all(after[identity]["is_active"] is False for identity in deactivated),
                       "progressive_synthetic_deactivation_persisted")
        portal.logout(administrator)
    report.update(synthetic_projects_logically_deleted=retired, synthetic_accounts_deactivated=deactivated)
    portal.check(report, "progressive_exact_synthetic_projects_and_accounts_cleaned")
