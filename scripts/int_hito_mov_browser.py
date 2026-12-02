"""Protected INT advanced editing acceptance with one QuickTime upload."""

from hashlib import file_digest
import json
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile

from scripts import int_hito_b_browser as portal
from scripts import int_hito_b_capacity_browser as capacity
from scripts import int_hito_b_deletion_browser as deletion
from scripts import int_hito_d03_browser as d03
from scripts import int_hito_e04_browser as e04
from scripts.int_hito_f01_browser import download
from scripts.int_hito_b_browser_ui import open_project_section
from scripts.int_hito_progressive_browser import save_state


SCHEMA = "clipforge-int-activity-qa-1"
FIXTURE_NAME = "ux42-voz.MOV"
PUBLICATION = {"title": "Una revisión del clip", "description": "Texto guardado para la versión fuente.",
               "hashtags": ["#ClipForge", "#Prueba"]}


def upload(page, args, state, source):
    field = page.locator("#upload-video")
    field.set_input_files({"name": FIXTURE_NAME, "mimeType": "video/quicktime", "buffer": source})
    field.evaluate("""input => {
        const file = input.files[0];
        const selection = new DataTransfer();
        selection.items.add(new File([file], file.name, {lastModified: file.lastModified}));
        input.files = selection.files;
        input.dispatchEvent(new Event("change", {bubbles: true}));
    }""")
    portal.require(field.evaluate("input => input.files[0].type") == ""
                   and FIXTURE_NAME in page.locator("#upload-file-name").inner_text()
                   and "Listo para subir" in page.locator("#upload-status").inner_text(), "activity_mov_selected")
    page.evaluate("""() => {
        const upload = document.querySelector('#upload-status');
        const progress = document.querySelector('#upload-progress');
        const job = document.querySelector('#job-status');
        const clips = document.querySelector('#clip-list');
        const observations = window.clipforgeQaActivity = [];
        const collect = () => {
            const current = {
                upload: upload.textContent, upload_indicator: upload.dataset.activity || null,
                bytes: progress.hidden ? null : progress.value, job: job.textContent,
                job_indicator: job.dataset.activity || null,
                available_clips: clips.querySelectorAll('[data-clip-status=available]').length
            };
            if (JSON.stringify(current) !== JSON.stringify(observations.at(-1))) observations.push(current);
        };
        const observer = new MutationObserver(collect);
        for (const node of [upload, progress, job, clips]) {
            observer.observe(node, {attributes: true, childList: true});
        }
        collect();
    }""")
    with page.expect_response(lambda response: response.url == portal.PUBLIC + "/beta/uploads"
                              and response.request.method == "POST") as pending:
        page.locator("#upload-submit").click()
    reservation = pending.value
    portal.require(reservation.status == 201, "activity_mov_reservation")
    job = reservation.json()["id"]
    portal.require(portal.ID.fullmatch(job), "activity_mov_synthetic_job")
    state["projects"][job] = {"name": FIXTURE_NAME, "bytes": len(source)}
    save_state(args.state, state)
    page.wait_for_url(portal.PUBLIC + "/?job=" + job, timeout=120_000)
    page.screenshot(path=args.report.parent / "mov-activity-desktop.png")
    page.set_viewport_size({"width": 390, "height": 844})
    page.screenshot(path=args.report.parent / "mov-activity-mobile.png")
    portal.require(page.evaluate("document.documentElement.scrollWidth") <= 390, "activity_no_mobile_overflow")
    page.wait_for_function("""() => /^(Completado|Procesamiento finalizado|Fallido)/
        .test(document.querySelector('#job-status').textContent)""", timeout=360_000)
    observed = capacity.facts(page, "/jobs/" + job)
    portal.require((observed["source_filename"], observed["source_bytes"]) == (FIXTURE_NAME, len(source)),
                   "activity_mov_confirmed_source")
    observations = page.evaluate("window.clipforgeQaActivity")
    for label in ("Solicitando una carga privada", "Confirmando el video"):
        portal.require(any(item["upload"].startswith(label) and item["upload_indicator"] == "ring"
                           for item in observations), "activity_indeterminate_upload_stage")
    for item in observations:
        portal.require(item["bytes"] is None or 0 <= item["bytes"] <= len(source), "activity_confirmed_byte_bounds")
        if item["job"].startswith("Esperando para procesar"):
            portal.require(item["job_indicator"] == "clock" and "%" not in item["job"], "activity_confirmed_queue")
    portal.require(observations[-1]["job_indicator"] is None, "activity_terminal_stops_animation")
    return job, observed, observations


def playback(page, player, second):
    player.wait_for()
    video = player.element_handle()
    page.wait_for_function("video => Boolean(video.getAttribute('src'))", arg=video, timeout=30_000)
    player.evaluate("""(video, second) => {
        video.muted = true;
        video.play().catch(() => {});
        if (!second) return;
        if (video.readyState) video.currentTime = second;
        else video.addEventListener("loadedmetadata", () => { video.currentTime = second; }, {once: true});
    }""", second)
    page.wait_for_function("""([video, second]) => video.readyState >= 2 && !video.seeking &&
        video.videoWidth > 0 && video.currentTime > second + .2 && !video.error""", arg=[video, second], timeout=30_000)
    player.evaluate("video => video.pause()")


def choose_tool(page, key, panel):
    control = page.get_by_role("combobox", name="Herramienta activa")
    control.select_option(key)
    active = page.locator(f"#{panel}-dialog")
    active.wait_for()
    portal.require(page.locator("#advanced-controls dialog:visible").count() == 1, "ux42_single_active_tool")
    return active


def check_tools(page, args, job, result, report):
    requests = []

    def block_model(route):
        if route.request.method == "POST":
            requests.append(True)
            route.abort()
        else:
            route.fallback()

    page.route("**/publication/suggestions", block_model)
    page.route("**/subtitle-translations", block_model)
    report["step"] = "ux42_translation_review"
    original = page.locator("#clip-list article").filter(has=page.locator("[data-subtitle-translation]")).first
    original.locator("[data-subtitle-translation]").click()
    translation = page.locator("#translation-dialog")
    translation.locator("#translation-source").wait_for()
    portal.require(translation.locator("#translation-source").input_value().startswith("automatic:"),
                   "ux42_translation_keeps_exact_automatic_source")
    player = page.locator("#advanced-source-video")
    playback(page, player, 2)
    player.scroll_into_view_if_needed()
    page.screenshot(path=args.report.parent / "mov-ux42-desktop.png")

    report["step"] = "ux42_prepare_export_context"
    open_project_section(page, "#mvp-editor")
    base = d03.new_manual_export(page, job, args.report.parent)
    card = d03.card(page, base)
    card.locator("[data-improve-audio]").click()
    level = page.locator("#audio-edit-level-volume")
    level.wait_for()
    level.check()
    choice = choose_tool(page, "publication", "publication")
    choice.locator("#publication-title").wait_for()
    d03.fill_manual(page, PUBLICATION)
    choice.locator("#publication-language").select_option("es")
    report["step"] = "ux42_pause_and_follow_source_context"
    pauses = choose_tool(page, "pauses", "pause")
    pauses.locator("#pause-source").wait_for()
    portal.require(pauses.locator("#pause-source").input_value().startswith(f'export:{base["identity"]}:'),
                   "ux42_pauses_pins_export_source")
    follow = choose_tool(page, "follow", "person-follow")
    follow.locator("#person-follow-frame").wait_for()
    portal.require(follow.locator("#person-follow-source-detail").inner_text(), "ux42_follow_opens_selected_export")
    page.set_viewport_size({"width": 390, "height": 844})
    choose_tool(page, "audio", "audio-edit")
    portal.require(level.is_checked(), "ux42_audio_options_survive_tool_switch")
    playback(page, player, 1)
    player.scroll_into_view_if_needed()
    page.screenshot(path=args.report.parent / "mov-ux42-mobile.png")
    portal.require(page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "ux42_mobile_layout_inside_viewport")

    report["step"] = "ux42_save_publication_and_compare_audio"
    choice = choose_tool(page, "publication", "publication")
    portal.require(choice.locator("#publication-title").input_value() == PUBLICATION["title"]
                   and choice.locator("#publication-language").input_value() == "es",
                   "ux42_manual_publication_survives_tool_switch")
    saved = d03.save_manual(page, job, base, PUBLICATION).json()
    publication_file = d03.direct_text(page, base, saved, args.report.parent)
    choose_tool(page, "audio", "audio-edit")
    path = f"/jobs/{job}/audio-edits"
    prepared = portal.click_response(page, page.locator("#audio-edit-prepare"), path, "POST", 202).json()
    portal.require(prepared["source"]["id"] == base["identity"] and prepared["source"]["revision"] == base["revision"],
                   "ux42_audio_prepare_uses_saved_revision")
    approve = page.locator("#audio-edit-approve")
    approve.wait_for(timeout=360_000)
    path += "/" + prepared["id"]
    item = capacity.facts(page, path)
    comparison = e04.play_comparison({"page": page, "edit": item}, args.report.parent, 2)
    movie = args.report.parent / "mov-ux42-reviewed-audio.mp4"
    download(page, item["preview_url"], movie, "video/mp4")
    accepted = portal.click_response(page, approve, path + "/approve", "POST", 200).json()
    portal.require(accepted["preview_url"] == item["preview_url"]
                   and accepted["saved_export"] == {"id": item["id"], "revision": 1},
                   "ux42_audio_approval_retains_reviewed_result")
    page.locator("#audio-edit-open").click()
    card = page.locator(f'#mvp-results article[data-export-id="{item["id"]}"]')
    card.locator("[data-audio-settings]").wait_for()
    downloaded = args.report.parent / "mov-ux42-audio.mp4"
    portal.save_download(page, card.locator(f'a[href="/jobs/{job}/exports/{item["id"]}/files/clip.mp4"]'), downloaded)
    digest = portal.digest_of(downloaded)
    portal.require(digest == portal.digest_of(movie) and not requests, "ux42_exact_approved_mp4_and_zero_model_requests")
    sidecars = {}
    for extension in ("srt", "vtt"):
        if extension not in base["files"]:
            continue
        target = args.report.parent / ("mov-ux42-audio." + extension)
        portal.save_download(page, card.locator(f'a[href="/jobs/{job}/exports/{item["id"]}/files/clip.{extension}"]'), target)
        sidecars[extension] = portal.digest_of(target)
        portal.require(sidecars[extension] == base["files"][extension]["sha256"], "ux42_audio_keeps_subtitle_bytes")
    receipt = {"opened_tools": ["translation", "publication", "pauses", "follow", "audio"],
               "source": base["token"], "audio": accepted["saved_export"], "comparison": comparison,
               "audio_sha256": digest, "audio_sidecars": sidecars, "publication_revision": saved["revision"],
               "publication_sha256": publication_file["sha256"], "model_requests": len(requests),
               "processed_clip": result["clips"][0]["file"]}
    report["advanced_editor"] = receipt
    return base, publication_file


def reopen_and_package(page, args, job, source, publication, report):
    receipt = report["advanced_editor"]
    audio = receipt["audio"]["id"]
    audio_selection = f"export:{audio}:{receipt['audio']['revision']}"
    open_project_section(page, "#mvp-editor")
    d03.open_panel(page, source)
    portal.require(page.locator("#publication-title").input_value() == PUBLICATION["title"]
                   and page.locator("#publication-language").input_value() == "es", "ux42_publication_reopened_in_new_context")
    reopened = d03.direct_text(page, source, {"revision": receipt["publication_revision"], **PUBLICATION}, args.report.parent)
    portal.require(reopened["sha256"] == publication["sha256"], "ux42_reopened_same_publication_file")
    d03.close_panel(page)
    audio_card = page.locator(f'#mvp-results article[data-export-id="{audio}"]')
    audio_card.locator("[data-audio-settings]").click()
    page.locator("#audio-edit-open").wait_for()
    portal.require(page.locator("#audio-edit-level-volume").is_checked(), "ux42_reopened_approved_audio_options")
    page.locator("#audio-edit-close").click()
    d03.select_clip_in_zip(page, source, texts=True)
    audio_card.locator("input[data-archive-id]").check()
    open_project_section(page, "#project-clips")
    zip_path = args.report.parent / "mov-ux42-selected.zip"
    with page.expect_response(lambda response: "/clips.zip?" in response.url and "inspect=1" in response.url) as pending:
        portal.save_download(page, page.locator("#clip-zip-download"), zip_path)
    query = parse_qs(urlsplit(pending.value.url).query)
    portal.require(pending.value.status == 200 and set(query["selection"]) == {source["token"], audio_selection}
                   and query["publication"] == [f'{source["token"]}~{receipt["publication_revision"]}'],
                   "ux42_zip_uses_exact_selected_versions_and_publication")
    with ZipFile(zip_path) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        entries = {entry["export_id"]: entry for entry in manifest["exports"]}
        text = next(row for row in entries[source["identity"]]["files"] if row["file"].endswith("/publicacion.txt"))
        video = next(row for row in entries[audio]["files"] if row["file"].endswith(".mp4"))
        with bundle.open(video["file"]) as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        origin = entries[audio]["audio"]["source"]
        portal.require(set(entries) == {source["identity"], audio} and bundle.read(text["file"]) == publication["raw"]
                       and digest == receipt["audio_sha256"] and origin["id"] == source["identity"]
                       and origin["revision"] == source["revision"], "ux42_zip_contains_approved_mp4_and_exact_utf8_text")
        for extension, expected in receipt["audio_sidecars"].items():
            member = next(row for row in entries[audio]["files"] if row["file"].endswith("." + extension))
            with bundle.open(member["file"]) as stream:
                portal.require(file_digest(stream, "sha256").hexdigest() == expected, "ux42_zip_keeps_approved_sidecar_bytes")
    receipt["zip_sha256"] = portal.digest_of(zip_path)
    receipt["new_context_reopened"] = True


def acceptance(browser, args, admin, report):
    account = capacity.new_accounts()[0]
    state = {"schema": SCHEMA, "account": account, "owner_id": None, "projects": {}}
    save_state(args.state, state)
    with portal.browser_page(browser) as page:
        portal.login(page, admin, args.commit)
        page.goto(portal.PUBLIC + "/account")
        state["owner_id"] = portal.create_account(page, account)["id"]
        save_state(args.state, state)
        portal.logout(page)

    transfer = []
    with portal.browser_page(browser, storage=True, transfer=transfer) as page:
        portal.login(page, account, args.commit)
        normal = capacity.facts(page, "/auth/me")["user"]
        portal.require(normal["id"] == state["owner_id"] and normal["is_admin"] is False, "activity_normal_creator")
        page.get_by_text("MP4 y MOV (H.264 + AAC)", exact=False).wait_for()
        report["step"] = "activity_mov_upload_and_worker"
        path = args.video.with_suffix(".MOV")
        data = path.read_bytes()
        job, result, report["observations"] = upload(page, args, state, data)
        media = result.get("media") or {}
        portal.require(result["status"] == "completed" and result["clips"]
                       and media.get("video_codec") == "h264" and media.get("audio_codec") == "aac",
                       "activity_mov_worker_and_clip_ready")
        portal.require(any(code in (200, 201) for code in transfer), "activity_storage_transfer_confirmed")
        report["transfer_statuses"] = transfer
        report["step"] = "activity_mov_clip_and_original_playback"
        page.set_viewport_size({"width": 1280, "height": 800})
        playback(page, page.locator("#clip-list video").first, 0)
        page.locator("#job-status").scroll_into_view_if_needed()
        page.screenshot(path=args.report.parent / "mov-activity-clips-desktop.png")
        page.set_viewport_size({"width": 390, "height": 844})
        open_project_section(page, "#mvp-editor")
        playback(page, page.locator("#mvp-source"), 4)
        page.locator("#mvp-source").scroll_into_view_if_needed()
        page.screenshot(path=args.report.parent / "mov-activity-editor-mobile.png")
        report["mov"] = {"bytes": len(data), "duration_seconds": media["duration_seconds"],
                         "browser_mime": "", "fixture_sha256": portal.digest_of(path),
                         "clip_played": True, "original_seek_seconds": 4}
        page.set_viewport_size({"width": 1280, "height": 800})
        open_project_section(page, "#project-clips")
        original, publication = check_tools(page, args, job, result, report)
        portal.logout(page)
    report["step"] = "ux42_reopen_and_verify_zip"
    with portal.browser_page(browser) as page:
        portal.login(page, account, args.commit)
        portal.open_saved_job(page, job)
        reopen_and_package(page, args, job, original, publication, report)
        portal.logout(page)
    portal.check(report, "activity_on_real_mov_upload_processing_and_playback")
    portal.check(report, "ux42_advanced_editor_exact_sources_and_persistence")


def cleanup(browser, args, admin, report):
    state = json.loads(portal.shared_http.read_private(args.state))
    account = portal.shared_http.validate_admin(state["account"])
    projects = state["projects"]
    portal.require(state["schema"] == SCHEMA and portal.ACCOUNT.fullmatch(account["username"])
                   and len(projects) <= 1, "mov_cleanup_synthetic_state")
    deleted = []
    with portal.browser_page(browser) as admin_page:
        portal.login(admin_page, admin, args.commit)
        users = capacity.facts(admin_page, "/auth/users")["users"]
        user = next((item for item in users if item["username"] == account["username"]), None)
        if not user:
            portal.require(not state["owner_id"] and not projects, "mov_cleanup_missing_account")
            return
        portal.require(user["is_admin"] is False and state["owner_id"] in (None, user["id"]),
                       "mov_cleanup_exact_owner")
        with portal.browser_page(browser) as page:
            portal.login(page, account, args.commit)
            for job, expected in projects.items():
                portal.require(portal.ID.fullmatch(job) and expected["name"] == FIXTURE_NAME, "mov_cleanup_exact_job")
                response = portal.browser_get(page, f"/jobs/{job}")
                if response["status"] == 200:
                    body = response["body"]
                    portal.require((body["source_filename"], body["source_bytes"]) == (expected["name"], expected["bytes"]),
                                   "mov_cleanup_exact_fixture")
                    deletion.request_deletion(page, job)
                deletion.check_removed(page, job)
                deleted.append(job)
            portal.logout(page)
        portal.deactivate_accounts(admin_page, [account])
        users = capacity.facts(admin_page, "/auth/users")["users"]
        portal.require(any(item["id"] == user["id"] and item["is_active"] is False for item in users),
                       "mov_cleanup_account_deactivated")
        portal.logout(admin_page)
    report.update(synthetic_projects_logically_deleted=deleted, synthetic_accounts_deactivated=[user["id"]])
    portal.check(report, "mov_scoped_cleanup")
