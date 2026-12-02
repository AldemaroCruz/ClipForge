"""Protected INT publication language acceptance with one QuickTime upload."""

import json

from scripts import int_hito_b_browser as portal
from scripts import int_hito_b_capacity_browser as capacity
from scripts import int_hito_b_deletion_browser as deletion
from scripts.int_hito_b_browser_ui import open_project_section
from scripts.int_hito_progressive_browser import save_state


SCHEMA = "clipforge-int-activity-qa-1"
FIXTURE_NAME = "actividad-voz.MOV"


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


def check_publication_language(page, args, job):
    selection_path = f"/jobs/{job}/publication"
    suggestions = []

    def prevent_submission(route):
        suggestions.append(True)
        route.abort()

    page.route(f"**{selection_path}/suggestions", prevent_submission)
    open_project_section(page, "#project-clips")
    action = page.locator("#clip-list [data-publication-selection]").first
    language = page.get_by_role("combobox", name="Idioma de los textos")
    option_values = ["auto", "es", "en", "pt", "fr", "it", "de"]
    option_labels = ["Idioma del clip", "Español", "Inglés", "Portugués", "Francés", "Italiano", "Alemán"]
    action.click()
    language.wait_for()
    portal.require(language.locator("option").evaluate_all("options => options.map(option => option.value)") == option_values
                   and language.locator("option").all_text_contents() == option_labels, "publication_complete_language_menu")
    title, description, hashtags = ("Prueba del selector", "Texto manual de QA.", "#Prueba #Clip")
    for field, value in (("title", title), ("description", description), ("hashtags", hashtags)):
        page.locator(f"#publication-{field}").fill(value)
    language.press("Home")
    language.press("ArrowDown")
    portal.require(language.input_value() == "es", "publication_spanish_keyboard")
    preview = page.locator("#publication-preview")
    review = portal.click_response(page, preview, selection_path + "/preview", "POST", 200)
    portal.require(review.request.post_data_json["language"] == review.json()["language"] == "es", "publication_spanish_preview")
    consent = page.locator("#publication-consent")
    consent.check()
    page.screenshot(path=args.report.parent / "mov-publication-language-desktop.png")
    page.set_viewport_size({"width": 390, "height": 844})
    language.press("ArrowDown")
    portal.require(language.input_value() == "en" and not consent.is_checked()
                   and page.locator("#publication-consent-panel").is_hidden(), "publication_language_invalidates_review")
    portal.require(page.locator("#publication-language-note").inner_text()
                   == "Cambiar el idioma no traduce los textos actuales.", "publication_explicit_no_translation")
    review = portal.click_response(page, preview, selection_path + "/preview", "POST", 200)
    portal.require(review.request.post_data_json["language"] == review.json()["language"] == "en", "publication_english_preview")
    save = page.locator("#publication-save")
    for code in ("en", "es"):
        if code == "es":
            language.press("ArrowUp")
        response = portal.click_response(page, save, selection_path, "PUT", 200)
        body = response.json()
        portal.require(response.request.post_data_json["language"] == body["language"] == code
                       and (body["title"], body["description"], body["hashtags"]) == (title, description, hashtags.split()),
                       "publication_preserves_manual_text_and_language")
        page.get_by_text(f"Revisión {body['revision']} guardada para el paquete.", exact=True).wait_for()
        page.locator("#publication-close").click()
        action.click()
        language.wait_for()
        portal.require(language.input_value() == code, "publication_reopens_saved_language")

    language.press("Home")
    for index, code in enumerate(option_values):
        if index:
            language.press("ArrowDown")
        portal.require(language.input_value() == code, "publication_all_languages_reachable_at_390")
    portal.require(page.locator("#publication-dialog").evaluate(
        "dialog => dialog.getBoundingClientRect().right <= innerWidth && dialog.scrollWidth <= dialog.clientWidth"),
        "publication_language_no_mobile_overflow")
    language.press("Home")
    language.press("ArrowDown")
    page.screenshot(path=args.report.parent / "mov-publication-language-mobile.png")
    portal.require(not suggestions, "publication_no_suggestion_requests")
    page.locator("#publication-close").click()
    return {"menu": option_values, "previewed": ["es", "en"], "saved_and_reopened": ["en", "es"],
            "model_requests": len(suggestions), "viewport": 390}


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
        report["step"] = "publication_language_without_model"
        page.set_viewport_size({"width": 1280, "height": 800})
        report["publication_language"] = check_publication_language(page, args, job)
        portal.logout(page)
    portal.check(report, "activity_on_real_mov_upload_processing_and_playback")
    portal.check(report, "publication_language_keyboard_preview_persistence_and_isolation")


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
