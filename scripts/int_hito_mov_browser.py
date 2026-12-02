"""Protected INT acceptance for original MP4 and QuickTime uploads."""

import json

from scripts import int_hito_b_browser as portal
from scripts import int_hito_b_capacity_browser as capacity
from scripts import int_hito_b_deletion_browser as deletion
from scripts.int_hito_b_browser_ui import open_project_section
from scripts.int_hito_progressive_browser import save_state


SCHEMA = "clipforge-int-mov-qa-1"
FORMATS = {"control.mp4": "video/mp4", "voz.MOV": "video/quicktime", "invalido.MOV": "video/quicktime"}


def upload(page, args, state, name, source, *, retry_confirmation=False):
    field = page.locator("#upload-video")
    field.set_input_files({"name": name, "mimeType": FORMATS[name], "buffer": source})
    if retry_confirmation:
        field.evaluate("""input => {
            const file = input.files[0];
            const selection = new DataTransfer();
            selection.items.add(new File([file], file.name, {lastModified: file.lastModified}));
            input.files = selection.files;
            input.dispatchEvent(new Event("change", {bubbles: true}));
        }""")
    mime = field.evaluate("input => input.files[0].type")
    portal.require(mime == ("" if retry_confirmation else FORMATS[name]), "mov_browser_mime_fixture")
    portal.require(name in page.locator("#upload-file-name").inner_text()
                   and "Listo para subir" in page.locator("#upload-status").inner_text(), "mov_file_selection_visible")
    if retry_confirmation:
        page.get_by_role("link", name="Estilos y logos", exact=True).click()
        page.locator("#workspace-nav").get_by_role("link", name="Proyectos", exact=True).click()
        portal.require(name in page.locator("#upload-file-name").inner_text(), "mov_navigation_preserves_selected_file")
        page.route("**/beta/uploads/*/start",
                   lambda route: route.fulfill(status=503, json={"detail": "Reintenta con el mismo archivo."}), times=1)
    with page.expect_response(lambda response: response.url == portal.PUBLIC + "/beta/uploads"
                              and response.request.method == "POST") as pending:
        page.locator("#upload-submit").click()
    reservation = pending.value
    portal.require(reservation.status == 201, "mov_reservation_rejected")
    job = reservation.json()["id"]
    portal.require(portal.ID.fullmatch(job) and job not in state["projects"], "mov_unique_synthetic_job")
    state["projects"][job] = {"name": name, "bytes": len(source)}
    save_state(args.state, state)
    key = reservation.request.headers["idempotency-key"]
    if retry_confirmation:
        page.get_by_text("No se pudo confirmar la carga", exact=False).wait_for()
        page.get_by_role("button", name="Reintentar confirmación", exact=True).click()
    page.wait_for_url(portal.PUBLIC + "/?job=" + job, timeout=120_000)
    page.wait_for_function("""() => /^(Completado|Procesamiento finalizado|Fallido)/
        .test(document.querySelector('#job-status').textContent)""", timeout=360_000)
    observed = capacity.facts(page, "/jobs/" + job)
    portal.require((observed["source_filename"], observed["source_bytes"]) == (name, len(source)),
                   "mov_storage_confirmation_identity")
    if retry_confirmation:
        start = portal.browser_post(page, f"/beta/uploads/{job}/start", {})
        reserve = portal.browser_post(page, "/beta/uploads", reservation.request.post_data_json, key)
        portal.require(start["status"] == 202 and reserve == {"status": 201, "id": job, "upload": False}
                       and start["id"] == job, "mov_confirmation_and_reservation_idempotent")
    return job, observed, mime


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

    with portal.browser_page(browser, storage=True) as page:
        portal.login(page, account, args.commit)
        normal = capacity.facts(page, "/auth/me")["user"]
        portal.require(normal["id"] == state["owner_id"] and normal["is_admin"] is False, "mov_normal_creator")
        field = page.locator("#upload-video")
        page.get_by_text("MP4 y MOV (H.264 + AAC)", exact=False).wait_for()
        field.set_input_files({"name": "otro.avi", "mimeType": "video/x-msvideo", "buffer": b"invalid"})
        page.locator("#upload-submit").click()
        message = page.locator("#upload-status").inner_text()
        portal.require("Selecciona un MP4 o MOV" in message, "mov_invalid_extension_visible")
        report["invalid_extension_message"] = message

        for path, name in ((args.video, "control.mp4"), (args.video.with_suffix(".MOV"), "voz.MOV")):
            report["step"] = "mov_upload_and_play_" + name
            data = path.read_bytes()
            job, result, mime = upload(page, args, state, name, data, retry_confirmation=name == "voz.MOV")
            media = result.get("media") or {}
            portal.require(result["status"] == "completed" and result["clips"]
                           and media.get("video_codec") == "h264" and media.get("audio_codec") == "aac",
                           "mov_worker_and_clip_ready")
            player = page.locator("#clip-list video").first
            playback(page, player, 0)
            facts = {"browser_mime": mime, "bytes": len(data), "container_brand": media["major_brand"],
                     "duration_seconds": media["duration_seconds"], "clip_played": True}
            if name == "voz.MOV":
                report["step"] = "mov_seek_original_in_editor"
                open_project_section(page, "#mvp-editor")
                playback(page, page.locator("#mvp-source"), 4)
                report["step"] = "mov_verify_original_range_and_bytes"
                preview = page.evaluate("""async path => {
                    const partial = await fetch(path, {headers: {Range: "bytes=0-4095"}, signal: AbortSignal.timeout(20_000)});
                    await partial.arrayBuffer();
                    const original = await fetch(path, {signal: AbortSignal.timeout(20_000)});
                    if (!original.ok) throw new Error("Original unavailable");
                    const hash = await crypto.subtle.digest("SHA-256", await original.arrayBuffer());
                    return {status: partial.status, type: partial.headers.get("Content-Type"),
                            sha256: Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("")};
                }""", f"/jobs/{job}/source")
                portal.require(preview == {"status": 206, "type": "video/quicktime", "sha256": portal.digest_of(path)},
                               "mov_editor_range_and_original_digest")
                facts.update(original_preview=preview, seek_seconds=4, confirmation_replayed=True)
                page.locator("#mvp-source").scroll_into_view_if_needed()
                page.screenshot(path=args.report.parent / "mov-editor-int.png", animations="disabled")
            report.setdefault("formats", {})[name] = facts
            page.get_by_role("link", name="Volver a Proyectos").click()

        report["step"] = "mov_reject_corrupt_content_after_upload"
        _, failed, _ = upload(page, args, state, "invalido.MOV", b"not a media container")
        error = page.locator("#job-error").inner_text()
        portal.require(failed["status"] == "failed" and failed["error_code"] == "INVALID_MEDIA"
                       and "Vuelve a exportarlo" in error, "mov_invalid_content_rejected_by_worker")
        report["invalid_content_message"] = error
        page.get_by_role("link", name="Volver a Proyectos").click()
        portal.require("fallo de procesamiento" in page.locator("#upload-status").inner_text()
                       and page.locator("#upload-video").is_enabled(), "mov_failure_visible_in_upload_form")
        portal.logout(page)
    portal.check(report, "mov_and_mp4_real_upload_worker_playback_recovery")


def cleanup(browser, args, admin, report):
    state = json.loads(portal.shared_http.read_private(args.state))
    account = portal.shared_http.validate_admin(state["account"])
    projects = state["projects"]
    portal.require(state["schema"] == SCHEMA and portal.ACCOUNT.fullmatch(account["username"])
                   and len(projects) <= len(FORMATS), "mov_cleanup_synthetic_state")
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
                portal.require(portal.ID.fullmatch(job) and expected["name"] in FORMATS, "mov_cleanup_exact_job")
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
