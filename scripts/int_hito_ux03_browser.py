"""Directed editor and account acceptance on the protected INT deployment."""

import secrets
import struct
from zlib import compress, crc32

from app.check_presentation import caption_color_stats
from app.render import run_ffmpeg
from app.subtitles import to_srt, to_vtt
from scripts import int_hito_b_browser as portal
from scripts import int_hito_b_capacity_browser as capacity
from scripts import int_hito_progressive_browser as progressive


def screenshot(page, folder, name, *, narrow=False):
    page.set_viewport_size({"width": 390 if narrow else 1366, "height": 844 if narrow else 930})
    if name == "editor":
        page.locator("#editorial-draft-form").locator("..").evaluate(
            "editor => editor.scrollIntoView({block: 'start'})")
    portal.require(page.evaluate("() => document.documentElement.scrollWidth <= innerWidth"), "ux03_no_horizontal_overflow")
    page.screenshot(path=folder / f"ux03-{name}-{'390' if narrow else 'desktop'}.png", animations="disabled")


def recovery(browser, args, admin, state, report):
    report["step"] = "ux03_login_recovery_and_revocation"
    actor = state["actors"][2]
    account = actor["account"]
    replacement = secrets.token_urlsafe(32)
    folder = args.report.parent
    with portal.browser_page(browser) as member, portal.browser_page(browser) as administrator, portal.browser_page(browser) as page:
        progressive.owned(member, actor, args.commit)
        portal.login(administrator, admin, args.commit)
        administrator.goto(portal.PUBLIC + "/account")
        administrator.locator("#recovery-target").select_option(actor["owner_id"])
        administrator.locator("#recovery-admin-password").fill(admin["password"])
        administrator.locator("#issue-recovery-form button[type=submit]").click()
        issued = administrator.locator("#issued-recovery-code")
        issued.wait_for()
        code = issued.input_value()
        portal.require(bool(code), "ux03_recovery_code_was_issued")
        administrator.locator("#dismiss-recovery-code").click()

        page.goto(portal.PUBLIC + "/login")
        page.locator("#environment-badge").wait_for()
        portal.require(page.locator("#environment-badge").get_attribute("title") == args.commit, "ux03_login_revision")
        screenshot(page, folder, "login")
        screenshot(page, folder, "login", narrow=True)
        page.locator("#username").fill(account["username"])
        page.locator("#password").fill(replacement)
        page.locator("#password").press("Enter")
        page.get_by_text("Revisá el usuario y la contraseña.", exact=True).wait_for()
        page.get_by_role("link", name="Tengo un código de recuperación").press("Enter")
        page.locator("#recovery-code").wait_for()
        screenshot(page, folder, "recovery")
        screenshot(page, folder, "recovery", narrow=True)
        page.locator("#recovery-code").fill(code)
        page.locator("#recovery-new-password").fill(replacement)
        page.locator("#recovery-confirm-password").fill(replacement)
        with page.expect_response(lambda response: response.url == portal.PUBLIC + "/auth/recover"
                                  and response.request.method == "POST") as response:
            page.locator("#recovery-confirm-password").press("Enter")
        portal.require(response.value.status == 200, "ux03_recovery_consumed")
        account["password"] = replacement
        progressive.save_state(args.state, state)
        page.locator("#recovery-login-link").wait_for()
        portal.require(portal.browser_get(member, "/auth/me")["status"] == 401, "ux03_recovery_revoked_old_session")
        progressive.owned(page, actor, args.commit)
        signed = [cookie for cookie in page.context.cookies(portal.PUBLIC) if cookie["name"].endswith("_session")]
        portal.require(len(signed) == 1, "ux03_session_cookie_for_revocation_check")
        portal.logout(page)
        page.context.add_cookies(signed)
        portal.require(portal.browser_get(page, "/auth/me")["status"] == 401, "ux03_logout_revoked_session")
        portal.logout(administrator)
    portal.check(report, "ux03_real_login_error_recovery_and_session_revocation")


def prepare(browser, args, admin, report):
    state, source = progressive.prepare_owners(browser, args, admin, report)
    recovery(browser, args, admin, state, report)
    progressive.prepare_upload(browser, args, state, source, report, "progressive")


def fixture_logo(target):
    def chunk(kind, value):
        return struct.pack(">I", len(value)) + kind + value + struct.pack(">I", crc32(kind + value))
    rgba = bytes((231, 36, 157, 255)) * 32
    target.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", 32, 32, 8, 6, 0, 0, 0))
                       + chunk(b"IDAT", compress((bytes(1) + rgba) * 32)) + chunk(b"IEND", b""))


def verify_video(path, draft, ratio):
    shape = portal.probe_media(path, pilot=True)
    width, height = shape["width"], shape["height"]
    x_ratio, y_ratio = (int(value) for value in ratio.split(":"))
    duration = draft["end"] - draft["start"]
    portal.require(width * y_ratio == height * x_ratio and shape["video_codec"] == "h264"
                   and shape["audio_codec"] == "aac" and abs(shape["duration_seconds"] - duration) < .20
                   and abs(shape["audio_duration_seconds"] - duration) < .20, "ux03_format_cut_and_audio_duration")
    audio = path.with_suffix(".pcm")
    run_ffmpeg("-i", path, "-map", "0:a:0", "-t", 3, "-ac", 1, "-ar", 8000, "-f", "s16le", audio)
    samples = audio.read_bytes()
    peak = max((abs(value) for value, in struct.iter_unpack("<h", samples)), default=0)
    portal.require(peak > 128, "ux03_export_audio_decodes_and_is_audible")
    audio.unlink()
    logo = draft["logo"]
    short_side = min(width, height)
    inset = round(short_side * (logo["margin"] + logo["size"] / 2) / 100)
    frame = path.with_suffix(".rgb")
    run_ffmpeg("-ss", .5, "-i", path, "-frames:v", 1, "-vf",
               f"crop=8:8:{width - inset}:{inset}:exact=1,format=rgb24", "-threads", 1, "-f", "rawvideo", frame)
    pixels = frame.read_bytes()
    portal.require(len(pixels) == 8 * 8 * 3, "ux03_decoded_logo_region")
    average = [round(sum(pixels[index::3]) / 64, 1) for index in range(3)]
    portal.require(max(abs(value - expected) for value, expected in zip(average, (231, 36, 157), strict=True)) < 33,
                   "ux03_export_logo_size_position_and_color")
    frame.unlink()
    facts = {"width": width, "height": height, "video_seconds": shape["duration_seconds"],
             "audio_seconds": shape["audio_duration_seconds"], "audio_peak": peak, "logo_rgb": average}
    if ratio == "9:16":
        cue = draft["cues"][0]
        color = draft["options"]["subtitle_color"]
        caption = caption_color_stats(path, color, seconds=(cue["start"] + cue["end"]) / 2)
        portal.require(caption["matching_pixels"] >= 40, "ux03_expected_subtitle_appearance_in_mp4")
        facts["caption_pixels"] = caption["matching_pixels"]
    return facts


def export_draft(page, job, draft, ratio, folder):
    endpoint = f"/jobs/{job}/drafts/{draft['id']}/exports"
    with page.expect_response(lambda response: response.url == portal.PUBLIC + endpoint
                              and response.request.method == "POST") as pending:
        page.locator("#editorial-export").click()
    started = pending.value
    portal.require(started.ok and started.request.post_data_json["revision"] == draft["revision"], "ux03_export_requested_revision")
    export_id = next(item["id"] for item in capacity.facts(page, f"/jobs/{job}/exports")["exports"]
                     if item.get("draft_id") == draft["id"] and item.get("draft_revision") == draft["revision"])
    output = page.locator(f'#editorial-exports [data-export-id="{export_id}"]')
    terminal = page.locator('[data-export-status="completed"], [data-export-status="failed"]')
    output.and_(terminal).wait_for(timeout=progressive.TIMEOUT * 1000)
    portal.require(output.get_attribute("data-export-status") == "completed", "ux03_selected_export_failed")
    stem = ratio.replace(":", "x")
    media, files = {}, {}
    for suffix, label in [("mp4", "Descargar MP4 con logo"), ("srt", "Descargar SRT"), ("vtt", "Descargar VTT")]:
        target = folder / f"ux03-{stem}.{suffix}"
        portal.save_download(page, output.get_by_role("link", name=label, exact=True), target)
        media[suffix] = portal.digest_of(target)
        files[suffix] = target
    portal.require(files["srt"].read_text(encoding="utf-8") == to_srt(draft["cues"])
                   and files["vtt"].read_text(encoding="utf-8") == to_vtt(draft["cues"]), "ux03_export_caption_text_and_times")
    return {"id": export_id, "draft_revision": draft["revision"], "format": ratio,
            "sha256": media, "video": verify_video(files["mp4"], draft, ratio)}


def edit(page, args, job, file, report):
    report["step"] = "ux03_logo_caption_and_derived_draft"
    folder = args.report.parent
    card = page.locator(f'[data-clip-file="{file}"]')
    page.set_viewport_size({"width": 1366, "height": 930})
    logo_file = folder / "ux03-logo-fixture.png"
    fixture_logo(logo_file)
    page.get_by_role("link", name="Estilos y logos", exact=True).click()
    page.locator("#creator-logo-name").fill("Marca UX03")
    page.locator("#creator-logo-file").set_input_files(logo_file)
    with page.expect_response(lambda response: response.url.startswith(portal.PUBLIC + "/creator-logos?")
                              and response.request.method == "POST") as uploaded:
        page.locator('#creator-logo-form button[type="submit"]').click()
    portal.require(uploaded.value.status == 201, "ux03_logo_created")
    logo, = [item for item in capacity.facts(page, "/creator-logos")["logos"] if item["name"] == "Marca UX03"]
    portal.open_saved_job(page, job)
    card.get_by_role("button", name="Editar subtítulos", exact=True).click()
    editor = page.locator("#clip-caption-form")
    editor.wait_for()
    original = portal.read_caption(page, job, file)
    portal.require(original["start"] > 0, "ux03_nonzero_source_offset")
    corrected = "Texto guardado desde el editor."
    editor.locator("textarea").first.fill(corrected)
    caption_path = f"/jobs/{job}/clips/{file}/captions"
    with page.expect_response(lambda response: response.url == portal.PUBLIC + caption_path
                              and response.request.method == "PUT") as stored:
        page.locator("#clip-caption-save-draft").click()
    saved = portal.read_caption(page, job, file)
    portal.require(stored.value.ok and stored.value.request.post_data_json["render"] is False
                   and saved["revision"] > original["revision"] and saved["cues"][0]["text"] == corrected,
                   "ux03_automatic_save_without_render")
    page.get_by_text("Borrador guardado · Revisión guardada " + str(saved["revision"]), exact=True).wait_for()
    page.locator("#clip-caption-edit-range").click()
    form = page.locator("#editorial-draft-form")
    form.wait_for()
    draft_id = page.locator("#editorial-drafts").input_value()
    path = f"/jobs/{job}/drafts/{draft_id}"
    initial = capacity.facts(page, path)
    portal.require(initial["clip_file"] == file and initial["cues"] == saved["cues"], "ux03_fork_used_saved_clip")
    start = round(initial["start"] + .125, 3)
    end = min(initial["end"], round(start + 9, 3))
    page.locator("#editorial-start").fill(str(start))
    page.locator("#editorial-end").fill(str(end))
    page.locator("#editorial-color-hex").fill("#AFD5FF")
    logos = page.locator("#editorial-logos")
    logos.locator("summary").click()
    logos.get_by_label("Incluir logo en el MP4").check()
    logos.get_by_label("Logo guardado").select_option(f"{logo['id']}:{logo['revision']}")
    logos.get_by_label("Opacidad").fill("100")
    page.locator("#editorial-save-style").click()
    page.locator("#editorial-styles").get_by_label("Nombre del estilo").fill("Estilo UX03")
    page.locator("#editorial-styles").get_by_role("button", name="Guardar como estilo nuevo").click()
    page.locator("#editorial-styles").get_by_text("Estilo guardado.", exact=True).wait_for()
    page.locator("#editorial-styles").get_by_role("button", name="Aplicar estilo", exact=True).click()
    page.locator("#editorial-styles").get_by_text("Estilo aplicado.", exact=True).wait_for()
    portal.require(capacity.facts(page, path)["cues"] == initial["cues"], "ux03_style_kept_text_and_timing")
    screenshot(page, folder, "editor")
    persisted = []
    for ratio in ["9:16", "1:1", "16:9"]:
        report["step"] = "ux03_save_render_and_decode_" + ratio.replace(":", "x")
        page.locator("#editorial-format").select_option(ratio)
        page.locator("#editorial-framing").select_option("crop" if ratio == "1:1" else "contain")
        if ratio == "1:1":
            page.locator("#editorial-crop-zoom").press("ArrowRight")
        else:
            page.locator("#editorial-background").select_option("blur" if ratio == "16:9" else "solid")
        with page.expect_response(lambda response: response.url == portal.PUBLIC + path
                                  and response.request.method == "PUT") as updated:
            page.locator("#editorial-save").click()
        current = capacity.facts(page, path)
        portal.require(updated.value.ok and current["options"].get("format", "9:16") == ratio
                       and current["start"] == start and current["end"] == end and current["clip_file"] == file
                       and current["cues"][0]["text"] == corrected
                       and current["options"]["subtitle_color"] == "#AFD5FF" and current["logo"]["id"] == logo["id"],
                       "ux03_saved_cut_format_color_and_logo")
        if ratio == "1:1":
            portal.require(current["options"]["crop_zoom"] > 1, "ux03_preview_zoom_persisted")
        page.get_by_text("Borrador guardado · Revisión guardada " + str(current["revision"]), exact=True).wait_for()
        persisted.append(export_draft(page, job, current, ratio, folder))
    report["step"] = "ux03_verify_the_previous_export"
    first = persisted[0]
    for suffix, digest in first["sha256"].items():
        first_name = f"/jobs/{job}/exports/{first['id']}/files/clip.{suffix}"
        previous = folder / f"ux03-previous.{suffix}"
        portal.save_download(page, page.locator(f'a[href="{first_name}"]'), previous)
        portal.require(portal.digest_of(previous) == digest, "ux03_previous_export_unchanged")
    report["exports"] = persisted
    return draft_id, current


def acceptance(browser, args, admin, report):
    state = progressive.load_state(args.state)
    owner, outsider, _ = state["actors"]
    sample = progressive.fixture(args.video)
    progressive.validate_fixture(state, sample)
    job = owner["projects"]["progressive"]
    with portal.browser_page(browser) as page:
        progressive.owned(page, owner, args.commit)
        case = progressive.observe_progressive(page, args, owner, sample, report, ux02=True)
        report["progressive"] = case
        draft_id, revision = edit(page, args, job, case["first"]["file"], report)
        portal.logout(page)
    report["step"] = "ux03_reopen_saved_revision_and_check_account_isolation"
    with portal.browser_page(browser) as page:
        progressive.owned(page, owner, args.commit)
        portal.open_saved_job(page, job)
        page.locator("#editorial-heading").press("Enter")
        page.locator("#editorial-drafts").select_option(draft_id)
        page.locator("#editorial-draft-form").wait_for()
        portal.require(page.locator("#editorial-start").input_value() == str(revision["start"])
                       and capacity.facts(page, f"/jobs/{job}/drafts/{draft_id}")["revision"] == revision["revision"],
                       "ux03_new_context_read_saved_revision")
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator('#editorial-draft-form [data-tool="captions"]').press("Enter")
        page.locator("#editorial-cues textarea").first.wait_for()
        screenshot(page, args.report.parent, "editor", narrow=True)
        portal.logout(page)
        progressive.owned(page, outsider, args.commit)
        for path in [f"/jobs/{job}/drafts/{draft_id}", f"/jobs/{job}/exports/{report['exports'][0]['id']}/files/clip.mp4"]:
            portal.require(portal.browser_get(page, path)["status"] in {403, 404}, "ux03_outsider_editor_and_export")
        portal.logout(page)
    portal.check(report, "ux03_persisted_editor_revision_formats_files_and_account_isolation")
