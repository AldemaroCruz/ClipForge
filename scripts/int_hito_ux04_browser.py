"""Verify the contextual workspace and transcript handoff in the protected INT run."""

import re

from scripts import int_hito_b_browser as portal
from scripts import int_hito_b_capacity_browser as capacity
from scripts.int_hito_b_browser_ui import open_project_section
from scripts import int_hito_progressive_browser as progressive


def prepare(browser, args, admin, report):
    state, source = progressive.prepare_owners(browser, args, admin, report)
    progressive.prepare_upload(browser, args, state, source, report, "progressive")


def capture_project_sections(page, report_dir):
    sections = [("clips", "#project-clips", "#clip-list video"),
                ("transcript", "#transcript-editor", '#transcript-text [data-granularity="word"]'),
                ("original", "#mvp-editor", "#mvp-start:enabled"),
                ("topic", "#editorial", "#editorial-brief")]
    zip_box = page.locator("#clip-list").get_by_role("checkbox", name=re.compile(r"^Incluir Clip [0-9]+ en ZIP$")).first
    zip_box.check()
    for width in (1366, 390):
        page.set_viewport_size({"width": width, "height": 930 if width == 1366 else 844})
        for name, fragment, content in sections:
            open_project_section(page, fragment)
            page.locator(content).first.wait_for()
            selected = page.locator(f'#project-sections a[href="{fragment}"]')
            portal.require(selected.get_attribute("aria-current") == "location" and page.url.endswith(fragment)
                           and page.locator('[data-project-section]:visible').count() == 1
                           and page.locator(f'[data-project-section="{fragment}"]').is_visible(),
                           f"ux04_active_section_{name}_{width}")
            portal.require(page.locator("#clip-zip-actions").is_visible() == (name == "clips"),
                           f"ux04_zip_only_in_clips_{width}")
            if name == "clips":
                portal.require(zip_box.is_checked(), "ux04_zip_selection_survives_navigation")
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=report_dir / f"ux04-nav-{name}-{width}.png", animations="disabled")
    open_project_section(page, "#project-clips")
    portal.require(zip_box.is_checked(), "ux04_zip_selection_survives_return")
    zip_box.uncheck()


def acceptance(browser, args, _admin, report):
    state = progressive.load_state(args.state)
    owner, outsider, _ = state["actors"]
    progressive.validate_fixture(state, progressive.fixture(args.video))
    report["step"] = "ux04_open_project_and_transcript"
    provider_posts = []

    def observe_provider(request):
        if request.method == "POST" and request.url.endswith(("/selections", "/transcript-selection/prepare")):
            provider_posts.append(True)

    with portal.browser_page(browser) as page:
        progressive.owned(page, owner, args.commit)
        page.on("request", observe_provider)
        job, _ = progressive.open_prepared_job(page, args, owner, "progressive")
        current, _ = progressive.terminal(page, job, progressive=True)
        portal.require(current["status"] == "completed", "ux04_fixture_ready")
        page.set_viewport_size({"width": 1366, "height": 930})
        report["step"] = "ux04_select_and_capture_project_sections"
        capture_project_sections(page, args.report.parent)
        portal.require(not provider_posts, "ux04_context_navigation_does_not_prepare_or_analyze")
        portal.check(report, "ux04_four_exclusive_sections_at_1366_and_390")
        page.set_viewport_size({"width": 1366, "height": 930})
        open_project_section(page, "#transcript-editor")
        units = page.locator("#transcript-text [data-transcript-unit][data-granularity=word]")
        units.nth(3).wait_for()
        portal.require(page.locator("#transcript-heading").evaluate("node => node === document.activeElement"),
                       "ux04_transcript_restores_keyboard_focus")
        page.screenshot(path=args.report.parent / "ux04-transcript-desktop.png", animations="disabled")
        text = page.locator("#transcript-text")
        text.press("Home")
        page.locator("#transcript-mark-start").press("Enter")
        for _ in range(3):
            text.press("ArrowRight")
        page.locator("#transcript-mark-end").press("Enter")
        selected = page.locator("#transcript-text .transcript-selected")
        first, last = selected.first, selected.last
        start = float(first.get_attribute("data-start"))
        end = float(last.get_attribute("data-end"))
        version = text.get_attribute("data-version")
        ends = [first.get_attribute("data-transcript-unit"), last.get_attribute("data-transcript-unit")]
        page.locator("#transcript-play-selection").press("Enter")
        page.wait_for_function("""start => {
            const video = document.querySelector('#transcript-source');
            return !video.paused && video.readyState >= 2 && video.currentTime > start + .15 && !video.error;
        }""", arg=start)
        report["step"] = "ux04_save_and_reopen_transcript_draft"
        page.locator("#transcript-create").press("Enter")
        page.wait_for_function("() => document.activeElement.id === 'editorial-identity'")
        portal.require(page.url.endswith("#editorial"), "ux04_editor_handoff_updates_location")
        draft = page.locator("#editorial-drafts").input_value()
        route = f"/jobs/{job}/drafts/{draft}"
        initial = capacity.facts(page, route)
        origin = initial["selection_origin"]
        portal.require(origin["transcript_version"] == version and origin["mode"] == "transcript"
                       and [origin["first"], origin["last"]] == ends
                       and (initial["start"], initial["end"]) == (start, end), "ux04_exact_transcript_provenance")
        page.locator("#editorial-cues textarea").first.fill("Texto guardado desde la transcripción.")
        portal.click_response(page, page.locator("#editorial-save"), route, "PUT", 200)
        saved = capacity.facts(page, route)
        portal.require(saved["selection_origin"] == origin and saved["revision"] == initial["revision"] + 1,
                       "ux04_revision_keeps_transcript_provenance")
        portal.logout(page)

    with portal.browser_page(browser) as page:
        progressive.owned(page, owner, args.commit)
        page.on("request", observe_provider)
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(portal.PUBLIC + f"/?job={job}#editorial")
        page.locator("#editorial-drafts").select_option(draft)
        form = page.locator("#editorial-draft-form")
        form.get_by_role("button", name="Fragmento", exact=True).press("Enter")
        page.locator("#editorial-preview-start").click()
        page.wait_for_function("""() => {
            const video = document.querySelector('#editorial-source');
            return video.readyState >= 2 && video.videoWidth && video.currentTime > .15 && !video.error;
        }""")
        page.locator("#editorial-source").evaluate("video => video.pause()")
        form.get_by_role("button", name="Subtítulos", exact=True).press("Enter")
        page.wait_for_function("() => document.querySelector('#editorial-cues textarea')?.value === 'Texto guardado desde la transcripción.'")
        portal.require(capacity.facts(page, route) == saved
                       and page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "ux04_narrow_reopens_saved_revision")
        form.locator("..").evaluate("grid => grid.scrollIntoView({block: 'start'})")
        page.screenshot(path=args.report.parent / "ux04-editor-390.png", animations="disabled")
        page.get_by_role("link", name="Volver a la selección en Transcripción").press("Enter")
        page.wait_for_function("""([version, first, last]) => {
            const text = document.querySelector('#transcript-text');
            const selected = [...text.querySelectorAll('.transcript-selected')];
            return text.dataset.version === version && selected.at(0)?.dataset.transcriptUnit === first
                && selected.at(-1)?.dataset.transcriptUnit === last;
        }""", arg=[version, *ends])
        report["step"] = "ux04_review_topic_and_export_transcript_revision"
        open_project_section(page, "#editorial")
        page.locator("#editorial-brief").fill("Consejos del tramo narrado")
        portal.click_response(page, page.locator("#editorial-preview-button"),
                              f"/jobs/{job}/selections/preview", "POST", 200)
        page.locator("#editorial-consent-panel").wait_for()
        portal.require(page.locator("#editorial-run").is_disabled() and not provider_posts,
                       "ux04_topic_preview_reaches_consent_without_provider_post")
        page.locator("#editorial-consent-panel").evaluate("node => node.scrollIntoView({block: 'start'})")
        page.screenshot(path=args.report.parent / "ux04-topic-390.png", animations="disabled")
        approved = portal.start_editorial_export(page, job, saved)
        report["export"] = portal.fetch_editorial_export(page, job, saved, approved, args.report.parent, check_pixels=False)
        portal.require(not provider_posts, "ux04_no_new_provider_calls")
        portal.logout(page)

    with portal.browser_page(browser) as page:
        progressive.owned(page, outsider, args.commit)
        page.goto(portal.PUBLIC + f"/?job={job}#transcript-editor")
        portal.require(portal.browser_get(page, route)["status"] == 404, "ux04_outsider_cannot_read_draft")
        portal.logout(page)

    report.update(transcript_origin=origin, draft_revision=saved["revision"], provider_posts=0)
    portal.check(report, "ux04_context_keyboard_and_mobile")
    portal.check(report, "ux04_word_timing_selection_reopened_and_exported")
    portal.check(report, "ux04_topic_consent_review_and_private_project_boundary")
