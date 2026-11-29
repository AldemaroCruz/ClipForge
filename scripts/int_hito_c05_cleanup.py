"""Recover the three synthetic C05 owners recorded by the interrupted rollout."""

from hashlib import sha256
import json
from pathlib import Path
import re
import secrets

from app.pause_fixture import NAME as FIXTURE_NAME
from scripts import int_hito_b_browser as portal


PREPARE_RUN = "46212127633"
PREPARE_REPORT = "browser-c05-formats-prepare.json"
PREPARE_SHA256 = "e0d0475dcce8dbcfabbaf9e009db3cd98647a500d0df9d1e0e4d0a2034cc7967"
PREPARE_COMMIT = "a38a5a36969dd4fc187a3582a8049b1fbc338194"
PREPARE_REVISIONS = {"frontend": "clipforge-int-beta-00079-qhm", "api": "clipforge-int-beta-api-00080-sml"}
ORIENTATIONS = ("horizontal", "vertical", "horizontal")


def prepared_subjects(path):
    path = Path(path)
    portal.require(path.name == PREPARE_REPORT, "c05_recovery_prepare_report_name")
    raw = portal.shared_http.read_private(path, 8192)
    portal.require(sha256(raw).hexdigest() == PREPARE_SHA256, "c05_recovery_prepare_report_digest")
    evidence = json.loads(raw)
    portal.require(evidence["schema"] == portal.SCHEMA and evidence["url"] == portal.PUBLIC
                   and evidence["phase"] == "c05-formats-prepare" and evidence["status"] == "passed"
                   and evidence["commit"] == PREPARE_COMMIT and evidence["revisions"] == PREPARE_REVISIONS,
                   "c05_recovery_prepare_provenance")
    checks = {row["name"] for row in evidence["checks"] if row["status"] == "passed"}
    portal.require({"private_api_invoker_required_and_public_database_healthy",
                    "c05_two_original_orientations_without_asr"} <= checks, "c05_recovery_prepare_checks")
    subjects = evidence["subjects"]
    portal.require(len(subjects) == len(ORIENTATIONS), "c05_recovery_prepare_subject_count")
    for slot, (subject, orientation) in enumerate(zip(subjects, ORIENTATIONS, strict=True), start=1):
        portal.require(set(subject) == {"slot", "owner_id", "job_id", "source_sha256", "orientation"}
                       and subject["slot"] == slot and subject["orientation"] == orientation
                       and portal.ID.fullmatch(subject["owner_id"]) and portal.ID.fullmatch(subject["job_id"])
                       and portal.SHA256.fullmatch(subject["source_sha256"]), "c05_recovery_prepare_subject_identity")
    for field, list_name in (("owner_id", "synthetic_owners"), ("job_id", "synthetic_projects")):
        identifiers = [subject[field] for subject in subjects]
        portal.require(len(set(identifiers)) == len(subjects) and evidence[list_name] == identifiers,
                       "c05_recovery_prepare_subjects_match_receipt")
    return subjects


def targets(page, subjects, *, active):
    result = portal.browser_get(page, "/auth/users")
    portal.require(result["status"] == 200 and isinstance(result["body"], dict)
                   and isinstance(result["body"].get("users"), list), "c05_recovery_admin_user_list")
    selected = []
    for subject in subjects:
        matches = [row for row in result["body"]["users"] if row.get("id") == subject["owner_id"]]
        portal.require(len(matches) == 1 and isinstance(matches[0].get("username"), str)
                       and portal.ACCOUNT.fullmatch(matches[0]["username"])
                       and matches[0]["is_admin"] is False, "c05_recovery_only_synthetic_normal_owner")
        portal.require(matches[0]["is_active"] is active, "c05_recovery_target_active_state")
        selected.append(matches[0])
    portal.require(len({row["username"] for row in selected}) == len(selected), "c05_recovery_distinct_synthetic_accounts")
    return selected


def issue_code(page, owner_id, current_password):
    result = page.evaluate("""async ([path, password]) => {
        const auth = window.ClipForgeAuth;
        const response = await auth.fetch(path, auth.payload({current_password: password}));
        if (response.status !== 201 || response.headers.get('Cache-Control') !== 'no-store') return null;
        return (await response.json()).recovery_code;
    }""", [f"/auth/admin/users/{owner_id}/recovery", current_password])
    portal.require(isinstance(result, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", result),
                   "c05_recovery_one_time_code_not_issued")
    return result


def recover_owner(page, user, code, commit):
    password = secrets.token_urlsafe(36)
    page.goto(portal.PUBLIC + "/recover", wait_until="domcontentloaded")
    result = page.evaluate("""async ([code, password]) => {
        const outcome = await window.ClipForgeAuth.recover(code, password);
        return outcome.status === 'password_recovered' && outcome.login_required === true;
    }""", [code, password])
    portal.require(result is True and portal.browser_get(page, "/auth/me")["status"] == 401,
                   "c05_recovery_explicit_login_required")
    portal.login(page, {"username": user["username"], "password": password}, commit)
    result = portal.browser_get(page, "/auth/me")
    principal = result["body"].get("user") if isinstance(result["body"], dict) else None
    portal.require(result["status"] == 200 and isinstance(principal, dict) and principal["id"] == user["id"]
                   and principal["username"] == user["username"] and principal["is_admin"] is False
                   and principal["is_active"] is True, "c05_recovery_recovered_owner_identity")


def verify_projects(page, expected):
    result = portal.browser_get(page, "/projects?limit=2")
    payload = result["body"]
    portal.require(result["status"] == 200 and isinstance(payload, dict) and payload.get("total") == len(expected)
                   and [project["id"] for project in payload["projects"]] == expected,
                   "c05_recovery_only_recorded_project_visible")


def retire_project(page, subject):
    identity = subject["job_id"]
    path = "/jobs/" + identity
    deletion_path = path + "/deletion"
    detail = portal.browser_get(page, path)
    if detail["status"] == 404:
        outcome = {"result": "previous_tombstone"}
    else:
        project = detail["body"]
        portal.require(detail["status"] == 200 and isinstance(project, dict) and project.get("id") == identity
                       and project.get("pilot") is True and project.get("source_filename") == FIXTURE_NAME,
                       "c05_recovery_verified_synthetic_project")
        verify_projects(page, [identity])
        if "fixture_sha256" in project:
            portal.require(project["fixture_sha256"] == subject["source_sha256"], "c05_recovery_fixture_digest")
        requested = portal.browser_post(page, deletion_path, {})
        portal.require(requested["status"] == 202 and requested["id"] == identity,
                       "c05_recovery_logical_deletion_requested")
        outcome = {"result": "tombstoned_now", "fixture_sha256_checked": "fixture_sha256" in project}
    marker = portal.browser_get(page, deletion_path)
    portal.require(marker == {"status": 200, "body": {"id": identity, "status": "deleted"}}
                   and portal.browser_get(page, path)["status"] == 404, "c05_recovery_logical_tombstone_confirmed")
    verify_projects(page, [])
    return outcome


def recover(browser, args, admin, report):
    report["step"] = "c05_recovery_validate_old_receipt"
    subjects = prepared_subjects(args.c05_cleanup_evidence)
    report.update(recovered_prepare_run=PREPARE_RUN, recovered_prepare_sha256=PREPARE_SHA256,
                  synthetic_owners=[subject["owner_id"] for subject in subjects],
                  synthetic_projects=[subject["job_id"] for subject in subjects],
                  synthetic_projects_logically_deleted=0, synthetic_accounts_deactivated=0, project_outcomes=[])
    with portal.browser_page(browser) as admin_page:
        report["step"] = "c05_recovery_validate_admin_and_targets"
        portal.login(admin_page, admin, args.commit)
        users = targets(admin_page, subjects, active=True)
        for subject, user in zip(subjects, users, strict=True):
            report["step"] = f'c05_recovery_owner_{subject["slot"]}'
            with portal.browser_page(browser) as page:
                recover_owner(page, user, issue_code(admin_page, user["id"], admin["password"]), args.commit)
                report["step"] = f'c05_recovery_retire_project_{subject["slot"]}'
                outcome = retire_project(page, subject)
                report["project_outcomes"].append({"job_id": subject["job_id"], **outcome})
                report["synthetic_projects_logically_deleted"] += 1
                portal.logout(page)
        portal.check(report, "c05_recovery_three_owner_scoped_logical_tombstones")
        report["step"] = "c05_recovery_deactivate_exact_synthetic_owners"
        portal.require(targets(admin_page, subjects, active=True) == users, "c05_recovery_owner_directory_changed")
        for user in users:
            retired = portal.browser_post(admin_page, f'/auth/users/{user["id"]}/deactivate', {})
            portal.require(retired["status"] == 200 and retired["id"] == user["id"],
                           "c05_recovery_synthetic_deactivation_confirmed")
            report["synthetic_accounts_deactivated"] += 1
        targets(admin_page, subjects, active=False)
        portal.logout(admin_page)
    portal.check(report, "c05_recovery_verified_three_deactivated_synthetic_owners")
