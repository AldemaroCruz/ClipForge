"""Verify the accepted E02 rollback and startup reports before deploying E03."""

import argparse
import json
from pathlib import Path
import re

from scripts.int_hito_c_styles_evidence import native_report
from scripts.int_hito_e02_startup import subject


BASE = "a0d5a7c83f7c93f9c71136e054c7dde73c5b05ca"
RUN = "46180247040"
ARTIFACT = "15277508441"
ARCHIVE_SHA256 = "c7c9cd48d522208edfe62ae8ac8c2a7c1d9717a9c1b66aaccb59903ccb3c81ce"
FILES = {
    "after-rollout.json": "d85f50f6594706bfb15a142bd77d1188fd4d2f84372e89b07fbda1adfdb422ac",
    "browser-e02.json": "286299f3d9c4ed89798eb04c2b539257cd49da3c0b773d6953fe509144cc6ecd",
    "e02-worker-startup.json": "376041c051a93c5c08acd45ee0699dd7cfa27c1ff48802424130449817d0fdc7",
}
REGISTRY = "us-central1-docker.pkg.dev/clipforgebeta2/clipforge-int/"
WEB_IMAGE = REGISTRY + "beta-web@sha256:a33d9105a8fc5e8d7ea3680d2fc67d3dd5b88ca58776cb55e50310a81f757741"
WORKER_IMAGE = REGISTRY + "beta-worker@sha256:d2072be331c503ff220c67f2ed21c9de9ad88b96f6405e5eaa1dec584db7d5e1"
REVISIONS = {"frontend": "clipforge-int-beta-00073-tlz", "api": "clipforge-int-beta-api-00074-t6v"}
WORKER = {"generation": 95, "task_count": 1, "parallelism": 1, "timeout_seconds": 1200,
          "max_retries": 0, "cpu": "4", "memory": "4Gi"}
EDITORIAL = {"provider": "openai", "model": "gpt-6-luna", "timeout": "40", "daily_limit": 100,
             "key_version": "1", "api_daily_limit": 100}
CHECKS = {
    "private_api_invoker_required_and_public_database_healthy",
    "normal_user_role_and_csrf",
    "e02_reused_prior_es_en_exact_content_review_manual_term_correction_and_return_to_original",
    "e02_real_en_es_translation_remains_separate_from_manual_late_race",
    "e02_saved_variants_reopen_static_and_render_exact_boundaries_and_original_audio",
    "e02_original_assets_and_publication_explicitly_pinned_in_mixed_zip",
    "e02_other_accounts_and_deleted_projects_denied",
}


def verify(root, commit):
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or commit == BASE:
        raise ValueError("E03 requiere el commit de su propia candidata")
    rollout, browser, startup = (native_report(root, name, digest) for name, digest in FILES.items())
    if (rollout["commit"] != BASE
            or {layer: rollout[f"{layer}_revision"] for layer in REVISIONS} != REVISIONS
            or rollout["web_image"] != WEB_IMAGE or rollout["migrator_image"] != WEB_IMAGE
            or rollout["worker_image"] != WORKER_IMAGE
            or rollout["worker_configuration"] != WORKER or rollout["editorial"] != EDITORIAL):
        raise ValueError("La base fijada difiere del despliegue verificado de E02")
    approved = {row["name"] for row in browser["checks"] if row["status"] == "passed"}
    if (browser["schema"] != "clipforge-int-hito-b-browser-1" or browser["phase"] != "e02"
            or browser["status"] != "passed" or browser["commit"] != BASE or browser["revisions"] != REVISIONS
            or browser["url"] != rollout["public_url"] or not CHECKS <= approved
            or browser["usage"] != {"reservations": 1, "calls": 1, "responses": 1}
            or browser["usage_across_runs"] != {"reservations": 2, "calls": 2, "responses": 2}):
        raise ValueError("La aceptación de E02 no corresponde al despliegue fijado")
    reference = subject(browser["startup_subject"])
    worker = reference["receipt"]
    if (startup["schema"] != "clipforge-int-e02-worker-startup-1" or startup["commit"] != BASE
            or startup["current_e02"]["job_id"] != reference["job_id"] or worker["kind"] != "export"
            or any(startup["current_e02"][name] != worker[name] for name in ("task_id", "fence"))
            or startup["current_e02"]["execution"] != worker["startup"]["execution"]):
        raise ValueError("El arranque archivado no pertenece a la exportación aceptada de E02")
    return {
        "schema": "clipforge-int-e03-baseline-1", "target_commit": commit, "status": "passed",
        "baseline": {**rollout, "worker_source": BASE, "worker_cpu": WORKER["cpu"], "worker_memory": WORKER["memory"],
                     "migrator_source": BASE},
        "worker_configuration": rollout["worker_configuration"],
        "pinned": {"run_id": RUN, "artifact_id": ARTIFACT, "archive_sha256": ARCHIVE_SHA256, "files_sha256": FILES},
        "e02_startup": reference,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    receipt = verify(args.source, args.commit)
    with args.receipt.open("x", encoding="utf-8") as output:
        json.dump(receipt, output, ensure_ascii=False, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
