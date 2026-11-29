"""Verify the accepted E04 runtime and recover its exact previous configuration."""

import argparse
import json
from pathlib import Path
import re

from scripts.int_hito_c_styles_evidence import native_report


BASE = "a38a5a36969dd4fc187a3582a8049b1fbc338194"
RUN = "46203995220"
ARTIFACT = "15287279340"
ARCHIVE_SHA256 = "a6b68a5cc87c29b29e685ad7883845db48e1f434a0fc012151e60026c48f6782"
FILES = {
    "after-rollout.json": "be68b35a6ea78dc6091a91a9796c76e2ff6370c8da9d35660f1716f9146a5168",
    "e04-active-worker.json": "1d7800aeea3b915b8abdc7f49f2b28d954b661911343a32a850a1480645c00f9",
    "e04-active-migrator.json": "2e4767626d9136190800a0a060e3edb74b702ef78e617ea3575c870369fe3647",
    "browser-e04.json": "8f2d11632196908c1ce348a3416caa392fb3e46ee7a97e72199aad245cbd70d2",
    "browser-e04-worker-cold.json": "40367d1d22b2f6b72067e5b6cdd3749cd47e79a293456f0f6f1804339b92ef0d",
    "browser-e04-worker-reuse.json": "3c00ab55fff682555a7b7981b030c718286147e5ca7f0ccc799d186e2356540b",
}
REGISTRY = "us-central1-docker.pkg.dev/clipforgebeta2/clipforge-int/"
WEB = REGISTRY + "beta-web@sha256:c234c81a12d6d11c83c4a0ded98c9cdce6f355fe682c837c7b25a530cc2897b9"
WORKER = REGISTRY + "beta-worker@sha256:cbc302240935f548412745bfbc473555b9452e9805da5eeaa159e2b15135856c"
REVISIONS = {"frontend": "clipforge-int-beta-00079-qhm", "api": "clipforge-int-beta-api-00080-sml"}
TRIAL = "e8307db2f74e26ddf0e251ffbf3c04e63d05f231"
TRIAL_FILES = {
    "browser-e04-worker-cold.json": "18bd81162ec4e307a50b0399918cc7c4e359009b00b7f067a6abab409ded7ee2",
    "browser-e04-worker-reuse.json": "b6e60abb074e07c646ba5e87a870c5ec2cab0a974b1818c13e44994ef96682bc",
    "c05-reuse-before-cold.json": "3f0e93a1be3a6ed76f99204649e101dc3a380db0fdaff15e8f404e43bb2abd96",
    "c05-reuse-before-warm.json": "fb7f83520673afbcb155c35b09db93318390eeddb68d0fecd4d331a979438608",
}
TRIAL_SOURCE = {
    "github_run_id": 46212127633, "artifact_id": 15290762490, "artifact_name": "hito-b-int-46212127633-1",
    "artifact_sha256": "ebcaaaf312515ca1bd64f56a06cd994acdb46816170569d2d239f0052dd8c6fc",
    "raw_reports_sha256": TRIAL_FILES,
    "admin_collector_sha256": "23c5055cbf39f962d97aff157af9faff0968083d28fc08e921a94ecf05a7a794",
}
TRIAL_AUDIT_SHA256 = "4aae9cc6c1a4a20c15768fab069fd7931dcba11e18805c1b6cc51c41aff815be"


def verify_trial(root):
    audit = native_report(Path("config"), "int-c05-worker-audit.json", TRIAL_AUDIT_SHA256)
    cold, warm, inventory_cold, inventory_warm = (native_report(root, name, digest)
                                                  for name, digest in TRIAL_FILES.items())
    if (audit["schema"] != "clipforge-int-worker-comparison-2" or audit["commit"] != TRIAL
            or audit["source"] != TRIAL_SOURCE or audit["promotion"]["status"] != "ready_for_release_checks"
            or not audit["comparison"]["warm_window_effect_verified"]
            or not audit["comparison"]["expiry"]["verified"]
            or cold["status"] != "passed" or warm["status"] != "passed"
            or any(row["commit"] != TRIAL for row in (cold, warm, inventory_cold, inventory_warm))):
        raise ValueError("El ensayo anterior de reutilización no coincide con la auditoría")
    return {"status": "passed", "commit": TRIAL, "audit_sha256": TRIAL_AUDIT_SHA256,
            "source": TRIAL_SOURCE, "comparison": audit["comparison"]}


def verify(root, commit):
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or commit == BASE:
        raise ValueError("C05 requiere el commit de su propia candidata")
    rollout, active, migrator, browser, cold, warm = (native_report(root, name, digest) for name, digest in FILES.items())
    worker = active["worker_configuration"]
    if (rollout["commit"] != BASE or rollout["web_image"] != WEB or rollout["migrator_image"] != WEB
            or rollout["worker_image"] != WORKER
            or {name: rollout[f"{name}_revision"] for name in REVISIONS} != REVISIONS
            or worker != {**rollout["worker_configuration"], "reuse_seconds": 0}
            or worker != {"generation": 113, "cpu": "4", "memory": "4Gi", "reuse_seconds": 0,
                          "task_count": 1, "parallelism": 1, "timeout_seconds": 1200, "max_retries": 0}
            or rollout["editorial"] != {"provider": "openai", "model": "gpt-6-luna", "timeout": "40",
                                       "daily_limit": 100, "key_version": "1", "api_daily_limit": 100}
            or migrator["image"] != WEB or migrator["generation"] != 93
            or migrator["args"] != ["-m", "app.cloud.migrate_beta"]):
        raise ValueError("La configuración base no coincide con E04")
    if (browser["phase"] != "e04" or browser["status"] != "passed" or browser["commit"] != BASE
            or browser["revisions"] != REVISIONS or browser["url"] != rollout["public_url"]
            or browser["provider_usage"] != {"calls": 0, "reservations": 0, "responses": 0}
            or any(case["commit"] != BASE or case["status"] != "passed" for case in (cold, warm))):
        raise ValueError("Los recibos del portal no corresponden a E04")
    return {
        "schema": "clipforge-int-c05-formats-baseline-1", "status": "passed", "target_commit": commit,
        "baseline": {**rollout, "worker_source": BASE, "migrator_source": BASE,
                     "worker_cpu": worker["cpu"], "worker_memory": worker["memory"]},
        "worker_configuration": worker, "migrator_configuration": migrator,
        "pinned": {"run_id": RUN, "artifact_id": ARTIFACT, "archive_sha256": ARCHIVE_SHA256, "files_sha256": FILES},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--trial-source", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    result = verify(args.source, args.commit)
    result["worker_trial"] = verify_trial(args.trial_source)
    with args.receipt.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
