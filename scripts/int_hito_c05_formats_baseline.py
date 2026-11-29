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
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    with args.receipt.open("x", encoding="utf-8") as output:
        json.dump(verify(args.source, args.commit), output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
