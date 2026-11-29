"""Pin the accepted C05 images, browser results, and rollback profile."""

import argparse
import json
from pathlib import Path
import re

from scripts.int_hito_c_styles_evidence import native_report


BASE = "ea2c424bcd17899c1ac292149af8b58791c8bbb8"
RUN = "46215010900"
ARTIFACT = "15292022594"
ARCHIVE_SHA256 = "c46df63dd5f277492bf66811d6db60560a55142d3819ff19bfbf21bd3f0857d1"
FILES = {
    "after-rollout.json": "88af825ebd16f3ea0aca0b64edfa4925d483432f14253077340a661c6639e186",
    "c05-formats-active-worker.json": "938ea21abf8c2a2b5a3fa51d50e82b821891892ef60a0664a6c4fdfa0ee43e05",
    "c05-formats-active-migrator.json": "fd5f6ac06ed3c2a22de3fcfcef9905a228b45d8eec41f951c541ae35db2c2cab",
    "browser-c05-formats.json": "a0a36c4814a4bc36e7aeae83644061e0e3d8958b572c191066b1ca440ba2bf1c",
}
REGISTRY = "us-central1-docker.pkg.dev/clipforgebeta2/clipforge-int/"
WEB = REGISTRY + "beta-web@sha256:26665f87122ef299e16c46de86d5b35f8b4dea7c19f15215382168e1bed0bf04"
WORKER = REGISTRY + "beta-worker@sha256:b5160811eb0d60aec4bfc6f95522a1a6bd9f3ac73f0cca8ae22c1a713dc16f44"
REVISIONS = {"frontend": "clipforge-int-beta-00081-vmm", "api": "clipforge-int-beta-api-00082-frx"}


def verify(source, commit):
    if re.fullmatch(r"[a-f0-9]{40}", commit) is None or commit == BASE:
        raise ValueError("The progressive candidate must have a separate commit")
    rollout, active, migrator, browser = (native_report(source, name, digest) for name, digest in FILES.items())
    worker = active["worker_configuration"]
    if (rollout["commit"] != BASE or rollout["web_image"] != WEB or rollout["migrator_image"] != WEB
            or rollout["worker_image"] != WORKER or active["worker_image"] != WORKER
            or {service: rollout[f"{service}_revision"] for service in REVISIONS} != REVISIONS
            or worker != {**rollout["worker_configuration"], "reuse_seconds": 12}
            or worker != {"generation": 121, "cpu": "4", "memory": "4Gi", "reuse_seconds": 12,
                          "task_count": 1, "parallelism": 1, "timeout_seconds": 1200, "max_retries": 0}
            or rollout["editorial"] != {"provider": "openai", "model": "gpt-6-luna", "timeout": "40",
                                       "daily_limit": 100, "key_version": "1", "api_daily_limit": 100}
            or migrator["image"] != WEB or migrator["generation"] != 98
            or migrator["args"] != ["-m", "app.cloud.migrate_beta"]):
        raise ValueError("C05 runtime and rollback pins disagree")
    if (browser["phase"] != "c05-formats" or browser["commit"] != BASE or browser["status"] != "passed"
            or browser["revisions"] != REVISIONS or browser["url"] != rollout["public_url"]
            or browser["overlapping_native_claims"] is not True):
        raise ValueError("C05 browser acceptance has not been verified")
    return {
        "schema": "clipforge-int-progressive-baseline-1", "status": "passed", "target_commit": commit,
        "baseline": {**rollout, "worker_source": BASE, "migrator_source": BASE, "worker_reuse_seconds": 12,
                     "worker_cpu": worker["cpu"], "worker_memory": worker["memory"]},
        "worker_configuration": worker, "migrator_configuration": migrator,
        "pinned": {"run_id": RUN, "artifact_id": ARTIFACT, "archive_sha256": ARCHIVE_SHA256, "files_sha256": FILES},
    }


def main():
    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument("--source", required=True, type=Path)
    command.add_argument("--commit", required=True)
    command.add_argument("--receipt", required=True, type=Path)
    args = command.parse_args()
    result = verify(args.source, args.commit)
    with args.receipt.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
