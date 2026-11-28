"""Verify the exact accepted E03 application, worker and migrator receipts."""

import argparse
import json
from pathlib import Path
import re

from scripts.int_hito_c_styles_evidence import native_report


BASE = "33f565b9c7d345a46f92a447f70a5bc106fea177"
RUN = "46195314006"
ARTIFACT = "15284470857"
ARCHIVE_SHA256 = "4cd6d5e53995db6c556492bbd04e5c7f7d420c39857e7965e42017a02e586e75"
FILES = {
    "after-rollout.json": "8d3ab1f852140fa6a8a5c74f4d4fa7416009be9e5868f41cc64fcdce234d1a5d",
    "e03-active-migrator.json": "06eac60a8363c50109c4d303912f4cf1b77739696a5a05e4dade9369b95646fa",
    "browser-e03.json": "af76030ef77bfe1a8309d30de9425eb6ab61a38a875b6bee6368771c2b749086",
    "e03-worker-startup.json": "b8d8197681c83038578915467e4adfc64204ed481ee4ffd9f7ef4ca8b011e291",
}
REGISTRY = "us-central1-docker.pkg.dev/clipforgebeta2/clipforge-int/"
WEB = REGISTRY + "beta-web@sha256:6e53f3b00f2a176d46f30d3c2d84d02827d9ba01ae1004a52865bbb20e30e643"
WORKER = REGISTRY + "beta-worker@sha256:3708a8cb7799941565901d3fc75f86fd7ea4c81f732d634291be663bd07281d4"
REVISIONS = {"frontend": "clipforge-int-beta-00077-7bg", "api": "clipforge-int-beta-api-00078-l4k"}


def verify(root, commit):
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or commit == BASE:
        raise ValueError("E04 requiere el commit de su propia candidata")
    rollout, migrator, browser, startup = (native_report(root, name, digest) for name, digest in FILES.items())
    worker = rollout["worker_configuration"]
    editorial = rollout["editorial"]
    if (rollout["commit"] != BASE or rollout["web_image"] != WEB or rollout["migrator_image"] != WEB
            or rollout["worker_image"] != WORKER or worker["generation"] != 106
            or (worker["cpu"], worker["memory"]) != ("4", "4Gi")
            or any(rollout[f"{name}_revision"] != value for name, value in REVISIONS.items())
            or editorial != {"provider": "openai", "model": "gpt-6-luna", "timeout": "40", "daily_limit": 100,
                             "key_version": "1", "api_daily_limit": 100}
            or migrator["generation"] != 88 or migrator["image"] != WEB
            or migrator["args"] != ["-m", "app.cloud.migrate_beta"]
            or migrator["service_account"] != "clipforge-migrate-int@clipforgebeta2.iam.gserviceaccount.com"):
        raise ValueError("La base difiere del despliegue aceptado de E03")
    subject = browser["startup_subject"]
    receipt = subject["receipt"]
    claim = startup["current_e03"]
    if (browser["phase"] != "e03" or browser["status"] != "passed" or browser["commit"] != BASE
            or browser["revisions"] != REVISIONS or browser["url"] != rollout["public_url"]
            or browser["provider_usage"] != {"calls": 0, "reservations": 0, "responses": 0}
            or startup["status"] != "measured" or startup["commit"] != BASE or claim["job_id"] != subject["job_id"]
            or receipt["kind"] != "pause_render" or claim["execution"] != receipt["startup"]["execution"]
            or any(claim[name] != receipt[name] for name in ("task_id", "fence"))):
        raise ValueError("La aceptación y la ejecución real de E03 difieren de la base")
    return {
        "schema": "clipforge-int-e04-baseline-1", "status": "passed", "target_commit": commit,
        "baseline": {**rollout, "worker_source": BASE, "migrator_source": BASE,
                     "worker_cpu": worker["cpu"], "worker_memory": worker["memory"]},
        "worker_configuration": worker, "migrator_configuration": migrator,
        "pinned": {"run_id": RUN, "artifact_id": ARTIFACT, "archive_sha256": ARCHIVE_SHA256, "files_sha256": FILES},
        "e03_claim": claim,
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
