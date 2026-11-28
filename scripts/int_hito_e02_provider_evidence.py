"""Verify the exact protected ES→EN receipt before continuing E02 acceptance."""

import argparse
import hashlib
import json
from pathlib import Path

from app import translation_fixture as sample
from scripts import int_hito_b_browser as portal
from scripts import int_hito_e02_browser as e02


MODEL = "gpt-6-luna"
FILES = {
    "after-rollout.json": "5c5b87145d01dd9fa5a92eba787a52a5183036e278191b88b685739d3f0c5a8b",
    "e02-consent-es-en.png": "435e35a8a67c89eba1f36cfe055b5b18b7ae60557d27094ba6fdd94019c82c79",
}
USAGE = {"reservations": 1, "calls": 1, "responses": 1}


def exact_file(directory, filename):
    path = directory / filename
    portal.require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 128 * 1024,
                   "e02_prior_artifact_exact_regular_file")
    contents = path.read_bytes()
    expected = sample.E02_REPLAY["report_sha256"] if filename == "browser-e02.json" else FILES[filename]
    portal.require(hashlib.sha256(contents).hexdigest() == expected, "e02_prior_artifact_exact_sha256")
    return contents


def verify(source):
    portal.require(source.is_dir() and not source.is_symlink(), "e02_prior_artifact_directory")
    browser = json.loads(exact_file(source, "browser-e02.json"))
    rollout = json.loads(exact_file(source, "after-rollout.json"))
    portal.require(exact_file(source, "e02-consent-es-en.png").startswith(b"\x89PNG\r\n\x1a\n"),
                   "e02_prior_visible_consent_image")
    binding = sample.E02_REPLAY
    expected_revisions = {"api": rollout["api_revision"], "frontend": rollout["frontend_revision"]}
    portal.require(browser["schema"] == "clipforge-int-hito-b-browser-1" and browser["phase"] == "e02"
                   and browser["status"] == "failed" and browser["commit"] == rollout["commit"] == binding["source_commit"]
                   and browser["revisions"] == expected_revisions
                   and browser["fixture"]["sha256"] == binding["video_sha256"] and browser["usage"] == USAGE
                   and browser["failure"] == "e02_explains_static_translation_without_offer_to_realign_original_audio"
                   and browser["step"] == "e02_es_en_review_generate_correct_and_return_to_original"
                   and {"name": "normal_user_role_and_csrf", "status": "passed"} in browser["checks"],
                   "e02_prior_native_provider_attempt_had_only_a_later_browser_failure")
    portal.require(browser["fixture"]["spans"] == {key: list(value) for key, value in sample.SPAN.items()}
                   and browser["fixture"]["language"] == "mul" and rollout["editorial"]["daily_limit"] == 100
                   and rollout["editorial"]["provider"] == "openai" and rollout["editorial"]["model"] == MODEL
                   and set(browser["translations"]) == {binding["provider_run_id"]},
                   "e02_prior_exact_int_fixture_and_one_real_translation")
    item = browser["translations"][binding["provider_run_id"]]
    descriptor = item["source"]
    expected_cues = [{"id": f"c{index}", **cue} for index, cue in enumerate(sample.cues("es"), 1)]
    portal.require(item["id"] == binding["provider_run_id"] and item["status"] == "completed"
                   and item["source_language"] == item["audio_language"] == "es" and item["target_language"] == "en"
                   and item["provider"] == "openai" and item["model"] == MODEL
                   and item["provider_models_received"] == [MODEL] and item["source_cues"] == expected_cues
                   and all(item[key] == 1 for key in e02.USAGE_KEYS.values())
                   and descriptor == {"kind": "draft", "id": descriptor["id"], "revision": 2,
                                      "start": 4, "end": 19, "title": sample.TITLES["es"], "audio_language": "es",
                                      "subtitle_language": "es", "cue_count": 3}
                   and portal.ID.fullmatch(descriptor["id"]), "e02_prior_real_es_en_provider_and_exact_source_revision")
    e02.ensure_fidelity(item)
    text = json.dumps([cue["text"] for cue in item["cues"]], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    portal.require(hashlib.sha256(text).hexdigest() == sample.E02_REPLAY_TEXT_SHA256, "e02_prior_exact_reviewed_texts")
    return {"schema": e02.REUSE_SCHEMA, "status": "passed", "replay": binding, "source": descriptor,
            "source_cues": item["source_cues"], "cues": item["cues"], "original_usage": USAGE,
            "provider": item["provider"], "model": item["model"],
            "provider_models_received": item["provider_models_received"], "original_provider_usage": item["usage"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    value = verify(args.source)
    portal.shared_http.write_new(args.output, value)


if __name__ == "__main__":
    main()
