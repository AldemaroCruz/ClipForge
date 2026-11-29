"""Carry a creator-approved pause edit and audio track through the live F01 check."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from app.audio_review import _audio_packets
from scripts import int_hito_b_browser as portal
from scripts import int_hito_c_logos_browser as logos
from scripts import int_hito_d02_browser as editor


PUBLICATION = {"title": "Escena sobre el puente con narración",
               "description": "Fragmento de Tears of Steel con la narración de prueba. Créditos en la muestra.",
               "hashtags": ["#Cine", "#Encuadre"]}


def _get(page, path):
    response = portal.browser_get(page, path)
    portal.require(response["status"] == 200 and response["body"] is not None, "f01_preservation_get")
    return response["body"]


def _write(page, path, body, status, *, key=None, method="POST"):
    response = page.evaluate("""async ({path,body,key,method}) => {
        const auth = window.ClipForgeAuth;
        const options = auth.payload(body);
        options.method = method;
        if (key) options.headers['Idempotency-Key'] = key;
        const response = await auth.fetch(path, options);
        return {status: response.status, body: await response.json()};
    }""", {"path": path, "body": body, "key": key, "method": method})
    portal.require(response["status"] == status, f"f01_preservation_expected_{status}_got_{response['status']}")
    return response["body"]


def _ready(page, path):
    deadline = monotonic() + 480
    while True:
        item = _get(page, path)
        if item["status"] == "completed":
            return item
        portal.require(item["status"] in {"queued", "running", "rendering"} and monotonic() < deadline,
                       f"f01_preservation_render_failed_{item.get('error_code') or item['status']}")
        page.wait_for_timeout(750)


def _export(page, root, identity):
    ready = _ready(page, f"{root}/exports/{identity}")
    ready["archive_selection"] = next(
        row["archive_selection"] for row in _get(page, root + "/exports")["exports"] if row["id"] == identity
    )
    return ready


def approved_source(page, job_id, _selection, case):
    """Use the existing creator endpoints for both approvals and exact export pins."""
    root = f"/jobs/{job_id}"
    with TemporaryDirectory(prefix="clipforge-f01-logo-") as scratch:
        path = Path(scratch) / "approved-logo.png"
        logos.png(path, (21, 209, 191))
        logo = logos.upload_logo(page, path)
    placement = {"id": logo["id"], "revision": logo["revision"], **logos.PLACEMENT}
    clip_duration = case["end"] - case["start"]
    draft = _write(page, root + "/drafts", {
        "title": PUBLICATION["title"], "start": case["start"], "end": case["end"],
        "options": {"burn_subtitles": True, "subtitle_position": "bottom"},
        "cues": [{"start": 0.2, "end": 1.1, "text": "Escena sobre el puente.\nPrimera frase."},
                 {"start": round(clip_duration - 1.2, 3), "end": round(clip_duration - 0.2, 3),
                  "text": "La conversación continúa."}],
        "logo": placement,
    }, 201, key="f01-approved-source")
    raw = _write(page, f"{root}/drafts/{draft['id']}/exports", {"revision": draft["revision"]}, 202)
    saved = _export(page, root, raw["id"])
    chosen = saved["archive_selection"]
    analyze = _write(page, root + "/pause-reviews", {
        "source": {"kind": "export", "id": saved["id"], "revision": int(chosen.rsplit(":", 1)[1])},
    }, 202)
    review_path = f"{root}/pause-reviews/{analyze['id']}"
    review = _ready(page, review_path)
    reference_source = case["start"] + case["reference_time"]
    candidates = [pause for pause in review["candidates"] if pause["start"] > reference_source + 0.25]
    portal.require(bool(candidates), "f01_real_pause_after_reference")
    render = _write(page, review_path + "/renders", {"pause_ids": [candidates[0]["id"]]}, 202)
    render_path = f"{review_path}/renders/{render['id']}"
    _ready(page, render_path)
    paused = _write(page, render_path + "/approve", {}, 200)["saved_export"]
    pause_export = _export(page, root, paused["id"])
    prepared_audio = _write(page, root + "/audio-edits", {
        "source_id": paused["id"], "revision": paused["revision"], "level_volume": True, "reduce_noise": False,
    }, 202)
    audio_path = f"{root}/audio-edits/{prepared_audio['id']}"
    _ready(page, audio_path)
    approved = _write(page, audio_path + "/approve", {}, 200)["saved_export"]
    final = _export(page, root, approved["id"])
    portal.require(final["pause_origin"] == pause_export["pause_origin"] and final["logo"] == placement
                   and final["audio_origin"]["source"]["selection"] == pause_export["archive_selection"],
                   "f01_approved_e03_e04_logo_pins")
    plan = final["pause_origin"]["plan"]
    segment = next(part for part in plan["kept"] if part["source_start"] <= reference_source < part["source_end"])
    adjusted = {**case, "reference_time": round(segment["output_start"] + reference_source - segment["source_start"], 3),
                "expectation": {**case["expectation"], "loss": True}}
    published = _write(page, root + "/publication", {"selection": final["archive_selection"],
                       "revision": 0, "language": "es", **PUBLICATION}, 200, method="PUT")
    final["f01_test_publication"] = published["saved"] if "saved" in published else published
    return final, adjusted


def _file(page, job, identity, suffix, directory):
    path = directory / f"{identity}.{suffix}"
    response = page.request.get(f"{portal.PUBLIC}/jobs/{job}/exports/{identity}/files/clip.{suffix}",
                                timeout=120_000)
    portal.require(response.status == 200, "f01_preservation_download")
    path.write_bytes(response.body())
    return path


def verify_preserved(page, job, source, target, directory):
    root = f"/jobs/{job}"
    paused, audio = source["pause_origin"], source["audio_origin"]
    portal.require(target["pause_origin"] == paused and target["audio_origin"] == audio
                   and target["logo"] == source["logo"] and target["cues"] == source["cues"]
                   and target["person_follow_origin"]["timeline"]["plan"] == paused["plan"],
                   "f01_exact_pause_audio_logo_and_caption_provenance")
    hashes = {}
    with TemporaryDirectory(prefix="clipforge-f01-source-verification-", dir=directory) as temporary:
        scratch = Path(temporary)
        for suffix in ("srt", "vtt"):
            original = _file(page, job, source["id"], suffix, scratch).read_bytes()
            rendered = _file(page, job, target["id"], suffix, scratch).read_bytes()
            portal.require(original == rendered, "f01_exact_subtitle_sidecar")
            hashes[suffix] = hashlib.sha256(rendered).hexdigest()
        original_video = _file(page, job, source["id"], "mp4", scratch)
        rendered_video = _file(page, job, target["id"], "mp4", scratch)
        clock = _audio_packets(original_video, scratch / "original-audio.json")
        portal.require(clock == _audio_packets(rendered_video, scratch / "followed-audio.json"), "f01_exact_e04_audio_packets")
    archive = target.get("archive_selection") or f"export:{target['id']}:1"
    saved = source["f01_test_publication"]
    reused = editor.browser_post_json(page, root + "/publication/reuse", {
        "selection": archive, "revision": 0, "source_selection": source["archive_selection"],
        "source_revision": saved["revision"],
    })
    portal.require(reused["status"] == 200 and all(
        reused["body"][key] == value for key, value in PUBLICATION.items()), "f01_explicit_same_content_publication_reused")
    return {"pause_segments": len(paused["plan"]["kept"]), "approved_audio_packets": len(clock),
            "logo_preserved": True, "subtitles_sha256": hashes, "publication_reused": True}
