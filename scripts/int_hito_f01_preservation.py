"""Carry a creator-approved pause edit and audio track through the live F01 check."""
import hashlib
from fractions import Fraction
from math import ceil
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from app.audio_review import _audio_packets, _probe, _streams, _track_times
from app.render import CUT_FRAME_RATE, run_ffmpeg
from scripts import int_hito_b_browser as portal
from scripts import int_hito_c_logos_browser as logos
from scripts import int_hito_d02_browser as editor


PUBLICATION = {"title": "Escena sobre el puente con narración",
               "description": "Fragmento de Tears of Steel con la narración de prueba. Créditos en la muestra.",
               "hashtags": ["#Cine", "#Encuadre"]}
LOGO_RGB = (21, 209, 191)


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


def _ready(page, path, *, export_id=None):
    deadline = monotonic() + 480
    while True:
        response = _get(page, path)
        if export_id is None:
            item = response
        else:
            item = next((entry for entry in response["exports"] if entry["id"] == export_id), None)
            portal.require(item is not None, "f01_preservation_export_missing")
        if item["status"] == "completed":
            return item
        portal.require(item["status"] in {"queued", "validating", "running", "rendering"} and monotonic() < deadline,
                       f"f01_preservation_render_failed_{item.get('error_code') or item['status']}")
        page.wait_for_timeout(750)


def _export(page, root, identity):
    # Only the public export list provides both the status and the archive selection.
    ready = _ready(page, root + "/exports", export_id=identity)
    selection = ready.get("archive_selection")
    portal.require(isinstance(selection, str) and selection.startswith(f"export:{identity}:"),
                   "f01_preservation_export_selection")
    return ready


def approved_source(page, job_id, _selection, case):
    """Use the existing creator endpoints for both approvals and exact export pins."""
    root = f"/jobs/{job_id}"
    with TemporaryDirectory(prefix="clipforge-f01-logo-") as scratch:
        path = Path(scratch) / "approved-logo.png"
        logos.png(path, LOGO_RGB)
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


def _frame_clock(path, scratch):
    video, audio, duration = _streams(path, scratch / "tracks.json")
    clock, _, _ = _track_times(video)
    rows = _probe(path, scratch / "frames.json", "-select_streams", "v:0", "-show_frames",
                  "-show_entries", "frame=best_effort_timestamp")["frames"]
    return video, _track_times(audio), duration, tuple(row["best_effort_timestamp"] * clock for row in rows)


def _logo_pixels(path, scratch, width, height, placement, at):
    # The uploaded PNG is 40x80. Its right half switches from full to half
    # alpha halfway down. Compare the decoded colors with adjacent clear pixels.
    size = round(min(width, height) * placement["size"] / 100)
    margin = round(min(width, height) * placement["margin"] / 100)
    left, top = width - margin - size // 2, margin
    edge = left + size // 4
    pixels = scratch / "logo.rgb"
    run_ffmpeg("-ss", f"{at:.6f}", "-protocol_whitelist", "file,pipe", "-i", path,
               "-vf", f"crop=32:{size}:{edge - 16}:{top}:exact=1", "-frames:v", 1,
               "-pix_fmt", "rgb24", "-f", "rawvideo", "-threads", 1, pixels)
    data = pixels.read_bytes()
    portal.require(len(data) == 32 * size * 3, "f01_downloaded_logo_frame")

    def average(left, top):
        offsets = [3 * (y * 32 + x) for y in range(top, top + size // 4) for x in range(left, left + 8)]
        return [sum(data[index + channel] for index in offsets) / len(offsets) for channel in range(3)]

    samples = []
    for y, alpha in ((size // 8, 1), (5 * size // 8, .5)):
        background, draw = average(4, y), average(20, y)
        opacity = alpha * placement["opacity"] / 100
        expected = [base + opacity * (color - base) for base, color in zip(background, LOGO_RGB, strict=True)]
        samples.append({
            "background": [round(value, 1) for value in background],
            "logo": [round(value, 1) for value in draw],
            "error": round(max(abs(a - b) for a, b in zip(draw, expected, strict=True)), 1),
            "contrast": round(max(abs(a - b) for a, b in zip(draw, background, strict=True)), 1),
        })
    return samples


def verify_preserved(page, job, source, target, directory, evidence):
    root = f"/jobs/{job}"
    paused, audio = source["pause_origin"], source["audio_origin"]
    origin = target["person_follow_origin"]
    plan = paused["plan"]
    portal.require(target["pause_origin"] == paused and target["audio_origin"] == audio
                   and target["logo"] == source["logo"] and target["cues"] == source["cues"]
                   and origin["timeline"] == {"kind": "pauses", "plan": plan}
                   and origin["source_selection"] == source["archive_selection"]
                   and origin["original"]["generation"] == paused["source_generation"],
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
        source_video, source_audio_clock, source_duration, source_frames = _frame_clock(original_video, scratch)
        follow_video, follow_audio_clock, follow_duration, follow_frames = _frame_clock(rendered_video, scratch)
        rate = CUT_FRAME_RATE
        expected_frames = tuple(Fraction(index, rate) for index in range(ceil(Fraction(str(plan["duration"])) * rate)))
        seam_frames = [Fraction(str(row["output_start"])) for row in plan["kept"][1:]]
        portal.require(source_audio_clock == follow_audio_clock and abs(source_duration - follow_duration) <= Fraction(1, rate)
                       and source_frames == follow_frames == expected_frames
                       and seam_frames and all(seam in follow_frames for seam in seam_frames),
                       "f01_downloaded_pause_and_audio_clocks")
        visual = {}
        for label, video, track in (("approved", original_video, source_video), ("followed", rendered_video, follow_video)):
            visual[label] = []
            for at in (.65, float(seam_frames[0]) + .35):
                visual[label].append(_logo_pixels(video, scratch, track["width"], track["height"], target["logo"], at))
            portal.require(all(full["error"] <= 30 and half["error"] <= 30
                               and full["contrast"] >= 34 and half["contrast"] >= 14
                               for full, half in visual[label]), "f01_downloaded_logo_position_color_and_alpha")
            run_ffmpeg("-ss", "0.65", "-protocol_whitelist", "file,pipe", "-i", video, "-frames:v", 1,
                       "-threads", 1, "-update", 1, evidence / f"f01-approved-edits-{label}-logo.png")
        mp4_hashes = {label: portal.digest_of(video) for label, video in (
            ("approved", original_video), ("followed", rendered_video),
        )}
    archive = target["archive_selection"]
    saved = source["f01_test_publication"]
    reused = editor.browser_post_json(page, root + "/publication/reuse", {
        "selection": archive, "revision": 0, "source_selection": source["archive_selection"],
        "source_revision": saved["revision"],
    })
    portal.require(reused["status"] == 200 and all(
        reused["body"][key] == value for key, value in PUBLICATION.items()), "f01_explicit_same_content_publication_reused")
    return {"pause_segments": len(plan["kept"]), "seams_seconds": [float(at) for at in seam_frames],
            "video_frames": len(follow_frames), "approved_audio_packets": len(clock),
            "logo_preserved": True, "logo_pixels": visual, "mp4_sha256": mp4_hashes,
            "subtitles_sha256": hashes, "publication_reused": True}
