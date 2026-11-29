"""Acoustic pause review, shared timeline, and non-destructive clip rendering."""
from array import array
from itertools import groupby
import math
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from .editorial import MAX_CLIP_SECONDS, MIN_CLIP_SECONDS
from .media import probe_media
from .render import CUT_GRID_MS, render_clip, run_ffmpeg
from .subtitles import validate_cues


PLAN_VERSION = 1
RULE_VERSION = 1
MAX_CANDIDATES = 20
PCM_RATE = 16_000
WINDOW_MS = 20
FRAMES_PER_WINDOW = PCM_RATE * WINDOW_MS // 1000
MIN_QUIET_MS = 760
MIN_REMOVED_MS = 300
KEEP_BEFORE_MS = 180
KEEP_AFTER_MS = 220
WORD_MARGIN_MS = 120
LISTEN_MARGIN_MS = 800
ANCHOR_WINDOW_MS = 840
MIN_ANCHOR_WINDOWS = 4

# All channels must be quiet. Peak and first differences also veto short
# transients and high-frequency sounds that have low average energy.
QUIET_RMS_DBFS = -46
QUIET_PEAK_DBFS = -36
QUIET_DIFFERENCE_DBFS = -51
ANCHOR_RMS_DBFS = -34


def _rms_limit(dbfs):
    return 32768 * 10 ** (dbfs / 20)


QUIET_RMS = _rms_limit(QUIET_RMS_DBFS)
QUIET_PEAK = _rms_limit(QUIET_PEAK_DBFS)
QUIET_DIFFERENCE = _rms_limit(QUIET_DIFFERENCE_DBFS)
ANCHOR_RMS = _rms_limit(ANCHOR_RMS_DBFS)


def _ms(value):
    if type(value) not in {int, float} or not math.isfinite(value):
        raise ValueError("El tiempo del plan de pausas debe ser finito.")
    return round(value * 1000)


def _clip(start, end):
    start_ms, end_ms = _ms(start), _ms(end)
    if start_ms < 0 or not MIN_CLIP_SECONDS * 1000 <= end_ms - start_ms <= MAX_CLIP_SECONDS * 1000:
        raise ValueError("Seleccioná un recorte guardado de entre 1 y 60 segundos.")
    return start_ms, end_ms


def _protected_spans(start_ms, duration_ms, words, alignment, transcript):
    bounds = []

    def add(start, end):
        left = max(0, _ms(start) - start_ms - WORD_MARGIN_MS)
        right = min(duration_ms, _ms(end) - start_ms + WORD_MARGIN_MS)
        if left < right:
            bounds.append((left, right))

    for word in words:
        add(word["start"], word["end"])
    if alignment and alignment.get("alignment_status", alignment.get("status")) == "ready":
        for segment in alignment["segments"]:
            # A transcribed segment without reliable word marks cannot specify
            # which part is safe to cut. Protect its whole extent.
            for word in segment.get("words") or (segment,):
                add(word["start"], word["end"])
    for row in transcript:
        # Segment-only timestamps are approximate. Protect the reported speech
        # onsets and offsets, while the acoustic test judges interior gaps.
        add(row["start"], row["start"])
        add(row["end"], row["end"])
    return sorted(bounds)


def _window_features(samples, channels):
    size = channels * FRAMES_PER_WINDOW
    for base in range(0, len(samples) - size + 1, size):
        window = samples[base:base + size]
        rms = peak = difference = 0
        for index in range(channels):
            channel = window[index::channels]
            energy = sum(value * value for value in channel)
            changes = sum((left - right) ** 2 for left, right in zip(channel, channel[1:]))
            rms = max(rms, energy / FRAMES_PER_WINDOW)
            peak = max(peak, max(map(abs, channel)))
            difference = max(difference, changes / (FRAMES_PER_WINDOW - 1))
        yield (
            rms <= QUIET_RMS ** 2 and peak <= QUIET_PEAK and difference <= QUIET_DIFFERENCE ** 2,
            rms >= ANCHOR_RMS ** 2,
        )


def _removes_caption(start, end, cues, translated):
    for left, right in cues:
        overlap = min(end, right) - max(start, left)
        if overlap > 0 and (translated or right - left - overlap < 40):
            return True
    return False


def find_candidates(samples, *, start, end, channels, words=(), alignment=None, transcript=(),
                    cues=(), translated_cues=None):
    """Use observed samples on every channel. Uncertain edges stay intact."""
    start_ms, end_ms = _clip(start, end)
    duration = end_ms - start_ms
    if type(channels) is not int or not 1 <= channels <= 8:
        return []
    expected_frames = PCM_RATE * duration // 1000
    if len(samples) % channels or abs(len(samples) // channels - expected_frames) > FRAMES_PER_WINDOW:
        return []
    features = list(_window_features(samples[:expected_frames * channels], channels))
    protected = _protected_spans(start_ms, duration, words, alignment, transcript)
    protected_index = 0
    quiet, active = [], []
    for index, (inaudible, anchor) in enumerate(features):
        left, right = index * WINDOW_MS, (index + 1) * WINDOW_MS
        while protected_index < len(protected) and protected[protected_index][1] <= left:
            protected_index += 1
        forbidden = protected_index < len(protected) and protected[protected_index][0] < right
        quiet.append(inaudible and not forbidden)
        active.append(anchor)
    captions = [(_ms(cue["start"]), _ms(cue["end"])) for cue in
                validate_cues(list(translated_cues if translated_cues is not None else cues), duration / 1000)]
    detectable, cursor = [], 0
    for silence, group in groupby(quiet):
        earlier = cursor
        cursor += sum(1 for _ in group)
        left, right = earlier * WINDOW_MS, cursor * WINDOW_MS
        if not silence or right - left < MIN_QUIET_MS:
            continue
        reach = ANCHOR_WINDOW_MS // WINDOW_MS
        if (sum(active[max(0, earlier - reach):earlier]) < MIN_ANCHOR_WINDOWS
                or sum(active[cursor:cursor + reach]) < MIN_ANCHOR_WINDOWS):
            continue
        trim_start = ((left + KEEP_BEFORE_MS + CUT_GRID_MS - 1) // CUT_GRID_MS) * CUT_GRID_MS
        trim_end = ((right - KEEP_AFTER_MS) // CUT_GRID_MS) * CUT_GRID_MS
        if (trim_end - trim_start < MIN_REMOVED_MS
                or _removes_caption(trim_start, trim_end, captions, translated_cues is not None)):
            continue
        candidate = {"id": f"p{len(detectable) + 1}", "start": (start_ms + trim_start) / 1000,
                     "end": (start_ms + trim_end) / 1000, "duration": (trim_end - trim_start) / 1000,
                     "listen_start": (start_ms + max(0, trim_start - LISTEN_MARGIN_MS)) / 1000,
                     "listen_end": (start_ms + min(duration, trim_end + LISTEN_MARGIN_MS)) / 1000}
        detectable.append(candidate)
        if len(detectable) == MAX_CANDIDATES:
            break
    return detectable


def analyze(source, *, start, end, words=(), alignment=None, transcript=(), cues=(), translated_cues=None,
            audio_index=None, channels=None):
    """Decode only the chosen interval. Missing or incomplete PCM yields no proposal."""
    start_ms, end_ms = _clip(start, end)
    if audio_index is None or channels is None:
        media = probe_media(source, pilot=True)
        audio_index, channels = media["audio_stream_index"], media["audio_channels"]
    if type(audio_index) is not int or audio_index < 0 or type(channels) is not int or not 1 <= channels <= 8:
        return []
    with TemporaryDirectory(prefix="clipforge-pause-audio-") as directory:
        path = Path(directory) / "clip.pcm"
        duration = (end_ms - start_ms) / 1000
        max_bytes = 2 * channels * (round(duration * PCM_RATE) + FRAMES_PER_WINDOW)
        # An asynchronous resampler could fabricate quiet samples at a dropout
        # and shift their location. The PCM length check rejects missing data.
        run_ffmpeg("-ss", f"{start_ms / 1000:.3f}", "-protocol_whitelist", "file,pipe", "-i",
                   Path(source).resolve(), "-map", f"0:{audio_index}", "-t", f"{duration:.3f}",
                   "-af", f"aresample={PCM_RATE}", "-c:a", "pcm_s16le", "-f", "s16le", "-fs", max_bytes, path)
        size = path.stat().st_size
        if size > max_bytes or size % (2 * channels):
            return []
        samples = array("h")
        samples.frombytes(path.read_bytes())
        if sys.byteorder != "little":
            samples.byteswap()
    return find_candidates(samples, start=start, end=end, channels=channels, words=words, alignment=alignment,
                           transcript=transcript, cues=cues, translated_cues=translated_cues)


def build_plan(start, end, candidates, selected_ids):
    """Validate named selections and derive a canonical, two-clock editing plan."""
    start_ms, end_ms = _clip(start, end)
    if (not isinstance(candidates, (list, tuple)) or len(candidates) > MAX_CANDIDATES
            or not isinstance(selected_ids, (list, tuple)) or len(selected_ids) > MAX_CANDIDATES):
        raise ValueError("La revisión admite hasta veinte pausas.")
    if not all(isinstance(value, str) and re.fullmatch(r"p[1-9][0-9]?", value) for value in selected_ids):
        raise ValueError("Usá los identificadores de las pausas analizadas.")
    choices = set(selected_ids)
    if len(choices) != len(selected_ids):
        raise ValueError("Cada pausa puede elegirse una sola vez.")
    known = set()
    removed, kept, cursor = [], [], start_ms
    last = start_ms
    output = 0
    for candidate in candidates:
        identity, left, right = candidate["id"], _ms(candidate["start"]), _ms(candidate["end"])
        if (not isinstance(identity, str) or not re.fullmatch(r"p[1-9][0-9]?", identity) or identity in known
                or not last < left < right < end_ms or (left - start_ms) % CUT_GRID_MS or (right - start_ms) % CUT_GRID_MS
                or right - left < MIN_REMOVED_MS):
            raise ValueError("Las pausas deben estar ordenadas, ser internas y no superponerse.")
        known.add(identity)
        last = right
        if identity not in choices:
            continue
        output_end = output + left - cursor
        kept.append({"source_start": cursor / 1000, "source_end": left / 1000,
                     "output_start": output / 1000, "output_end": output_end / 1000})
        removed.append({"id": identity, "start": left / 1000, "end": right / 1000,
                        "duration": (right - left) / 1000})
        cursor, output = right, output_end
    output_end = output + end_ms - cursor
    if not choices <= known or not MIN_CLIP_SECONDS * 1000 <= output_end <= MAX_CLIP_SECONDS * 1000:
        raise ValueError("Elegí pausas disponibles y conservá una salida de 1 a 60 segundos.")
    kept.append({"source_start": cursor / 1000, "source_end": end_ms / 1000,
                 "output_start": output / 1000, "output_end": output_end / 1000})
    return {"version": PLAN_VERSION, "start": start_ms / 1000, "end": end_ms / 1000,
            "duration": output_end / 1000, "removed": removed, "kept": kept}


def _canonical_plan(plan):
    removed = plan["removed"]
    canonical = build_plan(plan["start"], plan["end"], removed, [item["id"] for item in removed])
    if canonical != plan:
        raise ValueError("El plan de pausas cambió después de su revisión.")
    return canonical


def _relative_cuts(plan):
    start = _ms(plan["start"])
    return [(_ms(row["start"]) - start, _ms(row["end"]) - start) for row in plan["removed"]]


def _map_time(position, cuts):
    return position - sum(max(0, min(position, right) - left) for left, right in cuts)


def _centiseconds(ms):
    return round(ms / 10) / 100


def _word_times(words, cuts, cue):
    output, last = [], cue["start"]
    for word in words:
        start, end = _ms(word["start"]), _ms(word["end"])
        if any(max(start, left) < min(end, right) for left, right in cuts):
            return []
        a, b = _centiseconds(_map_time(start, cuts)), _centiseconds(_map_time(end, cuts))
        if not last <= a < b <= cue["end"]:
            return []
        output.append({**word, "start": a, "end": b})
        last = b
    return output


def _retime_highlights(highlights, original, mapped, cuts):
    rows = []
    by_index = {row["index"]: row for row in highlights.get("cues", [])}
    for index, (source, result) in enumerate(zip(original, mapped, strict=True)):
        record = by_index.get(index, {})
        row = {"index": index, "text": result["text"], "start": _centiseconds(_ms(result["start"])),
               "end": _centiseconds(_ms(result["end"])), "words": []}
        if record.get("text") == source["text"] and (
                record.get("start"), record.get("end")) == (
                    _centiseconds(_ms(source["start"])), _centiseconds(_ms(source["end"]))):
            row["words"] = _word_times(record.get("words", []), cuts, row)
        rows.append(row)
    count = sum(bool(row["words"]) for row in rows)
    status = "ready" if rows and count == len(rows) else "partial" if count else "unavailable"
    return {**highlights, "cues": rows, "status": status,
            "reason": None if status == "ready" else "unmatched_cues"}


def remap_subtitles(cues, plan, *, word_highlight=None, translated=False):
    """Map cue edges through every seam once, preserving edited text and stable word IDs."""
    plan = _canonical_plan(plan)
    duration = round(plan["end"] - plan["start"], 3)
    original = validate_cues(cues, duration)
    cuts = _relative_cuts(plan)
    mapped = []
    for cue in original:
        start, end = _ms(cue["start"]), _ms(cue["end"])
        if translated and any(max(start, left) < min(end, right) for left, right in cuts):
            raise ValueError("La pausa toca un subtítulo traducido. Conservá ese intervalo para mantener su texto.")
        target_start, target_end = _map_time(start, cuts), _map_time(end, cuts)
        if target_end - target_start < 40:
            raise ValueError("El recorte dejaría un subtítulo sin tiempo para mostrar su texto.")
        mapped.append({**cue, "start": target_start / 1000, "end": target_end / 1000})
    mapped = validate_cues(mapped, plan["duration"])
    if translated or not word_highlight:
        return mapped, None
    return mapped, _retime_highlights(word_highlight, original, mapped, cuts)


def render_plan(source, output, *, plan, options, cues, video_index, logo=None, logo_path=None, word_highlight=None,
                approved_audio=None, crop_trajectory=None):
    """Encode the chosen plan once from the clean, generation-pinned original."""
    plan = _canonical_plan(plan)
    start_ms = _ms(plan["start"])
    kept = tuple((_ms(row["source_start"]) - start_ms, _ms(row["source_end"]) - start_ms)
                 for row in plan["kept"]) if plan["removed"] else None
    return render_clip(source, output, start=plan["start"], end=plan["end"], options=options, cues=cues,
                       video_index=video_index, pilot=True, logo=logo, logo_path=logo_path,
                       word_highlight=word_highlight, kept=kept, approved_audio=approved_audio,
                       crop_trajectory=crop_trajectory)
