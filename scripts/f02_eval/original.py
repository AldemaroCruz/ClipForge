import json
from collections import deque
from dataclasses import dataclass
from hashlib import file_digest
import math
from pathlib import Path
from fractions import Fraction
import resource
import time

import av
import numpy as np
import onnxruntime as ort

FPS = 25
RATE = 16000
CUT = 18.28
BRIDGE_START = 3
FACE_SCORE = .75
ON_SCORE = .0
# An ambiguous or absent person must leave the original composition available.
# Once the other candidate is credible, wait for 8 frames before switching.
CONFIRM_FRAMES = 8
BANDS = (8, 16, 32)
WINDOWS = (25, 50, 75, 100, 125, 150)

@dataclass(frozen=True)
class Scenario:
    slug: str
    clip: str
    segments: tuple
    labelled: tuple

SCENARIOS = (
    Scenario("natural-turns", "bridge.mp4", ((3, CUT),), (
        (3.55, 4.75, "a"), (5.60, 8.00, "a"), (8.92, 12.25, "b"),
        (13.0, 14.40, "a"), (15.95, 18.12, "a"),
    )),
    Scenario("silence", "mute.mp4", ((0, 2.16),), ((.20, 1.9, "silent"),)),
    Scenario("mouth-with-other-audio", "dub.mp4", ((0, 2.16),), ((.20, 1.9, "offscreen"),)),
    Scenario("offscreen-cut", "bridge.mp4", ((16.0, CUT), (CUT, 20.08), (20.08, 22.64)), (
        (16.10, 18.12, "a"), (18.48, 20.46, "offscreen"),
    )),
    Scenario("overlap", "overlap.mp4", ((0, 2.16),), ((.30, 1.88, "multiple"),)),

    Scenario("overlap-second", "overlap-second.mp4", ((0, 2.16),), ((.32, 1.88, "multiple"),)),
    Scenario("mouth-with-other-audio-second", "dub-second.mp4", ((0, 2.16),), ((.32, 1.88, "offscreen"),)),
    Scenario("lost-reference", "occluded.mp4", ((0, 2.16),), ((.20, 1.90, "offscreen"),)),
)

def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()

def cpu(model):
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 2
    opts.inter_op_num_threads = 1
    opts.enable_cpu_mem_arena = False
    return ort.InferenceSession(str(model), opts, providers=["CPUExecutionProvider"])

def best_faces(frame, model, geometry=((.18, .45, .75), (.03, .46), (16, 105), (21, 118))):
    # The fixed YuNet graph expects BGR in a 640 x 640 canvas. Preserve scale.
    h, w = frame.shape[:2]
    padded = np.zeros((1, 3, 640, 640), np.float32)
    padded[0, :, :h, :w] = frame.transpose(2, 0, 1)
    outputs = model.run(None, {"input": padded})
    x, y, widths, heights = geometry
    left, split, right = x
    top, bottom = y
    candidates = []
    for index, stride in enumerate(BANDS):
        cls = outputs[index][0, :, 0]
        obj = outputs[index + 3][0, :, 0]
        score = np.sqrt(np.clip(cls, 0, 1) * np.clip(obj, 0, 1))
        boxes = outputs[index + 6][0]
        for pos in np.flatnonzero(score >= FACE_SCORE):
            row, col = divmod(int(pos), 640 // stride)
            bx, by, bw, bh = boxes[pos]
            x, y = (col + bx) * stride, (row + by) * stride
            if not (left * w < x < right * w and top * h < y < bottom * h):
                continue
            width, height = np.exp([bw, bh]) * stride
            if widths[0] < width < widths[1] and heights[0] < height < heights[1]:
                candidates.append((float(score[pos]), float(x), float(y), float(max(width, height) / 2)))
    # Manual scene references establish the two sides here. Highest-confidence
    # detection per side is sufficient because no shot is allowed to link them.
    bounds = [(left * w, split * w), (split * w, right * w)]
    return [max((entry for entry in candidates if lower < entry[1] < upper), default=None)
            for lower, upper in bounds]

def model_face(frame, det):
    _, x, y, half = det
    gray = ((frame[:, :, 2].astype(np.uint16)*77 + frame[:, :, 1].astype(np.uint16)*150
             + frame[:, :, 0].astype(np.uint16)*29 + 128) >> 8).astype(np.uint8)
    # Use the central crop of the upstream 224 px interpolation of the expanded
    # face box. Sample directly from the source to avoid a lossy AVI intermediate.
    start_x, start_y = x - 1.4 * half, y - half
    size = 2.8 * half
    grid = (np.arange(112) + 56.5) * (size / 224) - .5
    xf, yf = grid + start_x, grid + start_y
    x0 = np.floor(xf).astype(int)
    y0 = np.floor(yf).astype(int)
    dx = xf - x0
    dy = (yf - y0)[:, None]
    def samples(xx, yy):
        inside = (yy[:, None] >= 0) & (yy[:, None] < gray.shape[0]) & (xx >= 0) & (xx < gray.shape[1])
        indices = np.ix_(np.clip(yy, 0, gray.shape[0] - 1), np.clip(xx, 0, gray.shape[1] - 1))
        return np.where(inside, gray[indices], 110)
    return np.rint(((1 - dx) * samples(x0, y0) + dx * samples(x0 + 1, y0)) * (1 - dy)
                  + ((1 - dx) * samples(x0, y0 + 1) + dx * samples(x0 + 1, y0 + 1)) * dy).astype(np.uint8)

def extract_audio(path, duration):
    values = np.zeros(round(duration * RATE), np.int16)
    sampler = av.AudioResampler(format="s16", layout="mono", rate=RATE)
    with av.open(str(path)) as container:
        for frame in container.decode(audio=0):
            for converted in sampler.resample(frame):
                begin = round(converted.pts * converted.time_base * RATE)
                sample = converted.to_ndarray().ravel()
                if begin < 0:
                    sample = sample[-begin:]
                    begin = 0
                available = min(len(sample), len(values) - begin)
                if available > 0:
                    values[begin:begin + available] = sample[:available]
    return values

def mfcc(signal, frames):
    # The defaults of python_speech_features.mfcc match the upstream evaluation.
    # Pad the last MFCC windows within each valid segment, per the same defaults.
    samples = np.pad(signal.astype(np.float64), (0, 240))
    signal = np.r_[samples[0], samples[1:] - .97 * samples[:-1]]
    batch = np.lib.stride_tricks.sliding_window_view(signal, 400)[::160][:frames]
    if len(batch) != frames:
        raise ValueError("Unexpected MFCC window count")
    spectrum = np.abs(np.fft.rfft(batch, n=512)) ** 2 / 512
    mel_points = np.linspace(0, 2595 * np.log10(1 + 8000 / 700), 28)
    bins = np.floor(513 * 700 * (np.power(10, mel_points / 2595) - 1) / RATE).astype(int)
    filters = np.zeros((26, 257))
    for i, (lo, mid, hi) in enumerate(zip(bins, bins[1:], bins[2:])):
        filters[i, lo:mid] = np.arange(mid - lo) / (mid - lo)
        filters[i, mid:hi] = (hi - np.arange(mid, hi)) / (hi - mid)
    energies = np.log(np.maximum(spectrum @ filters.T, np.finfo(float).eps))
    freqs = np.arange(13)
    basis = np.cos(np.pi / 26 * (np.arange(26)[:, None] + .5) * freqs)
    basis[:, 0] *= 1 / np.sqrt(2)
    result = (energies @ basis) * np.sqrt(2 / 26)
    result *= 1 + 11 * np.sin(np.pi * freqs / 22)
    result[:, 0] = np.log(np.maximum(spectrum.sum(axis=1), np.finfo(float).eps))
    return result.astype(np.float32)

def scan_faces_baseline(path, intervals, detector):
    # Keep only the gray crops and PTS per evaluated frame. Raw decoded images
    # stream through the detector once. Score blocks are <= 100 frames.
    cache = {}
    with av.open(str(path)) as container:
        for frame in container.decode(video=0):
            time_seconds = frame.pts * frame.time_base
            position = round(time_seconds * FPS)
            if abs(time_seconds - Fraction(position, FPS)) >= Fraction(1, 1000):
                raise ValueError("Unexpected video timestamp")
            if not any(start <= position / FPS < end for start, end in intervals):
                continue
            image = frame.to_ndarray(format="bgr24")
            dets = best_faces(image, detector)
            cache[position] = tuple(model_face(image, det) if det else None for det in dets)
    return cache

def scan_faces(path, intervals, detector, locate=best_faces):
    results = {}
    buffer = deque(maxlen=13)

    def keep(index):
        position, frame, dets = buffer[index]
        refined = []
        for side, det in enumerate(dets):
            if det is None:
                refined.append(None)
                continue
            window = [row[2][side][1:] for row in buffer if row[2][side] is not None]
            x, y, half = np.median(window, axis=0)
            refined.append(model_face(frame, (det[0], x, y, half)))
        results[position] = tuple(refined)

    def finish_segment():
        for idx, row in enumerate(buffer):
            if row[0] not in results:
                keep(idx)
        buffer.clear()

    current = None
    with av.open(str(path)) as container:
        for frame in container.decode(video=0):
            timestamp = frame.pts * frame.time_base
            position = round(timestamp * FPS)
            if abs(timestamp - Fraction(position, FPS)) >= Fraction(1, 1000):
                raise ValueError("Unexpected video timestamp")
            interval = next((part for part in intervals if part[0] <= position / FPS < part[1]), None)
            if interval != current:
                finish_segment()
                current = interval
            if interval is None:
                continue
            data = frame.to_ndarray(format="bgr24")
            buffer.append((position, data, locate(data, detector)))
            if len(buffer) == buffer.maxlen:
                for idx in range(7):
                    if buffer[idx][0] not in results:
                        keep(idx)
    finish_segment()
    return results


def infer(path, scenario, crops, scorer):
    finish = max(end for _, end in scenario.segments)
    pcm = extract_audio(path, finish)
    scores = np.full((math.ceil(finish * FPS), 2), np.nan)
    for seconds_begin, seconds_end in scenario.segments:
        begin, end = round(seconds_begin * FPS), round(seconds_end * FPS)
        for side in range(2):
            first = begin
            while first < end:
                while first < end and crops.get(first, (None, None))[side] is None:
                    first += 1
                last = first
                while last < end and crops.get(last, (None, None))[side] is not None:
                    last += 1
                votes, counts = np.zeros(last - first), np.zeros(last - first, dtype=int)
                face_track = np.asarray([crops[i][side] for i in range(first, last)], dtype=np.float32)
                features = mfcc(pcm[first * 640:last * 640], len(face_track) * 4) if len(face_track) >= 8 else None
                if features is not None:
                    for window in WINDOWS:
                        for k in range(0, len(face_track), window):
                            limit = min(len(face_track), k + window)
                            if limit - k < 8:
                                continue
                            faces = face_track[k:limit]
                            audio = features[k * 4:limit * 4]
                            logits, = scorer.run(None, {"face": faces[None], "mfcc": audio[None]})
                            votes[k:limit] += logits[:, 1]
                            counts[k:limit] += 1
                    supported = counts > 0
                    scores[first:last, side][supported] = votes[supported] / counts[supported]
                first = last
    return pcm, scores

def undecided_labels(scores, pcm, floor=0, doubt=0):
    frame_rms = np.sqrt(np.mean(pcm[:len(scores)*640].reshape(-1,640).astype(np.float32)**2, axis=1) + 1e-9)
    out = []
    for i, (a, b) in enumerate(scores):
        audible = np.max(frame_rms[max(0, i - 2):i + 3]) >= 130
        if not audible:
            out.append("silent")
        elif not (np.isfinite(a) or np.isfinite(b)):
            out.append("offscreen")
        elif max(a, b) >= floor and min(a, b) >= doubt:
            out.append("multiple")
        elif a >= floor:
            out.append("a")
        elif b >= floor:
            out.append("b")
        else:
            out.append("insufficient")
    return out

def stable(raw, boundaries):
    out = []
    previous, count = None, 0
    for index, decision in enumerate(raw):
        if index in boundaries or decision != previous:
            previous, count = decision, 0
        count += 1
        # Fallback immediately when evidence is weak. Hold off on a new single.
        out.append("insufficient" if decision in {"a","b"} and count < CONFIRM_FRAMES else decision)
    return out

def summarize(expected, raw, decisions, scores, detect_seconds, infer_seconds):
    evaluated = [(i, label) for start, end, label in expected
                 for i in range(round(FPS * start), round(FPS * end))]
    total = len(evaluated)
    table = {}
    for index, label in evaluated:
        row = table.setdefault(label, {})
        value = decisions[index]
        row[value] = row.get(value, 0) + 1
    definite = sum(decisions[i] in {"a", "b"} for i, _ in evaluated)
    hit = sum(decisions[i] == label for i, label in evaluated if label in {"a","b"})
    misses = definite - hit
    timing = []
    for start, end, label in expected:
        if label not in {"a","b"}:
            continue
        observed = next((i for i in range(round(FPS * start), round(FPS * end)) if decisions[i] == label), None)
        timing.append(None if observed is None else round(observed / FPS - start, 3))
    return {"evaluated_seconds": round(total/FPS, 3), "coverage": definite / total, "hits": hit, "wrong_single": misses,
            "decisions": table, "fallback_seconds": round((total - definite)/FPS, 3),
            "max_logit": [round(float(np.max(x[np.isfinite(x)])), 3) if np.isfinite(x).any() else None for x in scores.T],
            "visible_frames": np.isfinite(scores).sum(0).tolist(), "start_delays_seconds": timing,
            "raw_decisions": {label: sum(raw[i] == label for i,_ in evaluated) for label in sorted(set(raw))},
            "decode_detect_seconds": round(detect_seconds, 3), "audio_infer_seconds": round(infer_seconds, 3)}

def main():
    media = Path("/inputs/media")
    scorer_path = Path("/inputs/eval-output/light-asd-ava-25fps.onnx")
    detector_path = Path("/inputs/upstream/weight/yunet.onnx")
    starts = time.monotonic()
    detector, scorer = cpu(detector_path), cpu(scorer_path)
    results = {}
    for scenario in SCENARIOS:
        path = media / scenario.clip
        a = time.monotonic()
        crops = scan_faces(path, scenario.segments, detector)
        b = time.monotonic()
        pcm, scores = infer(path, scenario, crops, scorer)
        raw = undecided_labels(scores, pcm)
        decisions = stable(raw, {round(start * FPS) for start, _ in scenario.segments})
        inferred_seconds = time.monotonic() - b
        presented = [decisions[i] for start, end in scenario.segments for i in range(round(start * FPS), round(end * FPS))]
        spans = []
        for start, end, expected in scenario.labelled:
            counts = {}
            sides = []
            for label in decisions[round(start*FPS):round(end*FPS)]:
                counts[label] = counts.get(label, 0) + 1
                if label in {"a","b"} and (not sides or sides[-1] != label):
                    sides.append(label)
            spans.append({"start": start, "end": end, "expected": expected, "counts": counts,
                          "unjustified_switches_within_span": max(0,len(sides)-1)})
        results[scenario.slug] = {**summarize(scenario.labelled, raw, decisions, scores, b-a, inferred_seconds),
                                  "clip_sha256": digest(path), "labelled_spans": spans,
                                  "analysis_scope_seconds": len(presented) / FPS,
                                  "automatic_seconds_in_scope": sum(decision in {"a", "b"} for decision in presented) / FPS}

        policies = {}
        for label, floor, doubt in (("upstream_zero", 0, 0), ("uncertainty_veto", 0, -.25),
                                    ("uncertainty_and_floor", .20, -.25)):
            raw_policy = undecided_labels(scores, pcm, floor, doubt)
            policy = stable(raw_policy, {round(start * FPS) for start, _ in scenario.segments})
            stats = summarize(scenario.labelled, raw_policy, policy, scores, 0, 0)
            policies[label] = {key: stats[key] for key in ("coverage","hits","wrong_single","decisions")}

        if scenario.slug == "natural-turns":
            turns = ((8.68, 12.5, "b"), (12.76, 15.74, "a"))
            observed = []
            for start, end, label in turns:
                index = next((point for point in range(math.ceil(start * FPS), math.floor(end * FPS))
                              if decisions[point] == label), None)
                observed.append({"expected": label, "onset_seconds": start,
                                 "first_at_or_after_onset_seconds": None if index is None else index / FPS,
                                 "delay_seconds": None if index is None else round(index / FPS - start, 3)})
            results[scenario.slug]["turn_onsets"] = observed
        results[scenario.slug]["timeline"] = [{"frame": i, "seconds": i / FPS, "decision": decision}
                                                for i, decision in enumerate(decisions)
                                                if any(start <= i/FPS < end for start, end in scenario.segments)]
        print(json.dumps({"case": scenario.slug, "policies": policies, **results[scenario.slug]}), flush=True)
    print(json.dumps({"worker_runtime": {"av": av.__version__, "numpy": np.__version__, "onnxruntime": ort.__version__},
                      "wall_seconds": round(time.monotonic()-starts,3),
                      "process_peak_rss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,2),
                      "cgroup_peak_bytes": int(Path('/sys/fs/cgroup/memory.peak').read_text()),
                      "scorer_sha256": digest(scorer_path), "detector_sha256": digest(detector_path)}), flush=True)

if __name__ == "__main__":
    main()

