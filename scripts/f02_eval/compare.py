"""Compare the published F02 policies with controlled shifts of analysis audio."""
import argparse
from functools import partial
from itertools import product
import json
from pathlib import Path
import resource
import time

import numpy as np

import original as baseline

FPS = baseline.FPS
SAMPLES_PER_FRAME = baseline.RATE // FPS
SINGLE = {"a", "b"}


def contrast_scores(pcm, scenario, crops, model, plan):
    offsets = plan["offset_frames"]
    pad = max(abs(offset) for offset in offsets)
    scores = np.full((len(pcm) // SAMPLES_PER_FRAME, 2, len(offsets)), np.nan)
    calls = 0
    for start_seconds, end_seconds in scenario.segments:
        start, end = round(start_seconds * FPS), round(end_seconds * FPS)
        # Compute features once with real audio from this continuous media span.
        # One additional frame keeps every scored MFCC window clear of end padding.
        features = baseline.mfcc(pcm[start*SAMPLES_PER_FRAME:end*SAMPLES_PER_FRAME], (end-start)*4)
        for side in range(2):
            first = start + pad
            valid_end = end - pad - 1
            while first < valid_end:
                if crops.get(first, (None, None))[side] is None:
                    first += 1
                    continue
                last = first + 1
                while last < valid_end and crops.get(last, (None, None))[side] is not None:
                    last += 1
                faces = np.asarray([crops[i][side] for i in range(first, last)], dtype=np.float32)
                scores_sum = np.zeros((last - first, len(offsets)))
                counts = np.zeros(last - first, dtype=int)
                for window in plan["windows_frames"]:
                    for begin in range(first, last, window):
                        limit = min(last, begin + window)
                        if limit - begin < plan["minimum_window_frames"]:
                            continue
                        video_input = faces[begin-first:limit-first][None]
                        for offset_index, offset in enumerate(offsets):
                            a = (begin - start + offset) * 4
                            b = (limit - start + offset) * 4
                            audio_input = features[a:b][None]
                            logits, = model.run(None, {"face": video_input, "mfcc": audio_input})
                            calls += 1
                            scores_sum[begin-first:limit-first, offset_index] += logits[:, 1]
                        counts[begin-first:limit-first] += 1
                valid = counts > 0
                scores[first:last, side][valid] = scores_sum[valid] / counts[valid, None]
                first = last
    return scores, calls


def contrast_labels(variants, pcm, offsets, policy):
    zero = offsets.index(0)
    aligned = variants[:, :, zero]
    shifted = np.delete(variants, zero, axis=2)
    advantage = aligned - np.median(shifted, axis=2)
    supported = np.isfinite(aligned) & np.isfinite(advantage)
    backed = supported & (aligned >= policy["floor"]) & (advantage >= policy["minimum_advantage"])
    frame_rms = np.sqrt(np.mean(pcm.reshape(-1, SAMPLES_PER_FRAME).astype(np.float32) ** 2, axis=1))
    result = []
    for index, (a, b) in enumerate(backed):
        if np.max(frame_rms[max(index - 2, 0):index + 3]) < 130:
            result.append("silent")
        elif a and b:
            result.append("multiple")
        elif a or b:
            winner = 0 if a else 1
            rival = 1 - winner
            veto = policy["rival_floor"]
            if not supported[index, rival] or (veto is not None and aligned[index, rival] >= veto):
                result.append("insufficient")
            else:
                result.append(("a", "b")[winner])
        else:
            result.append("insufficient")
    return result


def evaluate(scenario, predictions, onsets=()):
    per_label = {}
    turn_spans = []
    for start, end, expected in scenario.labelled:
        first, last = round(start * FPS), round(end * FPS)
        predicted = predictions[first:last]
        counts = {label: predicted.count(label) for label in sorted(set(predicted))}
        aggregate = per_label.setdefault(expected, {})
        for label, count in counts.items():
            aggregate[label] = aggregate.get(label, 0) + count
        if expected in SINGLE:
            exclusive = [decision for decision in predicted if decision in SINGLE]
            turn_spans.append({
                "start": first / FPS, "end": last / FPS, "expected": expected, "counts": counts,
                "missed_span": expected not in predicted,
                "unjustified_switches": sum(x != y for x, y in zip(exclusive, exclusive[1:])),
            })
    single_frames = sum(sum(per_label.get(side, {}).values()) for side in sorted(SINGLE))
    hits = sum(per_label.get(side, {}).get(side, 0) for side in sorted(SINGLE))
    wrong = per_label.get("a", {}).get("b", 0) + per_label.get("b", {}).get("a", 0)
    overlap_exclusive = sum(per_label.get("multiple", {}).get(side, 0) for side in sorted(SINGLE))
    other_exclusive = sum(per_label.get(label, {}).get(side, 0)
                          for label in ("silent", "offscreen") for side in sorted(SINGLE))
    scope = [predictions[i] for start, end in scenario.segments
             for i in range(round(start * FPS), round(end * FPS))]
    delays = []
    for start, end, expected in onsets:
        first = next((i for i in range(round(start * FPS), round(end * FPS))
                      if predictions[i] == expected), None)
        delays.append({"onset": start, "expected": expected,
                       "delay_seconds": None if first is None else round(first / FPS - start, 3)})
    return {
        "labels": per_label, "labelled_single_frames": single_frames, "hits": hits,
        "wrong_person_during_single": wrong, "exclusive_during_overlap": overlap_exclusive,
        "exclusive_without_visible_match": other_exclusive, "scope_frames": len(scope),
        "scope_fallback_frames": sum(prediction not in SINGLE for prediction in scope),
        "fully_missed_labelled_spans": sum(span["missed_span"] for span in turn_spans),
        "turn_spans": turn_spans, "onset_delays": delays,
    }


def load_case(entry, source, detector, scorer, plan):
    if baseline.digest(source) != entry["sha256"]:
        raise ValueError(f"Unexpected input digest for {entry['slug']}")
    scenario = baseline.Scenario(entry["slug"], source.name, entry["segments"], entry["labels"])
    locate = baseline.best_faces
    if "geometry" in entry:
        locate = partial(locate, geometry=entry["geometry"])
    started = time.monotonic()
    crops = baseline.scan_faces(source, scenario.segments, detector, locate)
    detected = time.monotonic()
    pcm, scores = baseline.infer(source, scenario, crops, scorer)
    inferred = time.monotonic()
    variants, calls = contrast_scores(pcm, scenario, crops, scorer, plan)
    timings = {"decode_detect_seconds": detected-started, "baseline_analysis_seconds": inferred-detected,
               "contrast_extra_seconds": time.monotonic()-inferred, "contrast_inferences": calls}
    return scenario, pcm, scores, variants, timings


def compare(case, plan, policy):
    scenario, pcm, scores, variants, timings = case
    boundaries = {round(start * FPS) for start, _ in scenario.segments}
    series = {
        "original": baseline.undecided_labels(scores, pcm),
        "conservative": baseline.undecided_labels(scores, pcm, floor=.20, doubt=-.25),
        "contrast": contrast_labels(variants, pcm, plan["offset_frames"], policy),
    }
    return {name: evaluate(scenario, baseline.stable(predictions, boundaries),
                           plan["onsets"].get(scenario.slug, []))
            for name, predictions in series.items()}


def development_policies(plan):
    grid = plan["development_grid"]
    for floor, advantage, rival in product(grid["floor"], grid["minimum_advantage"], grid["rival_floor"]):
        yield {"floor": floor, "minimum_advantage": advantage, "rival_floor": rival}


def develop(cases, plan):
    ranking = []
    for policy in development_policies(plan):
        rows = [compare(case, plan, policy)["contrast"] for case in cases]
        bad_overlap = sum(row["exclusive_during_overlap"] for row in rows)
        bad_other = sum(row["exclusive_without_visible_match"] for row in rows)
        wrong = sum(row["wrong_person_during_single"] for row in rows)
        ranking.append({"policy": policy, "overlap_errors": bad_overlap, "other_errors": bad_other,
                        "wrong_person": wrong, "natural_hits": rows[0]["hits"]})
    ranking.sort(key=lambda row: (row["overlap_errors"] + row["other_errors"] + row["wrong_person"],
                                  -row["natural_hits"]))
    return ranking


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["known", "holdout"])
    parser.add_argument("--known-root", type=Path)
    parser.add_argument("--holdout", type=Path)
    parser.add_argument("--scorer", type=Path, required=True)
    parser.add_argument("--detector", type=Path, required=True)
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--freeze", type=Path)
    args = parser.parse_args()
    plan = json.loads(args.protocol.read_text(encoding="utf-8"))
    for name, path in (("scorer_sha256", args.scorer), ("detector_sha256", args.detector)):
        if baseline.digest(path) != plan[name]:
            raise ValueError(f"Unexpected {name}")
    if args.kind == "holdout":
        if args.freeze is None:
            parser.error("Holdout requires a dated freeze with the selected development parameters")
        freeze = json.loads(args.freeze.read_text(encoding="utf-8"))
        if freeze["protocol_sha256"] != baseline.digest(args.protocol):
            raise ValueError("Protocol changed after the freeze")
        for name in ("compare.py", "original.py", "normalize_interview.py"):
            if freeze["sources_sha256"][name] != baseline.digest(Path(__file__).with_name(name)):
                raise ValueError(f"Evaluator changed after the freeze: {name}")
        policy = freeze["policy"]
    started = time.monotonic()
    detector, scorer = baseline.cpu(args.detector), baseline.cpu(args.scorer)
    entries = plan[args.kind]
    cases = []
    for entry in entries:
        media = args.holdout if args.kind == "holdout" else args.known_root / entry["file"]
        cases.append(load_case(entry, media, detector, scorer, plan))
    if args.kind == "known":
        ranking = develop(cases, plan)
        policy = ranking[0]["policy"]
        print(json.dumps({"development_grid": ranking}, sort_keys=True))
    for case in cases:
        print(json.dumps({"case": case[0].slug, "timings": case[-1],
                          "policies": compare(case, plan, policy)}, sort_keys=True))
    print(json.dumps({"wall_seconds": time.monotonic()-started, "policy": policy,
                      "process_peak_rss_mib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024,
                      "cgroup_peak_bytes": int(Path("/sys/fs/cgroup/memory.peak").read_text())}, sort_keys=True))


if __name__ == "__main__":
    main()
