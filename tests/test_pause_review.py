"""E03 acoustic vetoes, canonical time map, and native A/V splice regression."""
from array import array
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from app import pause_review
from app.media import probe_media
from app.presentation import Presentation
from app.render import run_ffmpeg
from app.subtitles import to_ass, to_srt, to_vtt


RATE = pause_review.PCM_RATE


def pcm(*regions, duration=8):
    samples = array("h", [0]) * round(RATE * duration)
    for start, end, amplitude in regions:
        left, right = round(start * RATE), round(end * RATE)
        samples[left:right] = array("h", (amplitude if index % 22 < 11 else -amplitude
                                            for index in range(right - left)))
    return samples


def candidate(identity, start, end):
    return {"id": identity, "start": start, "end": end}


class PauseReviewTests(TestCase):
    def test_internal_gaps_are_opt_in_and_keep_context_at_a_late_source_offset(self):
        origin = 1176.72
        samples = pcm((.6, 1.5, 2000), (2.8, 3.6, 2000), (5.1, 5.8, 2000), (7.2, 7.55, 2000))
        found = pause_review.find_candidates(samples, start=origin, end=origin + 8, channels=1)
        self.assertEqual([row["id"] for row in found], ["p1", "p2", "p3"])
        self.assertEqual((found[0]["start"], found[0]["end"]), (1178.42, 1179.22))
        self.assertEqual((found[0]["listen_start"], found[0]["listen_end"]), (1177.62, 1180.02))
        self.assertEqual(pause_review.build_plan(origin, origin + 8, found, [])["duration"], 8)
        chosen = pause_review.build_plan(origin, origin + 8, found, ["p3", "p1"])
        self.assertEqual([row["id"] for row in chosen["removed"]], ["p1", "p3"])
        self.assertEqual(chosen["duration"], 6.3)
        self.assertLess(chosen["kept"][1]["source_start"], found[1]["start"])
        self.assertGreater(chosen["kept"][1]["source_end"], found[1]["end"])

    def test_breaths_background_multichannel_and_missing_samples_veto_a_cut(self):
        voice = ((1, 2, 2000), (3.2, 4, 2000))
        clean = pcm(*voice, duration=5)
        args = {"start": 0, "end": 5, "channels": 1}
        self.assertEqual(len(pause_review.find_candidates(clean, **args)), 1)
        breath = pcm(*voice, (2.48, 2.70, 250), duration=5)
        background = pcm(*voice, (2, 3.2, 300), duration=5)
        self.assertEqual(pause_review.find_candidates(breath, **args), [])
        self.assertEqual(pause_review.find_candidates(background, **args), [])
        self.assertEqual(pause_review.find_candidates(clean[:-500], **args), [])
        stereo = array("h", (sample for pair in zip(clean, background, strict=True) for sample in pair))
        self.assertEqual(pause_review.find_candidates(stereo, start=0, end=5, channels=2), [])

    def test_existing_words_incomplete_alignment_and_translation_protect_intervals(self):
        speech = pcm((1, 2, 2000), (3.2, 4, 2000), duration=5)
        settings = {"start": 4, "end": 9, "channels": 1}
        word = {"id": "w2.1", "start": 6.49, "end": 6.68, "text": "voz"}
        cues = [{"start": 2, "end": 3.1, "text": "I kept my text."}]
        self.assertEqual(pause_review.find_candidates(speech, **settings, words=[word]), [])
        self.assertEqual(pause_review.find_candidates(speech, **settings, alignment={
            "alignment_status": "ready", "segments": [{"start": 6.01, "end": 7.19, "words": []}],
        }), [])
        self.assertEqual(pause_review.find_candidates(speech, **settings, translated_cues=cues), [])
        self.assertEqual(len(pause_review.find_candidates(speech, **settings, cues=cues)), 1)

    def test_plan_rejects_off_grid_overlap_unknown_duplicates_and_empty_output(self):
        available = [candidate("p1", 1, 1.5), candidate("p2", 2, 2.6)]
        for candidates, selected in ((available, ["p1", "p1"]), (available, ["p9"]),
                                     (available[::-1], ["p1"]),
                                     ([candidate("p1", 1.05, 1.5)], ["p1"]),
                                     ([candidate("p1", 0.9, 2.1), available[1]], ["p2"]),
                                     ([candidate("p1", .4, 4.6)], ["p1"])):
            with self.subTest(candidates=candidates, selected=selected), self.assertRaises(ValueError):
                pause_review.build_plan(0, 5, candidates, selected)
        plan = pause_review.build_plan(0, 5, available, ["p1", "p2"])
        plan["kept"][1]["output_start"] = 13
        with self.assertRaisesRegex(ValueError, "cambió"):
            pause_review.remap_subtitles([], plan)

    def test_caption_is_kept_once_with_stable_repeated_words_and_static_fallback(self):
        cues = [{"start": .7, "end": 5.4, "text": "sale sale"},
                {"start": 5.5, "end": 6, "text": "corrected"}]
        marks = {"timing": "centiseconds", "status": "ready", "version": "same",
                 "cues": [
                     {"index": 0, **cues[0], "words": [
                         {"id": "w1.1", "text": "sale", "start": 1, "end": 1.34,
                          "offset_start": 0, "offset_end": 4},
                         {"id": "w1.2", "text": "sale", "start": 3, "end": 3.3,
                          "offset_start": 5, "offset_end": 9},
                     ]},
                     {"index": 1, **cues[1], "text": "different", "words": []},
                 ]}
        plan = pause_review.build_plan(19, 25, [candidate("p1", 20.5, 21.7)], ["p1"])
        mapped, highlight = pause_review.remap_subtitles(cues, plan, word_highlight=marks)
        self.assertEqual(mapped, [{"start": .7, "end": 4.2, "text": "sale sale"},
                                  {"start": 4.3, "end": 4.8, "text": "corrected"}])
        self.assertEqual(highlight["status"], "partial")
        first, last = highlight["cues"]
        self.assertEqual([(w["id"], w["start"], w["end"]) for w in first["words"]],
                         [("w1.1", 1, 1.34), ("w1.2", 1.8, 2.1)])
        self.assertEqual(last["words"], [])
        self.assertIn(r"{\1c&H", to_ass(mapped, word_highlight=highlight))
        with self.assertRaisesRegex(ValueError, "traducido"):
            pause_review.remap_subtitles(cues, plan, translated=True)
        with self.assertRaisesRegex(ValueError, "sin tiempo"):
            pause_review.remap_subtitles([{"start": 1.6, "end": 2.69, "text": "Keep this"}], plan)
        translated, static = pause_review.remap_subtitles(cues[1:], plan, word_highlight=marks, translated=True)
        self.assertEqual(translated, mapped[1:])
        self.assertIsNone(static)


@skipUnless(sys.platform == "linux", "The project's supervised FFmpeg runtime is Linux")
class NativePauseReviewTests(TestCase):
    def test_one_encode_applies_the_same_two_splices_to_video_audio_and_text(self):
        with TemporaryDirectory(prefix="e03-splice-test-") as temporary:
            folder = Path(temporary)
            original, output = folder / "source.mp4", folder / "cut.mp4"
            run_ffmpeg("-f", "lavfi", "-i", "color=red:s=320x568:r=30:d=9,drawbox=color=green:t=fill:"
                       "enable='between(t,4.5,6.1)',drawbox=color=blue:t=fill:enable='gte(t,6.6)'",
                       "-f", "lavfi", "-i", "aevalsrc=0.15*sin(2*PI*t*300)*lt(t\\,4.5)"
                       "+0.15*sin(2*PI*t*600)*between(t\\,4.5\\,6.1)"
                       "+0.15*sin(2*PI*t*900)*gte(t\\,6.6):s=48000:d=9",
                       "-c:v", "libx264", "-threads", "2", "-pix_fmt", "yuv420p", "-c:a", "aac", original)
            plan = pause_review.build_plan(2.12, 8.62, [candidate("p1", 3.52, 4.52),
                                                      candidate("p2", 6.02, 6.62)], ["p2", "p1"])
            cues, _ = pause_review.remap_subtitles([{"start": .1, "end": 3, "text": "Primero"},
                                                  {"start": 4.7, "end": 6.1, "text": "Después"}], plan)
            pause_review.render_plan(original, output, plan=plan, options=Presentation(burn_subtitles=True),
                                     cues=cues, video_index=0)
            details = probe_media(output, pilot=True)
            self.assertAlmostEqual(details["duration_seconds"], plan["duration"], delta=.001)
            self.assertEqual(output.with_suffix(".srt").read_text(encoding="utf-8"), to_srt(cues))
            self.assertEqual(output.with_suffix(".vtt").read_text(encoding="utf-8"), to_vtt(cues))
            for stamp, index, frequency in ((.9, 0, 300), (2.0, 1, 600), (3.35, 2, 900)):
                pixel, pcm_path = folder / f"{index}.rgb", folder / f"{index}.pcm"
                run_ffmpeg("-ss", stamp, "-i", output, "-an", "-frames:v", 1, "-vf", "crop=2:2:540:960",
                           "-pix_fmt", "rgb24", "-f", "rawvideo", pixel)
                rgb = list(pixel.read_bytes()[0:3])
                self.assertEqual(rgb.index(max(rgb)), index)
                run_ffmpeg("-ss", stamp, "-i", output, "-vn", "-t", .2, "-ar", RATE,
                           "-c:a", "pcm_s16le", "-f", "s16le", pcm_path)
                data = array("h")
                data.frombytes(pcm_path.read_bytes())
                cycles = sum(left <= 0 < right for left, right in zip(data, data[1:]))
                self.assertAlmostEqual(cycles / .2, frequency, delta=10)
