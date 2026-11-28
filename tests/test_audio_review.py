"""E04 bounded audio profile, verified video identity, and AAC clock regression."""

from array import array
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

from app import audio_review
from app.render import run_ffmpeg


def _probe_pcm(path: Path) -> array:
    raw = path.with_suffix(".pcm")
    run_ffmpeg(
        "-i", path, "-vn", "-ar", audio_review.SAMPLE_RATE, "-ac", 1,
        "-c:a", "pcm_s16le", "-f", "s16le", raw,
    )
    pcm = array("h")
    pcm.frombytes(raw.read_bytes())
    return pcm


class AudioSafetyTests(TestCase):
    def test_level_guard_caps_gain_and_leaves_short_or_insufficient_signal_unamplified(self):
        choose = audio_review._gain
        quiet = {"integrated_lufs": -38.0, "true_peak_dbtp": -20.0}
        self.assertEqual(choose(quiet, level=True, duration=4), (6.0, "constant_gain"))
        self.assertEqual(choose(quiet, level=True, duration=1.4), (0.0, "short_clip"))
        self.assertEqual(choose(quiet, level=False, duration=4), (0.0, "disabled"))
        self.assertEqual(choose({"integrated_lufs": None, "true_peak_dbtp": None},
                                level=True, duration=5), (0.0, "insufficient_signal"))
        self.assertEqual(choose({**quiet, "integrated_lufs": -52}, level=True, duration=5),
                         (0.0, "insufficient_signal"))
        self.assertEqual(choose({**quiet, "true_peak_dbtp": -1.0}, level=False, duration=4),
                         (-1.0, "disabled"))

    def test_refuses_original_as_destination_and_empty_options(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / "original.mp4"
            source.write_bytes(b"original")
            with self.assertRaises(ValueError):
                audio_review.improve_audio(source, source, level=True, reduce_noise=False)
            with self.assertRaises(ValueError):
                audio_review.improve_audio(source, source.with_suffix(".new"), level=False, reduce_noise=False)
            self.assertEqual(source.read_bytes(), b"original")

    def test_uses_the_final_named_loudness_filter_report(self):
        unrelated = '{"input_i": "-1", "input_tp": "-80", "normalization_type": "linear"}'
        line = "[loudnorm@clipforge_meter @ 0xabc] \n"
        report = '{"input_i": "-18.2", "input_tp": "-3.14", "normalization_type": "dynamic"}'
        with patch.object(audio_review, "_run", return_value=unrelated + "\n" + line + report):
            self.assertEqual(audio_review._measurement(Path("source.mp4"), 1, []), {
                "integrated_lufs": -18.2, "true_peak_dbtp": -3.14, "meter_mode": "dynamic",
            })
        with patch.object(audio_review, "_run", return_value=unrelated):
            with self.assertRaises(audio_review.AudioReviewError):
                audio_review._measurement(Path("source.mp4"), 1, [])

    def test_video_header_can_write_last_frame_end_when_packet_clock_is_preserved(self):
        source = {"time_base": "1/1000000", "start_pts": 0, "duration_ts": 31366667}
        last = [{"pts": 31366667, "duration": 33334}]
        result = {**source, "duration_ts": 31400001}
        self.assertTrue(audio_review._same_video_track(source, result, last))
        self.assertFalse(audio_review._same_video_track(source, {**result, "duration_ts": 31200000}, last))
        self.assertFalse(audio_review._same_video_track(source, {**result, "start_pts": 33334}, last))


@skipUnless(sys.platform == "linux", "The project's supervised FFmpeg runtime is Linux")
class NativeAudioReviewTests(TestCase):
    def _make_export(self, path, signal, duration):
        run_ffmpeg(
            "-f", "lavfi", "-i", f"testsrc2=size=160x288:rate=30:duration={duration}",
            "-f", "lavfi", "-i", f"aevalsrc={signal}:s=44100:d={duration}",
            "-c:v", "libx264", "-threads", 2, "-c:a", "aac", "-b:a", "128k", path,
        )

    def test_independent_options_keep_video_and_remove_denoiser_delay(self):
        with TemporaryDirectory(prefix="e04-dsp-") as folder:
            source = Path(folder) / "source.mp4"
            self._make_export(
                source,
                "0.012*sin(2*PI*1127*t)+0.07*sin(2*PI*(300*t+620*(t-1)*(t-1)))"
                "*between(t\\,1\\,1.22)+0.055*sin(2*PI*462*t)*between(t\\,2.1\\,2.9)",
                4,
            )
            source_pcm = _probe_pcm(source)
            original = hashlib.sha256(source.read_bytes()).hexdigest()
            packet_signatures = set()
            for level, noise in ((True, False), (False, True), (True, True)):
                with self.subTest(level=level, noise=noise):
                    stages = []
                    output = Path(folder) / f"comparison-{int(level)}-{int(noise)}.mp4"
                    result = audio_review.improve_audio(
                        source, output, level=level, reduce_noise=noise, on_stage=stages.append,
                    )
                    self.assertEqual(stages, ["analyzing", "preparing"])
                    self.assertEqual(result["video_packet_count"], 120)
                    self.assertAlmostEqual(result["audio_start_delta_ms"], 0, delta=1)
                    self.assertAlmostEqual(result["audio_duration_delta_ms"], 0, delta=1)
                    self.assertAlmostEqual(result["result_duration_seconds"], 4, delta=.001)
                    self.assertEqual(result["sample_rate_hz"], 48_000)
                    self.assertLessEqual(result["final_aac"]["true_peak_dbtp"], audio_review.PEAK_LIMIT_DBTP)
                    self.assertEqual(result["denoise_db"], audio_review.DENOISE_DB if noise else 0)
                    packet_signatures.add(result["video_packets_sha256"])
                    if level:
                        self.assertGreater(result["static_gain_db"], 0)
                        self.assertLessEqual(result["static_gain_db"], audio_review.MAX_GAIN_DB)
                    else:
                        self.assertEqual(result["static_gain_db"], 0)
                    # A chirp anchored across the onset exposes the filter's uncompensated
                    # 25 ms delay even when the container/audio-track durations match.
                    result_pcm = _probe_pcm(output)
                    start, end = 48_000, 53_000
                    index = range(start, end, 3)
                    offsets = range(-1440, 1441, 12)
                    best = max(offsets, key=lambda shift: sum(source_pcm[n] * result_pcm[n + shift] for n in index))
                    self.assertLessEqual(abs(best), 12)
            self.assertEqual(len(packet_signatures), 1)
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), original)

    def test_silent_short_clip_keeps_timing_and_serializes_nonfinite_measurements(self):
        with TemporaryDirectory(prefix="e04-silence-") as folder:
            source, target = (Path(folder) / name for name in ("source.mp4", "result.mp4"))
            self._make_export(source, "0", 1.2)
            result = audio_review.improve_audio(source, target, level=True, reduce_noise=True)
            self.assertEqual(result["level_mode"], "short_clip")
            self.assertEqual(result["static_gain_db"], 0)
            self.assertIsNone(result["source"]["integrated_lufs"])
            self.assertIsNone(result["final_aac"]["true_peak_dbtp"])
            self.assertEqual(result["final_aac"]["meter_mode"], "linear")
            self.assertEqual(result["source_duration_seconds"], result["result_duration_seconds"])
