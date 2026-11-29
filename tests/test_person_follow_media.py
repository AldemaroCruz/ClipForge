"""F01 output-clock crop preserves the native presentation and approved audio."""
from fractions import Fraction
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

import av
import numpy as np

from app import audio_review, pause_review
from app.cloud.person_follow_media import prepare_media
from app.logo_placement import LogoPlacement
from app.media import probe_media
from app.person_tracking import reference_frame
from app.presentation import Presentation
from app.render import run_ffmpeg
import test_c05_media as c05


def point(at, source_at, x, segment=0, *, jump=False):
    return {"at": at, "source_at": source_at, "x": x, "y": 0, "segment": segment, "jump": jump}


@skipUnless(sys.platform == "linux", "The supervised media runtime runs in Linux containers")
class PersonFollowMediaTests(TestCase):
    def test_interpolation_uses_output_pts_at_a_late_source_offset(self):
        with TemporaryDirectory(prefix="f01-continuous-") as directory:
            source, output = (Path(directory) / name for name in ("source.mp4", "follow.mp4"))
            c05.NativeFormatTests.fixture(source, seconds=5)
            start, end = 2.35, 3.95
            options = Presentation(format="9:16", framing="crop", crop_zoom=1)
            samples = [point(1.6 * i / 600, start + 1.6 * i / 600, 330 * i / 600) for i in range(601)]
            prepare_media(source, output, timeline={"kind": "continuous", "start": start, "end": end},
                          start=start, end=end, options=options, cues=[], video_index=0,
                          trajectory={"samples": samples})
            for timestamp, channel in ((.05, 0), (.77, 1), (1.44, 2)):
                with self.subTest(timestamp=timestamp):
                    frame = c05.NativeFormatTests.sample(self, output, *options.dimensions, timestamp=timestamp,
                                                         frame_rate=c05.FRAME_RATE)
                    self.assertEqual(int(np.argmax(frame[950, 540])), channel)

    def test_quarter_turn_and_nonsquare_samples_match_the_reference_display(self):
        with TemporaryDirectory(prefix="f01-orientation-") as directory:
            root = Path(directory)
            fixture, wide, source = (root / name for name in ("fixture.mp4", "wide.mp4", "rotated.mp4"))
            reference, output = root / "reference.jpg", root / "follow.mp4"
            c05.NativeFormatTests.fixture(fixture, seconds=3)
            run_ffmpeg("-i", fixture, "-vf", "setsar=4/3", "-c:v", "libx264", "-threads", 2, "-c:a", "copy", wide)
            run_ffmpeg("-display_rotation:v:0", 90, "-i", wide, "-map", 0, "-c", "copy", source)
            geometry = reference_frame(source, reference, start=0, end=1.8, video_index=0, reference_time=0)
            self.assertEqual((geometry["width"], geometry["height"]), (202, 480))
            with av.open(str(reference)) as image:
                expected = next(image.decode(video=0)).to_ndarray(format="rgb24")
            options = Presentation(format="1:1", framing="crop")
            samples = [{**point(at, at, 0), "y": y} for at, y in ((0, 0), (1.8, 278))]
            prepare_media(source, output, timeline={"kind": "continuous", "start": 0, "end": 1.8},
                          start=0, end=1.8, options=options, cues=[], video_index=0, trajectory={"samples": samples})
            for timestamp, reference_y in ((.08, 115), (1.72, 367)):
                frame = c05.NativeFormatTests.sample(self, output, *options.dimensions, timestamp=timestamp,
                                                     frame_rate=c05.FRAME_RATE)
                self.assertEqual(int(np.argmax(frame[540, 540])), int(np.argmax(expected[reference_y, 101])))

    def test_cut_jump_keeps_approved_aac_captions_and_logo(self):
        with TemporaryDirectory(prefix="f01-keep-presentation-") as directory:
            root = Path(directory)
            source, paused = root / "source.mp4", root / "paused.mp4"
            approved, output = root / "approved.mp4", root / "follow.mp4"
            logo_path = root / "creator.png"
            c05.NativeFormatTests.fixture(source, seconds=6)
            c05.NativeFormatTests.logo(logo_path)
            plan = pause_review.build_plan(.2, 5.9, [
                {"id": "p1", "start": 1.6, "end": 2.3},
                {"id": "p2", "start": 3.5, "end": 4.2},
            ], ["p1", "p2"])
            cues, _ = pause_review.remap_subtitles([
                {"start": .1, "end": 1.1, "text": "First line\nSecond line"},
                {"start": 4.4, "end": 5.3, "text": "Later line"},
            ], plan)
            pause_review.render_plan(source, paused, plan=plan, cues=cues, video_index=0,
                                     options=Presentation(burn_subtitles=True))
            audio_review.improve_audio(paused, approved, level=True, reduce_noise=True)
            seam = plan["kept"][1]["output_start"]
            samples = [point(0, plan["start"], 0),
                       point(seam, plan["kept"][1]["source_start"], 210, 1, jump=True),
                       point(plan["kept"][2]["output_start"], plan["kept"][2]["source_start"], 210, 2, jump=True),
                       point(plan["duration"], plan["end"], 210, 2)]
            logo = LogoPlacement(id="a" * 32, revision=1, size=18, opacity=100, margin=4, position="top-right")
            options = Presentation(format="1:1", framing="crop", burn_subtitles=True)
            prepare_media(source, output, timeline={"kind": "pauses", "plan": plan},
                          start=plan["start"], end=plan["end"], options=options, cues=cues, video_index=0,
                          trajectory={"samples": samples}, logo=logo, logo_path=logo_path, approved_audio=approved)
            self.assertAlmostEqual(probe_media(output, pilot=True)["duration_seconds"], plan["duration"], delta=.004)
            for suffix in (".srt", ".vtt"):
                self.assertEqual(paused.with_suffix(suffix).read_bytes(), output.with_suffix(suffix).read_bytes())
            report = root / "probe.json"
            self.assertEqual(audio_review._audio_packets(approved, report), audio_review._audio_packets(output, report))
            for timestamp, channel in ((seam - .12, 0), (seam + .02, 2)):
                with self.subTest(timestamp=timestamp):
                    frame = c05.NativeFormatTests.sample(self, output, *options.dimensions, timestamp=timestamp,
                                                         frame_rate=Fraction(30))
                    self.assertEqual(int(np.argmax(frame[500, 540])), channel)
                    self.assertGreater(int(frame[90, 975, 1]), 170)
