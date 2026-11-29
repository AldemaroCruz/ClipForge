"""C05 framing profiles and E03/E04 stream compatibility."""
from fractions import Fraction
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

import av
import numpy as np
from pydantic import ValidationError

from app import audio_review, pause_review
from app.logo_placement import LogoPlacement
from app.media import probe_media
from app.presentation import OUTPUT_FORMATS, Presentation
from app.render import render_clip
from app.subtitles import to_ass


FRAME_RATE = Fraction(24000, 1001)


class FormatProfileTests(TestCase):
    def test_legacy_default_keeps_the_persisted_shape(self):
        legacy = Presentation()
        self.assertEqual(legacy.dimensions, (1080, 1920))
        self.assertNotIn("format", legacy.model_dump())
        self.assertEqual(Presentation(format="9:16").model_dump(), legacy.model_dump())
        for profile, dimensions in OUTPUT_FORMATS.items():
            with self.subTest(profile=profile):
                payload = Presentation(format=profile).model_dump()
                self.assertEqual(Presentation.model_validate(payload).dimensions, dimensions)
        with self.assertRaises(ValidationError):
            Presentation.model_validate({"format": "1920x1080,null"})

    def test_ass_uses_actual_canvas_and_proportional_vertical_margin(self):
        cues = [{"start": .1, "end": 1.8, "text": "A long line of words\nSecond line"}]
        for profile, (width, height) in OUTPUT_FORMATS.items():
            for position, align in (("top", 8), ("bottom", 2)):
                with self.subTest(profile=profile, position=position):
                    script = to_ass(cues, output_format=profile, position=position, font_size=96,
                                    margin_v=400, outline=7, outline_color="#F00000")
                    self.assertIn(f"PlayResX: {width}\nPlayResY: {height}\n", script)
                    self.assertIn("DejaVu Sans,96,", script)
                    self.assertIn(f",7,1,{align},95,95,{round(400 * height / 1920)},1", script)
                    self.assertIn(r"A long line of words\NSecond line", script)


@skipUnless(sys.platform == "linux", "The supervised media runtime runs in Linux containers")
class NativeFormatTests(TestCase):
    @staticmethod
    def fixture(path, *, vertical=False, seconds=2):
        width, height = (270, 480) if vertical else (480, 270)
        with av.open(str(path), "w") as output:
            video = output.add_stream("libx264", rate=FRAME_RATE, options={"threads": "1"})
            video.width, video.height, video.pix_fmt = width, height, "yuv420p"
            audio = output.add_stream("aac", rate=48000)
            audio.layout = "mono"
            pixels = np.zeros((height, width, 3), dtype=np.uint8)
            pixels[:, :width * 2 // 5, 0] = 220
            pixels[:, width * 2 // 5:width * 3 // 5, 1] = 190
            pixels[:, width * 3 // 5:, 2] = 220
            for _ in range(round(FRAME_RATE * seconds)):
                output.mux(video.encode(av.VideoFrame.from_ndarray(pixels, format="rgb24")))
            output.mux(video.encode())
            samples = np.arange(48000 * seconds)
            sound = (4500 * np.sin(samples * 2 * np.pi * 380 / 48000)).astype(np.int16)
            frame = av.AudioFrame.from_ndarray(sound[np.newaxis, :], format="s16", layout="mono")
            frame.sample_rate = 48000
            output.mux(audio.encode(frame))
            output.mux(audio.encode())

    @staticmethod
    def logo(path):
        rgba = np.zeros((40, 20, 4), dtype=np.uint8)
        rgba[:, :, 1] = 255
        rgba[:, :, 3] = 255
        encoder = av.CodecContext.create("png", "w")
        encoder.width, encoder.height, encoder.pix_fmt = 20, 40, "rgba"
        encoder.time_base = Fraction(1, 1)
        frame = av.VideoFrame.from_ndarray(rgba, format="rgba")
        path.write_bytes(b"".join(bytes(packet) for packet in encoder.encode(frame) + encoder.encode()))

    def sample(self, output, width, height, *, timestamp=.65, frame_rate=FRAME_RATE):
        details = probe_media(output, pilot=True)
        self.assertEqual((details["width"], details["height"], details["sample_aspect_ratio"]), (width, height, "1:1"))
        with av.open(str(output)) as video:
            self.assertEqual(video.streams.video[0].guessed_rate, frame_rate)
            return next(frame.to_ndarray(format="rgb24") for frame in video.decode(video=0) if frame.time >= timestamp)

    def test_crop_reframes_original_and_preserves_continuous_source_rate(self):
        with TemporaryDirectory(prefix="c05-profiles-") as directory:
            root = Path(directory)
            source = root / "horizontal.mp4"
            self.fixture(source)
            snapshots = {}
            for profile, framing, x in (("9:16", "crop", 0), ("1:1", "crop", 1), ("16:9", "contain", .5)):
                with self.subTest(profile=profile):
                    output = root / (profile.replace(":", "-") + ".mp4")
                    options = Presentation(format=profile, framing=framing, crop_x=x)
                    render_clip(source, output, start=0, end=1.6, options=options, cues=[], pilot=True)
                    snapshots[profile] = self.sample(output, *options.dimensions)
            self.assertEqual(int(np.argmax(snapshots["9:16"][940, 540])), 0)
            self.assertEqual(int(np.argmax(snapshots["1:1"][540, 540])), 2)
            self.assertEqual(int(np.argmax(snapshots["16:9"][540, 100])), 0)
            self.assertEqual(int(np.argmax(snapshots["16:9"][540, 1800])), 2)

    def test_vertical_source_fit_with_solid_or_blurred_background_and_logo(self):
        with TemporaryDirectory(prefix="c05-fit-") as directory:
            root = Path(directory)
            source, logo_path = root / "vertical.mp4", root / "creator.png"
            self.fixture(source, vertical=True)
            self.logo(logo_path)
            placement = LogoPlacement(id="a" * 32, revision=1, size=20, opacity=80, margin=4, position="top-right")
            cues = [{"start": .1, "end": 1.5, "text": "A long line of words reaches across the panel\nExplicit second line"}]
            copies = {}
            for framing in ("contain", "blur"):
                output = root / (framing + ".mp4")
                options = Presentation(format="16:9", framing=framing, burn_subtitles=True, subtitle_position="bottom",
                                       subtitle_outline=7, subtitle_font_size=80, subtitle_margin_v=200)
                render_clip(source, output, start=0, end=1.6, options=options, cues=cues, pilot=True,
                            logo=placement, logo_path=logo_path)
                copies[framing] = self.sample(output, *options.dimensions)
            solid, blur = copies["contain"], copies["blur"]
            self.assertLess(int(solid[500, 70].max()), 8)
            self.assertGreater(int(blur[500, 70].max()), 40)
            self.assertEqual(int(np.argmax(solid[500, 960])), 1)
            # A tall 20 x 40 logo occupies a 108 x 216 box inside the top-right margin.
            self.assertGreater(int(solid[130, 1800, 1]), 150)
            self.assertLess(int(solid[130, 1730].max()), 8)
            white = np.all(solid[650:980] > 235, axis=2)
            self.assertGreater(np.count_nonzero(np.any(white, axis=1)), 70)

    def test_e03_seams_and_e04_aac_survive_canvas_only_change(self):
        with TemporaryDirectory(prefix="c05-preserved-") as directory:
            root = Path(directory)
            source, original = root / "source.mp4", root / "paused.mp4"
            approved, new = root / "audio-reviewed.mp4", root / "horizontal.mp4"
            self.fixture(source, seconds=6)
            plan = pause_review.build_plan(.1, 5.9, [
                {"id": "p1", "start": 1.5, "end": 2.2},
                {"id": "p2", "start": 3.4, "end": 4.1},
            ], ["p1", "p2"])
            cues, _ = pause_review.remap_subtitles([
                {"start": .1, "end": 1.1, "text": "Before"},
                {"start": 4.5, "end": 5.3, "text": "After"},
            ], plan)
            common = {"plan": plan, "cues": cues, "video_index": 0}
            pause_review.render_plan(source, original, options=Presentation(burn_subtitles=True), **common)
            audio_review.improve_audio(original, approved, level=True, reduce_noise=True)
            original_bytes = original.read_bytes()
            approved_bytes = approved.read_bytes()
            options = Presentation(format="16:9", framing="contain", burn_subtitles=True)
            pause_review.render_plan(source, new, options=options, approved_audio=approved, **common)
            self.sample(new, *options.dimensions, frame_rate=Fraction(30))
            self.assertEqual(original.read_bytes(), original_bytes)
            self.assertEqual(approved.read_bytes(), approved_bytes)
            self.assertAlmostEqual(probe_media(new, pilot=True)["duration_seconds"], plan["duration"], delta=.001)
            for suffix in (".srt", ".vtt"):
                self.assertEqual(original.with_suffix(suffix).read_bytes(), new.with_suffix(suffix).read_bytes())
            report = root / "probe.json"
            self.assertEqual(audio_review._audio_packets(approved, report), audio_review._audio_packets(new, report))
