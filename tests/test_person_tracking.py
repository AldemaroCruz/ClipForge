"""Deterministic trajectory checks and a real VFR/rotation decoder witness."""

from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import av
import numpy as np

from app.person_tracking import Frame, TrackingError, _track, analyze, crop_geometry, reference_frame, timeline
from app.presentation import Presentation


WIDTH, HEIGHT = 320, 180
REGION = {"x": 137 / WIDTH, "y": 51 / HEIGHT, "width": 44 / WIDTH, "height": 76 / HEIGHT}
CROP = Presentation(framing="crop")
COLORS = np.array([[230, 72, 50], [100, 10, 30], [210, 210, 60], [230, 145, 55], [65, 125, 190]], dtype=np.uint8)


def canvas(left=137, *, other=None, missing=False, shot=False):
    rgb = np.full((HEIGHT, WIDTH, 3), 24 if not shot else 205, dtype=np.uint8)
    row, col = np.indices((76, 44))
    shape = COLORS[((row // 13) + (col // 11) ** 2) % len(COLORS)]
    if not missing:
        rgb[51:127, left:left + 44] = shape
    if other is not None:
        rgb[35:111, other:other + 44] = shape[:, :, ::-1]
    return rgb


def sequence(frames, *, start=32, end=35, reference=0, kept=None):
    mapping = timeline(start, end, kept)
    selected = next(index for index, segment in enumerate(mapping) if segment.at <= reference < segment.end)
    return _track(iter(frames), segments=mapping, selected=selected, requested_at=reference, region=REGION,
                  geometry=(WIDTH, HEIGHT, 0), options=CROP)


class PersonTrackingTests(TestCase):
    def test_local_displacement_stays_on_selected_appearance_and_inside_crop(self):
        frames = [Frame(32 + index / 10, canvas(137 + min(5 * index, 138), other=6 + 2 * index))
                  for index in range(30)]
        result = sequence(frames)
        points = result["samples"]
        self.assertFalse(result["requires_selection"])
        self.assertEqual(result["losses"], [])
        self.assertEqual(result["crop"], {"width": 100, "height": 180})
        self.assertEqual(points[0]["source_at"], 32)
        self.assertGreater(points[-1]["x"], 210)
        self.assertTrue(all(0 <= point["x"] <= 220 and point["x"] % 2 == 0 for point in points))
        self.assertTrue(all(point["y"] == 0 for point in points))
        self.assertEqual(points[-1]["at"], 3)

    def test_brief_occlusion_holds_and_requires_matching_anchor_to_resume(self):
        frames = [Frame(32 + index / 10, canvas(137 + index // 2, missing=10 <= index <= 11))
                  for index in range(30)]
        result = sequence(frames)
        self.assertFalse(result["requires_selection"])
        self.assertEqual(result["losses"], [{"start": 1.0, "end": 1.2, "reason": "reference_lost", "mode": "hold"}])
        held = [point["x"] for point in result["samples"] if 1 <= point["at"] < 1.2]
        self.assertEqual(len(set(held)), 1)

    def test_loss_and_shot_change_require_new_reference_without_handoff(self):
        for cut in (False, True):
            with self.subTest(shot_change=cut):
                frames = [Frame(32 + index / 10, canvas(137 + index, other=5 if index >= 9 else None,
                              missing=8 <= index < 24, shot=cut and index >= 8))
                          for index in range(30)]
                result = sequence(frames)
                self.assertTrue(result["requires_selection"])
                self.assertEqual(result["losses"][-1]["reason"], "shot_change" if cut else "reference_lost")
                self.assertEqual(result["losses"][-1]["end"], 3)
                self.assertEqual(result["samples"][-1]["x"], 110)
                self.assertEqual(any(point["jump"] for point in result["samples"]), cut)

    def test_late_loss_returns_toward_manual_without_a_same_shot_jump(self):
        frames = [Frame(32 + index / 10, canvas(137 + min(5 * index, 135), missing=index >= 22))
                  for index in range(30)]
        result = sequence(frames)
        last = result["losses"][-1]
        self.assertEqual(last["mode"], "manual")
        self.assertEqual(last["start"], 2.7)
        before, after = [point for point in result["samples"] if point["at"] >= last["start"]]
        self.assertFalse(before["jump"] or after["jump"])
        self.assertLess(after["x"], before["x"])
        self.assertGreater(after["x"], 110)
        self.assertLessEqual(before["x"] - after["x"], 33)

    def test_prefix_and_approved_splices_are_explicit_manual_intervals(self):
        result = sequence([Frame(32.4 + index / 10, canvas(137 + 2 * index)) for index in range(6)],
                          start=32, end=36, reference=0.4, kept=((0, 1000), (2000, 4000)))
        self.assertEqual(result["losses"], [
            {"start": 0, "end": 0.4, "reason": "before_reference", "mode": "manual"},
            {"start": 1, "end": 3, "reason": "splice", "mode": "manual"},
        ])
        self.assertEqual(result["samples"][0]["at"], 0)
        seam = next(point for point in result["samples"] if point["at"] == 1)
        self.assertEqual((seam["source_at"], seam["segment"], seam["jump"]), (34, 1, True))

    def test_unbounded_or_unusable_compositions_fail_closed(self):
        for options in (Presentation(framing="contain"), Presentation(framing="crop", format="16:9")):
            with self.assertRaisesRegex(TrackingError, "encuadre"):
                crop_geometry(WIDTH, HEIGHT, options)
        with self.assertRaisesRegex(TrackingError, "región"):
            sequence([Frame(32, canvas(missing=True))])
        with self.assertRaisesRegex(TrackingError, "tramos"):
            timeline(34, 38, ((0, 2000), (1800, 4000)))


class NativeFrameTests(TestCase):
    def write_video(self, path, *, rotation=0, sar=Fraction(1)):
        clock = Fraction(1, 1000)
        times = (0, 157, 339, 517, 669, 823, 1008, 1200, 1342, 1525, 1711, 1922, 2123)
        with av.open(str(path), "w", format="mp4") as destination:
            stream = destination.add_stream("libx264", rate=30)
            stream.width, stream.height = WIDTH, HEIGHT
            stream.pix_fmt = "yuv420p"
            stream.codec_context.time_base = clock
            stream.time_base = clock
            stream.codec_context.sample_aspect_ratio = sar
            stream.set_display_rotation(rotation)
            for index, at in enumerate(times):
                frame = av.VideoFrame.from_ndarray(canvas(137 + index * 2), format="rgb24")
                frame.pts, frame.time_base = at, clock
                for packet in stream.encode(frame):
                    destination.mux(packet)
            for packet in stream.encode():
                destination.mux(packet)

    def test_reference_and_path_preserve_real_vfr_clock_after_nonzero_cut(self):
        with TemporaryDirectory() as temp:
            source, jpeg = Path(temp) / "native.mp4", Path(temp) / "native.jpg"
            self.write_video(source)
            reference = reference_frame(source, jpeg, start=0.3, end=2.12, video_index=0, reference_time=0.23)
            self.assertEqual(reference, {"width": 320, "height": 180, "source_at": 0.517, "at": 0.217})
            self.assertTrue(jpeg.read_bytes().startswith(b"\xff\xd8"))
            result = analyze(source, start=0.3, end=2.12, video_index=0, reference_time=0.23, region=REGION, options=CROP)
            self.assertEqual(result["reference"]["source_at"], 0.517)
            self.assertEqual([point["source_at"] for point in result["samples"] if point["observed"]],
                             [0.517, 0.669, 0.823, 1.008, 1.2, 1.342, 1.525, 1.711, 1.922])

    def test_rotated_non_square_source_matches_display_dimensions(self):
        with TemporaryDirectory() as temp:
            source, jpeg = Path(temp) / "rotated.mp4", Path(temp) / "rotated.jpg"
            self.write_video(source, rotation=90, sar=Fraction(3, 2))
            reference = reference_frame(source, jpeg, start=0.0, end=2.12, video_index=0, reference_time=0.0)
            self.assertEqual((reference["width"], reference["height"]), (120, 320))
            with av.open(str(jpeg)) as image:
                first = next(image.decode(video=0)).to_ndarray(format="rgb24")
                self.assertEqual(first.shape[:2], (320, 120))
                # Counter-clockwise rotation moves a mark from the source's
                # right toward the top of the displayed frame.
                self.assertGreater(first[156, 47, 0], 80)
