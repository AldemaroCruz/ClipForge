"""Clip-local person reference tracking on the worker's existing CPU stack."""

from dataclasses import dataclass
from fractions import Fraction
import math
from pathlib import Path

import av
import numpy as np

from .cloud.config import BETA_MAX_DIMENSION, BETA_MAX_SECONDS
from .presentation import Presentation


COMPONENT = "clipforge-region-template"
VERSION = 1
ANALYSIS_EDGE = 320
SAMPLE_INTERVAL = 0.1
MAX_FRAME_GAP = 0.45
HOLD_SECONDS = 0.5
SMOOTH_SECONDS = 0.2
DEADBAND = 0.012
MAX_CROP_SPEED = 0.95
MAX_SOURCE_SPEED = 0.32
MAX_TEMPLATE_ERROR = 0.18
RECOVERY_TEMPLATE_ERROR = 0.11
MIN_MATCH_MARGIN = 0.015
MIN_TEXTURE = 0.025
MIN_REGION = 0.04
MAX_REGION = 0.85
SHOT_SPATIAL_THRESHOLD = 0.33
SHOT_MIXED_SPATIAL_THRESHOLD = 0.14
SHOT_HISTOGRAM_THRESHOLD = 0.20
TIMESTAMP_PRECISION = 6


class TrackingError(ValueError):
    """A known constraint of the reference or its media."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Segment:
    source_start: float
    source_end: float
    at: float

    @property
    def end(self):
        return self.at + self.source_end - self.source_start

    def source_time(self, at):
        return self.source_start + at - self.at


@dataclass(frozen=True)
class Frame:
    source_at: float
    rgb: np.ndarray


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def timeline(start, end, kept=None):
    """Map the saved range into the output clock using C05/E03 semantics."""
    if not (_number(start) and _number(end) and 0 <= start < end <= BETA_MAX_SECONDS
            and 1 <= round(end - start, 3) <= 60):
        raise TrackingError("TRACKING_RANGE", "Elegí un clip guardado de 1 a 60 segundos.")
    total = round(end - start, 3)
    start = round(start, 3)
    if kept is None:
        return (Segment(start, start + total, 0.0),)
    source_ms = round(total * 1000)
    if not 2 <= len(kept) <= 21 or kept[0][0] != 0 or kept[-1][1] != source_ms:
        raise TrackingError("TRACKING_RANGE", "El mapa de tramos aprobado no es válido.")
    previous_end = -1
    output_ms = 0
    segments = []
    for left, right in kept:
        if not (type(left) is int and type(right) is int and previous_end < left < right <= source_ms):
            raise TrackingError("TRACKING_RANGE", "El mapa de tramos aprobado no es válido.")
        segments.append(Segment(start + left / 1000, start + right / 1000, output_ms / 1000))
        previous_end = right
        output_ms += right - left
    if output_ms < 1000:
        raise TrackingError("TRACKING_RANGE", "Elegí un clip guardado de 1 a 60 segundos.")
    return tuple(segments)


def _reference_segment(segments, at):
    if _number(at) and 0 <= at < round(segments[-1].end, TIMESTAMP_PRECISION):
        for index, segment in enumerate(segments):
            if segment.at <= at < round(segment.end, TIMESTAMP_PRECISION):
                return index, segment
    raise TrackingError("TRACKING_REFERENCE", "Elegí un fotograma dentro de la duración del clip.")


def _open(source):
    # This decoder only handles the pinned local, pilot-validated MP4. Disable
    # MOV external data references in addition to restricting protocols.
    return av.open(str(Path(source).resolve()), mode="r", format="mov",
                   options={"protocol_whitelist": "file", "enable_drefs": "0", "use_absolute_path": "0"})


def _video(container, index):
    if type(index) is int and index >= 0:
        for stream in container.streams.video:
            if stream.index == index and stream.codec_context.name == "h264" and stream.time_base:
                stream.codec_context.thread_count = 2
                return stream
    raise TrackingError("TRACKING_MEDIA", "La pista de video original no está disponible.")


def _geometry(frame, sar):
    rotation = frame.rotation
    if rotation % 90:
        raise TrackingError("TRACKING_ORIENTATION", "Este ángulo del original requiere encuadre manual.")
    # Accept ordinary quarter-turn matrices. Mirroring or projective transforms
    # cannot be inferred from the rotation property alone.
    for side in frame.side_data:
        if side.type.name == "DISPLAYMATRIX":
            matrix = np.frombuffer(side, dtype="<i4")
            if (len(matrix) != 9 or matrix[2] or matrix[5] or matrix[8] != 1 << 30
                    or int(matrix[0]) * int(matrix[4]) - int(matrix[1]) * int(matrix[3]) != 1 << 32
                    or any(abs(int(value)) not in (0, 1 << 16) for value in matrix[[0, 1, 3, 4]])):
                raise TrackingError("TRACKING_ORIENTATION", "Esta transformación del original requiere encuadre manual.")
    rotation %= 360
    if rotation in (90, 270):
        width, height, sar = frame.height, frame.width, 1 / sar
    else:
        width, height = frame.width, frame.height
    width = 2 * (width * sar // 2)
    if not all(2 <= value <= BETA_MAX_DIMENSION for value in (width, height)):
        raise TrackingError("TRACKING_MEDIA", "La geometría visual del original no está disponible.")
    return int(width), height, rotation


def _pixels(frame, geometry, edge):
    width, height, rotation = geometry
    scale = min(1, edge / max(width, height))
    scaled_width, scaled_height = (max(2, 2 * round(side * scale / 2)) for side in (width, height))
    if rotation in (90, 270):
        scaled_width, scaled_height = scaled_height, scaled_width
    rgb = frame.to_ndarray(width=scaled_width, height=scaled_height, format="rgb24")
    return np.rot90(rgb, rotation // 90)


def _video_frames(container, stream, *, start, stop, interval, reference=None):
    if container.start_time is None:
        raise TrackingError("TRACKING_CLOCK", "No se pudo verificar el reloj del video original.")
    origin = Fraction(container.start_time, av.time_base)
    seek_at = start if reference is None else reference
    seek = math.floor((origin + Fraction(str(seek_at))) / stream.time_base)
    container.seek(seek, stream=stream, backward=True)
    previous = None
    decoded_at = None
    visible = None
    for frame in container.decode(stream):
        if frame.pts is None or frame.time_base is None:
            raise TrackingError("TRACKING_CLOCK", "Hay fotogramas sin un tiempo verificable.")
        at = float(frame.pts * frame.time_base - origin)
        if at + 0.0000001 < start:
            continue
        if at >= stop - 0.0000001:
            break
        if decoded_at is not None and at < decoded_at:
            raise TrackingError("TRACKING_CLOCK", "Hay fotogramas fuera de orden.")
        decoded_at = at
        if frame.is_corrupt:
            continue
        if reference is not None:
            # A player displays the last frame whose real PTS it has reached.
            # Use the next frame only if none has appeared in the kept range.
            if at <= reference + 0.0000001:
                visible = at, frame
                continue
            if visible is not None:
                previous = visible[0]
                yield visible
            reference = None
        if previous is not None and at - previous < interval - 0.0000001:
            continue
        previous = at
        yield at, frame
    if reference is not None and visible is not None:
        yield visible


def _jpeg(rgb, output):
    codec = av.CodecContext.create("mjpeg", "w")
    codec.height, codec.width = rgb.shape[:2]
    codec.time_base = Fraction(1, 1)
    codec.pix_fmt = "yuvj420p"
    image = av.VideoFrame.from_ndarray(np.ascontiguousarray(rgb), format="rgb24")
    image.pts = 0
    with Path(output).open("wb") as target:
        for packet in codec.encode(image) + codec.encode(None):
            target.write(bytes(packet))


def reference_frame(source, output, *, start, end, video_index, reference_time, kept=None):
    """Save a display-oriented JPEG and identify the real presented timestamp."""
    _, segment = _reference_segment(timeline(start, end, kept), reference_time)
    at = segment.source_time(reference_time)
    try:
        with _open(source) as container:
            stream = _video(container, video_index)
            selected = next(_video_frames(container, stream, start=segment.source_start, stop=segment.source_end,
                                          interval=0, reference=at), None)
            if selected is None or abs(selected[0] - at) > MAX_FRAME_GAP:
                raise TrackingError("TRACKING_REFERENCE", "Elegí un fotograma visible más cerca del principio del tramo.")
            source_at, frame = selected
            width, height, rotation = _geometry(frame, stream.sample_aspect_ratio or Fraction(1))
            _jpeg(_pixels(frame, (width, height, rotation), 768), output)
    except av.FFmpegError as exc:
        raise TrackingError("TRACKING_MEDIA", "El fotograma original no se pudo leer.") from exc
    return {"width": width, "height": height, "source_at": round(source_at, TIMESTAMP_PRECISION),
            "at": round(segment.at + source_at - segment.source_start, TIMESTAMP_PRECISION)}


def crop_geometry(width, height, options: Presentation):
    if options.framing != "crop":
        raise TrackingError("TRACKING_CROP", "Seleccioná Recortar para mover el encuadre.")
    ratio_width, ratio_height = map(int, options.format.split(":"))
    zoom, x, y = (float(f"{value:.6f}") for value in (options.crop_zoom, options.crop_x, options.crop_y))
    crop_width = 2 * math.floor(min(width, height * ratio_width / ratio_height) / zoom / 2)
    crop_height = 2 * math.floor(min(height, width * ratio_height / ratio_width) / zoom / 2)
    room = (width - crop_width, height - crop_height)
    if min(crop_width, crop_height) < 2 or max(room) < 2:
        raise TrackingError("TRACKING_CROP", "El formato y el zoom actuales no dejan margen para mover el encuadre.")
    manual = (2 * math.floor(room[0] * x / 2), 2 * math.floor(room[1] * y / 2))
    return (crop_width, crop_height), room, manual


def _box(region, width, height):
    keys = ("x", "y", "width", "height")
    if isinstance(region, dict) and set(region) == set(keys) and all(_number(region[key]) for key in keys):
        x, y, w, h = (region[key] for key in keys)
        if (0 <= x < 1 and 0 <= y < 1 and MIN_REGION <= w <= MAX_REGION and MIN_REGION <= h <= MAX_REGION
                and x + w <= 1.0000001 and y + h <= 1.0000001):
            left, top = round(x * width), round(y * height)
            right, bottom = min(width, round((x + w) * width)), min(height, round((y + h) * height))
            if right - left >= 8 and bottom - top >= 8:
                return left, top, right - left, bottom - top
    raise TrackingError("TRACKING_REGION", "Marcá una región clara alrededor de la persona.")


def _shot_signature(frame):
    sample = frame[::8, ::8]
    levels = (sample.astype(np.int16) // 32).reshape(-1, 3)
    histogram = np.stack([np.bincount(levels[:, channel], minlength=8) for channel in range(3)])
    return sample.astype(np.int16), histogram / levels.shape[0]


def _shot_changed(previous, current):
    distance = float(np.mean(np.abs(previous[0] - current[0]))) / 255
    histogram = float(np.sum(np.abs(previous[1] - current[1]))) / 6
    return distance >= SHOT_SPATIAL_THRESHOLD or (
        distance >= SHOT_MIXED_SPATIAL_THRESHOLD and histogram >= SHOT_HISTOGRAM_THRESHOLD
    )


class Matcher:
    """Local appearance matching with a fixed anchor and a distinctiveness check."""

    def __init__(self, frame, box):
        x, y, self.width, self.height = box
        grid_x = np.rint(np.linspace(0, self.width - 1, 9)).astype(int)
        grid_y = np.rint(np.linspace(0, self.height - 1, 9)).astype(int)
        self.cols, self.rows = (grid.reshape(-1) for grid in np.meshgrid(grid_x, grid_y))
        distances = np.linspace(-1, 1, 9)
        weights = np.exp(-1.4 * (distances[:, None] ** 2 + distances[None, :] ** 2)).reshape(-1)
        self.weights = (weights / (weights.sum() * 3)).astype(np.float32)
        self.anchor = frame[y + self.rows, x + self.cols].astype(np.float32) / 255
        if float(np.std(np.mean(self.anchor, axis=1))) < MIN_TEXTURE:
            raise TrackingError("TRACKING_REGION", "Elegí una región con detalles visibles en la persona.")
        self.appearance = self.anchor.copy()
        self.center = (x, y)

    def _score(self, frame, left, top):
        x, y = (grid.reshape(-1) for grid in np.meshgrid(left, top))
        patch = frame[y[:, None] + self.rows, x[:, None] + self.cols].astype(np.float32) / 255
        anchor_score = np.einsum("nrc,r->n", np.abs(patch - self.anchor), self.weights)
        local_score = np.einsum("nrc,r->n", np.abs(patch - self.appearance), self.weights)
        return x, y, patch, anchor_score, 0.72 * anchor_score + 0.28 * local_score

    def match(self, frame, *, recovering):
        height, width = frame.shape[:2]
        x, y = self.center
        radius_x = max(6, round(min(width * 0.10, self.width * 0.40 + width * 0.025)))
        radius_y = max(6, round(min(height * 0.10, self.height * 0.40 + height * 0.025)))
        if recovering:
            radius_x = max(3, min(radius_x, round(self.width * 0.25)))
            radius_y = max(3, min(radius_y, round(self.height * 0.25)))
        low_x, high_x = max(0, x - radius_x), min(width - self.width, x + radius_x)
        low_y, high_y = max(0, y - radius_y), min(height - self.height, y + radius_y)
        coarse_x = np.unique(np.append(np.arange(low_x, high_x + 1, 3), [x, high_x]))
        coarse_y = np.unique(np.append(np.arange(low_y, high_y + 1, 3), [y, high_y]))
        cx, cy, _, _, costs = self._score(frame, coarse_x, coarse_y)
        best = int(np.argmin(costs))
        bx, by = cx[best], cy[best]
        xs, ys, patches, anchor, refined = self._score(
            frame, np.arange(max(low_x, bx - 2), min(high_x, bx + 2) + 1),
            np.arange(max(low_y, by - 2), min(high_y, by + 2) + 1),
        )
        nearest = int(np.argmin(refined))
        nx, ny = int(xs[nearest]), int(ys[nearest])
        separated = ((np.abs(cx - nx) >= max(5, self.width * 0.30))
                     | (np.abs(cy - ny) >= max(5, self.height * 0.30)))
        threshold = RECOVERY_TEMPLATE_ERROR if recovering else MAX_TEMPLATE_ERROR
        if anchor[nearest] > threshold or refined[nearest] > threshold:
            return "reference_lost", self.center
        if np.any(costs[separated] - refined[nearest] < MIN_MATCH_MARGIN):
            return "reference_uncertain", self.center
        self.appearance = 0.9 * self.appearance + 0.1 * patches[nearest]
        self.center = nx, ny
        return None, self.center


def _track(frames, *, segments, selected, requested_at, region, geometry, options):
    width, height = geometry[:2]
    segment = segments[selected]
    output_end = round(segments[-1].end, TIMESTAMP_PRECISION)
    first = next(frames, None)
    if first is None or abs(first.source_at - segment.source_time(requested_at)) > MAX_FRAME_GAP:
        raise TrackingError("TRACKING_REFERENCE", "No hay un fotograma legible en ese punto del tramo.")
    sample_height, sample_width = first.rgb.shape[:2]
    box = _box(region, sample_width, sample_height)
    crop, room, manual = crop_geometry(width, height, options)
    speeds = tuple(max(visible * MAX_CROP_SPEED, original * MAX_SOURCE_SPEED)
                   for visible, original in zip(crop, (width, height), strict=True))
    center = ((box[0] + box[2] / 2) * width / sample_width, (box[1] + box[3] / 2) * height / sample_height)
    if any(not begin <= subject <= begin + size for begin, subject, size in zip(manual, center, crop, strict=True)):
        raise TrackingError("TRACKING_COMPOSITION", "Mové el encuadre manual para incluir a la persona en el fotograma.")
    matcher = Matcher(first.rgb, box)
    signature = _shot_signature(first.rgb)
    reference_at = round(segment.at + first.source_at - segment.source_start, TIMESTAMP_PRECISION)
    losses = []
    samples = []

    def point(at, index, position, *, jump=False, observed=False, source_at=None):
        segment_at = round(at, TIMESTAMP_PRECISION)
        if source_at is None:
            source_at = segments[index].source_time(segment_at)
        row = {"at": segment_at, "source_at": round(source_at, TIMESTAMP_PRECISION), "segment": index,
               "x": 2 * math.floor(position[0] / 2), "y": 2 * math.floor(position[1] / 2),
               "jump": jump, "observed": observed}
        if samples and samples[-1]["at"] == segment_at:
            samples[-1] = row
        else:
            samples.append(row)

    def loss(start, end, reason, mode):
        start, end = round(start, TIMESTAMP_PRECISION), round(end, TIMESTAMP_PRECISION)
        if end > start:
            losses.append({"start": start, "end": end, "reason": reason, "mode": mode})

    for index in range(selected + 1):
        point(segments[index].at, index, manual, jump=index > 0)
    loss(0, reference_at, "before_reference", "manual")
    point(reference_at, selected, manual, observed=True, source_at=first.source_at)
    position = manual
    previous_at = reference_at
    held_at = None
    held_reason = None
    fallback_at = None
    fallback_reason = None
    tracked = 1
    for frame in frames:
        at = round(segment.at + frame.source_at - segment.source_start, TIMESTAMP_PRECISION)
        elapsed = at - previous_at
        if frame.rgb.shape != first.rgb.shape or elapsed > MAX_FRAME_GAP:
            fallback_at = previous_at
            fallback_reason = "geometry_change" if frame.rgb.shape != first.rgb.shape else "timestamp_gap"
            break
        current = _shot_signature(frame.rgb)
        if _shot_changed(signature, current):
            fallback_at, fallback_reason = at, "shot_change"
            break
        signature = current
        reason, match = matcher.match(frame.rgb, recovering=held_at is not None)
        if reason:
            if held_at is None:
                held_at, held_reason = at, reason
            if at - held_at >= HOLD_SECONDS:
                fallback_at, fallback_reason = at, held_reason
                break
        else:
            if held_at is not None:
                loss(held_at, at, held_reason, "hold")
                held_at, held_reason = None, None
            scale = (width / sample_width, height / sample_height)
            target = (manual[axis] + (match[axis] - box[axis]) * scale[axis] for axis in range(2))
            alpha = 1 - math.exp(-elapsed / SMOOTH_SECONDS)
            updated = []
            for axis, coordinate in enumerate(target):
                difference = min(max(0, coordinate), room[axis]) - position[axis]
                limit = speeds[axis] * elapsed
                step = min(limit, max(-limit, difference * alpha))
                updated.append(position[axis] + step if abs(difference) > crop[axis] * DEADBAND else position[axis])
            position = tuple(updated)
            tracked += 1
        point(at, selected, position, observed=True, source_at=frame.source_at)
        previous_at = at

    segment_end = min(output_end, round(segment.end, TIMESTAMP_PRECISION))
    if fallback_at is None and segment_end - previous_at > MAX_FRAME_GAP:
        fallback_at, fallback_reason = previous_at, "timestamp_gap"
    if held_at is not None:
        loss(held_at, fallback_at if fallback_at is not None else segment_end, held_reason, "hold")
    if fallback_at is not None:
        loss(fallback_at, segment_end, fallback_reason, "manual")
        if fallback_reason in {"reference_lost", "reference_uncertain"}:
            # Keep the camera continuous within the same shot. If there is not
            # enough time to reach manual framing at the allowed speed, the
            # shot ends along that return path.
            point(fallback_at, selected, position)
            delta = tuple(target - current for target, current in zip(manual, position, strict=True))
            return_time = max(abs(change) / speed for change, speed in zip(delta, speeds, strict=True))
            if return_time:
                deadline = segment_end - (0.000001 if selected < len(segments) - 1 else 0)
                at = min(deadline, fallback_at + return_time)
                if at > fallback_at:
                    part = (at - fallback_at) / return_time
                    position = tuple(current + change * part for current, change in zip(position, delta, strict=True))
                    point(at, selected, position)
        else:
            point(fallback_at, selected, manual, jump=True)
            position = manual
    if selected < len(segments) - 1:
        for index in range(selected + 1, len(segments)):
            point(segments[index].at, index, manual, jump=True)
        loss(segment_end, output_end, "splice", "manual")
        position = manual
    point(output_end, len(segments) - 1, position)
    return {
        "schema": 1,
        "component": {"name": COMPONENT, "version": VERSION, "decoder": f"PyAV {av.__version__}",
                      "matching": f"NumPy {np.__version__}"},
        "parameters": {
            "analysis_max_edge": ANALYSIS_EDGE, "sample_min_interval_seconds": SAMPLE_INTERVAL,
            "max_frame_gap_seconds": MAX_FRAME_GAP, "hold_seconds": HOLD_SECONDS, "smooth_seconds": SMOOTH_SECONDS,
            "deadband_crop_fraction": DEADBAND, "max_crop_fraction_per_second": MAX_CROP_SPEED,
            "max_source_fraction_per_second": MAX_SOURCE_SPEED,
            "max_weighted_rgb_error": MAX_TEMPLATE_ERROR, "recovery_weighted_rgb_error": RECOVERY_TEMPLATE_ERROR,
            "min_distinct_match_score_margin": MIN_MATCH_MARGIN,
            "shot_spatial_threshold": SHOT_SPATIAL_THRESHOLD,
            "shot_mixed_spatial_threshold": SHOT_MIXED_SPATIAL_THRESHOLD,
            "shot_histogram_threshold": SHOT_HISTOGRAM_THRESHOLD,
            "same_shot_fallback": "bounded_return_toward_manual",
        },
        "source_size": {"width": width, "height": height, "rotation": geometry[2]},
        "crop": {"width": crop[0], "height": crop[1]},
        "reference": {"requested_at": requested_at, "at": reference_at, "source_at": round(first.source_at, TIMESTAMP_PRECISION),
                      "region": region},
        "samples": samples, "losses": losses, "tracked_samples": tracked,
        "requires_selection": fallback_at is not None or selected < len(segments) - 1,
    }


def analyze(source, *, start, end, video_index, options, reference_time, region, kept=None):
    """Decode one bounded stream of selected frames and return a fixed-size crop path."""
    segments = timeline(start, end, kept)
    selected, segment = _reference_segment(segments, reference_time)
    try:
        with _open(source) as container:
            stream = _video(container, video_index)
            sar = stream.sample_aspect_ratio or Fraction(1)
            raw = _video_frames(container, stream, start=segment.source_start,
                                stop=segment.source_end, interval=SAMPLE_INTERVAL,
                                reference=segment.source_time(reference_time))
            first = next(raw, None)
            if first is None:
                raise TrackingError("TRACKING_REFERENCE", "El fotograma elegido no se pudo leer.")
            source_at, frame = first
            geometry = _geometry(frame, sar)

            def frames():
                yield Frame(source_at, _pixels(frame, geometry, ANALYSIS_EDGE))
                for at, next_frame in raw:
                    if _geometry(next_frame, sar) != geometry:
                        # Signal a discontinuity to the trajectory without attempting
                        # to compare incompatible pixels.
                        yield Frame(at, np.empty((0, 0, 3), dtype=np.uint8))
                        break
                    yield Frame(at, _pixels(next_frame, geometry, ANALYSIS_EDGE))

            return _track(frames(), segments=segments, selected=selected, requested_at=reference_time,
                          region=region, geometry=geometry, options=options)
    except av.FFmpegError as exc:
        raise TrackingError("TRACKING_MEDIA", "No se pudo analizar la pista del video original.") from exc
