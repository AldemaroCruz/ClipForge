"""Conservative audio processing for a preserved ClipForge export."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable
from fractions import Fraction
from pathlib import Path

from .media_binaries import resolve_media_binary
from .render import _bounded_ffmpeg


AUDIO_REVIEW_PROFILE = "clipforge-e04-v1"
SAMPLE_RATE = 48_000
TARGET_LUFS = -18.0
PEAK_LIMIT_DBTP = -1.5
MAX_GAIN_DB = 6.0
MAX_LEVEL_ATTENUATION_DB = 12.0
MIN_LEVEL_SECONDS = 2.0
MIN_LEVEL_LUFS = -50.0
DENOISE_DB = 6
DENOISE_FLOOR_DB = -38
_ENCODER_HEADROOM_DB = 0.5
_AUDIO_CLOCK_TOLERANCE = Fraction(2, 1000)  # MP4 edit list uses millisecond units.
_MEDIA_TIMEOUT = 90
_STREAM_FIELDS = (
    "index,codec_type,codec_name,profile,width,height,sample_aspect_ratio,"
    "color_space,color_transfer,color_primaries,color_range,time_base,"
    "start_pts,duration_ts,extradata_hash,sample_rate,channels,channel_layout"
)
_PACKET_FIELDS = ("pts", "dts", "duration", "flags", "data_hash")
_SHA256 = re.compile(r"SHA256:[0-9a-f]{64}")
_LOUDNESS_REPORT = re.compile(
    r'^\[loudnorm@clipforge_meter @ 0x[0-9a-f]+\][ \t]*\n(\{\s*"input_i"\s*:.*?\})',
    re.MULTILINE | re.DOTALL,
)


class AudioReviewError(RuntimeError):
    """A failed or unverifiable audio comparison."""


def _run(binary: str, *args: object) -> str:
    try:
        command = [
            sys.executable, "-m", "app.media_child", str(os.getpid()), resolve_media_binary(binary),
            *map(str, args),
        ]
        status, diagnostic = _bounded_ffmpeg(command, _MEDIA_TIMEOUT)
    except Exception as exc:
        raise AudioReviewError(f"No se pudo completar la operación de {binary} para el audio.") from exc
    if status:
        raise AudioReviewError(f"{binary} falló al preparar o verificar el audio.")
    return diagnostic


def _probe(path: Path, report: Path, *args: str) -> dict:
    _run(
        "ffprobe", "-v", "error", "-protocol_whitelist", "file,pipe", "-f", "mov",
        "-of", "json", "-o", report, *args, path,
    )
    try:
        result = json.loads(report.read_text(encoding="utf-8"))
        if isinstance(result, dict):
            return result
    except (OSError, ValueError) as exc:
        raise AudioReviewError("Los metadatos del MP4 no se pudieron verificar.") from exc
    raise AudioReviewError("Los metadatos del MP4 no se pudieron verificar.")


def _track_times(track: dict) -> tuple[Fraction, Fraction, Fraction]:
    try:
        clock = Fraction(track["time_base"])
        start, duration = track["start_pts"], track["duration_ts"]
        if clock > 0 and type(start) is int and type(duration) is int and duration > 0:
            return clock, clock * start, clock * duration
    except (KeyError, ValueError, ZeroDivisionError, TypeError) as exc:
        raise AudioReviewError("El reloj de la pista no se pudo verificar.") from exc
    raise AudioReviewError("El reloj de la pista no se pudo verificar.")


def _streams(path: Path, report: Path) -> tuple[dict, dict, Fraction]:
    probe = _probe(
        path, report, "-show_streams", "-show_data_hash", "sha256",
        "-show_entries", f"stream={_STREAM_FIELDS}:format=duration",
    )
    try:
        video, audio = probe["streams"]
        if (
            video["codec_type"] != "video" or video["codec_name"] != "h264"
            or audio["codec_type"] != "audio" or audio["codec_name"] != "aac"
            or not _SHA256.fullmatch(video["extradata_hash"])
            or not all(type(track["index"]) is int and track["index"] >= 0 for track in (video, audio))
        ):
            raise ValueError("unsupported tracks")
        container_duration = Fraction(probe["format"]["duration"])
    except (KeyError, ValueError, TypeError, ZeroDivisionError) as exc:
        raise AudioReviewError("La exportación debe contener video H.264 y audio AAC verificables.") from exc
    return video, audio, container_duration


def _video_packets(path: Path, report: Path) -> list[dict]:
    probe = _probe(
        path, report, "-select_streams", "v:0", "-show_packets", "-show_data_hash", "sha256",
        "-show_entries", "packet=" + ",".join(_PACKET_FIELDS),
    )
    packets = probe.get("packets")
    if not isinstance(packets, list) or not packets or any(
        not isinstance(packet, dict) or set(packet) != set(_PACKET_FIELDS)
        or not _SHA256.fullmatch(str(packet["data_hash"]))
        or not all(type(packet[key]) is int for key in ("pts", "dts", "duration"))
        for packet in packets
    ):
        raise AudioReviewError("No se pudieron verificar los fotogramas de la exportación.")
    return packets


def _audio_packets(path: Path, report: Path) -> list[dict]:
    probe = _probe(
        path, report, "-select_streams", "a:0", "-show_packets", "-show_data_hash", "sha256",
        "-show_entries", "packet=" + ",".join(_PACKET_FIELDS)
        + ":packet_side_data=side_data_type,skip_samples,discard_padding",
    )
    packets = probe.get("packets")
    if not isinstance(packets, list) or not packets or any(
        not isinstance(packet, dict) or not set(_PACKET_FIELDS) <= packet.keys()
        or not _SHA256.fullmatch(str(packet["data_hash"]))
        or not all(type(packet[key]) is int for key in ("pts", "dts", "duration"))
        for packet in packets
    ):
        raise AudioReviewError("No se pudieron verificar los paquetes de audio aprobados.")
    return packets


def copy_approved_audio(video: Path, approved: Path, output: Path, report: Path,
                        runner: Callable[..., None]) -> None:
    """Mux the approved AAC without decoding it or applying effects again."""
    source_video, source_audio, source_duration = _streams(approved, report)
    packets = _audio_packets(approved, report)
    controls = ["-protocol_whitelist", "file,pipe", "-f", "mov"]
    runner("-copyts", *controls, "-i", video.resolve(), *controls, "-i", approved.resolve(),
           "-map", "0:v:0", "-map", "1:a:0", "-c", "copy", "-copytb", 1,
           "-avoid_negative_ts", "disabled", "-use_editlist", "1", "-movflags", "+faststart", output)
    final_video, final_audio, final_duration = _streams(output, report)
    if ({key: value for key, value in final_audio.items() if key != "index"}
            != {key: value for key, value in source_audio.items() if key != "index"}
            or packets != _audio_packets(output, report)):
        raise AudioReviewError("Cambió la pista aprobada o sus marcas de tiempo al reutilizarla.")
    _, source_start, _ = _track_times(source_video)
    _, final_start, _ = _track_times(final_video)
    if (abs(source_start - final_start) > _AUDIO_CLOCK_TOLERANCE
            or abs(source_duration - final_duration) > _AUDIO_CLOCK_TOLERANCE):
        raise AudioReviewError("Cambió la sincronía o la duración al reutilizar el audio aprobado.")


def _same_video_track(original: dict, result: dict, packets: list[dict]) -> bool:
    excluded = {"index", "duration_ts"}
    if ({key: value for key, value in original.items() if key not in excluded}
            != {key: value for key, value in result.items() if key not in excluded}):
        return False
    clock, start, source_duration = _track_times(original)
    _, _, result_duration = _track_times(result)
    if source_duration == result_duration:
        return True
    # A MOV track header can end at the last frame's PTS while its packets end
    # one frame later. Remuxing can write the endpoint represented by the packet
    # durations. Both headers must be within that last frame and one clock tick.
    last = max(packets, key=lambda packet: packet["pts"])
    end = clock * (last["pts"] + last["duration"])
    tolerance = clock * (last["duration"] + 1)
    return all(abs(start + duration - end) <= tolerance for duration in (source_duration, result_duration))


def _measurement(path: Path, audio_index: int, filters: list[str]) -> dict[str, float | str | None]:
    # The meter's output is discarded. loudnorm selects linear internally if
    # the initial block is shorter than three seconds even with linear=false.
    meter = (
        f"loudnorm@clipforge_meter=I={TARGET_LUFS}:TP={PEAK_LIMIT_DBTP - _ENCODER_HEADROOM_DB}"
        ":LRA=7:linear=false:print_format=json"
    )
    graph = ",".join([*filters, meter])
    log = _run(
        "ffmpeg", "-nostdin", "-hide_banner", "-v", "info", "-nostats", "-xerror",
        "-protocol_whitelist", "file,pipe", "-f", "mov", "-i", path,
        "-map", f"0:{audio_index}", "-af", graph, "-c:a", "pcm_s16le", "-f", "null", "-",
    )
    # Input metadata can precede the real meter output in FFmpeg's log.
    reports = _LOUDNESS_REPORT.findall(log)
    if not reports:
        raise AudioReviewError("FFmpeg no devolvió una medición de sonoridad completa.")
    try:
        raw = json.loads(reports[-1])
        mode = raw["normalization_type"]
        if mode not in ("dynamic", "linear"):
            raise ValueError("unexpected meter mode")
        loudness, peak = (float(raw[key]) for key in ("input_i", "input_tp"))
        if any(not math.isfinite(value) and value != -math.inf for value in (loudness, peak)):
            raise ValueError("invalid measurement")
    except (KeyError, TypeError, ValueError) as exc:
        raise AudioReviewError("La medición de sonoridad de FFmpeg no es válida.") from exc
    return {
        "integrated_lufs": loudness if math.isfinite(loudness) else None,
        "true_peak_dbtp": peak if math.isfinite(peak) else None,
        "meter_mode": mode,
    }


def _gain(measured: dict, *, level: bool, duration: float) -> tuple[float, str]:
    loudness, peak = measured["integrated_lufs"], measured["true_peak_dbtp"]
    gain, mode = 0.0, "disabled"
    if level:
        if duration < MIN_LEVEL_SECONDS:
            mode = "short_clip"
        elif loudness is None or loudness < MIN_LEVEL_LUFS:
            mode = "insufficient_signal"
        else:
            gain = min(MAX_GAIN_DB, max(-MAX_LEVEL_ATTENUATION_DB, TARGET_LUFS - loudness))
            mode = "constant_gain"
    if peak is not None:
        gain = min(gain, PEAK_LIMIT_DBTP - _ENCODER_HEADROOM_DB - peak)
    return gain, mode


def _encode(source: Path, output: Path, video_index: int, audio_index: int,
            timescale: int, filters: list[str], gain: float) -> None:
    graph = ",".join([*filters, f"volume={gain:.4f}dB"])
    _run(
        "ffmpeg", "-nostdin", "-hide_banner", "-v", "error", "-xerror", "-y",
        "-copyts", "-protocol_whitelist", "file,pipe", "-f", "mov", "-i", source,
        "-map", f"0:{video_index}", "-map", f"0:{audio_index}", "-af", graph,
        "-c:v", "copy", "-video_track_timescale", timescale, "-c:a", "aac",
        "-ar", SAMPLE_RATE, "-b:a", "128k", "-avoid_negative_ts", "disabled",
        "-use_editlist", "1", "-movflags", "+faststart", output,
    )


def improve_audio(
    source: Path,
    output: Path,
    *,
    level: bool,
    reduce_noise: bool,
    on_stage: Callable[[str], None] | None = None,
) -> dict:
    """Write a verified comparison MP4 atomically, always deriving from the given source."""
    if type(level) is not bool or type(reduce_noise) is not bool or not (level or reduce_noise):
        raise ValueError("El procesamiento requiere al menos una opción de audio activa.")
    source, output = source.resolve(), output.resolve()
    if source == output or (output.exists() and source.samefile(output)):
        raise ValueError("El ajuste de audio requiere una salida distinta de la fuente.")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".audio-review-", dir=output.parent) as folder:
        report, target = Path(folder) / "tracks.json", Path(folder) / "comparison.mp4"
        if on_stage is not None:
            on_stage("analyzing")
        analysis_started = time.monotonic()
        video, audio, original_duration = _streams(source, report)
        video_clock, _, video_duration = _track_times(video)
        _, audio_start, audio_duration = _track_times(audio)
        if (
            video_clock.numerator != 1 or not 1 <= video_clock.denominator <= 1_000_000
            or not Fraction(95, 100) <= video_duration <= Fraction(601, 10)
            or not 0 < audio_duration <= Fraction(601, 10)
            or not 0 < original_duration <= Fraction(601, 10)
        ):
            raise AudioReviewError("La exportación de audio debe durar de 1 a 60 segundos.")
        source_packets = _video_packets(source, report)
        sample_count = round(audio_duration * SAMPLE_RATE)
        base_filters = [f"aresample={SAMPLE_RATE}", f"atrim=end_sample={sample_count}"]
        denoised_filters = base_filters
        if reduce_noise:
            # afftdn 9.1 delays by two sample advances (rate / 80) and does not drain
            # its last two advances. Pad before it, trim those leading samples,
            # and return their 25 ms to the original timestamps at 48 kHz.
            delay = 2 * (SAMPLE_RATE // 80)
            denoised_filters = [
                *base_filters, f"apad=pad_len={delay}",
                f"afftdn=nr={DENOISE_DB}:nf={DENOISE_FLOOR_DB}:tn=0:gs=4",
                f"atrim=start_sample={delay}", f"asetpts=PTS-{delay}/{SAMPLE_RATE}/TB",
            ]
        measured = _measurement(source, audio["index"], base_filters)
        filtered = _measurement(source, audio["index"], denoised_filters) if reduce_noise else measured
        gain, level_mode = _gain(filtered, level=level, duration=float(audio_duration))
        analysis_seconds = time.monotonic() - analysis_started

        if on_stage is not None:
            on_stage("preparing")
        preparing_started = time.monotonic()
        for attempt in range(2):
            _encode(source, target, video["index"], audio["index"], video_clock.denominator, denoised_filters, gain)
            final_video, final_audio, final_duration = _streams(target, report)
            final_measurement = _measurement(target, final_audio["index"], [f"aresample={SAMPLE_RATE}"])
            final_peak = final_measurement["true_peak_dbtp"]
            if final_peak is None or final_peak <= PEAK_LIMIT_DBTP:
                break
            if attempt:
                raise AudioReviewError("El pico del audio AAC supera el límite seguro después de la codificación.")
            gain -= final_peak - PEAK_LIMIT_DBTP + _ENCODER_HEADROOM_DB

        if not _same_video_track(video, final_video, source_packets) or source_packets != _video_packets(target, report):
            raise AudioReviewError("La comparación cambió la pista de video o sus marcas de tiempo.")
        _, final_audio_start, final_audio_duration = _track_times(final_audio)
        if (
            final_audio.get("sample_rate") != str(SAMPLE_RATE) or final_audio.get("channels") != audio.get("channels")
            or final_audio.get("channel_layout") != audio.get("channel_layout")
            or abs(final_audio_start - audio_start) > _AUDIO_CLOCK_TOLERANCE
            or abs(final_audio_duration - audio_duration) > _AUDIO_CLOCK_TOLERANCE
            or abs(final_duration - original_duration) > _AUDIO_CLOCK_TOLERANCE
        ):
            raise AudioReviewError("La comparación cambió el reloj, la duración o los canales de la exportación.")
        os.replace(target, output)

    return {
        "profile": AUDIO_REVIEW_PROFILE,
        "analysis_seconds": round(analysis_seconds, 4),
        "preparing_seconds": round(time.monotonic() - preparing_started, 4),
        "video_packet_count": len(source_packets),
        "video_packets_sha256": hashlib.sha256(json.dumps(source_packets, sort_keys=True).encode()).hexdigest(),
        "source_duration_seconds": float(original_duration),
        "result_duration_seconds": float(final_duration),
        "audio_start_delta_ms": float((final_audio_start - audio_start) * 1000),
        "audio_duration_delta_ms": float((final_audio_duration - audio_duration) * 1000),
        "sample_rate_hz": SAMPLE_RATE,
        "level_mode": level_mode,
        "static_gain_db": round(gain, 4),
        "denoise_db": DENOISE_DB if reduce_noise else 0,
        "source": measured,
        "after_denoise": filtered,
        "final_aac": final_measurement,
    }
