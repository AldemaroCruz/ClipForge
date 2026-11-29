"""Real FFmpeg presentation pipeline. Original inputs are never overwritten."""
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .cloud.config import BETA_MAX_DIMENSION
from .logo_placement import LogoPlacement
from .presentation import DEFAULT_OUTPUT_FORMAT, Presentation
from .media_binaries import resolve_media_binary
from .subtitles import to_ass, to_srt, to_vtt, validate_cues


FFMPEG_TIMEOUT = 1800
STDERR_LIMIT = 64 * 1024
CUT_FRAME_RATE = 30
CUT_GRID_MS = 100
CUT_AUDIO_RATE = 48_000
CROP_SAMPLE_LIMIT = 660


def _bounded_ffmpeg(command: list[str], timeout: float) -> tuple[int, str]:
    """Drain diagnostics as they arrive; stdout contains no required media data.

    Linux containers are the supported runtime. A private process group lets a
    timeout reap FFmpeg and its children even if a child retains the pipe.
    """
    tail = bytearray()
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, bufsize=0, start_new_session=True) as process:
        if process.stderr is None:
            raise RuntimeError("FFmpeg diagnostic pipe is unavailable")
        deadline = time.monotonic() + timeout
        try:
            os.set_blocking(process.stderr.fileno(), False)
            with selectors.DefaultSelector() as selector:
                selector.register(process.stderr, selectors.EVENT_READ)
                while selector.get_map() or process.poll() is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    if not selector.get_map():
                        process.wait(timeout=remaining)
                        break
                    for key, _ in selector.select(min(remaining, 0.1)):
                        chunk = os.read(key.fd, STDERR_LIMIT)
                        if not chunk:
                            selector.unregister(key.fileobj)
                        else:
                            tail.extend(chunk)
                            del tail[:-STDERR_LIMIT]
            return process.wait(timeout=max(0.001, deadline - time.monotonic())), tail.decode("utf-8", errors="replace")
        finally:
            # Also kill descendants after an unexpected read/selector failure.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            process.stderr.close()


def run_ffmpeg(*args: Any) -> None:
    try:
        code, diagnostic = _bounded_ffmpeg(
            [sys.executable, "-m", "app.media_child", str(os.getpid()),
             resolve_media_binary("ffmpeg"), "-nostdin", "-hide_banner", "-loglevel", "error", "-y", *map(str, args)],
            FFMPEG_TIMEOUT,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("FFmpeg no está instalado; reconstruye la imagen Docker") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("FFmpeg superó el límite de 1800 segundos por clip") from exc
    if code:
        raise RuntimeError(f"FFmpeg falló ({code}): {diagnostic[-2000:].strip()}")


def _filter_path(path: Path) -> str:
    # Path has two parsers: filter options and the filter graph. No shell involved.
    # Use FFmpeg single quotes and escape chars inside; single quote exits/reenters.
    value = str(path.resolve()).replace("\\", "/").replace(":", "\\:")
    return "'" + value.replace("'", "'\\''") + "'"


def _crop_offsets(samples: list[dict], duration: float) -> tuple[str, str]:
    """Interpolate on the rendered clock while respecting cuts and fallback jumps."""
    if not isinstance(samples, list) or not 2 <= len(samples) <= CROP_SAMPLE_LIMIT:
        raise ValueError("Cantidad de muestras de seguimiento inválida.")
    previous = -1.0
    for point in samples:
        if not isinstance(point, dict):
            raise ValueError("Muestra de seguimiento inválida.")
        at, x, y = (point.get(key) for key in ("at", "x", "y"))
        if (type(at) not in {int, float} or not math.isfinite(at) or not 0 <= at <= duration + .001
                or round(at, 6) <= previous or type(point.get("segment")) is not int
                or type(point.get("jump")) is not bool or any(
                    type(value) not in {int, float} or not 0 <= value <= BETA_MAX_DIMENSION
                    for value in (x, y)
                )):
            raise ValueError("Muestra de seguimiento inválida.")
        previous = round(at, 6)
    if samples[0]["at"] != 0 or abs(samples[-1]["at"] - duration) > .001:
        raise ValueError("El seguimiento debe cubrir toda la línea de tiempo.")

    def expression(axis, low, high):
        # A balanced tree evaluates only one interval on each frame. Its
        # depth stays bounded even for a minute of sampled positions.
        if high - low > 1:
            middle = (low + high) // 2
            before = expression(axis, low, middle)
            after = expression(axis, middle, high)
            return f"if(lt(t,{samples[middle]['at']:.6f}),{before},{after})"
        left = samples[low]
        value = f"{left[axis]:.4f}"
        if high < len(samples):
            right = samples[high]
            delta = right[axis] - left[axis]
            if delta and not right["jump"] and left["segment"] == right["segment"]:
                velocity = delta / (right["at"] - left["at"])
                value += f"{velocity:+.6f}*(max(0,t)-{left['at']:.6f})"
        return value

    horizontal, vertical = (expression(axis, 0, len(samples)) for axis in ("x", "y"))
    return (f"trunc(clip({horizontal},0,iw-ow)/2)*2",
            f"trunc(clip({vertical},0,ih-oh)/2)*2")


def build_filter(options: Presentation, *, video_index: int = 0,
                 ass_path: Path | None = None, source_clock: bool = False,
                 logo: LogoPlacement | None = None, source_label: str | None = None,
                 crop_offsets: tuple[str, str] | None = None) -> str:
    if isinstance(video_index, bool) or not isinstance(video_index, int) or video_index < 0:
        raise ValueError("Índice de pista de video inválido")
    if source_label is not None and not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,24}", source_label):
        raise ValueError("Etiqueta de video inválida")
    # Normalize sample aspect ratio before crop/pad. FFmpeg autorotation remains on.
    clock = "" if source_clock else "setpts=PTS-STARTPTS,"
    source_stream = source_label or f"0:{video_index}"
    prefix = f"[{source_stream}]{clock}scale=trunc(iw*sar/2)*2:ih,setsar=1"
    width, height = options.dimensions
    canvas = f"{width}:{height}"
    contain = f"scale={canvas}:force_original_aspect_ratio=decrease:force_divisible_by=2"
    cover = f"scale={canvas}:force_original_aspect_ratio=increase:force_divisible_by=2,crop={canvas}"
    if options.framing == "contain":
        graph = f"{prefix},{contain},pad={canvas}:(ow-iw)/2:(oh-ih)/2:color=black[framed]"
    elif options.framing == "blur":
        graph = (f"{prefix},split=2[bg][fg];[bg]{cover},gblur=sigma=30:steps=2[back];"
                 f"[fg]{contain}[front];[back][front]overlay=(W-w)/2:(H-h)/2:shortest=1[framed]")
    else:
        z, x, y = options.crop_zoom, options.crop_x, options.crop_y
        offsets = crop_offsets or (f"trunc((iw-ow)*{x:.6f}/2)*2", f"trunc((ih-oh)*{y:.6f}/2)*2")
        ratio_w, ratio_h = options.format.split(":")
        crop = (f"crop=w='trunc(min(iw,ih*{ratio_w}/{ratio_h})/{z:.6f}/2)*2':"
                f"h='trunc(min(ih,iw*{ratio_h}/{ratio_w})/{z:.6f}/2)*2':"
                f"x='{offsets[0]}':y='{offsets[1]}'")
        graph = f"{prefix},{crop},scale={canvas}[framed]"
    framed = "framed"
    if logo is not None:
        short_edge = min(width, height)
        box = round(short_edge * logo.size / 100)
        margin = round(short_edge * logo.margin / 100)
        vertical, horizontal = logo.position.split("-")
        x = f"W-w-{margin}" if horizontal == "right" else str(margin)
        y = f"H-h-{margin}" if vertical == "bottom" else str(margin)
        width = f"'max(1,floor(iw*{box}/max(iw,ih)+0.5))'"
        height = f"'max(1,floor(ih*{box}/max(iw,ih)+0.5))'"
        graph += (
            f";[1:v]format=rgba,scale={width}:{height},setsar=1,"
            f"colorchannelmixer=aa={logo.opacity / 100:.2f}[logo];"
            f"[framed][logo]overlay=x={x}:y={y}:format=auto:eof_action=repeat[branded]"
        )
        framed = "branded"
    tail = "setsar=1"
    if options.burn_subtitles and ass_path is not None:
        tail += f",ass=filename={_filter_path(ass_path)}"
    return f"{graph};[{framed}]{tail}[outv]"


def _cut_filter(kept: tuple[tuple[int, int], ...], source_ms: int, video_index: int) -> tuple[str, float]:
    if not 2 <= len(kept) <= 21 or kept[0][0] != 0 or kept[-1][1] != source_ms:
        raise ValueError("El plan de pausas debe conservar los extremos.")
    previous_end = -1
    for index, (start, end) in enumerate(kept):
        if (type(start) is not int or type(end) is not int or not previous_end < start < end <= source_ms
                or start % CUT_GRID_MS or (index < len(kept) - 1 and end % CUT_GRID_MS)):
            raise ValueError("Los tramos no respetan el reloj del plan de pausas.")
        previous_end = end
    if type(video_index) is not int or video_index < 0:
        raise ValueError("Índice de pista de video inválido")
    count = len(kept)
    video_labels = "".join(f"[sourcev{index}]" for index in range(count))
    audio_labels = "".join(f"[sourcea{index}]" for index in range(count))
    filters = [
        f"[0:{video_index}]fps={CUT_FRAME_RATE}:start_time=0,split={count}{video_labels}",
        f"[0:a:0]aresample={CUT_AUDIO_RATE}:async=1:first_pts=0,asplit={count}{audio_labels}",
    ]
    for index, (start, end) in enumerate(kept):
        # Every internal edge has an exact video frame and audio sample. Keep
        # the final fractional frame from the source range if present.
        frame_start, frame_end = start * CUT_FRAME_RATE // 1000, (end * CUT_FRAME_RATE + 999) // 1000
        audio_start, audio_end = start * CUT_AUDIO_RATE // 1000, end * CUT_AUDIO_RATE // 1000
        filters.append(f"[sourcev{index}]trim=start_frame={frame_start}:end_frame={frame_end},"
                       f"setpts=PTS-STARTPTS[cutv{index}]")
        audio = f"[sourcea{index}]atrim=start_sample={audio_start}:end_sample={audio_end},asetpts=N/SR/TB"
        fade = CUT_AUDIO_RATE * 6 // 1000
        if index:
            audio += f",afade=t=in:ss=0:ns={fade}"
        if index < count - 1:
            audio += f",afade=t=out:ss={audio_end - audio_start - fade}:ns={fade}"
        filters.append(f"{audio}[cuta{index}]")
    inputs = "".join(f"[cutv{index}][cuta{index}]" for index in range(count))
    filters.append(f"{inputs}concat=n={count}:v=1:a=1[cutvideo][cutaudio]")
    duration = sum(end - start for start, end in kept) / 1000
    if duration < 1:
        raise ValueError("La variante debe conservar al menos un segundo.")
    return ";".join(filters), duration


def render_clip(source: Path, output: Path, *, start: float, end: float,
                options: Presentation, cues: list[dict[str, Any]], video_index: int = 0,
                threads: int = 2, runner: Callable[..., None] = run_ffmpeg,
                pilot: bool = False, logo: LogoPlacement | None = None,
                logo_path: Path | None = None, word_highlight: dict | None = None,
                kept: tuple[tuple[int, int], ...] | None = None,
                approved_audio: Path | None = None,
                crop_trajectory: list[dict] | None = None) -> bool:
    if not 0 < end - start <= 60.001:
        raise ValueError("La duración de exportación debe ser mayor que 0 y no superar 60 segundos.")
    if (logo is None) != (logo_path is None):
        raise ValueError("La composición del logo requiere su imagen y sus ajustes.")
    if approved_audio is not None and (not pilot or approved_audio.resolve() == output.resolve()):
        raise ValueError("El audio aprobado requiere el reloj del piloto y una salida distinta.")
    if crop_trajectory is not None and (not pilot or options.framing != "crop"):
        raise ValueError("El seguimiento requiere el recorte y el reloj del piloto.")
    logo_input = []
    if logo_path is not None:
        logo_input = ["-protocol_whitelist", "file,pipe", "-f", "png_pipe", "-i", logo_path.resolve()]
    duration = round(end - start, 3)
    encoding_limits = []
    video_clock = []
    audio_clock = "asetpts=PTS-STARTPTS"
    cut_graph = ""
    if pilot:
        duration = min(duration, 60.0)
        encoding_limits = ["-maxrate", "2200k", "-bufsize", "4400k", "-b:a", "128k"]
        # Accurate input seeking places both streams on the same clock,
        # relative to the requested cut. Keep late frames on that clock and
        # fill leading audio silence just as the pilot's transcription does.
        video_clock = ["-fps_mode:v", "passthrough", "-enc_time_base:v", "filter"]
        audio_clock = "aresample=async=1:first_pts=0"
    if kept is not None:
        if not pilot:
            raise ValueError("El recorte de pausas requiere el reloj del piloto.")
        cut_graph, duration = _cut_filter(kept, round(duration * 1000), video_index)
        # The joined graph already lives on this frame grid. Give the muxer a
        # frame duration, including for the final frame of the last segment.
        video_clock = ["-r:v", str(CUT_FRAME_RATE), "-fps_mode:v", "cfr"]
    audio_output = ["-map", "[cutaudio]"] if cut_graph else ["-map", "0:a:0", "-af", audio_clock]
    audio_encode = ["-c:a", "aac"]
    if approved_audio is not None:
        audio_output, audio_encode = [], []
        encoding_limits = ["-maxrate", "2200k", "-bufsize", "4400k"]
    crop_offsets = None if crop_trajectory is None else _crop_offsets(crop_trajectory, duration)
    cues = validate_cues(cues, duration)
    if options.burn_subtitles and not cues:
        raise ValueError("No hay subtítulos para incrustar. Agrega texto o desactiva esa opción.")
    output.parent.mkdir(parents=True, exist_ok=True)
    # Stage all outputs in a private directory on the destination filesystem.
    # Publication happens only after FFmpeg closes its MP4 successfully.
    with tempfile.TemporaryDirectory(prefix=".render-", dir=output.parent) as directory:
        folder = Path(directory)
        ass = folder / "captions.ass"
        ass_options = {}
        if options.format != DEFAULT_OUTPUT_FORMAT:
            ass_options["output_format"] = options.format
        if options.subtitle_highlight_enabled and word_highlight:
            ass_options.update(highlight_color=options.subtitle_highlight_color, word_highlight=word_highlight)
        script = to_ass(cues, font_size=options.subtitle_font_size,
                        color=options.subtitle_color, position=options.subtitle_position,
                        margin_v=options.subtitle_margin_v, outline=options.subtitle_outline,
                        outline_color=options.subtitle_outline_color,
                        shadow=options.subtitle_shadow, **ass_options)
        ass.write_text(script, encoding="utf-8")
        target = folder / "clip.mp4"
        generated = target if approved_audio is None else folder / "video.mp4"
        # The existing E03 concat uses both original streams to preserve seam
        # clocks. Only its video reaches the intermediate MP4 on an audio copy.
        discard_original_audio = (
            ["-map", "[cutaudio]", "-c:a", "pcm_s16le", "-f", "null", "-"]
            if approved_audio is not None and cut_graph else []
        )
        presentation_graph = build_filter(options, video_index=video_index, ass_path=ass,
                                          source_clock=pilot, logo=logo, source_label="cutvideo" if cut_graph else None,
                                          crop_offsets=crop_offsets)
        graph = f"{cut_graph};{presentation_graph}" if cut_graph else presentation_graph
        filter_input = ["-filter_complex", graph]
        if crop_offsets is not None:
            # Keep a minute-long trajectory out of the operating system's
            # per-argument size limit. Only the private graph uses this file.
            filter_script = folder / "framing.ffgraph"
            filter_script.write_text(graph, encoding="utf-8")
            filter_input = ["-/filter_complex", filter_script]
        runner(
            "-filter_complex_threads", max(1, threads),
            "-ss", f"{start:.3f}", "-protocol_whitelist", "file,pipe", "-i", source.resolve(),
            *logo_input, "-t", f"{duration:.3f}",
            *filter_input,
            "-map", "[outv]", *audio_output, *video_clock,
            "-c:v", "libx264", "-threads", max(1, threads), "-preset", "veryfast",
            "-crf", "26", "-pix_fmt", "yuv420p", *audio_encode, *encoding_limits,
            "-movflags", "+faststart", generated, *discard_original_audio,
        )
        if approved_audio is not None:
            from .audio_review import copy_approved_audio

            copy_approved_audio(generated, approved_audio, target, folder / "tracks.json", runner)
        if not target.is_file() or target.stat().st_size == 0:
            raise RuntimeError("FFmpeg no generó un archivo de video válido.")
        for suffix, text in ((".srt", to_srt(cues)), (".vtt", to_vtt(cues))):
            temp = folder / f"captions{suffix}"
            temp.write_text(text, encoding="utf-8")
            os.replace(temp, output.with_suffix(suffix))
        os.replace(target, output)
        # These tags are generated internally and cannot appear in escaped cue text.
        return options.burn_subtitles and r"{\1c&H" in script
