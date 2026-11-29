"""Build a short, licensed, human-motion acceptance reel for F01."""
import argparse
from hashlib import file_digest
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from app.media import probe_media
from app.render import run_ffmpeg


WIKIMEDIA = "upload.wikimedia.org"
ARCHIVE = "archive.org"
VISUAL_SOURCES = (
    {
        "file": "pedestrian.webm",
        "host": WIKIMEDIA,
        "path": "/wikipedia/commons/a/ae/Video_Codec_Test_pedestrian_area_1080p25.y4m.webm",
        "bytes": 11215394,
        "sha256": "bfadaa62cccb42db875d50bb842aa0964fbf72040432e4097c1df59e043e0c26",
        "credit": "Taurus Media Technik",
        "license": "https://creativecommons.org/publicdomain/zero/1.0/",
        "description": "https://commons.wikimedia.org/wiki/File:Video_Codec_Test_pedestrian_area_1080p25.y4m.webm",
        "start": 0.0, "duration": 15,
    },
    {
        "file": "steel.webm",
        "host": WIKIMEDIA,
        "path": ("/wikipedia/commons/transcoded/1/10/Tears_of_Steel_in_4k_-_Official_Blender_Foundation_release.webm/"
                 "Tears_of_Steel_in_4k_-_Official_Blender_Foundation_release.webm.360p.vp9.webm"),
        "bytes": 54084831,
        "sha256": "f766df2db11c6bee4c99e95cde99debfe1b0b3686f37359931a703bf675fe7ac",
        "credit": "(CC) Blender Foundation | mango.blender.org",
        "license": "https://creativecommons.org/licenses/by/3.0/",
        "description": "https://mango.blender.org/about/",
        "start": 25.4, "duration": 20,
    },
)
NARRATION = {
    "file": "chapter.mp3",
    "host": ARCHIVE,
    "path": "/download/donquijote_2507_librivox/donquijote_008_cervantes_64kb.mp3",
    "bytes": 10336426,
    "sha256": "8fa9d75f7a16b8be5f4b5c60f0b73438fd7abfe0408a12d4b3090f982eff1587",
    "credit": "Don Quijote de la Mancha, Miguel de Cervantes. Read by Lu for LibriVox.",
    "license": "https://creativecommons.org/publicdomain/mark/1.0/",
    "description": "https://archive.org/details/donquijote_2507_librivox",
    "start": 1000, "duration": 38,
}


def case(identity, start, end, stamp, box, **expectation):
    return {
        "id": identity, "start": start, "end": end, "reference_time": stamp,
        "region": dict(zip(("x", "y", "width", "height"), box, strict=True)),
        "expectation": {"followed": True, **expectation},
    }


CASES = (
    case("motion", 5.0, 6.7, .2, (.155, .23, .103, .44)),
    case("two-people", 16.5, 19.6, .2, (.285, .18, .15, .44)),
    case("occlusion", 7.3, 9.5, .2, (.45, .16, .105, .58), loss=True),
    case("exit", 5.0, 9.2, .2, (.155, .23, .103, .44), loss=True),
    case("shot-cut", 27.9, 33.3, .3, (.24, .15, .13, .43), loss=True, shot_cut=True),
    case("edge", 4.7, 6.6, .1, (.006, .25, .100, .42)),
    case("late-origin", 18.2, 22.6, .2, (.30, .16, .14, .44)),
    case("approved-edits", 16.1, 24.8, .4, (.285, .18, .15, .44)),
)


def _sha(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _download(spec, path):
    host, source_path = spec["host"], spec["path"]
    for _ in range(2):
        connection = HTTPSConnection(host, timeout=30)
        try:
            connection.request("GET", source_path, headers={"User-Agent": "ClipForge INT media acceptance"})
            with connection.getresponse() as response:
                if host == ARCHIVE and response.status in (301, 302, 307, 308):
                    # Internet Archive chooses a storage mirror for this object.
                    identity = spec["path"].removeprefix("/download/")
                    location = re.fullmatch(
                        r"https://((?:ia|dn)[0-9]{4,9}\.(?:us|ca)\.archive\.org)(/[0-9]+/items/"
                        + re.escape(identity) + r")",
                        response.getheader("Location", ""),
                    )
                    if location is None:
                        raise RuntimeError("La lectura redirigió fuera de la fuente registrada.")
                    host, source_path = location.groups()
                    continue
                if response.status != 200:
                    raise RuntimeError(f"No se pudo descargar {spec['file']} (HTTP {response.status}).")
                with path.open("xb") as stream:
                    remaining = spec["bytes"]
                    while remaining:
                        chunk = response.read(min(remaining, 65536))
                        if not chunk:
                            raise ValueError("La fuente de aceptación está incompleta.")
                        stream.write(chunk)
                        remaining -= len(chunk)
                    if response.read(1):
                        raise ValueError("La fuente de aceptación superó su tamaño registrado.")
                return
        finally:
            connection.close()
    raise RuntimeError("La lectura excedió su redirección permitida.")


def _obtain(spec, directory, local):
    path = (local if local is not None else directory) / spec["file"]
    if local is None:
        _download(spec, path)
    if path.stat().st_size != spec["bytes"] or _sha(path) != spec["sha256"]:
        raise ValueError("La fuente de aceptación cambió.")
    return path


def _compile(paths, output):
    inputs = []
    cuts = []
    visual, narration = paths[:-1], paths[-1]
    for index, (path, spec) in enumerate(zip(visual, VISUAL_SOURCES, strict=True)):
        start, duration = spec["start"], spec["duration"]
        inputs.extend(("-ss", start, "-protocol_whitelist", "file,pipe", "-i", path.resolve()))
        cuts.append(
            f"[{index}:v:0]scale=960:540:force_original_aspect_ratio=decrease:force_divisible_by=2,"
            f"pad=960:540:(ow-iw)/2:(oh-ih)/2,setsar=1,fps=30:start_time=0,trim=duration={duration},"
            f"setpts=PTS-STARTPTS[v{index}]"
        )
    credits = ("drawtext=text='Tears of Steel excerpt - Blender Foundation - mango.blender.org - CC BY 3.0':"
               "fontcolor=white:fontsize=21:x=(w-tw)/2:y=(h-th)/2")
    graph = ";".join((*cuts, f"[3:v:0]{credits}[credits]",
                      "[v0][v1][credits]concat=n=3:v=1:a=0[video]",
                      "[2:a:0]aresample=48000:async=1:first_pts=0,aformat=channel_layouts=stereo,"
                      f"atrim=duration={NARRATION['duration']},asetpts=PTS-STARTPTS,"
                      "volume=0:enable='between(t,20.8,22.1)'[audio]"))
    run_ffmpeg(
        *inputs, "-ss", NARRATION["start"], "-protocol_whitelist", "file,pipe", "-i", narration.resolve(),
        "-f", "lavfi", "-i", "color=c=black:s=960x540:r=30:d=3",
        "-filter_complex_threads", 2, "-filter_complex", graph,
        "-map", "[video]", "-map", "[audio]", "-map_metadata", -1,
        "-metadata", "comment=Licensed real-footage excerpts. Source and changes in follow-fixture.json.",
        "-c:v", "libx264", "-threads", 2, "-preset", "veryfast", "-crf", 23,
        "-c:a", "aac", "-b:a", "96k", "-pix_fmt", "yuv420p", "-movflags", "+faststart", output,
    )


def build(directory, local=None):
    directory.mkdir(parents=True, exist_ok=True)
    output, receipt = directory / "follow.mp4", directory / "follow-fixture.json"
    if output.exists() or receipt.exists():
        raise FileExistsError("La muestra de aceptación necesita archivos de salida nuevos.")
    sources = (*VISUAL_SOURCES, NARRATION)
    with TemporaryDirectory(prefix="clipforge-f01-sources-") as scratch:
        paths = [_obtain(spec, Path(scratch), local) for spec in sources]
        _compile(paths, output)
    media = probe_media(output, pilot=True)
    duration = media["duration_seconds"]
    if (not 37.9 <= duration <= 38.1 or media["video_codec"] != "h264" or media["audio_codec"] != "aac"
            or (media["width"], media["height"]) != (960, 540)):
        raise RuntimeError("La muestra de aceptación tiene una duración o un formato inesperados.")
    value = {
        "source_sha256": _sha(output), "source_bytes": output.stat().st_size, "source_duration": duration,
        "sources": [{"url": f"https://{spec['host']}{spec['path']}", **{key: spec[key] for key in (
            "sha256", "bytes", "credit", "license", "description", "start", "duration",
        )}} for spec in sources],
        "changes": ("Excerpts combined into one 960x540 H264/AAC reel with the film attribution appended. "
                    "The source audio is replaced by a continuous LibriVox reading from 1000 seconds, "
                    "muted from 20.8 to 22.1 seconds in the reel to exercise an approved E03 pause."),
        "cases": CASES,
    }
    with receipt.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--local-sources", type=Path)
    args = parser.parse_args()
    build(args.directory, args.local_sources)
