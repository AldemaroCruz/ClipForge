"""Fixed natural-speech events for the protected E03 rehearsal."""
from pathlib import Path
import hashlib

from .render import run_ffmpeg

CHAPTER_SHA256 = "8fa9d75f7a16b8be5f4b5c60f0b73438fd7abfe0408a12d4b3090f982eff1587"
NAME = "pauses.mp4"
DURATION = 1200
SPAN = (1100, 1124)
VOICE = (1.0, 4.0, 7.1, 10.4, 12.5, 14.2, 17.3, 21.2)
WEAK = 12.5
BACKGROUND = (15.1, 17.25)
WORDS = (("de", 0, .18), ("lo", .18, .30), ("que", .30, .40), ("veía,", .40, .82))
TEXT = "de lo que veía,"
TRANSLATED = "from what he saw,"


def cues(translated=False):
    text = TRANSLATED if translated else TEXT
    events = [{"start": onset, "end": round(onset + .87, 3), "text": text} for onset in VOICE]
    if not translated:
        events[:2] = [{"start": events[0]["start"], "end": events[1]["end"], "text": f"{TEXT} {TEXT}"}]
    return events


def alignment():
    return [{**cue, "start": round(SPAN[0] + cue["start"], 3), "end": round(SPAN[0] + cue["end"], 3),
             "words": [{"text": token, "start": round(SPAN[0] + onset + start, 3),
                        "end": round(SPAN[0] + onset + end, 3)}
                       for onset in VOICE if cue["start"] <= onset < cue["end"] for token, start, end in WORDS]}
            for cue in cues()]


def build(chapter, destination):
    with chapter.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != CHAPTER_SHA256:
            raise ValueError("Unexpected natural-speech fixture chapter")
    marks = "".join(f"[v{index}]" for index in range(len(VOICE)))
    filters = [f"[1:a]atrim=start=1100.100:end=1100.970,asetpts=PTS-STARTPTS,aresample=22050,asplit={len(VOICE)}{marks}"]
    flash = []
    for index, onset in enumerate(VOICE):
        offset = int(round((SPAN[0] + onset) * 1000))
        volume = .12 if onset == WEAK else 1
        filters.append(f"[v{index}]volume={volume},adelay={offset}[spoken{index}]")
        flash.append(f"between(t,{SPAN[0] + onset:.3f},{SPAN[0] + onset + .87:.3f})")
    background = BACKGROUND[1] - BACKGROUND[0]
    filters.append(f"[3:a]atrim=duration={background:.3f},volume=0.62,adelay={int((SPAN[0] + BACKGROUND[0]) * 1000)}[room]")
    speech = "".join(f"[spoken{index}]" for index in range(len(VOICE)))
    filters.append(f"[2:a]{speech}[room]amix=inputs={len(VOICE) + 2}:duration=first:normalize=0[audio]")
    show = "+".join(flash)
    filters.append(f"[0:v]drawbox=x=143:y=85:w=360:h=180:c=0x527d60:t=fill:enable='{show}'[video]")
    run_ffmpeg("-f", "lavfi", "-i", "color=c=0x223448:s=640x360:r=24", "-i", chapter,
               "-f", "lavfi", "-i", "anullsrc=r=22050:cl=mono",
               "-f", "lavfi", "-i", "sine=f=523:sample_rate=22050",
               "-filter_complex", ";".join(filters), "-map", "[video]", "-map", "[audio]", "-map_metadata", "-1",
               "-t", DURATION, "-c:v", "libx264", "-preset", "ultrafast", "-threads", 2, "-crf", 29,
               "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "64k", "-movflags", "+faststart", destination)


if __name__ == "__main__":
    import argparse

    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument("chapter", type=Path)
    command.add_argument("destination", type=Path)
    arguments = command.parse_args()
    build(arguments.chapter, arguments.destination)
