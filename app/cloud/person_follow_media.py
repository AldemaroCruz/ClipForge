"""Render a prepared composition from the original and its approved clock."""
from pathlib import Path

from .. import pause_review, render
from ..logo_placement import LogoPlacement
from ..presentation import Presentation


def prepare_media(source: Path, output: Path, *, timeline: dict, start: float, end: float,
                  options: Presentation, cues: list, video_index: int, trajectory: dict,
                  approved_audio: Path | None = None, logo: LogoPlacement | None = None,
                  logo_path: Path | None = None, word_highlight: dict | None = None) -> bool:
    """Reuse the source presentation and preserve an approved AAC track."""
    media_options = {
        "options": options, "cues": cues, "video_index": video_index,
        "logo": logo, "logo_path": logo_path, "word_highlight": word_highlight,
        "approved_audio": approved_audio, "crop_trajectory": trajectory["samples"],
    }
    if timeline["kind"] == "pauses" and (start, end) == (timeline["plan"]["start"], timeline["plan"]["end"]):
        return pause_review.render_plan(source, output, plan=timeline["plan"], **media_options)
    if timeline["kind"] == "continuous" and (start, end) == (timeline["start"], timeline["end"]):
        return render.render_clip(source, output, start=start, end=end, pilot=True, **media_options)
    raise ValueError("La trayectoria no coincide con los tramos aprobados.")
