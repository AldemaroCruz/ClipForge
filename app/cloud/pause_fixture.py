"""Seed only the protected E03 synthetic normal-account project."""
import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import uuid

from sqlalchemy import text

from .. import pause_fixture as sample
from ..auth_db import get_engine
from ..media import inspect_beta_media
from ..presentation import Presentation
from ..render import render_clip
from . import editorial_selection, publication, repository as repo, storage, transcript_selection, word_highlight
from .caption_color_fixture import MAX_ORIGINAL, MIME, _locked_job
from .router import VERSION
from .translation_fixture import json_artifact, protected_execution

FIXTURE = "pause-review-acceptance"


def seed(owner, job, expected_sha256):
    execution = protected_execution(owner, job, expected_sha256)
    with get_engine().begin() as connection:
        workspace, document = _locked_job(connection, owner, job)
        project = document["payload"]
        if project.get("acceptance_fixture") == FIXTURE and project.get("fixture_sha256") == expected_sha256:
            return "current"
        task = connection.execute(text("SELECT 1 FROM cloud_tasks WHERE job_id=:job LIMIT 1"), {"job": job}).scalar()
        if (project.get("pilot") is not True or project["status"] != "awaiting_upload"
                or project.get("source_filename") != sample.NAME or project.get("upload_tracking") is not True
                or document["manifest"] or task):
            raise ValueError("Refusing to seed a project outside the E03 reservation")
        asset = storage.beta_original_metadata(storage.beta_original(workspace, job))
        if not asset or asset["bytes"] != project["source_bytes"] or asset["bytes"] > MAX_ORIGINAL:
            raise ValueError("The complete E03 original is required")
        prefix = f"workspaces/{workspace}/jobs/{job}/fixtures/{execution}"
        with TemporaryDirectory(prefix="cf-pause-fixture-") as temporary:
            folder = Path(temporary)
            source = folder / "original.mp4"
            storage.download(asset, source, max_bytes=MAX_ORIGINAL)
            with source.open("rb") as raw:
                if hashlib.file_digest(raw, "sha256").hexdigest() != expected_sha256:
                    raise ValueError("The original is outside the content-pinned E03 rehearsal")
            media = inspect_beta_media(source)
            if media["duration_seconds"] != sample.DURATION:
                raise ValueError("The E03 fixture duration changed")
            options = Presentation.model_validate({**project["options"], "burn_subtitles": True,
                                                   "subtitle_highlight_enabled": True, "subtitle_color": "#00FFFF",
                                                   "subtitle_highlight_color": "#FF2800"})
            exact = sample.alignment()
            manifest = {"input.mp4": asset, "transcript.json": json_artifact(
                prefix, "transcript.json", [{key: row[key] for key in ("start", "end", "text")} for row in exact])}
            manifest[transcript_selection.SIDECAR] = json_artifact(prefix, transcript_selection.SIDECAR, {
                "schema": 1, "method": transcript_selection.METHOD, "model_revision": sample.CHAPTER_SHA256[:40],
                "transcriber_version": FIXTURE, "segments": exact,
            })
            project.update(status="completed", clips=[], media=media, completed_at=time.time(), language="es",
                           acceptance_fixture=FIXTURE, fixture_sha256=expected_sha256)
            identity = editorial_selection.source_identity({"payload": project, "manifest": manifest})
            project["transcript_alignment"] = {"status": "completed", "source_fingerprint": identity}
            aligned = word_highlight.local_alignment({"segments": exact}, sample.DURATION)
            binding = word_highlight.provenance(job, identity, manifest[transcript_selection.SIDECAR])
            aligned.update(**binding)
            main, translated, original = make_sources(job, source, folder, prefix, media, asset, options, aligned)
        repo.insert_document(connection, job, "draft", main)
        repo.insert_document(connection, job, "draft", translated)
        repo.insert_document(connection, job, "export", original[0], original[1])
        project["pause_fixture_sources"] = {"main": main["id"], "translated": translated["id"],
                                            "original_export": original[0]["id"]}
        connection.execute(text("DELETE FROM cloud_upload_sessions WHERE job_id=:job"), {"job": job})
        repo.update_document(connection, job, "job", project, document["revision"], manifest)
    return "prepared"


def make_sources(job, source, directory, prefix, media, asset, options, aligned):
    now, (start, end) = time.time(), sample.SPAN
    captions = sample.cues()
    descriptor = {"kind": "draft", "id": uuid.uuid4().hex, "revision": 1, "start": start, "end": end,
                  "title": "Voz natural con pausas", "audio_language": "es", "subtitle_language": "es",
                  "cue_count": len(captions)}
    main = {"id": descriptor["id"], "job_id": job, "revision": 1, "created_at": now, "updated_at": now,
            "version": VERSION, "title": descriptor["title"], "options": options.model_dump(), "clip_file": None,
            "start": start, "end": end, "cues": captions, "audio_language": "es", "subtitle_language": "es"}
    plan = word_highlight.plan(captions, start, end, aligned)
    if plan["status"] != "ready":
        raise ValueError("The authored acoustic references failed to match the known sample")
    main["word_highlight"] = plan
    translated = {**main, "id": uuid.uuid4().hex, "title": "Voz natural · subtítulos en inglés",
                  "cues": sample.cues(True), "subtitle_language": "en",
                  "options": {**main["options"], "subtitle_highlight_enabled": False},
                  "translation_origin": {"run_id": uuid.uuid4().hex, "source": descriptor,
                                         "source_language": "es", "target_language": "en", "audio_language": "es",
                                         "source_asset": publication._asset(asset),
                                         "source_content_sha256": publication.content_hash(
                                             publication._asset(asset), start, end, captions),
                                         "cue_ids": [f"c{i}" for i in range(1, len(sample.VOICE) + 1)]}}
    translated.pop("word_highlight")
    exported = {**main, "id": uuid.uuid4().hex, "pilot": True, "status": "completed", "completed_at": now,
                "draft_id": main["id"], "draft_revision": 1, "clip_file": f"manual_{main['id'][:8]}.mp4",
                "source_clip_file": None}
    path = directory / "clip.mp4"
    exported["word_highlight_rendered"] = render_clip(
        source, path, start=start, end=end, options=options, cues=captions,
        video_index=media["video_stream_index"], pilot=True, word_highlight=plan)
    files = {}
    for suffix, mime in MIME.items():
        file = path.with_suffix(suffix)
        with file.open("rb") as stream:
            files[file.name] = storage.upload(f"{prefix}/{file.name}", stream, mime)
    return main, translated, (exported, files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("owner")
    parser.add_argument("project")
    parser.add_argument("source_sha256")
    args = parser.parse_args()
    print(json.dumps({"status": seed(args.owner, args.project, args.source_sha256), "fixture": FIXTURE}))


if __name__ == "__main__":
    main()
