"""Apply Hito B tables alongside the frozen Hito A migration ledger."""
import json

from sqlalchemy import text

from ..auth_db import get_engine
from .migrate import upgrade as upgrade_base
from .migrate_project_deletions import REVISION as DELETION_REVISION, upgrade_project_deletions
from .migrate_progressive import REVISION as PROGRESSIVE_REVISION, upgrade_progressive
from .migrate_person_follow import REVISION as PERSON_FOLLOW_REVISION, upgrade_person_follow
from .migrate_publication import REVISION as PUBLICATION_REVISION, upgrade_publication
from .migrate_transcript_alignment import REVISION as ALIGNMENT_REVISION, upgrade_alignment
from .migrate_translation import REVISION as TRANSLATION_REVISION, upgrade_translation
from .migrate_pauses import REVISION as PAUSE_REVISION, upgrade_pauses
from .migrate_audio_edits import REVISION as AUDIO_EDIT_REVISION, upgrade_audio_edits
from .migrate_formats import REVISION as FORMATS_REVISION, upgrade_formats
from .migrate_word_highlight import REVISION as CAPTION_HIGHLIGHT_REVISION, upgrade_caption_highlight

BETA_REVISION = "cloud_beta01_0001"
EDITORIAL_REVISION = "cloud_editorial01_0001"
STYLES_REVISION = "cloud_caption_styles_0001"
LOGOS_REVISION = "cloud_creator_logos_0001"
BETA_DDL = (
    """CREATE TABLE cloud_feedback (
        id VARCHAR(32) PRIMARY KEY,
        user_id VARCHAR(32) NOT NULL REFERENCES auth_users(id),
        category VARCHAR(16) NOT NULL CHECK(category IN ('error','suggestion','quality')),
        comment TEXT NOT NULL CHECK(char_length(comment) BETWEEN 1 AND 2000),
        job_id VARCHAR(32) REFERENCES auth_projects(id),
        clip_file VARCHAR(16) CHECK(clip_file ~ '^clip_[0-9]{2}[.]mp4$'),
        useful BOOLEAN, publishable BOOLEAN,
        error_code VARCHAR(32) CHECK(error_code ~ '^[A-Z_]{1,32}$'),
        application_revision VARCHAR(40) NOT NULL CHECK(application_revision ~ '^[0-9a-f]{40}$'),
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        CHECK (clip_file IS NULL OR job_id IS NOT NULL),
        CHECK (clip_file IS NOT NULL OR (useful IS NULL AND publishable IS NULL)),
        CHECK (error_code IS NULL OR job_id IS NOT NULL))""",
    "CREATE INDEX cloud_feedback_recent_idx ON cloud_feedback(created_at DESC,id DESC)",
    "CREATE INDEX cloud_feedback_user_idx ON cloud_feedback(user_id,created_at DESC,id DESC)",
)
EDITORIAL_DDL = (
    "ALTER TABLE cloud_documents DROP CONSTRAINT cloud_documents_kind_check",
    """ALTER TABLE cloud_documents ADD CONSTRAINT cloud_documents_kind_check
       CHECK(kind IN ('job','export','draft','project','selection'))""",
    "ALTER TABLE cloud_tasks DROP CONSTRAINT cloud_tasks_kind_check",
    """ALTER TABLE cloud_tasks ADD CONSTRAINT cloud_tasks_kind_check
       CHECK(kind IN ('process','export','selection'))""",
    """CREATE INDEX cloud_selections_day_idx ON cloud_documents ((payload->>'day_utc'))
       WHERE kind='selection'""",
)
STYLES_DDL = (
    """CREATE TABLE cloud_caption_styles (
        id VARCHAR(32) PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
        owner_id VARCHAR(32) NOT NULL REFERENCES auth_users(id),
        name VARCHAR(80) NOT NULL CHECK(char_length(name) >= 1),
        name_key TEXT NOT NULL,
        font VARCHAR(32) NOT NULL CHECK(font = 'DejaVu Sans Bold'),
        style JSONB NOT NULL CHECK(jsonb_typeof(style) = 'object'),
        revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
        is_default BOOLEAN NOT NULL DEFAULT false,
        UNIQUE(owner_id,name_key))""",
    """CREATE UNIQUE INDEX cloud_caption_styles_default_idx
       ON cloud_caption_styles(owner_id) WHERE is_default""",
)
LOGOS_DDL = (
    """CREATE TABLE cloud_creator_logos (
        id VARCHAR(32) PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
        owner_id VARCHAR(32) NOT NULL REFERENCES auth_users(id),
        workspace_id VARCHAR(32) NOT NULL REFERENCES auth_workspaces(id),
        name VARCHAR(80) NOT NULL CHECK(char_length(name) >= 1),
        latest_revision INTEGER NOT NULL CHECK(latest_revision > 0),
        retired_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())""",
    """CREATE INDEX cloud_creator_logos_active_owner_idx
       ON cloud_creator_logos(owner_id,workspace_id) WHERE retired_at IS NULL""",
    """CREATE TABLE cloud_creator_logo_revisions (
        logo_id VARCHAR(32) NOT NULL REFERENCES cloud_creator_logos(id),
        revision INTEGER NOT NULL CHECK(revision > 0),
        width INTEGER NOT NULL CHECK(width BETWEEN 1 AND 2048),
        height INTEGER NOT NULL CHECK(height BETWEEN 1 AND 2048),
        object JSONB NOT NULL CHECK(jsonb_typeof(object) = 'object'),
        PRIMARY KEY(logo_id,revision))""",
    """ALTER TABLE cloud_caption_styles ADD COLUMN logo JSONB
       CHECK(logo IS NULL OR jsonb_typeof(logo) = 'object')""",
)


def upgrade_editorial(connection):
    # Separate ledger keeps the previous beta revision healthy on rollback.
    connection.execute(text("""CREATE TABLE IF NOT EXISTS cloud_editorial_schema_migrations (
        revision VARCHAR(32) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())"""))
    revisions = connection.execute(text("SELECT revision FROM cloud_editorial_schema_migrations ORDER BY revision")).scalars().all()
    if revisions == [EDITORIAL_REVISION]:
        return "current"
    if revisions:
        raise ValueError("Unknown cloud editorial schema revision")
    for statement in EDITORIAL_DDL:
        connection.execute(text(statement))
    connection.execute(text("INSERT INTO cloud_editorial_schema_migrations(revision) VALUES (:r)"),
                       {"r": EDITORIAL_REVISION})
    return "applied"


def upgrade_styles(connection):
    connection.execute(text("""CREATE TABLE IF NOT EXISTS cloud_caption_style_schema_migrations (
        revision VARCHAR(32) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())"""))
    revisions = connection.execute(text(
        "SELECT revision FROM cloud_caption_style_schema_migrations ORDER BY revision"
    )).scalars().all()
    if revisions == [STYLES_REVISION]:
        return "current"
    if revisions:
        raise ValueError("Unknown cloud caption styles schema revision")
    for statement in STYLES_DDL:
        connection.execute(text(statement))
    connection.execute(text("INSERT INTO cloud_caption_style_schema_migrations(revision) VALUES (:r)"),
                       {"r": STYLES_REVISION})
    return "applied"


def upgrade_logos(connection):
    connection.execute(text("""CREATE TABLE IF NOT EXISTS cloud_creator_logo_schema_migrations (
        revision VARCHAR(32) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())"""))
    revisions = connection.execute(text(
        "SELECT revision FROM cloud_creator_logo_schema_migrations ORDER BY revision"
    )).scalars().all()
    if revisions == [LOGOS_REVISION]:
        return "current"
    if revisions:
        raise ValueError("Unknown cloud creator logo schema revision")
    for statement in LOGOS_DDL:
        connection.execute(text(statement))
    connection.execute(text("INSERT INTO cloud_creator_logo_schema_migrations(revision) VALUES (:r)"),
                       {"r": LOGOS_REVISION})
    return "applied"


def upgrade_beta(engine=None):
    engine = engine or get_engine()
    upgrade_base(engine)
    with engine.begin() as connection:
        connection.execute(text("SELECT pg_advisory_xact_lock(1837086402)"))
        # The Hito A health route requires exactly [cloud01_0001] in its ledger.
        connection.execute(text("""CREATE TABLE IF NOT EXISTS cloud_beta_schema_migrations (
            revision VARCHAR(32) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())"""))
        revisions = connection.execute(text("SELECT revision FROM cloud_beta_schema_migrations ORDER BY revision")).scalars().all()
        if revisions and revisions != [BETA_REVISION]:
            raise ValueError("Unknown cloud beta schema revision")
        if not revisions:
            for statement in BETA_DDL:
                connection.execute(text(statement))
            connection.execute(text("INSERT INTO cloud_beta_schema_migrations(revision) VALUES (:r)"), {"r": BETA_REVISION})
        editorial = upgrade_editorial(connection)
        deletion = upgrade_project_deletions(connection)
        styles = upgrade_styles(connection)
        logos = upgrade_logos(connection)
        alignment = upgrade_alignment(connection)
        publication = upgrade_publication(connection)
        caption_highlight = upgrade_caption_highlight(connection)
        translation = upgrade_translation(connection)
        pauses = upgrade_pauses(connection)
        audio_edits = upgrade_audio_edits(connection)
        formats = upgrade_formats(connection)
        progressive = upgrade_progressive(connection)
        person_follow = upgrade_person_follow(connection)
    return {"status": "applied" if not revisions else "current", "revision": BETA_REVISION,
            "editorial_status": editorial, "editorial_revision": EDITORIAL_REVISION,
            "deletion_status": deletion, "deletion_revision": DELETION_REVISION,
            "styles_status": styles, "styles_revision": STYLES_REVISION,
            "logos_status": logos, "logos_revision": LOGOS_REVISION,
            "alignment_status": alignment, "alignment_revision": ALIGNMENT_REVISION,
            "publication_status": publication, "publication_revision": PUBLICATION_REVISION,
            "caption_highlight_status": caption_highlight, "caption_highlight_revision": CAPTION_HIGHLIGHT_REVISION,
            "translation_status": translation, "translation_revision": TRANSLATION_REVISION,
            "pause_status": pauses, "pause_revision": PAUSE_REVISION,
            "audio_edit_status": audio_edits, "audio_edit_revision": AUDIO_EDIT_REVISION,
            "formats_status": formats, "formats_revision": FORMATS_REVISION,
            "progressive_status": progressive, "progressive_revision": PROGRESSIVE_REVISION,
            "person_follow_status": person_follow, "person_follow_revision": PERSON_FOLLOW_REVISION}


def beta_schema_ready(connection):
    revisions = connection.execute(text("SELECT revision FROM cloud_beta_schema_migrations ORDER BY revision")).scalars().all()
    return revisions == [BETA_REVISION]


def editorial_schema_ready(connection):
    revisions = connection.execute(text("SELECT revision FROM cloud_editorial_schema_migrations ORDER BY revision")).scalars().all()
    return revisions == [EDITORIAL_REVISION]


def styles_schema_ready(connection):
    revisions = connection.execute(text(
        "SELECT revision FROM cloud_caption_style_schema_migrations ORDER BY revision"
    )).scalars().all()
    return revisions == [STYLES_REVISION]


def logos_schema_ready(connection):
    revisions = connection.execute(text(
        "SELECT revision FROM cloud_creator_logo_schema_migrations ORDER BY revision"
    )).scalars().all()
    return revisions == [LOGOS_REVISION]


def alignment_schema_ready(connection):
    revisions = connection.execute(text(
        "SELECT revision FROM cloud_transcript_alignment_schema_migrations ORDER BY revision"
    )).scalars().all()
    return revisions == [ALIGNMENT_REVISION]


def publication_schema_ready(connection):
    return connection.execute(text(
        "SELECT revision FROM cloud_publication_schema_migrations ORDER BY revision"
    )).scalars().all() == [PUBLICATION_REVISION]


def main():
    try:
        print(json.dumps(upgrade_beta()))
        return 0
    except Exception:
        print(json.dumps({"status": "failed", "message": "Creator beta migration failed."}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
