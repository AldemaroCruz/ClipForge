"""Keep progressive attempts out of an older worker's process queue."""
from sqlalchemy import text

REVISION = "cloud_progressive_clips_0001"
SELECT = "SELECT revision FROM cloud_progressive_clip_migrations ORDER BY revision"
DDL = (
    "LOCK TABLE cloud_tasks, cloud_documents IN ACCESS EXCLUSIVE MODE NOWAIT",
    "ALTER TABLE cloud_documents DROP CONSTRAINT cloud_documents_kind_check",
    """ALTER TABLE cloud_documents ADD CONSTRAINT cloud_documents_kind_check CHECK(
        kind IN ('job','export','draft','project','selection','alignment','publication',
                 'publication_ai','translation_ai','pause_analysis','pause_render','audio_render','process_plan'))""",
    "ALTER TABLE cloud_tasks DROP CONSTRAINT cloud_tasks_kind_check",
    """ALTER TABLE cloud_tasks ADD CONSTRAINT cloud_tasks_kind_check CHECK(
        kind IN ('process','export','selection','delete','alignment','publication_ai',
                 'translation_ai','pause_analysis','pause_render','audio_render','format_render','clip_process'))""",
)


def upgrade_progressive(connection):
    connection.execute(text("""CREATE TABLE IF NOT EXISTS cloud_progressive_clip_migrations (
        revision VARCHAR(32) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())"""))
    revisions = connection.execute(text(SELECT)).scalars().all()
    if revisions == [REVISION]:
        return "current"
    if revisions:
        raise ValueError("Unknown cloud progressive clips revision")
    for statement in DDL:
        connection.execute(text(statement))
    connection.execute(text("INSERT INTO cloud_progressive_clip_migrations(revision) VALUES (:r)"), {"r": REVISION})
    return "applied"


def progressive_schema_ready(connection):
    return connection.execute(text(SELECT)).scalars().all() == [REVISION]
