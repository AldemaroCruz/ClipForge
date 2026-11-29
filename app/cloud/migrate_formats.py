"""Register format renders without editing earlier migration ledgers."""

from sqlalchemy import text


REVISION = "cloud_output_formats_0001"
SELECT = "SELECT revision FROM cloud_output_format_migrations ORDER BY revision"
DDL = (
    "LOCK TABLE cloud_tasks IN ACCESS EXCLUSIVE MODE NOWAIT",
    "ALTER TABLE cloud_tasks DROP CONSTRAINT cloud_tasks_kind_check",
    """ALTER TABLE cloud_tasks ADD CONSTRAINT cloud_tasks_kind_check CHECK(
        kind IN ('process','export','selection','delete','alignment','publication_ai',
                 'translation_ai','pause_analysis','pause_render','audio_render','format_render'))""",
)


def upgrade_formats(connection):
    connection.execute(text("""CREATE TABLE IF NOT EXISTS cloud_output_format_migrations (
        revision VARCHAR(32) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())"""))
    revisions = connection.execute(text(SELECT)).scalars().all()
    if revisions == [REVISION]:
        return "current"
    if revisions:
        raise ValueError("Unknown cloud output format revision")
    for statement in DDL:
        connection.execute(text(statement))
    connection.execute(text("INSERT INTO cloud_output_format_migrations(revision) VALUES (:r)"), {"r": REVISION})
    return "applied"


def formats_schema_ready(connection):
    return connection.execute(text(SELECT)).scalars().all() == [REVISION]
