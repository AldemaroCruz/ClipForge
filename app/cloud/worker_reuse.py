"""Optional, bounded reuse of a worker that already completed real work."""

from contextlib import contextmanager
import os
import time

from sqlalchemy import text

from .config import BETA_WORKER_CONCURRENCY


BETA_CLAIM_LOCK = 1837086411
IDLE_SLOT_NAMESPACE = 1837086418
IDLE_BUDGET_SECONDS = 30
REUSE_MAX_AGE_SECONDS = 600
IDLE_POLL_SECONDS = 0.75


def idle_window(config):
    value = os.getenv("CLIPFORGE_INT_WORKER_REUSE_SECONDS", "0")
    if value not in {str(seconds) for seconds in range(21)}:
        raise ValueError("Invalid INT worker reuse window")
    if config.local_test or (config.project, config.region, config.job) == (
        "clipforgebeta2", "us-central1", "clipforge-int-worker",
    ):
        return int(value)
    return 0


@contextmanager
def dispatch_snapshot(connection, beta):
    if not beta:
        yield
        return
    # Read-only savepoint: its rollback releases the claim lock before the
    # external HTTP requests while the dispatch transaction stays serialized.
    snapshot = connection.begin_nested()
    try:
        connection.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": BETA_CLAIM_LOCK})
        yield
    finally:
        snapshot.rollback()


def idle_slots(connection):
    return connection.execute(text("""
        SELECT count(*) FROM pg_locks
        WHERE locktype='advisory' AND granted AND mode='ExclusiveLock'
            AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
            AND objsubid=2 AND classid=:namespace AND objid BETWEEN 1 AND :capacity
        """), {"namespace": IDLE_SLOT_NAMESPACE, "capacity": BETA_WORKER_CONCURRENCY}).scalar_one()


class IdleWindow:
    def __init__(self, seconds, started):
        self.seconds = seconds
        self.cutoff = started + REUSE_MAX_AGE_SECONDS
        self.seconds_used = 0.0
        self.slot = None
        self.since = None
        self.until = None
        self.before_claim = 0.0

    def wait(self, connection):
        # Caller holds the claim lock for deciding whether work exists and for
        # advertising or withdrawing its slot. No job lease survives completion.
        now = time.monotonic()
        if self.slot is not None:
            if now < self.until:
                return True
            self.clear(connection)
            return False
        remaining = min(self.seconds, IDLE_BUDGET_SECONDS - self.seconds_used, self.cutoff - now)
        if remaining <= 0:
            return False
        for slot in range(1, BETA_WORKER_CONCURRENCY + 1):
            if connection.execute(text("SELECT pg_try_advisory_lock(:namespace, :slot)"),
                                  {"namespace": IDLE_SLOT_NAMESPACE, "slot": slot}).scalar_one():
                self.slot, self.since, self.until = slot, now, now + remaining
                return True
        return False

    def clear(self, connection):
        seconds = 0.0
        if self.slot is not None:
            try:
                connection.execute(text("SELECT pg_advisory_unlock(:namespace, :slot)"),
                                   {"namespace": IDLE_SLOT_NAMESPACE, "slot": self.slot})
            except Exception:
                connection.invalidate()
                raise
            finally:
                seconds = time.monotonic() - self.since
                self.seconds_used += seconds
                self.slot = self.since = self.until = None
        return seconds

    def claim(self, connection):
        self.before_claim = self.clear(connection)

    def poll_delay(self):
        return max(0.0, min(IDLE_POLL_SECONDS, self.until - time.monotonic()))
