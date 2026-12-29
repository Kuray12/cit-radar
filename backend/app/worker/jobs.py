"""PostgreSQL-backed job queue: enqueue, claim, retry and monitor."""

from datetime import timedelta
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db import now
from app.models import Job

EXCLUSIVE = ("sync_source", "correlate", "retention", "asset_history")
SERIAL = ("domain_check",)  # long and waiting for the network: one at a time, so that reports keep a free thread
STALE_AFTER = timedelta(minutes=5)  # a running job heartbeats every 20 seconds


def enqueue(
    db: Session, kind: str, payload: dict[str, Any] | None = None, *, dedupe: str | None = None,
    priority: int = 5, max_attempts: int = 3, delay: int = 0,
) -> int | None:  # fmt: skip
    """Add a job. Returns None when an identical job is already queued or running."""
    stmt = insert(Job).values(
        kind=kind, payload=payload or {}, dedupe_key=dedupe, priority=priority, max_attempts=max_attempts,
        run_after=now() + timedelta(seconds=delay), status="queued", attempts=0,
    )  # fmt: skip
    if dedupe:
        stmt = stmt.on_conflict_do_nothing(
            index_elements=["dedupe_key"],
            index_where=text("status IN ('queued','running') AND dedupe_key IS NOT NULL"),
        )
    return db.execute(stmt.returning(Job.id)).scalar()


def claim(db: Session, worker: str) -> Job | None:
    """Take the next job. Jobs that write intelligence run one at a time, so feeds sharing records cannot
    deadlock or collide on unique keys; the other worker threads stay free for reports and AI work."""
    db.execute(text("SELECT pg_advisory_xact_lock(727002)"))
    writing = db.scalar(select(Job.id).where(Job.status == "running", Job.kind.in_(EXCLUSIVE)).limit(1))
    where = [Job.status == "queued", Job.run_after <= now()]
    if writing:
        where.append(Job.kind.not_in(EXCLUSIVE))
    if db.scalar(select(Job.id).where(Job.status == "running", Job.kind.in_(SERIAL)).limit(1)):
        where.append(Job.kind.not_in(SERIAL))
    job = db.scalar(
        select(Job).where(*where)
        .order_by(Job.priority, Job.run_after, Job.id).limit(1).with_for_update(skip_locked=True)
    )  # fmt: skip
    if job:
        job.status, job.locked_by, job.heartbeat_at = "running", worker, now()
        job.attempts += 1
    db.commit()
    return job


def finish(db: Session, job_id: int, *, result: dict | None = None, error: str | None = None,
           retry: bool = True) -> str:  # fmt: skip
    job = db.get(Job, job_id, populate_existing=True)
    if error is None:
        job.status, job.result, job.finished_at, job.error = "succeeded", result or {}, now(), None
    elif retry and job.attempts < job.max_attempts:
        job.status, job.error, job.locked_by = "queued", error[:1000], None
        job.run_after = now() + timedelta(seconds=30 * 4 ** (job.attempts - 1))
    else:
        job.status, job.error, job.finished_at = "failed", error[:1000], now()
    db.commit()
    return job.status


def heartbeat(db: Session, job_id: int) -> None:
    db.execute(update(Job).where(Job.id == job_id).values(heartbeat_at=now()))
    db.commit()


def release(db: Session, worker_prefix: str) -> int:
    """Return the jobs of a worker that is shutting down to the queue, without counting the attempt."""
    n = db.execute(update(Job).where(Job.status == "running", Job.locked_by.startswith(worker_prefix, autoescape=True))
                   .values(status="queued", locked_by=None, attempts=Job.attempts - 1, run_after=now())).rowcount  # fmt: skip
    db.commit()
    return n


def reap_stale(db: Session) -> int:
    """Return jobs of a crashed worker to the queue."""
    rows = db.scalars(
        select(Job).where(Job.status == "running", Job.heartbeat_at < now() - STALE_AFTER)
        .with_for_update(skip_locked=True)
    ).all()  # fmt: skip
    for job in rows:
        if job.attempts < job.max_attempts:
            job.status, job.locked_by, job.run_after = "queued", None, now()
        else:
            job.status, job.finished_at = "failed", now()
        job.error = "The worker stopped while this job was running"
    db.commit()
    return len(rows)
