"""Background processes: `python -m app.worker.main worker` and `python -m app.worker.main scheduler`."""

import logging
import os
import signal
import socket
import sys
import threading
import time
from datetime import timedelta
from typing import Any
from zoneinfo import ZoneInfo

import redis
from croniter import croniter
from sqlalchemy import select, text

from app.config import get_settings
from app.db import now, redis_client, session_scope
from app.deliver import deliver_report, dispatch, waiting
from app.ingest.base import ConnectorError
from app.ingest.registry import close_interrupted, missing_setup, run_sync
from app.ingest.threats import geolocate
from app.intel.correlate import alert_epss, alert_new, run_correlation
from app.intel.domains import due
from app.logs import setup_logging
from app.models import AppSetting, IntelligenceSource, Job, Report, ScheduledReport
from app.notify import notify
from app.worker.jobs import claim, enqueue, finish, heartbeat, reap_stale, release

log = logging.getLogger("citradar.worker")
stop = threading.Event()

RETENTION_DEFAULTS = {"raw_records_days": 365, "phishing_days": 180, "ioc_days": 365, "news_days": 730,
                      "epss_history_days": 180, "logs_days": 90, "audit_days": 365, "ai_logs_days": 400}  # fmt: skip


# ----------------------------------------------------------------------- job handlers
def job_sync_source(db, payload: dict) -> dict:
    result = run_sync(db, payload["source_id"], payload.get("trigger", "schedule"))
    geolocate(db)
    db.commit()
    result["notifications"] = alert_new(db, result)
    if result["source"] == "first_epss":
        result["notifications"] += alert_epss(db)
    if result["created"] or result["updated"]:
        enqueue(db, "correlate", dedupe="correlate", priority=6, delay=45)
    if result["source"] == "nvd" and result["created"]:
        epss = db.scalar(select(IntelligenceSource.id).where(IntelligenceSource.key == "first_epss",
                                                             IntelligenceSource.enabled))  # fmt: skip
        if epss:
            enqueue(db, "sync_source", {"source_id": epss, "trigger": "after_nvd"}, dedupe=f"sync:{epss}")
    db.commit()
    return {k: v for k, v in result.items() if k != "new"}


def job_correlate(db, _payload: dict) -> dict:
    from app.ai.rag import embedding_configured

    result = run_correlation(db)
    enqueue(db, "match_assets", dedupe="match_assets", priority=5)
    db.commit()
    if embedding_configured(db):
        enqueue(db, "embed", dedupe="embed", priority=8)
        db.commit()
    return result


def job_match_assets(db, payload: dict) -> dict:
    from app.intel.assets import match, missing_history

    result = match(db, payload.get("asset_id"))
    for p in missing_history(db):
        enqueue(db, "asset_history", {"product": p}, dedupe=f"asset_history:{p['key']}"[:200], priority=2)
    db.commit()
    return result


def job_asset_history(db, payload: dict) -> dict:
    from app.intel.assets import load_history

    result = load_history(db, payload["product"])
    enqueue(db, "match_assets", dedupe="match_assets", priority=2)
    db.commit()
    return result


def job_domain_check(db, payload: dict) -> dict:
    from app.intel.domains import scan

    return scan(db, payload["domain_id"], stop.is_set)


def job_embed(db, _payload: dict) -> dict:
    from app.ai.rag import embed_pending

    return embed_pending(db)


def job_report(db, payload: dict) -> dict:
    from app.reports.pipeline import run_report

    result = run_report(db, payload["report_id"])
    report = db.get(Report, payload["report_id"])
    for channel in report.config.get("channels") or [] if report else []:
        enqueue(db, "deliver_report", {"report_id": report.id, "channel_id": channel}, dedupe=f"deliver:{report.id}:{channel}", priority=3)
    db.commit()
    return result


def job_notify(db, _payload: dict) -> dict:
    return dispatch(db)


def job_deliver_report(db, payload: dict) -> dict:
    return deliver_report(db, payload["report_id"], payload["channel_id"])


def job_daily_assets(db, _payload: dict) -> dict:
    """One score a day even when nothing changes, and a reminder about deadlines that passed."""
    from app.intel import score

    score.snapshot(db)
    late = score.customers_overdue(db)
    for customer, n in late:
        notify(db, "asset", "high", f"{n} alerts of {customer.name} passed their deadline", "", f"/assets/alerts?customer={customer.id}&due=overdue",
               f"overdue:{customer.id}:{now():%Y%m%d}", "assets.read", customer.id)  # fmt: skip
    db.commit()
    return {"overdue": len(late)}


def job_ai_health(db, _payload: dict) -> dict:
    from app.ai.providers import check_all

    return check_all(db)


def job_summarize_news(db, payload: dict) -> dict:
    from app.ai.assistant import summarize_news

    return summarize_news(db, payload["news_id"], payload.get("user_id"))


def job_retention(db, _payload: dict) -> dict:
    row = db.get(AppSetting, "retention")
    cfg = RETENTION_DEFAULTS | (row.value if row else {})
    rules = [
        ("source_records", "last_seen", cfg["raw_records_days"]),
        ("phishing_indicators", "last_seen", cfg["phishing_days"]), ("iocs", "updated_at", cfg["ioc_days"]),
        ("cybersecurity_news", "observed_at", cfg["news_days"]), ("source_sync_logs", "started_at", cfg["logs_days"]),
        ("jobs", "finished_at", cfg["logs_days"]), ("login_history", "created_at", cfg["audit_days"]),
        ("audit_logs", "created_at", cfg["audit_days"]), ("ai_usage_logs", "created_at", cfg["ai_logs_days"]),
        ("epss_scores", "score_date", cfg["epss_history_days"]), ("sessions", "expires_at", 1),
        ("notifications", "created_at", cfg["logs_days"]), ("notification_channel_logs", "created_at", cfg["logs_days"]),
        ("customer_scores", "day", 1100),
    ]  # fmt: skip
    out = {}
    for table, col, days in rules:
        out[table] = db.execute(text(f"DELETE FROM {table} WHERE {col} < now() - make_interval(days => :d)"),
                                {"d": int(days)}).rowcount  # fmt: skip
    db.commit()
    return out


HANDLERS = {
    "sync_source": job_sync_source, "correlate": job_correlate, "embed": job_embed, "report": job_report,
    "ai_health": job_ai_health, "summarize_news": job_summarize_news, "retention": job_retention,
    "notify": job_notify, "deliver_report": job_deliver_report, "daily_assets": job_daily_assets,
    "match_assets": job_match_assets, "asset_history": job_asset_history,
    "domain_check": job_domain_check,
}  # fmt: skip


# ----------------------------------------------------------------------- worker
def _beat_process(role: str) -> None:
    try:
        redis_client().set(f"hb:{role}:{socket.gethostname()}", now().isoformat(), ex=90)
    except redis.RedisError:
        log.warning("cannot write heartbeat; Redis is unavailable")


def run_job(job_id: int, kind: str, payload: dict[str, Any]) -> None:
    done = threading.Event()

    def beat() -> None:
        while not done.wait(20):
            try:
                with session_scope() as db:
                    heartbeat(db, job_id)
            except Exception:
                log.exception("job heartbeat failed")

    threading.Thread(target=beat, daemon=True).start()
    began = time.monotonic()
    try:
        with session_scope() as db:
            result = HANDLERS[kind](db, payload)
        with session_scope() as db:
            finish(db, job_id, result=result)
        log.info("job succeeded", extra={"job": job_id, "kind": kind, "seconds": round(time.monotonic() - began, 1)})
    except Exception as exc:
        expected = isinstance(exc, ConnectorError)
        message = str(exc) if expected else f"{type(exc).__name__}: {str(exc)[:300]}"
        with session_scope() as db:
            status = finish(db, job_id, error=message, retry=kind != "report")
        log.log(logging.WARNING if expected else logging.ERROR, "job failed",
                extra={"job": job_id, "kind": kind, "status": status, "error": message}, exc_info=not expected)  # fmt: skip
    finally:
        done.set()


def worker_loop(name: str) -> None:
    while not stop.is_set():
        try:
            with session_scope() as db:
                job = claim(db, name)
                item = (job.id, job.kind, dict(job.payload)) if job else None
        except Exception:
            log.exception("cannot read the queue")
            stop.wait(5)
            continue
        if item:
            run_job(*item)
        else:
            stop.wait(1.5)


def run_worker() -> None:
    count = get_settings().worker_concurrency
    threads = [threading.Thread(target=worker_loop, args=(f"{socket.gethostname()}:{os.getpid()}:{i}",), daemon=True)
               for i in range(count)]  # fmt: skip
    for t in threads:
        t.start()
    log.info("worker started", extra={"concurrency": count})
    while not stop.wait(20):
        _beat_process("worker")
    deadline = time.monotonic() + 25
    for t in threads:
        t.join(timeout=max(0.1, deadline - time.monotonic()))
    with session_scope() as db:
        if n := release(db, f"{socket.gethostname()}:{os.getpid()}:"):
            log.info("returned running jobs to the queue", extra={"jobs": n})


# ----------------------------------------------------------------------- scheduler
def next_run(cron: str, tz: str, after=None):
    base = (after or now()).astimezone(ZoneInfo(tz))
    return croniter(cron, base).get_next(type(base)).astimezone(ZoneInfo("UTC"))


def tick(db) -> dict[str, int]:
    t, queued = now(), 0
    reaped = reap_stale(db)
    active = select(Job.payload["source_id"].as_integer()).where(Job.kind == "sync_source", Job.status.in_(["queued", "running"]))
    orphans = db.scalars(select(IntelligenceSource).where(
        IntelligenceSource.status == "syncing", IntelligenceSource.id.not_in(active),
        IntelligenceSource.last_attempt_at < now() - timedelta(minutes=5))).all()  # fmt: skip
    for s in orphans:
        s.status, s.last_error, s.last_failure_at = "error", "The last synchronization was interrupted", now()
        s.last_attempt_at = None  # due again at once
    if orphans:
        close_interrupted(db, [s.id for s in orphans])
    db.commit()
    for order, s in enumerate(db.scalars(
        select(IntelligenceSource).where(IntelligenceSource.enabled).order_by(IntelligenceSource.id))):  # fmt: skip
        # Failing sources back off up to eight times their interval.
        wait = timedelta(minutes=s.poll_minutes * min(2 ** max(s.consecutive_failures - 1, 0), 8))
        if missing_setup(s) or (s.last_attempt_at and s.last_attempt_at + wait > t):
            continue
        # The first NVD load takes minutes, so the quick feeds go first on a new installation.
        prio = 5 if s.last_success_at else 4 if s.kind == "nvd" else 3
        queued += enqueue(db, "sync_source", {"source_id": s.id, "trigger": "schedule"}, dedupe=f"sync:{s.id}",
                          priority=prio, max_attempts=1, delay=order if prio == 3 else 0) is not None  # fmt: skip
    for domain in due(db):
        queued += enqueue(db, "domain_check", {"domain_id": domain}, dedupe=f"domain:{domain}", priority=6, max_attempts=2) is not None
    for sched in db.scalars(select(ScheduledReport).where(ScheduledReport.enabled)):
        if sched.next_run_at is None:
            sched.next_run_at = next_run(sched.cron, sched.timezone)
        elif sched.next_run_at <= t:
            cfg = dict(sched.config) | {"start": (t - timedelta(days=sched.window_days)).isoformat(), "end": t.isoformat()}
            report = Report(title=f"{sched.name} — {t.astimezone(ZoneInfo(sched.timezone)):%d %b %Y}",
                            category=sched.category, config=cfg, created_by=sched.created_by, schedule_id=sched.id)  # fmt: skip
            db.add(report)
            db.flush()
            enqueue(db, "report", {"report_id": report.id}, priority=4, max_attempts=1)
            sched.last_run_at, sched.next_run_at = t, next_run(sched.cron, sched.timezone, t)
            queued += 1
    db.commit()
    return {"queued": queued, "reaped": reaped}


def _every(db, key: str, minutes: int, kind: str) -> None:
    row = db.get(AppSetting, f"schedule:{key}")
    last = row.value.get("at") if row else None
    if last and last > (now() - timedelta(minutes=minutes)).isoformat():
        return
    if enqueue(db, kind, dedupe=kind, priority=7):
        db.merge(AppSetting(key=f"schedule:{key}", value={"at": now().isoformat()}))
    db.commit()


def run_scheduler() -> None:
    log.info("scheduler started")
    while not stop.is_set():
        try:
            with session_scope() as db:
                # Only one scheduler may act, even if several containers are started by mistake.
                if db.scalar(text("SELECT pg_try_advisory_lock(727001)")):
                    try:
                        result = tick(db)
                        _every(db, "ai_health", 5, "ai_health")
                        if waiting(db):
                            enqueue(db, "notify", dedupe="notify", priority=2, max_attempts=1)
                            db.commit()
                        _every(db, "daily_assets", 1440, "daily_assets")
                        _every(db, "retention", 1440, "retention")
                        _every(db, "correlate", 180, "correlate")
                        if any(result.values()):
                            log.info("scheduler tick", extra=result)
                    finally:
                        db.rollback()
                        db.execute(text("SELECT pg_advisory_unlock(727001)"))
            _beat_process("scheduler")
        except Exception:
            log.exception("scheduler tick failed")
        stop.wait(20)


def main() -> None:
    setup_logging()
    role = sys.argv[1] if len(sys.argv) > 1 else "worker"
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    _beat_process(role)
    {"worker": run_worker, "scheduler": run_scheduler}[role]()


if __name__ == "__main__":
    main()
