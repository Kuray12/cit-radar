"""Sources, reports, templates, schedules and system health."""

import shutil
from datetime import datetime, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

import psutil
import redis
from croniter import croniter
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.db import get_db, now, redis_client
from app.deliver import allowed
from app.ingest.base import ConnectorError, slug
from app.ingest.lookup import plan
from app.ingest.registry import CUSTOM_KINDS, key_changed, missing_setup, test_connection
from app.models import (
    AiProvider,
    Asset,
    Channel,
    Customer,
    IntelligenceSource,
    Job,
    Report,
    ReportFile,
    ReportTemplate,
    ScheduledReport,
    SourceSyncLog,
    User,
)
from app.net import FetchError, check_url
from app.reports import customer as cust
from app.reports import investigation as inv
from app.reports.pipeline import ALL_SECTIONS, CATEGORIES, STAGES, category_label
from app.reports.render import MIME
from app.security import Principal, audit, decrypt, encrypt, mask, rate_limit, require
from app.worker.jobs import enqueue
from app.worker.main import next_run

router = APIRouter()


# ----------------------------------------------------------------------- sources
def source_out(s: IntelligenceSource) -> dict[str, Any]:
    problem = missing_setup(s)
    status = "disabled" if not s.enabled and not problem else "credentials_required" if problem else s.status
    auth = "not_required" if s.auth_required == "none" else "configured" if s.api_key_enc else (
        "missing" if s.auth_required == "required" else "optional")  # fmt: skip
    nxt = None
    if s.enabled and not problem:
        nxt = (s.last_attempt_at + timedelta(minutes=s.poll_minutes)) if s.last_attempt_at else now()
    return {
        "id": s.id, "key": s.key, "name": s.name, "category": s.category, "kind": s.kind, "description": s.description,
        "homepage": s.homepage, "license_note": s.license_note, "endpoint": s.endpoint, "enabled": s.enabled,
        "is_custom": s.is_custom, "auth_required": s.auth_required, "auth_status": auth, "api_key_hint": mask(decrypt(s.api_key_enc)),
        "config": s.config, "poll_minutes": s.poll_minutes, "status": status, "setup_problem": problem,
        "record_count": s.record_count, "last_attempt_at": s.last_attempt_at, "last_success_at": s.last_success_at,
        "last_failure_at": s.last_failure_at, "last_error": s.last_error, "consecutive_failures": s.consecutive_failures,
        "next_sync_at": nxt,
    }  # fmt: skip


def _source(db: Session, ident: int) -> IntelligenceSource:
    s = db.get(IntelligenceSource, ident)
    if s is None:
        raise HTTPException(404, "Source not found")
    return s


def _checked_url(url: str) -> str:
    try:
        return check_url(url.strip()) if url.strip() else ""
    except FetchError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/sources", tags=["sources"])
def list_sources(p: Principal = Depends(require("sources.read")), db: Session = Depends(get_db)):
    rows = db.scalars(select(IntelligenceSource).order_by(IntelligenceSource.category, IntelligenceSource.name))
    return {"items": [source_out(s) for s in rows], "custom_kinds": CUSTOM_KINDS}


class SourcePatch(BaseModel):
    enabled: bool | None = None
    endpoint: str | None = Field(None, max_length=1000)
    api_key: str | None = Field(None, max_length=1000)  # an empty string removes the key
    poll_minutes: int | None = Field(None, ge=10, le=43200)
    config: dict[str, Any] | None = None


class SourceIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    kind: Literal["rss", "generic", "taxii", "misp", "misp_feed", "opencti"]
    endpoint: str = Field(min_length=8, max_length=1000)
    api_key: str | None = Field(None, max_length=1000)
    poll_minutes: int = Field(60, ge=10, le=43200)
    config: dict[str, Any] = {}


CONFIG_KEYS = {"format", "root", "value_field", "date_field", "malware_field", "entity", "auth_header", "verify_tls", "content"}


def _key(value: str) -> str:
    """Lists of tokens show them masked, for example ****abcd. That is a frequent mistake and can never work."""
    value = value.strip()
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    if "***" in value or "•" in value or "…" in value:
        raise HTTPException(422, "This is the masked version of the key. Generate a new key and copy it when it is shown in full")
    return value


def _config(values: dict[str, Any]) -> dict[str, Any]:
    unknown = set(values) - CONFIG_KEYS
    if unknown or not all(isinstance(v, (str, bool)) and len(str(v)) <= 200 for v in values.values()):
        raise HTTPException(422, f"Unsupported configuration: {', '.join(sorted(unknown)) or 'value type'}")
    return values


@router.post("/sources", tags=["sources"], status_code=201)
def create_source(body: SourceIn, request: Request, p: Principal = Depends(require("sources.manage")), db: Session = Depends(get_db)):
    key = f"custom_{slug(body.name)}"[:60]
    if db.scalar(select(IntelligenceSource.id).where(IntelligenceSource.key == key)):
        raise HTTPException(409, "A source with this name already exists")
    needs_key, key_value = body.kind in ("misp", "opencti"), _key(body.api_key or "")
    s = IntelligenceSource(
        key=key, name=body.name, category={"rss": "News", "generic": "IOC"}.get(body.kind, "Platform"), kind=body.kind,
        endpoint=_checked_url(body.endpoint), homepage="", description=CUSTOM_KINDS[body.kind], is_custom=True,
        auth_required="required" if needs_key else "optional", api_key_enc=encrypt(key_value) if key_value else None,
        poll_minutes=body.poll_minutes, config=_config(body.config), enabled=not needs_key or bool(key_value))  # fmt: skip
    db.add(s)
    db.flush()
    audit(db, "source.create", user=p.user, request=request, target=s.key)
    db.commit()
    return source_out(s)


@router.patch("/sources/{source_id}", tags=["sources"])
def update_source(source_id: int, body: SourcePatch, request: Request, p: Principal = Depends(require("sources.manage")),
                  db: Session = Depends(get_db)):  # fmt: skip
    s, changed = _source(db, source_id), []
    if body.endpoint is not None and body.endpoint.strip() != s.endpoint:
        new = _checked_url(body.endpoint)
        # A stored key must not follow the endpoint to another host without being entered again.
        if s.api_key_enc and body.api_key is None:
            raise HTTPException(422, "Enter the API key again when you change the endpoint")
        s.endpoint, s.cursor = new, {}
        changed.append("endpoint")
    if body.api_key is not None:
        s.api_key_enc = encrypt(key_value) if (key_value := _key(body.api_key)) else None
        key_changed(db, s)
        changed.append("api_key")
    if body.poll_minutes is not None:
        s.poll_minutes = body.poll_minutes
        changed.append("poll_minutes")
    if body.config is not None:
        s.config = _config(body.config)
        changed.append("config")
    if {"endpoint", "api_key", "config"} & set(changed):
        s.consecutive_failures, s.last_error = 0, None
        s.status = "never_synced" if s.last_success_at is None else s.status
    if body.enabled is not None:
        if body.enabled and (problem := missing_setup(s)):
            raise HTTPException(409, problem)
        s.enabled = body.enabled
        changed.append("enabled")
    audit(db, "source.update", user=p.user, request=request, target=s.key, changed=changed)
    db.commit()
    return source_out(s)


@router.delete("/sources/{source_id}", tags=["sources"], status_code=204)
def delete_source(source_id: int, request: Request, p: Principal = Depends(require("sources.manage")), db: Session = Depends(get_db)):
    s = _source(db, source_id)
    if not s.is_custom:
        raise HTTPException(409, "Built-in sources can be disabled but not deleted")
    db.delete(s)
    audit(db, "source.delete", user=p.user, request=request, target=s.key)
    db.commit()


@router.post("/sources/{source_id}/test", tags=["sources"])
def test_source(source_id: int, request: Request, p: Principal = Depends(require("sources.manage")), db: Session = Depends(get_db)):
    rate_limit(f"source-test:{p.user.id}", 15, 60)
    s = _source(db, source_id)
    try:
        result = {"ok": True, **test_connection(s)}
    except ConnectorError as exc:
        result = {"ok": False, "error": str(exc)}
    audit(db, "source.test", user=p.user, request=request, target=s.key, outcome="success" if result["ok"] else "failure")
    db.commit()
    return result


@router.post("/sources/{source_id}/sync", tags=["sources"], status_code=202)
def sync_source(source_id: int, request: Request, p: Principal = Depends(require("sources.manage")), db: Session = Depends(get_db)):
    s = _source(db, source_id)
    if problem := missing_setup(s):
        raise HTTPException(409, problem)
    job = enqueue(db, "sync_source", {"source_id": s.id, "trigger": "manual"}, dedupe=f"sync:{s.id}", priority=1, max_attempts=1)
    audit(db, "source.sync", user=p.user, request=request, target=s.key)
    db.commit()
    return {"queued": job is not None}


@router.get("/sources/{source_id}/logs", tags=["sources"])
def sync_logs(source_id: int, page: int = Query(1, ge=1), size: int = Query(20, ge=1, le=100),
              p: Principal = Depends(require("sources.read")), db: Session = Depends(get_db)):  # fmt: skip
    where = SourceSyncLog.source_id == _source(db, source_id).id
    total = db.scalar(select(func.count()).select_from(SourceSyncLog).where(where))
    rows = db.scalars(select(SourceSyncLog).where(where).order_by(SourceSyncLog.id.desc()).offset((page - 1) * size).limit(size))
    return {"total": total, "page": page, "size": size,
            "items": [{c.key: getattr(r, c.key) for c in r.__table__.columns} for r in rows]}  # fmt: skip


# ----------------------------------------------------------------------- reports
class ReportConfig(BaseModel):
    severity: list[Literal["critical", "high", "medium", "low"]] = []
    countries: list[str] = Field([], max_length=60)
    sector: str = Field("", max_length=80)
    sources: list[str] = Field([], max_length=60)
    sections: list[str] = Field([], max_length=10)
    focus: list[str] = Field([], max_length=10)
    detail: Literal["summary", "standard", "detailed"] = "standard"
    language: Literal["en", "id"] = "en"
    formats: list[Literal["pdf", "docx", "json"]] = Field(["pdf"], min_length=1)
    classification: str = Field("TLP:AMBER — CONFIDENTIAL", max_length=60)

    def clean(self) -> dict[str, Any]:
        out = self.model_dump()
        out["countries"] = [c.upper() for c in out["countries"] if len(c) == 2]
        out["sections"] = [s for s in ALL_SECTIONS if s in out["sections"]]
        return out


class ReportIn(ReportConfig):
    title: str = Field(min_length=3, max_length=160)
    category: str
    start: datetime
    end: datetime


def _category(value: str) -> str:
    if value not in CATEGORIES:
        raise HTTPException(422, "Unknown report category")
    return value


def report_out(r: Report, names: dict[int, str], full: bool = False) -> dict[str, Any]:
    out = {
        "id": r.id, "title": r.title, "category": r.category,
        "category_label": category_label(r.category), "status": r.status, "stage": r.stage,
        "stages": r.stages, "summary": r.summary, "severity": r.severity, "verification_status": r.verification_status,
        "correlation_status": r.correlation_status, "error": r.error, "created_at": r.created_at, "completed_at": r.completed_at,
        "created_by": names.get(r.created_by), "schedule_id": r.schedule_id,
        "files": [{"format": f.format, "filename": f.filename, "size": f.size, "sha256": f.sha256} for f in r.files],
    }  # fmt: skip
    return out | ({"content": r.content, "config": r.config, "validation": r.validation} if full else {})


def _names(db: Session) -> dict[int, str]:
    return dict(db.execute(select(User.id, User.username)).tuples().all())


@router.get("/reports/meta", tags=["reports"])
def report_meta(p: Principal = Depends(require("reports.read")), db: Session = Depends(get_db)):
    sources = db.execute(select(IntelligenceSource.key, IntelligenceSource.name)
                         .where(IntelligenceSource.last_success_at.is_not(None)).order_by(IntelligenceSource.name))  # fmt: skip
    return {"categories": [{"key": k, "label": v[0], "label_id": category_label(k, "id"), "sections": v[1]} for k, v in CATEGORIES.items()],
            "investigation": {"key": inv.INVESTIGATION, "label": inv.LABEL}, "customer": {"key": cust.CUSTOMER, "label": cust.LABEL},
            "sections": ALL_SECTIONS, "stages": STAGES, "sources": [{"key": k, "name": n} for k, n in sources]}  # fmt: skip


@router.get("/reports", tags=["reports"])
def list_reports(page: int = Query(1, ge=1), size: int = Query(20, ge=1, le=100), q: str = "", category: str = "", status: str = "",
                 p: Principal = Depends(require("reports.read")), db: Session = Depends(get_db)):  # fmt: skip
    where = [] if p.can("assets.read") else [Report.category != cust.CUSTOMER]
    if q:
        where.append(Report.title.icontains(q, autoescape=True))
    if category:
        where.append(Report.category == category)
    if status:
        where.append(Report.status == status)
    total = db.scalar(select(func.count()).select_from(Report).where(*where))
    rows = db.scalars(select(Report).where(*where).order_by(Report.id.desc()).offset((page - 1) * size).limit(size))
    names = _names(db)
    return {"total": total, "page": page, "size": size, "items": [report_out(r, names) for r in rows]}


@router.post("/reports", tags=["reports"], status_code=202)
def create_report(body: ReportIn, request: Request, p: Principal = Depends(require("reports.generate")), db: Session = Depends(get_db)):
    rate_limit(f"report:{p.user.id}", 10, 300)
    if body.start.tzinfo is None or body.end.tzinfo is None or body.start >= body.end or body.end - body.start > timedelta(days=366):
        raise HTTPException(422, "Give a start date before the end date, at most one year apart")
    cfg = body.clean() | {"start": body.start.isoformat(), "end": body.end.isoformat()}
    for k in ("title", "category"):
        cfg.pop(k, None)
    r = Report(title=body.title.strip(), category=_category(body.category), config=cfg, created_by=p.user.id)
    db.add(r)
    db.flush()
    enqueue(db, "report", {"report_id": r.id}, priority=2, max_attempts=1)
    audit(db, "report.create", user=p.user, request=request, target=r.title, category=r.category)
    db.commit()
    return report_out(r, _names(db))


class InvestigationIn(BaseModel):
    subjects: list[str] = Field(min_length=1, max_length=20)
    subject_type: Literal["auto", "cve", "actor", "campaign", "ioc"] = "auto"
    title: str = Field("", max_length=160)
    formats: list[Literal["pdf", "docx", "json"]] = Field(["pdf"], min_length=1)
    language: Literal["en", "id"] = "en"
    detail: Literal["summary", "standard", "detailed"] = "standard"
    classification: str = Field("TLP:AMBER — CONFIDENTIAL", max_length=60)
    live: bool = True


def _subjects(values: list[str]) -> list[str]:
    subjects = inv.parse_subjects(values)
    if not subjects:
        raise HTTPException(422, "Give a CVE, threat actor, campaign or indicator")
    if len(subjects) > inv.MAX_SUBJECTS:
        raise HTTPException(422, f"At most {inv.MAX_SUBJECTS} subjects fit in one report")
    return subjects


class SubjectQuery(BaseModel):
    subjects: list[str] = Field(min_length=1, max_length=20)
    subject_type: Literal["auto", "cve", "actor", "campaign", "ioc"] = "auto"


@router.post("/reports/subjects", tags=["reports"])
def preview_subjects(body: SubjectQuery, p: Principal = Depends(require("reports.generate")), db: Session = Depends(get_db)):
    """What each input is, which stored records it matches and which connectors would be queried. Nothing is sent out."""
    items = []
    for value in _subjects(body.subjects):
        try:
            r = inv.resolve(db, value, body.subject_type)
        except ValueError as exc:
            items.append({"value": value, "error": str(exc)})
            continue
        ask = plan(db, r.subject)
        items.append({**inv.subject_rows([r])[0], "value": value, "error": None,
                      "connectors": [s.name for s, problem in ask if not problem],
                      "unavailable": [{"name": s.name, "reason": problem} for s, problem in ask if problem]})  # fmt: skip
    return {"items": items}


@router.post("/reports/investigations", tags=["reports"], status_code=202)
def create_investigation(body: InvestigationIn, request: Request, p: Principal = Depends(require("reports.generate")),
                         db: Session = Depends(get_db)):  # fmt: skip
    """Queue a report about named subjects. The worker queries connectors live and correlates their answers."""
    rate_limit(f"report:{p.user.id}", 10, 300)
    subjects = _subjects(body.subjects)
    try:
        for value in subjects:
            inv.resolve(db, value, body.subject_type)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    title = body.title.strip() or f"{', '.join(subjects)} — {category_label(inv.INVESTIGATION, body.language)}"[:160]
    cfg = body.model_dump(exclude={"title"}) | {"subjects": subjects}
    r = Report(title=title, category=inv.INVESTIGATION, config=cfg, created_by=p.user.id)
    db.add(r)
    db.flush()
    enqueue(db, "report", {"report_id": r.id}, priority=2, max_attempts=1)
    audit(db, "report.create", user=p.user, request=request, target=r.title, category=r.category)
    db.commit()
    return report_out(r, _names(db))


class CustomerReportIn(BaseModel):
    customer_id: int
    title: str = Field("", max_length=160)
    formats: list[Literal["pdf", "docx", "json"]] = Field(["pdf"], min_length=1)
    language: Literal["en", "id"] = "en"
    detail: Literal["summary", "standard", "detailed"] = "standard"
    classification: str = Field("TLP:AMBER — CONFIDENTIAL", max_length=60)


@router.post("/reports/customers", tags=["reports"], status_code=202)
def create_customer_report(body: CustomerReportIn, request: Request, p: Principal = Depends(require("reports.generate")),
                           _a: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):  # fmt: skip
    """Queue a report about the active alerts of one customer's assets."""
    rate_limit(f"report:{p.user.id}", 10, 300)
    customer = db.get(Customer, body.customer_id)
    if customer is None:
        raise HTTPException(404, "Customer not found")
    if not db.scalar(select(Asset.id).where(Asset.customer_id == customer.id).limit(1)):
        raise HTTPException(422, "Add an asset to this customer first")
    title = body.title.strip() or f"{customer.name} — {category_label(cust.CUSTOMER, body.language)}"[:160]
    r = Report(title=title, category=cust.CUSTOMER, config=body.model_dump(exclude={"title"}), created_by=p.user.id)
    db.add(r)
    db.flush()
    enqueue(db, "report", {"report_id": r.id}, priority=2, max_attempts=1)
    audit(db, "report.create", user=p.user, request=request, target=r.title, category=r.category)
    db.commit()
    return report_out(r, _names(db))


def _visible(db: Session, report_id: int, p: Principal) -> Report:
    """Reports about a customer need the same permission as its assets."""
    r = db.get(Report, report_id)
    if r is None or (r.category == cust.CUSTOMER and not p.can("assets.read")):
        raise HTTPException(404, "Report not found")
    return r


@router.get("/reports/{report_id}", tags=["reports"])
def get_report(report_id: int, p: Principal = Depends(require("reports.read")), db: Session = Depends(get_db)):
    return report_out(_visible(db, report_id, p), _names(db), full=True)


@router.get("/reports/{report_id}/files/{fmt}", tags=["reports"])
def download(report_id: int, fmt: Literal["pdf", "docx", "json"], request: Request,
             p: Principal = Depends(require("reports.read")), db: Session = Depends(get_db)):  # fmt: skip
    _visible(db, report_id, p)
    f = db.scalar(select(ReportFile).where(ReportFile.report_id == report_id, ReportFile.format == fmt))
    if f is None:
        raise HTTPException(404, "The report has no file in this format")
    audit(db, "report.download", user=p.user, request=request, target=f.filename)
    db.commit()
    return Response(f.data, media_type=MIME[fmt], headers={"Content-Disposition": f'attachment; filename="{f.filename}"'})


@router.delete("/reports/{report_id}", tags=["reports"], status_code=204)
def delete_report(report_id: int, request: Request, p: Principal = Depends(require("reports.manage")), db: Session = Depends(get_db)):
    r = _visible(db, report_id, p)
    if r.status == "running":
        raise HTTPException(409, "The report is still being generated")
    db.delete(r)
    audit(db, "report.delete", user=p.user, request=request, target=r.title)
    db.commit()


# ----------------------------------------------------------------------- templates
class TemplateIn(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    description: str = Field("", max_length=400)
    category: str = "custom"
    window_days: int = Field(7, ge=1, le=366)
    defaults: ReportConfig = ReportConfig()


def template_out(t: ReportTemplate) -> dict[str, Any]:
    return {"id": t.id, "key": t.key, "name": t.name, "description": t.description, "sections": t.sections,
            "defaults": t.defaults, "is_system": t.is_system}  # fmt: skip


def seed_templates(db: Session) -> None:
    windows = {"daily": 1, "weekly": 7, "monthly": 30, "executive": 30, "threat_landscape": 30, "kev": 30, "threat_actor": 30}
    known = set(db.scalars(select(ReportTemplate.key)))
    for key, (label, sections) in CATEGORIES.items():
        if key not in known:
            db.add(ReportTemplate(key=key, name=label, sections=sections, is_system=True,
                                  description=f"Covers {', '.join(sections)}.",
                                  defaults={"category": key, "window_days": windows.get(key, 7)}))  # fmt: skip
    db.flush()


@router.get("/report-templates", tags=["reports"])
def list_templates(p: Principal = Depends(require("reports.read")), db: Session = Depends(get_db)):
    return [template_out(t) for t in db.scalars(select(ReportTemplate).order_by(ReportTemplate.is_system.desc(), ReportTemplate.id))]


def _template_values(body: TemplateIn) -> dict[str, Any]:
    cfg = body.defaults.clean()
    sections = cfg["sections"] or CATEGORIES[_category(body.category)][1]
    return {"name": body.name, "description": body.description, "sections": sections,
            "defaults": cfg | {"category": body.category, "window_days": body.window_days, "sections": sections}}  # fmt: skip


@router.post("/report-templates", tags=["reports"], status_code=201)
def create_template(body: TemplateIn, request: Request, p: Principal = Depends(require("reports.manage")), db: Session = Depends(get_db)):
    key = f"custom-{slug(body.name)}"[:48]
    if db.scalar(select(ReportTemplate.id).where(ReportTemplate.key == key)):
        raise HTTPException(409, "A template with this name already exists")
    t = ReportTemplate(key=key, **_template_values(body))
    db.add(t)
    db.flush()
    audit(db, "template.create", user=p.user, request=request, target=t.name)
    db.commit()
    return template_out(t)


@router.delete("/report-templates/{template_id}", tags=["reports"], status_code=204)
def delete_template(template_id: int, request: Request, p: Principal = Depends(require("reports.manage")), db: Session = Depends(get_db)):
    t = db.get(ReportTemplate, template_id)
    if t is None:
        raise HTTPException(404, "Template not found")
    if t.is_system:
        raise HTTPException(409, "Built-in templates cannot be deleted")
    db.delete(t)
    audit(db, "template.delete", user=p.user, request=request, target=t.name)
    db.commit()


# ----------------------------------------------------------------------- schedules
class ScheduleIn(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    category: str
    cron: str = Field(max_length=64)
    timezone: str = Field("Asia/Jakarta", max_length=48)
    window_days: int = Field(7, ge=1, le=366)
    enabled: bool = True
    config: ReportConfig = ReportConfig()
    customer_id: int | None = None  # for the category "customer"
    channels: list[int] = Field([], max_length=10)  # where the finished report is sent


def _schedule_values(db: Session, body: ScheduleIn, p: Principal) -> dict[str, Any]:
    try:
        ZoneInfo(body.timezone)
    except (KeyError, ValueError, OSError) as exc:
        raise HTTPException(422, "Unknown time zone") from exc
    if len(body.cron.split()) != 5 or not croniter.is_valid(body.cron):
        raise HTTPException(422, "The schedule is not a valid five-field cron expression")
    config = body.config.clean()
    if body.category == cust.CUSTOMER:
        if not p.can("assets.read") or not body.customer_id or db.get(Customer, body.customer_id) is None:
            raise HTTPException(422, "Choose the customer")
        config["customer_id"] = body.customer_id
    else:
        _category(body.category)
    found = {c.id: c for c in db.scalars(select(Channel).where(Channel.id.in_(body.channels)))}
    if any(i not in found or not allowed(found[i], body.category, config) for i in body.channels):
        raise HTTPException(422, "A chosen channel does not exist or belongs to another customer")
    config["channels"] = list(dict.fromkeys(body.channels))
    first = next_run(body.cron, body.timezone)
    if next_run(body.cron, body.timezone, first) - first < timedelta(hours=1):
        raise HTTPException(422, "Scheduled reports may run at most once an hour")
    return {"name": body.name, "category": body.category, "cron": body.cron, "timezone": body.timezone,
            "window_days": body.window_days, "enabled": body.enabled, "config": config, "next_run_at": first}  # fmt: skip


def schedule_out(s: ScheduledReport, last: str | None) -> dict[str, Any]:
    return {"id": s.id, "name": s.name, "category": s.category, "category_label": category_label(s.category), "customer_id": s.config.get("customer_id"),
            "channels": s.config.get("channels") or [], "cron": s.cron,
            "timezone": s.timezone, "window_days": s.window_days, "enabled": s.enabled, "config": s.config,
            "next_run_at": s.next_run_at, "last_run_at": s.last_run_at, "last_status": last}  # fmt: skip


@router.get("/scheduled-reports", tags=["reports"])
def list_schedules(p: Principal = Depends(require("reports.read")), db: Session = Depends(get_db)):
    last = dict(db.execute(select(Report.schedule_id, Report.status).where(Report.schedule_id.is_not(None)).order_by(Report.id)).tuples().all())
    return [schedule_out(s, last.get(s.id)) for s in db.scalars(select(ScheduledReport).order_by(ScheduledReport.id))
            if s.category != cust.CUSTOMER or p.can("assets.read")]


@router.post("/scheduled-reports", tags=["reports"], status_code=201)
def create_schedule(body: ScheduleIn, request: Request, p: Principal = Depends(require("reports.manage")), db: Session = Depends(get_db)):
    s = ScheduledReport(**_schedule_values(db, body, p), created_by=p.user.id)
    db.add(s)
    db.flush()
    audit(db, "schedule.create", user=p.user, request=request, target=s.name)
    db.commit()
    return schedule_out(s, None)


def _schedule(db: Session, schedule_id: int, p: Principal) -> ScheduledReport:
    """Schedules of a customer need the same permission as its assets."""
    s = db.get(ScheduledReport, schedule_id)
    if s is None or (s.category == cust.CUSTOMER and not p.can("assets.read")):
        raise HTTPException(404, "Schedule not found")
    return s


@router.put("/scheduled-reports/{schedule_id}", tags=["reports"])
def update_schedule(schedule_id: int, body: ScheduleIn, request: Request, p: Principal = Depends(require("reports.manage")),
                    db: Session = Depends(get_db)):  # fmt: skip
    s = _schedule(db, schedule_id, p)
    for k, v in _schedule_values(db, body, p).items():
        setattr(s, k, v)
    audit(db, "schedule.update", user=p.user, request=request, target=s.name)
    db.commit()
    return schedule_out(s, None)


@router.delete("/scheduled-reports/{schedule_id}", tags=["reports"], status_code=204)
def delete_schedule(schedule_id: int, request: Request, p: Principal = Depends(require("reports.manage")), db: Session = Depends(get_db)):
    s = _schedule(db, schedule_id, p)
    db.delete(s)
    audit(db, "schedule.delete", user=p.user, request=request, target=s.name)
    db.commit()


# ----------------------------------------------------------------------- system health
def _component(name: str, status: str, detail: str = "", checked: datetime | None = None) -> dict[str, Any]:
    return {"name": name, "status": status, "detail": detail, "checked_at": checked or now()}


def system_health(db: Session) -> dict[str, Any]:
    """Every healthy status comes from a check that just succeeded or from a fresh heartbeat."""
    out = [_component("Backend API", "healthy", "Answering this request")]
    size = db.scalar(text("SELECT pg_database_size(current_database())"))
    out.append(_component("PostgreSQL", "healthy", f"{size / 1048576:,.0f} MB, {db.scalar(text('SHOW server_version'))}"))
    beats: dict[str, datetime] = {}
    try:
        r = redis_client()
        r.ping()
        out.append(_component("Redis", "healthy", f"{r.info('memory')['used_memory_human']} used"))
        for key in r.scan_iter("hb:*", count=100):
            role = key.split(":")[1]
            if value := r.get(key):
                beats[role] = max(beats.get(role, datetime.fromisoformat(value)), datetime.fromisoformat(value))
    except redis.RedisError as exc:
        out.append(_component("Redis", "down", type(exc).__name__))
    for role, name in (("worker", "Background Worker"), ("scheduler", "Scheduler")):
        beat = beats.get(role)
        out.append(_component(name, "healthy" if beat else "down", "Heartbeat received" if beat else "No heartbeat in 90 seconds", beat))
    fails = db.execute(select(Report.status).where(Report.status.in_(["completed", "failed"])).order_by(Report.id.desc()).limit(5)).scalars().all()
    if not fails:
        out.append(_component("Report Generation", "healthy" if beats.get("worker") else "down", "No report generated yet"))
    else:
        bad = fails.count("failed")
        state = "down" if not beats.get("worker") else "degraded" if fails[0] == "failed" else "healthy"
        out.append(_component("Report Generation", state, f"{bad} of the last {len(fails)} reports failed"))
    enabled = db.scalars(select(IntelligenceSource).where(IntelligenceSource.enabled)).all()
    failing = [s.name for s in enabled if s.status == "error"]
    ok = [s for s in enabled if s.last_success_at]
    state = "unknown" if not ok else "degraded" if failing else "healthy"
    out.append(_component("Intelligence Sources", state, f"Failing: {', '.join(failing[:5])}" if failing else f"{len(ok)} of {len(enabled)} enabled sources synchronized",
                          max((s.last_success_at for s in ok), default=None)))  # fmt: skip
    providers = db.scalars(select(AiProvider).where(AiProvider.enabled)).all()
    if not providers:
        out.append(_component("AI Providers", "not_configured", "Add a provider in AI Integration"))
    for a in providers:
        state = {"connected": "healthy", "error": "down"}.get(a.status, "unknown")
        out.append(_component(f"AI: {a.name}", state, a.last_error or "", a.last_check_at))
    disk = shutil.disk_usage("/")
    pct = 100 * disk.used / disk.total
    out.append(_component("Storage", "degraded" if pct >= 90 else "healthy", f"{disk.free / 1073741824:,.1f} GB free"))
    jobs = dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).tuples().all())
    recent = db.scalar(select(func.count()).select_from(Job).where(Job.status == "failed", Job.finished_at > now() - timedelta(hours=24)))
    core = {c["name"]: c["status"] for c in out}
    broken = [n for n in ("PostgreSQL", "Redis", "Background Worker", "Scheduler") if core.get(n) != "healthy"]
    degraded = [c["name"] for c in out if c["status"] in ("degraded", "down")]
    overall = "down" if broken else "degraded" if degraded else "healthy"
    return {
        "status": overall, "problems": broken or degraded, "components": out,
        "resources": {"cpu_pct": psutil.cpu_percent(interval=0.1), "memory_pct": psutil.virtual_memory().percent, "storage_pct": round(pct, 1)},
        "queue": {"queued": jobs.get("queued", 0), "running": jobs.get("running", 0), "failed_24h": recent}, "checked_at": now(),
    }  # fmt: skip


@router.get("/system/health", tags=["system"])
def health_detail(p: Principal = Depends(require("system.read")), db: Session = Depends(get_db)):
    return system_health(db)


@router.get("/system/status", tags=["system"])
def health_summary(p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):
    """Summary for the sidebar and status chips. Details need system.read."""
    h = system_health(db)
    return {"status": h["status"], "problems": h["problems"], "checked_at": h["checked_at"]}


@router.get("/system/jobs", tags=["system"])
def list_jobs(page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=100), status: str = "",
              p: Principal = Depends(require("system.read")), db: Session = Depends(get_db)):  # fmt: skip
    where = [Job.status == status] if status else []
    total = db.scalar(select(func.count()).select_from(Job).where(*where))
    rows = db.scalars(select(Job).where(*where).order_by(Job.id.desc()).offset((page - 1) * size).limit(size))
    cols = ("id", "kind", "status", "attempts", "max_attempts", "error", "result", "created_at", "finished_at", "run_after")
    return {"total": total, "page": page, "size": size, "items": [{c: getattr(j, c) for c in cols} for j in rows]}


@router.post("/system/jobs/{job_id}/retry", tags=["system"], status_code=202)
def retry_job(job_id: int, request: Request, p: Principal = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    j = db.get(Job, job_id)
    if j is None or j.status != "failed":
        raise HTTPException(409, "Only failed jobs can be retried")
    new = enqueue(db, j.kind, j.payload, dedupe=j.dedupe_key, priority=2, max_attempts=j.max_attempts)
    audit(db, "job.retry", user=p.user, request=request, target=f"{j.kind}:{j.id}")
    db.commit()
    return {"queued": new is not None}
