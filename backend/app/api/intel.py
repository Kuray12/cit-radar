"""Dashboard, intelligence modules, global search, correlation, notifications and exports."""

import csv
import io
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import Text, and_, cast, exists, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.ai.assistant import assess_entity
from app.ai.providers import AiError
from app.api.common import csv_safe
from app.db import get_db, now
from app.ingest.threats import SCREENSHOT
from app.intel import stats
from app.intel.correlate import SCORE_FORMULA, SCORE_WEIGHTS
from app.intel.explain import explain
from app.intel.relations import BASES
from app.intel.serialize import detail, get_entity, path_of, plain, relations_of, row, title_of
from app.models import (
    INTEL_MODELS,
    CorrelationAssessment,
    EpssScore,
    IntelRelationship,
    KevEntry,
    NewsArticle,
    Notification,
    NotificationRead,
    RansomwareVictim,
    Vulnerability,
)
from app.net import FetchError, fetch
from app.notify import CATEGORIES
from app.security import Principal, audit, current, rate_limit, require
from app.worker.jobs import enqueue

router = APIRouter()
SEV_ORDER = text("CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC")


# ----------------------------------------------------------------------- dashboard
def _range(start: datetime | None, end: datetime | None) -> tuple[datetime, datetime] | tuple[None, None]:
    """An explicit range, or nothing when neither side is given."""
    if start is None and end is None:
        return None, None
    if end is None or (end.tzinfo and end > now()):
        end = now()  # hours that have not happened yet would show as zero activity
    if start is None or start.tzinfo is None or end.tzinfo is None or start >= end or end - start > timedelta(days=366):
        raise HTTPException(422, "Give a start before the end, with time zones, at most one year apart")
    return start, end


@router.get("/dashboard", tags=["dashboard"])
def dashboard(window: str = Query("24h", pattern="^(24h|7d|30d)$"), start: datetime | None = None, end: datetime | None = None,
              p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):  # fmt: skip
    """The default view gives each card its usual period. Any other window or an explicit range applies to all cards."""
    data = stats.dashboard(db, window, *_range(start, end))
    if not p.can("reports.read"):
        data["latest_reports"] = []
    return data


@router.get("/dashboard/trends", tags=["dashboard"])
def dashboard_trends(window: str = Query("24h", pattern="^(1h|6h|24h|7d|30d)$"), start: datetime | None = None,
                     end: datetime | None = None, p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):  # fmt: skip
    return stats.trends(db, window, *_range(start, end))


@router.get("/dashboard/map", tags=["dashboard"])
def dashboard_map(
    window: str = Query("24h", pattern="^(1h|6h|24h|7d|30d)$"), start: datetime | None = None, end: datetime | None = None,
    kinds: list[str] = Query([]), p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db),
):  # fmt: skip
    """Live mode uses a window that ends now. Historical mode uses an explicit start and end."""
    first, last = _range(start, end)
    if first is None:
        last = now()
        first = last - stats.WINDOWS[window]
    return stats.threat_map(db, first, last, set(kinds) or None)


@router.get("/dashboard/freshness", tags=["dashboard"])
def freshness(p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):
    return stats.freshness(db)


# ----------------------------------------------------------------------- modules
# module: (entity type, equality filters, array filters, sortable columns, default sort)
MODULES: dict[str, dict[str, Any]] = {
    "vulnerabilities": {"type": "vulnerability", "sort": ["published_at", "modified_at", "cvss_v3_score", "epss_score", "cve_id"]},
    "advisories": {"type": "advisory", "array": ["ecosystems"], "sort": ["published_at", "cvss_score"]},
    "ransomware": {"type": "victim", "eq": ["country", "sector", "verification", "group_id"], "sort": ["victim"]},
    "ransomware-groups": {"type": "ransomware_group", "sort": ["victim_count", "last_seen", "name"]},
    "phishing": {"type": "phishing", "eq": ["brand", "status", "verification", "indicator_type"], "array": ["sources"],
                 "sort": ["first_seen", "last_seen", "domain"]},
    "incidents": {"type": "incident", "eq": ["kind", "country", "verification", "sector"],
                  "sort": ["occurred_at", "records_affected"]},
    "news": {"type": "news", "eq": ["category", "source_key"], "sort": ["published_at"]},
    "iocs": {"type": "ioc", "eq": ["ioc_type", "malware", "country", "reputation", "location_kind"],
             "array": ["sources", "tags"], "sort": ["first_seen", "last_seen", "value"]},
    "actors": {"type": "actor", "eq": ["kind", "attribution", "attribution_confidence"],
               "array": ["target_sectors", "target_countries"], "sort": ["activity_score", "name", "last_seen"]},
    "malware": {"type": "malware", "eq": ["kind"], "sort": ["name"]},
    "campaigns": {"type": "campaign", "sort": ["last_seen", "first_seen", "name"]},
}  # fmt: skip


def _query(module: str, request: Request):
    spec = MODULES.get(module)
    if spec is None:
        raise HTTPException(404, "Unknown intelligence module")
    model, qp, where = INTEL_MODELS[spec["type"]], request.query_params, []
    for term in qp.get("q", "")[:200].split()[:8]:
        where.append(model.search_text.icontains(term, autoescape=True))
    for col in ("severity", "confidence"):
        if values := [v for v in qp.getlist(col) if v]:
            where.append(getattr(model, col).in_(values))
    for col in spec.get("eq", []):
        if values := [v for v in qp.getlist(col) if v]:
            if col == "group_id" and not all(v.isascii() and v.isdigit() for v in values):
                raise HTTPException(422, "A filter value has the wrong format")
            where.append(getattr(model, col).in_([int(v) for v in values] if col == "group_id" else values))
    for col in spec.get("array", []):
        if value := qp.get(col):
            where.append(getattr(model, col).any(value))
    try:
        if value := qp.get("since"):
            where.append(model.observed_at >= datetime.fromisoformat(value.replace("Z", "+00:00")))
        if value := qp.get("until"):
            where.append(model.observed_at < datetime.fromisoformat(value.replace("Z", "+00:00")))
        if value := qp.get("days"):
            where.append(model.observed_at > now() - timedelta(days=min(int(value), 3650)))
        if model is Vulnerability and (value := qp.get("min_epss")):
            where.append(Vulnerability.epss_score >= float(value))
        if model is Vulnerability and (value := qp.get("min_cvss")):
            where.append(func.coalesce(Vulnerability.cvss_v3_score, Vulnerability.cvss_v4_score) >= float(value))
    except ValueError as exc:
        raise HTTPException(422, "A filter value has the wrong format") from exc
    if model is Vulnerability:
        for col in ("is_kev", "has_exploit"):
            if qp.get(col) in ("true", "false"):
                where.append(getattr(model, col).is_(qp[col] == "true"))
        if value := qp.get("product"):
            where.append(cast(model.products, Text).icontains(value, autoescape=True))
        if qp.get("kev_ransomware") == "true":
            where.append(exists().where(and_(KevEntry.cve_id == model.cve_id, KevEntry.known_ransomware)))
    if model is NewsArticle and qp.get("duplicates") != "true":
        where.append(model.duplicate_of.is_(None))
    sort, desc = qp.get("sort", "").lstrip("-"), not qp.get("sort", "-").startswith("+") and qp.get("dir") != "asc"
    if sort == "severity":
        order = [SEV_ORDER]
    else:
        col = getattr(model, sort) if sort in spec["sort"] else model.observed_at
        order = [col.desc().nulls_last() if desc else col.asc().nulls_last()]
    return spec["type"], model, where, [*order, model.id.desc()]


@router.get("/intel/{module}", tags=["intelligence"])
def list_records(
    module: str, request: Request, page: int = Query(1, ge=1, le=10000), size: int = Query(25, ge=1, le=100),
    p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db),
):  # fmt: skip
    """List one module. Filters: q, severity, confidence, days, since, until, sort, dir and module columns."""
    etype, model, where, order = _query(module, request)
    total = db.scalar(select(func.count()).select_from(model).where(*where))
    rows = db.scalars(select(model).where(*where).order_by(*order).offset((page - 1) * size).limit(size)).all()
    items = [row(etype, o) for o in rows]
    if etype in ("actor", "campaign", "malware", "ransomware_group"):
        linked = stats.linked_counts(db, etype, [o.id for o in rows])
        for item in items:
            item["linked"] = linked.get(item["id"], {})
    if etype == "news":
        for item, o in zip(items, rows, strict=True):
            item["summary"] = o.summary
    return {"total": total, "page": page, "size": size, "items": items}


@router.get("/intel/{module}/facets", tags=["intelligence"])
def facets(module: str, p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):
    """Values that exist in the data for the filter menus."""
    spec = MODULES.get(module)
    if spec is None:
        raise HTTPException(404, "Unknown intelligence module")
    model, out = INTEL_MODELS[spec["type"]], {}
    for col in ["severity", *[c for c in spec.get("eq", []) if c != "group_id"]]:
        c = getattr(model, col)
        rows = db.execute(select(c, func.count()).where(c.is_not(None), c != "").group_by(c)
                          .order_by(func.count().desc()).limit(60))  # fmt: skip
        out[col] = [{"value": plain(v), "count": n} for v, n in rows]
    for col in spec.get("array", []):
        v = func.unnest(getattr(model, col)).label("v")
        sub = select(v).subquery()
        rows = db.execute(select(sub.c.v, func.count()).group_by(sub.c.v).order_by(func.count().desc()).limit(60))
        out[col] = [{"value": a, "count": n} for a, n in rows]
    return out


@router.get("/intel/{module}/timeline", tags=["intelligence"])
def timeline(module: str, days: int = Query(30, ge=1, le=365), p: Principal = Depends(require("intel.read")),
             db: Session = Depends(get_db)):  # fmt: skip
    spec = MODULES.get(module)
    if spec is None:
        raise HTTPException(404, "Unknown intelligence module")
    end = now()
    step = 3600 if days <= 2 else 86400 if days <= 90 else 604800
    model = INTEL_MODELS[spec["type"]]
    return stats.series(db, model, end - timedelta(days=days), end, step)


@router.get("/intel/{module}/export.csv", tags=["intelligence"])
def export(module: str, request: Request, p: Principal = Depends(require("intel.export")), db: Session = Depends(get_db)):
    rate_limit(f"export:{p.user.id}", 10, 60)
    etype, model, where, order = _query(module, request)
    rows = db.scalars(select(model).where(*where).order_by(*order).limit(10000)).all()
    audit(db, "intel.export", user=p.user, request=request, target=module, rows=len(rows))
    db.commit()

    def generate() -> Iterator[str]:
        skip = {"id", "path", "type", "title_key", "group_id", "duplicate_of", "slug"}
        cols: list[str] = []
        for o in rows:
            buf, r = io.StringIO(), row(etype, o)
            w = csv.writer(buf)
            if not cols:
                cols = [k for k in r if k not in skip]
                w.writerow(cols)
            w.writerow([csv_safe(r.get(c)) for c in cols])
            yield buf.getvalue()

    return StreamingResponse(generate(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="cit-radar-{module}.csv"'})  # fmt: skip


@router.get("/intel/{module}/{ident}", tags=["intelligence"])
def get_record(module: str, ident: str, p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):
    spec = MODULES.get(module)
    obj = get_entity(db, spec["type"], ident) if spec else None
    if obj is None:
        raise HTTPException(404, "Record not found")
    out = detail(db, spec["type"], obj)
    out["guide"] = explain(db, spec["type"], obj, out)
    if spec["type"] == "vulnerability":
        out["epss_history"] = [{"date": plain(e.score_date), "score": e.score, "percentile": e.percentile} for e in
                               db.scalars(select(EpssScore).where(EpssScore.cve_id == obj.cve_id).order_by(EpssScore.score_date))]  # fmt: skip
    if spec["type"] == "actor":
        out["score_formula"] = SCORE_FORMULA
        out["score_weights"] = {k: {"weight": w, "label": label} for k, (w, label) in SCORE_WEIGHTS.items()}
    out["assessments"] = [
        {"id": a.id, "content": a.content, "evidence": a.evidence, "validation": a.validation, "model": a.model,
         "created_at": a.created_at}
        for a in db.scalars(select(CorrelationAssessment).where(
            CorrelationAssessment.entity_type == spec["type"], CorrelationAssessment.entity_id == obj.id)
            .order_by(CorrelationAssessment.id.desc()).limit(3))
    ]  # fmt: skip
    return out


PICTURES = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg", b"RIFF": "image/webp"}


@router.get("/intel/ransomware/{victim_id}/screenshot", tags=["intelligence"])
def victim_screenshot(victim_id: int, p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):
    """Picture of the leak-site post, passed on from ransomware.live.

    It can show stolen data, so it is not stored here. The server asks for it, so the source does not see who is looking.
    """
    victim = db.get(RansomwareVictim, victim_id)
    if victim is None or not SCREENSHOT.fullmatch(victim.screenshot):
        raise HTTPException(404, "This claim has no screenshot")
    rate_limit(f"screenshot:{p.user.id}", 60, 60)
    address = victim.screenshot
    db.close()  # no connection is held while the source answers
    try:
        body = fetch(address, timeout=20, retries=1, max_bytes=15 * 1048576).content
    except FetchError as exc:
        raise HTTPException(502, "ransomware.live did not return the screenshot") from exc
    kind = next((v for k, v in PICTURES.items() if body.startswith(k)), None)
    if kind is None:
        raise HTTPException(502, "ransomware.live did not return the screenshot")
    return Response(body, media_type=kind, headers={"Cache-Control": "private, max-age=86400"})


@router.post("/intel/news/{news_id}/summarize", tags=["intelligence"], status_code=202)
def summarize(news_id: int, p: Principal = Depends(require("ai.use")), db: Session = Depends(get_db)):
    if db.get(NewsArticle, news_id) is None:
        raise HTTPException(404, "Article not found")
    rate_limit(f"ai:{p.user.id}", 20, 60)
    enqueue(db, "summarize_news", {"news_id": news_id, "user_id": p.user.id}, dedupe=f"summary:{news_id}", priority=3, max_attempts=1)
    db.commit()
    return {"queued": True}


# ----------------------------------------------------------------------- global search
@router.get("/search", tags=["intelligence"])
def search(q: str = Query(min_length=2, max_length=200), p: Principal = Depends(require("intel.read")),
           db: Session = Depends(get_db)):  # fmt: skip
    """Search every intelligence type. Exact identifiers and names come first."""
    term, groups = q.strip(), []
    labels = {"vulnerability": "CVE", "actor": "Threat Actor", "ransomware_group": "Ransomware Group", "ioc": "IOC",
              "campaign": "Campaign", "malware": "Malware", "phishing": "Phishing", "victim": "Ransomware Victim",
              "incident": "Cyber Incident", "news": "News", "advisory": "Advisory"}  # fmt: skip
    names = {"vulnerability": "cve_id", "actor": "name", "ransomware_group": "name", "ioc": "value", "campaign": "name",
             "malware": "name", "phishing": "value", "victim": "victim", "incident": "title", "news": "title",
             "advisory": "ghsa_id"}  # fmt: skip
    for etype, label in labels.items():
        model = INTEL_MODELS[etype]
        name = getattr(model, names[etype])
        where = and_(*[model.search_text.icontains(t, autoescape=True) for t in term.split()[:6]])
        rank = (func.lower(name) == term.lower()).desc(), name.istartswith(term, autoescape=True).desc()
        rows = db.scalars(select(model).where(where).order_by(*rank, model.observed_at.desc()).limit(5)).all()
        if rows:
            exact = any(title_of(etype, o).lower() == term.lower() for o in rows)
            groups.append({"type": etype, "label": label, "exact": exact, "items": [
                {"title": title_of(etype, o), "path": path_of(etype, o), "severity": o.severity,
                 "subtitle": (getattr(o, "description", "") or getattr(o, "summary", "") or "")[:110],
                 "observed_at": plain(o.observed_at)} for o in rows]})  # fmt: skip
    groups.sort(key=lambda g: not g["exact"])
    return {"query": term, "groups": groups}


# ----------------------------------------------------------------------- correlation
@router.get("/correlation/overview", tags=["correlation"])
def correlation_overview(p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db)):
    r = IntelRelationship
    rows = db.execute(select(r.src_type, r.rel_type, r.dst_type, r.basis, r.confidence, func.count())
                      .group_by(r.src_type, r.rel_type, r.dst_type, r.basis, r.confidence))  # fmt: skip
    kinds: dict[tuple, dict[str, Any]] = {}
    for s, rel, d, basis, conf, n in rows:
        k = kinds.setdefault((s, rel, d, basis), {"src_type": s, "rel_type": rel, "dst_type": d, "basis": basis,
                                                  "basis_label": BASES.get(basis, basis), "total": 0,
                                                  "high": 0, "medium": 0, "low": 0})  # fmt: skip
        k[conf] += n
        k["total"] += n
    return {"total": sum(k["total"] for k in kinds.values()), "kinds": sorted(kinds.values(), key=lambda k: -k["total"])}


@router.get("/correlation/relationships", tags=["correlation"])
def list_relationships(
    page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=100), src_type: str = "", dst_type: str = "",
    rel_type: str = "", basis: str = "", confidence: str = "",
    p: Principal = Depends(require("intel.read")), db: Session = Depends(get_db),
):  # fmt: skip
    r = IntelRelationship
    where = [getattr(r, k) == v for k, v in {"src_type": src_type, "dst_type": dst_type, "rel_type": rel_type,
                                             "basis": basis, "confidence": confidence}.items() if v]  # fmt: skip
    total = db.scalar(select(func.count()).select_from(r).where(*where))
    rows = db.scalars(select(r).where(*where).order_by(r.id.desc()).offset((page - 1) * size).limit(size)).all()
    wanted: dict[str, set[int]] = {}
    for x in rows:
        wanted.setdefault(x.src_type, set()).add(x.src_id)
        wanted.setdefault(x.dst_type, set()).add(x.dst_id)
    objs = {(t, o.id): {"type": t, "id": o.id, "title": title_of(t, o), "path": path_of(t, o), "severity": o.severity}
            for t, ids in wanted.items() for o in db.scalars(select(INTEL_MODELS[t]).where(INTEL_MODELS[t].id.in_(ids)))}  # fmt: skip
    return {"total": total, "page": page, "size": size, "items": [
        {"id": x.id, "rel_type": x.rel_type, "basis": x.basis, "basis_label": BASES.get(x.basis, x.basis),
         "confidence": x.confidence, "src": objs.get((x.src_type, x.src_id)), "dst": objs.get((x.dst_type, x.dst_id)),
         "evidence": [{"source": e.source_key, "url": e.url, "excerpt": e.excerpt, "published_at": e.published_at}
                      for e in x.evidence]} for x in rows]}  # fmt: skip


@router.get("/correlation/graph/{etype}/{ident}", tags=["correlation"])
def graph(etype: str, ident: str, depth: int = Query(2, ge=1, le=3), p: Principal = Depends(require("intel.read")),
          db: Session = Depends(get_db)):  # fmt: skip
    root = get_entity(db, etype, ident) if etype in INTEL_MODELS else None
    if root is None:
        raise HTTPException(404, "Record not found")

    def node(t, o, level):
        return {"id": f"{t}:{o.id}", "type": t, "entity_id": o.id, "title": title_of(t, o), "path": path_of(t, o),
                "severity": o.severity, "level": level}  # fmt: skip

    nodes, edges = {f"{etype}:{root.id}": node(etype, root, 0)}, {}
    frontier = [(etype, root.id)]
    for level in range(1, depth + 1):
        nxt = []
        for t, i in frontier:
            for r in relations_of(db, t, i, limit=30 if level == 1 else 8):
                key = f"{r['type']}:{r['entity_id']}"
                if key not in nodes:
                    if len(nodes) >= 90:
                        continue
                    nodes[key] = {"id": key, "type": r["type"], "entity_id": r["entity_id"], "title": r["title"],
                                  "path": r["path"], "severity": r["severity"], "level": level}  # fmt: skip
                    nxt.append((r["type"], r["entity_id"]))
                a, b = f"{t}:{i}", key
                src, dst = (a, b) if r["direction"] == "out" else (b, a)
                edges[r["id"]] = {"id": r["id"], "source": src, "target": dst, "rel_type": r["rel_type"],
                                  "confidence": r["confidence"], "basis": r["basis_label"], "evidence": r["evidence"]}  # fmt: skip
        frontier = nxt[:12]
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "truncated": len(nodes) >= 90}


@router.post("/correlation/run", tags=["correlation"], status_code=202)
def run_correlation(request: Request, p: Principal = Depends(require("correlation.run")), db: Session = Depends(get_db)):
    job = enqueue(db, "correlate", dedupe="correlate", priority=2)
    audit(db, "correlation.run", user=p.user, request=request)
    db.commit()
    return {"queued": job is not None, "job_id": job}


class AssessIn(BaseModel):
    type: str
    id: int


@router.post("/correlation/assess", tags=["correlation"])
def assess(body: AssessIn, request: Request, p: Principal = Depends(require("correlation.run")), db: Session = Depends(get_db)):
    if body.type not in INTEL_MODELS:
        raise HTTPException(404, "Record not found")
    rate_limit(f"ai:{p.user.id}", 20, 60)
    try:
        a = assess_entity(db, p.user, body.type, body.id)
    except AiError as exc:
        raise HTTPException(503, str(exc)) from exc
    return {"id": a.id, "content": a.content, "evidence": a.evidence, "validation": a.validation, "model": a.model,
            "created_at": a.created_at}  # fmt: skip


# ----------------------------------------------------------------------- notifications
def _visible(p: Principal) -> list:
    muted = [k for k, on in p.user.notification_prefs.items() if on is False]
    where = [Notification.permission.in_(p.permissions), Notification.created_at >= p.user.created_at]
    return [*where, Notification.category.not_in(muted)] if muted else where


@router.get("/notifications", tags=["notifications"])
def notifications(page: int = Query(1, ge=1), size: int = Query(20, ge=1, le=100), unread: bool = False, category: str = "",
                  p: Principal = Depends(current), db: Session = Depends(get_db)):  # fmt: skip
    read = exists().where(NotificationRead.notification_id == Notification.id, NotificationRead.user_id == p.user.id)
    where = _visible(p)
    count = db.scalar(select(func.count()).select_from(Notification).where(*where, ~read))
    if unread:
        where.append(~read)
    if category:
        where.append(Notification.category == category)
    total = db.scalar(select(func.count()).select_from(Notification).where(*where))
    rows = db.execute(select(Notification, read.label("r")).where(*where).order_by(Notification.id.desc())
                      .offset((page - 1) * size).limit(size))  # fmt: skip
    return {"total": total, "unread": count, "page": page, "size": size, "categories": CATEGORIES, "items": [
        {"id": n.id, "category": n.category, "severity": n.severity, "title": n.title, "body": n.body, "link": n.link,
         "created_at": n.created_at, "read": r} for n, r in rows]}  # fmt: skip


class ReadIn(BaseModel):
    ids: list[int] | None = Field(None, max_length=500)  # None marks everything as read


@router.post("/notifications/read", tags=["notifications"], status_code=204)
def mark_read(body: ReadIn, p: Principal = Depends(current), db: Session = Depends(get_db)):
    stmt = select(Notification.id).where(*_visible(p))
    if body.ids is not None:
        stmt = stmt.where(Notification.id.in_(body.ids))
    ids = db.scalars(stmt).all()
    if ids:
        db.execute(insert(NotificationRead).values([{"notification_id": i, "user_id": p.user.id} for i in ids])
                   .on_conflict_do_nothing())  # fmt: skip
        db.commit()

