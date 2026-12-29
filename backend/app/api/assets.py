"""Customers, their assets, and the alerts about intelligence that concerns those assets."""

from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import case, delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from app.db import get_db, now
from app.ingest.base import ConnectorError
from app.intel import assets as engine
from app.intel import score, sheet
from app.intel.serialize import PATHS
from app.models import (
    AppSetting,
    Asset,
    AssetAlert,
    AssetAlertEvent,
    Customer,
    CustomerDomain,
    DomainLookalike,
    IntelligenceSource,
    Role,
    ScheduledReport,
    User,
)
from app.net import FetchError
from app.security import Principal, audit, rate_limit, require
from app.worker.jobs import enqueue

router = APIRouter(tags=["assets"])
OPEN = AssetAlert.status != "resolved"
DANGEROUS = DomainLookalike.risk.in_(["critical", "high"]) & DomainLookalike.gone_at.is_(None) & (DomainLookalike.status != "safe")
CERTAIN = AssetAlert.state.in_(["affected", "claim"])


class CustomerIn(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    note: str = Field("", max_length=1000)

    @field_validator("name", "note")
    @classmethod
    def tidy(cls, v: str) -> str:
        return " ".join(v.split())


class ProductIn(BaseModel):
    key: str = Field(min_length=2, max_length=160, pattern=r"^[a-z0-9]+$")
    vendor: str = Field("", max_length=120)
    product: str = Field(min_length=1, max_length=160)


class AssetIn(BaseModel):
    customer_id: int
    name: str = Field(min_length=2, max_length=160)
    model: str = Field("", max_length=160)
    version: str = Field(min_length=1, max_length=80)
    products: list[ProductIn] | None = Field(None, max_length=8)  # None: recognised from the name and model

    @field_validator("name", "model", "version")
    @classmethod
    def tidy(cls, v: str) -> str:
        return " ".join(v.split())


def _counts(db: Session, column) -> dict[int, dict[str, int]]:
    rows = db.execute(select(column, func.count().filter(CERTAIN), func.count().filter(~CERTAIN),
                             func.count().filter(CERTAIN, AssetAlert.severity == "critical"), func.count().filter(CERTAIN, AssetAlert.severity == "high"),
                             func.count().filter(CERTAIN, AssetAlert.is_kev))
                      .where(OPEN, column.is_not(None)).group_by(column))  # fmt: skip
    return {k: {"affected": a, "check": c, "critical": s, "high": h, "kev": e} for k, a, c, s, h, e in rows}


NONE = {"affected": 0, "check": 0, "critical": 0, "high": 0, "kev": 0}


# ----------------------------------------------------------------------- customers
@router.get("/customers")
def list_customers(p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    size = dict(db.execute(select(Asset.customer_id, func.count()).group_by(Asset.customer_id)).tuples().all())
    domains = dict(db.execute(select(CustomerDomain.customer_id, func.count()).group_by(CustomerDomain.customer_id)).tuples().all())
    bad = dict(db.execute(select(CustomerDomain.customer_id, func.count()).join(DomainLookalike, DomainLookalike.domain_id == CustomerDomain.id)
                          .where(DANGEROUS).group_by(CustomerDomain.customer_id)).tuples().all())  # fmt: skip
    alerts, risk, old = _counts(db, AssetAlert.customer_id), score.scores(db), score.before(db)

    def risk_of(c: Customer) -> dict[str, Any] | None:
        if (r := risk.get(c.id)) is None:
            return None
        return {"score": r["score"], "level": r["level"], "change": r["score"] - old[c.id][1] if c.id in old else None, "since": old[c.id][0] if c.id in old else None}

    return [{"id": c.id, "name": c.name, "note": c.note, "assets": size.get(c.id, 0), "domains": domains.get(c.id, 0), "lookalikes": bad.get(c.id, 0), "alerts": alerts.get(c.id, NONE), "risk": risk_of(c)}
            for c in db.scalars(select(Customer).order_by(func.lower(Customer.name)))]  # fmt: skip


def _customer(db: Session, customer_id: int) -> Customer:
    if (c := db.get(Customer, customer_id)) is None:
        raise HTTPException(404, "Customer not found")
    return c


def _store_customer(db: Session, c: Customer, body: CustomerIn) -> None:
    c.name, c.note = body.name, body.note
    db.add(c)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "A customer with this name already exists") from exc


@router.post("/customers", status_code=201)
def create_customer(body: CustomerIn, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    c = Customer()
    _store_customer(db, c, body)
    audit(db, "customer.create", user=p.user, request=request, target=c.name)
    enqueue(db, "match_assets", dedupe="match_assets", priority=2)  # the name itself is compared with reported victims
    db.commit()
    return {"id": c.id, "name": c.name, "note": c.note}


@router.put("/customers/{customer_id}")
def update_customer(customer_id: int, body: CustomerIn, request: Request, p: Principal = Depends(require("assets.manage")),
                    db: Session = Depends(get_db)):  # fmt: skip
    c = _customer(db, customer_id)
    _store_customer(db, c, body)
    audit(db, "customer.update", user=p.user, request=request, target=c.name)
    enqueue(db, "match_assets", dedupe="match_assets", priority=2)
    db.commit()
    return {"id": c.id, "name": c.name, "note": c.note}


@router.delete("/customers/{customer_id}", status_code=204)
def delete_customer(customer_id: int, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    c = _customer(db, customer_id)
    audit(db, "customer.delete", user=p.user, request=request, target=c.name)
    db.execute(delete(ScheduledReport).where(ScheduledReport.category == "customer", ScheduledReport.config["customer_id"].as_integer() == c.id))
    db.delete(c)
    db.commit()


@router.get("/customers/{customer_id}/risk")
def customer_risk(customer_id: int, days: int = Query(90, ge=7, le=365), p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    """The score today, its daily history, the score of every asset, and how the alerts are handled."""
    _customer(db, customer_id)
    s = score.scores(db, [customer_id]).get(customer_id)
    names = dict(db.execute(select(Asset.id, Asset.name).where(Asset.customer_id == customer_id)).tuples().all())
    return {"score": s["score"] if s else None, "level": s["level"] if s else None, "claimed": bool(s and s["claimed"]),
            "assets": sorted(({"id": a, "name": names[a], "score": v, "level": score.level(v)} for a, v in (s["assets"] if s else {}).items()), key=lambda x: (-x["score"], x["name"])),
            "history": [{"day": d, "score": v} for d, v in score.history(db, customer_id, days)], "work": score.workload(db, customer_id)}  # fmt: skip


# ----------------------------------------------------------------------- assets
def _asset_out(a: Asset, history: dict[str, Any], alerts: dict[int, dict[str, int]]) -> dict[str, Any]:
    return {"id": a.id, "customer_id": a.customer_id, "name": a.name, "model": a.model, "version": a.version, "products": a.products,
            "auto": a.auto, "version_note": a.version_note, "scanned_at": a.scanned_at, "alerts": alerts.get(a.id, NONE),
            "history_pending": any(engine.history_key(x["key"]) not in history for x in a.products)}  # fmt: skip


def _history(db: Session) -> set[str]:
    return set(db.scalars(select(AppSetting.key).where(AppSetting.key.startswith("asset_history:"))))


@router.get("/assets")
def list_assets(customer_id: int, p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    _customer(db, customer_id)
    done, alerts = _history(db), _counts(db, AssetAlert.asset_id)
    if not db.scalar(select(IntelligenceSource.id).where(IntelligenceSource.kind == "nvd", IntelligenceSource.enabled)):
        done = {engine.history_key(x["key"]) for a in db.scalars(select(Asset).where(Asset.customer_id == customer_id)) for x in a.products}
    return [_asset_out(a, done, alerts) for a in db.scalars(select(Asset).where(Asset.customer_id == customer_id).order_by(func.lower(Asset.name), Asset.id))]


@router.get("/assets/products")
def find_products(name: str = Query("", max_length=160), model: str = Query("", max_length=160), q: str = Query("", max_length=80),
                  p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):  # fmt: skip
    """The products a name stands for, or a search in the product names of the stored CVEs."""
    cat = engine.catalog(db)
    return [x.out() for x in (engine.search(cat, q) if q.strip() else engine.recognise(cat, name, model))]


class NvdQuery(BaseModel):
    q: str = Field(min_length=3, max_length=80)


@router.post("/assets/products/nvd")
def find_products_at_nvd(body: NvdQuery, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    rate_limit(f"asset-nvd:{p.user.id}", 6, 60)
    try:
        return engine.ask_nvd(db, body.q)
    except (FetchError, ConnectorError, ValueError) as exc:
        raise HTTPException(502, "NVD cannot be reached right now. Try again in a minute.") from exc


def _store_asset(db: Session, a: Asset, body: AssetIn, compare: bool = True) -> None:
    _customer(db, body.customer_id)
    a.customer_id, a.name, a.model, a.version = body.customer_id, body.name, body.model, body.version
    a.auto = body.products is None
    a.products = [x.model_dump() for x in body.products] if body.products is not None else [
        {"key": x.key, "vendor": x.vendor, "product": x.product} for x in engine.recognise(engine.catalog(db), body.name, body.model)]  # fmt: skip
    a.scanned_at = None
    db.add(a)
    db.flush()
    if compare:
        enqueue(db, "match_assets", {"asset_id": a.id}, dedupe=f"match_asset:{a.id}", priority=1)
    done = _history(db)
    for x in a.products:
        if engine.history_key(x["key"]) not in done:
            enqueue(db, "asset_history", {"product": x}, dedupe=f"asset_history:{x['key']}"[:200], priority=2)


@router.post("/assets", status_code=201)
def create_asset(body: AssetIn, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    a = Asset()
    _store_asset(db, a, body)
    audit(db, "asset.create", user=p.user, request=request, target=a.name)
    db.commit()
    return _asset_out(a, _history(db), {})


def _asset(db: Session, asset_id: int) -> Asset:
    if (a := db.get(Asset, asset_id)) is None:
        raise HTTPException(404, "Asset not found")
    return a


@router.put("/assets/{asset_id}")
def update_asset(asset_id: int, body: AssetIn, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    a = _asset(db, asset_id)
    if a.customer_id != body.customer_id:
        raise HTTPException(409, "An asset cannot move to another customer")
    _store_asset(db, a, body)
    audit(db, "asset.update", user=p.user, request=request, target=a.name)
    db.commit()
    return _asset_out(a, _history(db), _counts(db, AssetAlert.asset_id))


@router.delete("/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: int, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    a = _asset(db, asset_id)
    audit(db, "asset.delete", user=p.user, request=request, target=a.name)
    db.delete(a)
    db.commit()


@router.get("/assets/import/template")
def import_template(p: Principal = Depends(require("assets.read"))):
    return Response(sheet.template(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="cit-radar-assets.xlsx"'})  # fmt: skip


@router.post("/customers/{customer_id}/assets/import")
async def import_assets(customer_id: int, request: Request, name: str = Query(min_length=3, max_length=200), save: bool = False,
                        p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):  # fmt: skip
    """Read assets from an Excel or CSV file, which is the request body. Without `save` it only shows what would happen."""
    rate_limit(f"asset-import:{p.user.id}", 20, 60)
    data = bytearray()
    async for part in request.stream():
        data += part
        if len(data) > MAX_PROOF:
            raise HTTPException(413, "The file is larger than 2 MB")
    return await run_in_threadpool(_import, db, customer_id, name, bytes(data), save, request, p)


def _import(db: Session, customer_id: int, filename: str, data: bytes, save: bool, request: Request, p: Principal) -> dict[str, Any]:
    c = _customer(db, customer_id)
    try:
        rows = sheet.read(filename, data)
    except ValueError as exc:
        raise HTTPException(422, sheet.PROBLEMS[str(exc)]) from exc
    cat = engine.catalog(db)
    have = {(a.name.lower(), a.model.lower()): a for a in db.scalars(select(Asset).where(Asset.customer_id == c.id))}
    seen: set[tuple[str, str]] = set()
    out = []
    for r in rows:
        problem, key = r.problem, (r.name.lower(), r.model.lower())
        if not problem:
            try:
                body = AssetIn(customer_id=c.id, name=r.name, model=r.model, version=r.version)
                key = (body.name.lower(), body.model.lower())
            except ValidationError as exc:
                problem = {"name": "name", "model": "long"}.get(str(exc.errors()[0]["loc"][0]), "version")
        if not problem and key in seen:
            problem = "repeated"
        old = have.get(key)
        action = "error" if problem else "same" if old and old.version == body.version else "update" if old else "new"
        found = [] if problem else engine.recognise(cat, body.name, body.model)
        if not problem:
            seen.add(key)
            if save and action in ("new", "update"):
                a = old or Asset()
                if old and not old.auto:  # keep the products that a person chose
                    body.products = [ProductIn(**{k: x[k] for k in ("key", "vendor", "product")}) for x in old.products]
                _store_asset(db, a, body, compare=False)
        out.append({"row": r.row, "name": r.name, "model": r.model, "version": r.version, "action": action, "problem": problem, "warning": r.warning if not problem else "",
                    "old_version": old.version if old and action == "update" else None, "products": [x.product for x in found]})  # fmt: skip
    counts = {k: sum(x["action"] == k for x in out) for k in ("new", "update", "same", "error")}
    if save and counts["new"] + counts["update"]:
        enqueue(db, "match_assets", priority=1)  # one comparison for all rows
        audit(db, "asset.import", user=p.user, request=request, target=c.name, new=counts["new"], updated=counts["update"])
        db.commit()
    else:
        db.rollback()
    return {"rows": out, "counts": counts, "saved": save}


# ----------------------------------------------------------------------- alerts
def _path(kind: str, item_id: int, title: str) -> str:
    return PATHS[kind].format(id=item_id, cve_id=title)


def _alert_out(a: AssetAlert, customer: str, name: str | None, model: str | None, version: str | None, user: str | None, owner: str | None) -> dict[str, Any]:
    return {"id": a.id, "customer_id": a.customer_id, "customer": customer, "asset_id": a.asset_id, "asset": name, "model": model, "version": version,
            "type": a.item_type, "title": a.title, "path": _path(a.item_type, a.item_id, a.title), "state": a.state, "severity": a.severity, "is_kev": a.is_kev,
            "detail": a.detail, "status": a.status, "auto_closed": a.auto_closed, "handled_by": user, "handled_at": a.handled_at, "resolution": a.resolution,
            "assigned_to": a.assigned_to, "assignee": owner, "due_at": a.due_at, "overdue": bool(a.due_at and a.status != "resolved" and a.due_at < now()),
            "observed_at": a.observed_at, "created_at": a.created_at}  # fmt: skip


@router.get("/asset-alerts")
def list_alerts(
    p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db), customer: int | None = None, asset: int | None = None,
    kind: str = Query("", max_length=24), severity: str = Query("", max_length=16), state: Literal["", "certain", "check"] = "certain",
    status: Literal["", "open", "acknowledged", "resolved", "active"] = "active", kev: bool = False, q: str = Query("", max_length=120),
    due: Literal["", "overdue", "week"] = "", assigned: str = Query("", pattern=r"^(me|none|\d{1,18})?$"),
    item_type: str = Query("", max_length=24), item_id: int | None = None, page: int = Query(1, ge=1, le=5000), size: int = Query(25, ge=1, le=100),
):  # fmt: skip
    where = []
    if customer:
        where.append(AssetAlert.customer_id == customer)
    if asset:
        where.append(AssetAlert.asset_id == asset)
    if kind:
        where.append(AssetAlert.item_type.in_(["victim", "incident", "news"] if kind == "attack" else ["actor", "ransomware_group"] if kind == "actor" else [kind]))
    if severity:
        where.append(AssetAlert.severity == severity)
    if state:
        where.append(CERTAIN if state == "certain" else ~CERTAIN)
    if status:
        where.append(OPEN if status == "active" else AssetAlert.status == status)
    if kev:
        where.append(AssetAlert.is_kev)
    if q.strip():
        where.append(AssetAlert.title.icontains(q.strip(), autoescape=True))
    if item_type and item_id:
        where += [AssetAlert.item_type == item_type, AssetAlert.item_id == item_id]
    if due:
        where += [OPEN, AssetAlert.due_at < now() + timedelta(days=7 if due == "week" else 0)]
    if assigned:
        where.append(AssetAlert.assigned_to.is_(None) if assigned == "none" else AssetAlert.assigned_to == (p.user.id if assigned == "me" else int(assigned)))
    rank = case(engine.SEVERITY, value=AssetAlert.severity, else_=0)
    owner = aliased(User)
    rows = db.execute(select(AssetAlert, Customer.name, Asset.name, Asset.model, Asset.version, User.username, owner.username)
                      .join(Customer, Customer.id == AssetAlert.customer_id).outerjoin(Asset, Asset.id == AssetAlert.asset_id)
                      .outerjoin(User, User.id == AssetAlert.handled_by).outerjoin(owner, owner.id == AssetAlert.assigned_to).where(*where)
                      .order_by((AssetAlert.state == "claim").desc(), AssetAlert.is_kev.desc(), rank.desc(), AssetAlert.observed_at.desc(), AssetAlert.id)
                      .offset((page - 1) * size).limit(size)).all()  # fmt: skip
    return {"total": db.scalar(select(func.count()).select_from(AssetAlert).where(*where)), "page": page, "size": size, "items": [
        _alert_out(*r) for r in rows]}  # fmt: skip


@router.get("/asset-alerts/summary")
def alert_summary(p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    """Open alerts that nobody has looked at yet, for the badge in the menu, and the totals of the alerts page."""
    unseen, active, critical, kev, check, late, mine = db.execute(select(
        func.count().filter(AssetAlert.status == "open", CERTAIN), func.count().filter(OPEN, CERTAIN),
        func.count().filter(OPEN, CERTAIN, AssetAlert.severity == "critical"), func.count().filter(OPEN, CERTAIN, AssetAlert.is_kev),
        func.count().filter(OPEN, ~CERTAIN), func.count().filter(OPEN, AssetAlert.due_at < now()),
        func.count().filter(OPEN, AssetAlert.assigned_to == p.user.id))).one()  # fmt: skip
    return {"open": unseen, "active": active, "critical": critical, "kev": kev, "check": check, "overdue": late, "mine": mine,
            "assets": db.scalar(select(func.count(func.distinct(AssetAlert.asset_id))).where(OPEN, CERTAIN))}  # fmt: skip


class Handle(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    status: Literal["open", "acknowledged", "resolved"] | None = None
    resolution: Literal["", "fixed", "mitigated", "accepted", "not_applicable"] = ""
    assigned_to: int | None = None  # 0 removes the person
    due_at: datetime | None = None
    note: str = Field("", max_length=4000)


def _workers(db: Session) -> dict[int, str]:
    """Active users who may handle asset alerts."""
    return dict(db.execute(select(User.id, User.username).join(Role).where(User.is_active, Role.permissions.any(code="assets.manage")).order_by(User.username)).tuples().all())


@router.get("/asset-alerts/assignees")
def assignees(p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    return [{"id": i, "username": n} for i, n in _workers(db).items()]


@router.post("/asset-alerts/update")
def handle_alerts(body: Handle, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    """Change status, person or deadline of alerts, with an optional note. Every change is kept in the history of the alert."""
    if body.status is None and body.assigned_to is None and body.due_at is None and not body.note.strip():
        raise HTTPException(422, "Nothing to change")
    people = _workers(db)
    if body.assigned_to and body.assigned_to not in people:
        raise HTTPException(422, "This user cannot handle asset alerts")
    if body.due_at and body.due_at.tzinfo is None:
        raise HTTPException(422, "The deadline needs a time zone")
    rows = db.scalars(select(AssetAlert).where(AssetAlert.id.in_(body.ids)).order_by(AssetAlert.id).with_for_update()).all()
    for a in rows:
        change: dict[str, Any] = {}
        if body.status and (body.status != a.status or a.auto_closed or (body.status == "resolved" and body.resolution != a.resolution)):
            change["status"] = body.status
            a.status, a.auto_closed, a.handled_by, a.handled_at = body.status, False, p.user.id, now()
            a.resolution = body.resolution if body.status == "resolved" else ""
            if a.resolution:
                change["resolution"] = a.resolution
        if body.assigned_to is not None and (body.assigned_to or None) != a.assigned_to:
            a.assigned_to = body.assigned_to or None
            change["assignee"] = people.get(body.assigned_to, "")
        if body.due_at and body.due_at != a.due_at:
            a.due_at = body.due_at
            change["due_at"] = body.due_at.isoformat()
        if change or body.note.strip():
            db.add(AssetAlertEvent(alert_id=a.id, kind="change" if change else "note", body=body.note.strip(), detail=change, username=p.user.username))
    audit(db, "asset_alert.update", user=p.user, request=request, target=f"{len(rows)} alerts", status=body.status, assigned_to=body.assigned_to)
    db.flush()
    if body.status:
        score.snapshot(db, sorted({a.customer_id for a in rows}))
    db.commit()
    return {"updated": len(rows)}


def _alert(db: Session, alert_id: int) -> AssetAlert:
    if (a := db.get(AssetAlert, alert_id)) is None:
        raise HTTPException(404, "Alert not found")
    return a


@router.get("/asset-alerts/{alert_id}")
def alert_detail(alert_id: int, p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    a = _alert(db, alert_id)
    asset = db.get(Asset, a.asset_id) if a.asset_id else None
    names = dict(db.execute(select(User.id, User.username).where(User.id.in_([x for x in (a.handled_by, a.assigned_to) if x]))).tuples().all())
    out = _alert_out(a, db.get(Customer, a.customer_id).name, *((asset.name, asset.model, asset.version) if asset else (None, None, None)), names.get(a.handled_by), names.get(a.assigned_to))
    events = db.scalars(select(AssetAlertEvent).where(AssetAlertEvent.alert_id == a.id).order_by(AssetAlertEvent.id.desc()).limit(200))
    return out | {"events": [{"id": e.id, "kind": e.kind, "body": e.body, "detail": e.detail, "username": e.username, "filename": e.filename, "created_at": e.created_at} for e in events]}


MAX_PROOF = 2_000_000
_KINDS = ((b"\x89PNG\r\n\x1a\n", "image/png", (".png",)), (b"\xff\xd8\xff", "image/jpeg", (".jpg", ".jpeg")), (b"%PDF-", "application/pdf", (".pdf",)))


def _proof(name: str, data: bytes) -> str:
    """The type of an uploaded file, from its content. Anything that a browser could run is refused."""
    for magic, mime, ends in _KINDS:
        if data.startswith(magic) and name.lower().endswith(ends):
            return mime
    if name.lower().endswith((".txt", ".log")) and b"\0" not in data:
        return "text/plain"
    raise HTTPException(422, "Only PNG, JPG, PDF, TXT and LOG files are accepted")


@router.post("/asset-alerts/{alert_id}/files", status_code=201)
async def add_proof(alert_id: int, request: Request, name: str = Query(min_length=3, max_length=160), p: Principal = Depends(require("assets.manage")),
                    db: Session = Depends(get_db)):  # fmt: skip
    """Attach a proof of the fix. The request body is the file itself."""
    a, data = _alert(db, alert_id), bytearray()
    async for part in request.stream():
        data += part
        if len(data) > MAX_PROOF:
            raise HTTPException(413, "The file is larger than 2 MB")
    clean = "".join(c for c in name.replace("\\", "/").rsplit("/", 1)[-1] if c.isprintable()).strip()
    mime = _proof(clean, bytes(data))
    if (db.scalar(select(func.count()).select_from(AssetAlertEvent).where(AssetAlertEvent.alert_id == a.id, AssetAlertEvent.kind == "file")) or 0) >= 10:
        raise HTTPException(409, "An alert can have at most 10 files")
    db.add(AssetAlertEvent(alert_id=a.id, kind="file", username=p.user.username, filename=clean, mime=mime, data=bytes(data)))
    audit(db, "asset_alert.file", user=p.user, request=request, target=a.title, file=clean)
    db.commit()
    return {"filename": clean}


@router.get("/asset-alerts/{alert_id}/files/{event_id}")
def get_proof(alert_id: int, event_id: int, p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    e = db.get(AssetAlertEvent, event_id)
    if e is None or e.alert_id != alert_id or e.data is None:
        raise HTTPException(404, "File not found")
    return Response(e.data, media_type=e.mime, headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(e.filename)}"})
