"""Customers, their assets, and the alerts about intelligence that concerns those assets."""

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db, now
from app.ingest.base import ConnectorError
from app.intel import assets as engine
from app.intel.serialize import PATHS
from app.models import AppSetting, Asset, AssetAlert, Customer, IntelligenceSource, User
from app.net import FetchError
from app.security import Principal, audit, rate_limit, require
from app.worker.jobs import enqueue

router = APIRouter(tags=["assets"])
OPEN = AssetAlert.status != "resolved"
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
    alerts = _counts(db, AssetAlert.customer_id)
    return [{"id": c.id, "name": c.name, "note": c.note, "assets": size.get(c.id, 0), "alerts": alerts.get(c.id, NONE)}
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
    db.delete(c)
    db.commit()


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


def _store_asset(db: Session, a: Asset, body: AssetIn) -> None:
    _customer(db, body.customer_id)
    a.customer_id, a.name, a.model, a.version = body.customer_id, body.name, body.model, body.version
    a.auto = body.products is None
    a.products = [x.model_dump() for x in body.products] if body.products is not None else [
        {"key": x.key, "vendor": x.vendor, "product": x.product} for x in engine.recognise(engine.catalog(db), body.name, body.model)]  # fmt: skip
    a.scanned_at = None
    db.add(a)
    db.flush()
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


# ----------------------------------------------------------------------- alerts
def _path(kind: str, item_id: int, title: str) -> str:
    return PATHS[kind].format(id=item_id, cve_id=title)


@router.get("/asset-alerts")
def list_alerts(
    p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db), customer: int | None = None, asset: int | None = None,
    kind: str = Query("", max_length=24), severity: str = Query("", max_length=16), state: Literal["", "certain", "check"] = "certain",
    status: Literal["", "open", "acknowledged", "resolved", "active"] = "active", kev: bool = False, q: str = Query("", max_length=120),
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
    rank = case(engine.SEVERITY, value=AssetAlert.severity, else_=0)
    rows = db.execute(select(AssetAlert, Customer.name, Asset.name, Asset.model, Asset.version, User.username)
                      .join(Customer, Customer.id == AssetAlert.customer_id).outerjoin(Asset, Asset.id == AssetAlert.asset_id)
                      .outerjoin(User, User.id == AssetAlert.handled_by).where(*where)
                      .order_by((AssetAlert.state == "claim").desc(), AssetAlert.is_kev.desc(), rank.desc(), AssetAlert.observed_at.desc(), AssetAlert.id)
                      .offset((page - 1) * size).limit(size)).all()  # fmt: skip
    return {"total": db.scalar(select(func.count()).select_from(AssetAlert).where(*where)), "page": page, "size": size, "items": [
        {"id": a.id, "customer_id": a.customer_id, "customer": customer_name, "asset_id": a.asset_id, "asset": name, "model": model, "version": version,
         "type": a.item_type, "title": a.title, "path": _path(a.item_type, a.item_id, a.title), "state": a.state, "severity": a.severity, "is_kev": a.is_kev,
         "detail": a.detail, "status": a.status, "auto_closed": a.auto_closed, "handled_by": user, "handled_at": a.handled_at,
         "observed_at": a.observed_at, "created_at": a.created_at} for a, customer_name, name, model, version, user in rows]}  # fmt: skip


@router.get("/asset-alerts/summary")
def alert_summary(p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    """Open alerts that nobody has looked at yet, for the badge in the menu, and the totals of the alerts page."""
    unseen, active, critical, kev, check = db.execute(select(
        func.count().filter(AssetAlert.status == "open", CERTAIN), func.count().filter(OPEN, CERTAIN),
        func.count().filter(OPEN, CERTAIN, AssetAlert.severity == "critical"), func.count().filter(OPEN, CERTAIN, AssetAlert.is_kev),
        func.count().filter(OPEN, ~CERTAIN))).one()  # fmt: skip
    return {"open": unseen, "active": active, "critical": critical, "kev": kev, "check": check,
            "assets": db.scalar(select(func.count(func.distinct(AssetAlert.asset_id))).where(OPEN, CERTAIN))}  # fmt: skip


class Handle(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    status: Literal["open", "acknowledged", "resolved"]


@router.post("/asset-alerts/status")
def handle_alerts(body: Handle, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    n = db.execute(update(AssetAlert).where(AssetAlert.id.in_(body.ids)).values(
        status=body.status, auto_closed=False, handled_by=p.user.id, handled_at=now())).rowcount  # fmt: skip
    audit(db, "asset_alert.status", user=p.user, request=request, target=f"{n} alerts", status=body.status)
    db.commit()
    return {"updated": n}
