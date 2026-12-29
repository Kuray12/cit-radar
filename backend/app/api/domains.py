"""Domain monitoring of customers: their domains and the registered names that resemble them."""

import csv
import io
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.assets import _customer
from app.api.common import csv_safe
from app.db import get_db, now
from app.intel import lookalike
from app.models import CustomerDomain, DomainLookalike, User
from app.security import Principal, audit, rate_limit, require
from app.worker.jobs import enqueue

router = APIRouter(tags=["domains"])
MAX_DOMAINS = 20
HERE = DomainLookalike.gone_at.is_(None)
L = DomainLookalike


class DomainIn(BaseModel):
    name: str = Field(min_length=3, max_length=300)


def _domain(db: Session, domain_id: int) -> CustomerDomain:
    if (d := db.get(CustomerDomain, domain_id)) is None:
        raise HTTPException(404, "Domain not found")
    return d


def _queue(db: Session, d: CustomerDomain) -> None:
    enqueue(db, "domain_check", {"domain_id": d.id}, dedupe=f"domain:{d.id}", priority=2, max_attempts=2)
    if d.status != "scanning":
        d.status = "pending"


@router.get("/customers/{customer_id}/domains")
def list_domains(customer_id: int, p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    _customer(db, customer_id)
    active = HERE & (L.status != "safe")
    counts = {r[0]: r[1:] for r in db.execute(
        select(L.domain_id, func.count().filter(HERE), *(func.count().filter(active, L.risk == k) for k in lookalike.RISKS), func.count().filter(HERE, L.checked_at.is_(None)))
        .join(CustomerDomain, CustomerDomain.id == L.domain_id).where(CustomerDomain.customer_id == customer_id).group_by(L.domain_id))}  # fmt: skip
    keys = ("registered", *lookalike.RISKS, "waiting")
    return [{"id": d.id, "name": d.name, "display": lookalike.display(d.name), "status": d.status, "error": d.error, "candidates": d.candidates, "checked_at": d.checked_at,
             "profile": d.profile, "counts": dict(zip(keys, counts.get(d.id, (0,) * len(keys)), strict=True))}
            for d in db.scalars(select(CustomerDomain).where(CustomerDomain.customer_id == customer_id).order_by(CustomerDomain.name))]  # fmt: skip


@router.post("/customers/{customer_id}/domains", status_code=201)
def add_domain(customer_id: int, body: DomainIn, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    c = _customer(db, customer_id)
    try:
        name = lookalike.registrable(body.name)
    except ValueError as exc:
        raise HTTPException(422, "Enter a domain such as company.co.id") from exc
    if (db.scalar(select(func.count()).select_from(CustomerDomain).where(CustomerDomain.customer_id == c.id)) or 0) >= MAX_DOMAINS:
        raise HTTPException(409, "A customer can have at most 20 domains")
    d = CustomerDomain(customer_id=c.id, name=name)
    db.add(d)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "This domain is already monitored") from exc
    _queue(db, d)
    audit(db, "customer.domain_add", user=p.user, request=request, target=f"{c.name}: {name}")
    db.commit()
    return {"id": d.id, "name": d.name}


@router.delete("/domains/{domain_id}", status_code=204)
def delete_domain(domain_id: int, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    d = _domain(db, domain_id)
    audit(db, "customer.domain_delete", user=p.user, request=request, target=d.name)
    db.delete(d)
    db.commit()


@router.post("/domains/{domain_id}/scan", status_code=202)
def scan_domain(domain_id: int, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    d = _domain(db, domain_id)
    rate_limit(f"domain-scan:{p.user.id}", 10, 600)
    _queue(db, d)
    db.commit()
    return {"status": d.status}


# ----------------------------------------------------------------------- look-alikes
def _out(x: DomainLookalike, domain: str) -> dict[str, Any]:
    web = x.data.get("web") or {}
    return {"id": x.id, "domain_id": x.domain_id, "domain": domain, "name": x.name, "display": lookalike.display(x.name), "technique": x.technique, "risk": x.risk, "reasons": x.reasons,
            "status": x.status, "note": x.note, "registered_at": x.registered_at, "expires_at": x.expires_at, "registrar": x.registrar, "country": x.country, "ip": x.ip,
            "http_status": x.http_status, "final_status": web.get("final_status"), "title": web.get("title", ""), "mail": bool((x.data.get("dns") or {}).get("mx")),
            "owner": (x.data.get("hosting") or {}).get("owner", ""), "first_seen": x.first_seen, "checked_at": x.checked_at, "gone_at": x.gone_at}  # fmt: skip


SORTS = {"risk": case(lookalike.RISKS, value=L.risk, else_=0), "name": L.name, "registered_at": L.registered_at, "first_seen": L.first_seen, "country": L.country, "http_status": L.http_status}


def _where(customer_id: int, domain: int | None, risk: str, status: str, q: str, state: str) -> list[Any]:
    where: list[Any] = [CustomerDomain.customer_id == customer_id, L.gone_at.is_not(None) if state == "gone" else HERE]
    if domain:
        where.append(L.domain_id == domain)
    if risk:
        where.append(L.risk.in_(["critical", "high"]) if risk == "danger" else L.risk == risk)
    if status:
        where.append(L.status != "safe" if status == "active" else L.status == status)
    if q.strip():
        where.append(L.name.icontains(q.strip(), autoescape=True) | L.registrar.icontains(q.strip(), autoescape=True) | L.ip.icontains(q.strip(), autoescape=True))
    return where


Risk = Literal["", "danger", "critical", "high", "medium", "low"]
Status = Literal["", "active", "open", "acknowledged", "takedown", "safe"]


@router.get("/customers/{customer_id}/lookalikes")
def list_lookalikes(
    customer_id: int, p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db), domain: int | None = None, risk: Risk = "", status: Status = "active",
    q: str = Query("", max_length=120), state: Literal["registered", "gone"] = "registered", sort: Literal["risk", "name", "registered_at", "first_seen", "country", "http_status"] = "risk",
    order: Literal["asc", "desc"] = "desc", page: int = Query(1, ge=1, le=5000), size: int = Query(25, ge=1, le=100),
):  # fmt: skip
    _customer(db, customer_id)
    where = _where(customer_id, domain, risk, status, q, state)
    base = select(L, CustomerDomain.name).join(CustomerDomain, CustomerDomain.id == L.domain_id).where(*where)
    key = SORTS[sort].desc().nulls_last() if order == "desc" else SORTS[sort].asc().nulls_last()
    rows = db.execute(base.order_by(key, L.registered_at.desc().nulls_last(), L.id).offset((page - 1) * size).limit(size)).all()
    return {"total": db.scalar(select(func.count()).select_from(base.subquery())), "page": page, "size": size, "items": [_out(x, n) for x, n in rows]}


@router.get("/customers/{customer_id}/lookalikes/export.csv")
def export_lookalikes(customer_id: int, request: Request, p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    c = _customer(db, customer_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["domain", "lookalike", "technique", "risk", "status", "registered", "expires", "registrar", "abuse_email", "registrant_country", "http_status", "final_url", "page_title", "ip", "hosting_country",
                "network_owner", "name_servers", "mail_servers", "first_seen", "note"])  # fmt: skip
    for x, name in db.execute(select(L, CustomerDomain.name).join(CustomerDomain, CustomerDomain.id == L.domain_id).where(*_where(customer_id, None, "", "", "", "registered")).order_by(SORTS["risk"].desc(), L.name)):
        who, web, dns = (x.data.get(k) or {} for k in ("whois", "web", "dns"))
        w.writerow([csv_safe(v) for v in (name, x.name, x.technique, x.risk, x.status, x.registered_at and x.registered_at.date().isoformat(), x.expires_at and x.expires_at.date().isoformat(), x.registrar,
                                          who.get("abuse_email"), (who.get("registrant") or {}).get("country"), x.http_status, web.get("final_url"), web.get("title"), x.ip, x.country,
                                          (x.data.get("hosting") or {}).get("owner"), " ".join(dns.get("ns") or []), " ".join(dns.get("mx") or []), x.first_seen.isoformat(), x.note)])  # fmt: skip
    audit(db, "customer.domain_export", user=p.user, request=request, target=c.name)
    db.commit()
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="cit-radar-lookalike-domains.csv"'})


def _lookalike(db: Session, lookalike_id: int) -> DomainLookalike:
    if (x := db.get(L, lookalike_id)) is None:
        raise HTTPException(404, "Domain not found")
    return x


@router.get("/lookalikes/{lookalike_id}")
def lookalike_detail(lookalike_id: int, p: Principal = Depends(require("assets.read")), db: Session = Depends(get_db)):
    x = _lookalike(db, lookalike_id)
    who = db.scalar(select(User.username).where(User.id == x.handled_by)) if x.handled_by else None
    return _out(x, _domain(db, x.domain_id).name) | {"data": x.data, "handled_by": who, "handled_at": x.handled_at}


class LookalikeIn(BaseModel):
    status: Literal["open", "acknowledged", "takedown", "safe"]
    note: str = Field("", max_length=2000)


@router.put("/lookalikes/{lookalike_id}")
def handle_lookalike(lookalike_id: int, body: LookalikeIn, request: Request, p: Principal = Depends(require("assets.manage")), db: Session = Depends(get_db)):
    x = _lookalike(db, lookalike_id)
    x.status, x.note, x.handled_by, x.handled_at = body.status, body.note.strip(), p.user.id, now()
    audit(db, "customer.domain_status", user=p.user, request=request, target=x.name, status=body.status)
    db.commit()
    return {"id": x.id, "status": x.status, "note": x.note}
