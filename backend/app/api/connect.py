"""Connections to the outside: notification channels, the mail server, and API keys for other tools."""

import re
import secrets
from datetime import timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import deliver
from app.db import get_db, now
from app.models import ApiKey, AppSetting, Channel, ChannelLog, Customer, Report, User
from app.notify import CATEGORIES
from app.reports.customer import CUSTOMER
from app.security import (
    KEY_PERMISSIONS,
    KEY_PREFIX,
    PERMISSIONS,
    Principal,
    audit,
    encrypt,
    rate_limit,
    require,
    token_hash,
)
from app.worker.jobs import enqueue

router = APIRouter()
EMAIL = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[a-zA-Z0-9-]{2,}")
SENDER = re.compile(r"[\w.+-]+@[\w.-]+")


# ----------------------------------------------------------------------- mail server
class SmtpIn(BaseModel):
    host: str = Field(max_length=253, pattern=r"^[A-Za-z0-9.:-]*$")
    port: Literal[25, 465, 587, 2525]
    security: Literal["starttls", "ssl", "none"]
    username: str = Field("", max_length=254)
    password: str | None = Field(None, max_length=500)  # None keeps the stored one
    from_address: str = Field("no-reply@citradar", max_length=254)
    from_name: str = Field("CIT RADAR", max_length=80)

    @field_validator("from_address")
    @classmethod
    def sender(cls, v: str) -> str:
        if not SENDER.fullmatch(v.strip()):
            raise ValueError("The sender is not an e-mail address")
        return v.strip()

    @model_validator(mode="after")
    def safe(self):
        if self.security == "none" and self.username:
            raise ValueError("A password is only sent over a secure connection. Choose STARTTLS or SSL/TLS")
        return self


def _smtp_out(cfg: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in cfg.items() if k != "password_enc"} | {"has_password": bool(cfg["password_enc"]), "configured": bool(cfg["host"])}


@router.get("/smtp", tags=["notifications"])
def get_smtp(p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    return _smtp_out(deliver.smtp_settings(db))


@router.put("/smtp", tags=["notifications"])
def put_smtp(body: SmtpIn, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    old = deliver.smtp_settings(db)
    # A stored password is never sent to a server it was not entered for.
    if body.password is None and old["password_enc"] and body.host != old["host"]:
        raise HTTPException(422, "Enter the password again for the new mail server")
    cfg = body.model_dump(exclude={"password"}) | {"password_enc": old["password_enc"] if body.password is None else encrypt(body.password) if body.password else None}
    db.merge(AppSetting(key="smtp", value=cfg))
    audit(db, "smtp.update", user=p.user, request=request, target=body.host, username=body.username, sender=body.from_address)
    db.commit()
    return _smtp_out(cfg)


# ----------------------------------------------------------------------- channels
class ChannelIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    kind: Literal["email", "telegram"]
    recipients: list[str] = Field([], max_length=20)
    chat_id: str = Field("", max_length=64, pattern=r"^(-?\d{1,20}|@[A-Za-z]\w{3,40})?$")
    token: str | None = Field(None, max_length=200)
    customer_id: int | None = None
    categories: list[str] = Field(["asset"], min_length=1, max_length=20)
    min_severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    language: Literal["en", "id"] = "id"
    enabled: bool = True

    @field_validator("recipients")
    @classmethod
    def addresses(cls, v: list[str]) -> list[str]:
        out = list(dict.fromkeys(x.strip() for x in v if x.strip()))
        if bad := next((x for x in out if len(x) > 254 or not EMAIL.fullmatch(x)), None):
            raise ValueError(f"Not an e-mail address: {bad[:80]}")
        return out

    @field_validator("categories")
    @classmethod
    def known(cls, v: list[str]) -> list[str]:
        if set(v) - set(CATEGORIES):
            raise ValueError("Unknown notification category")
        return v

    @model_validator(mode="after")
    def complete(self):
        if self.kind == "email" and not self.recipients:
            raise ValueError("Enter at least one e-mail address")
        if self.kind == "telegram" and not self.chat_id:
            raise ValueError("Choose the Telegram chat")
        return self


def channel_out(db: Session, c: Channel) -> dict[str, Any]:
    return {"id": c.id, "name": c.name, "kind": c.kind, "recipients": c.config.get("recipients", []), "chat_id": c.config.get("chat_id", ""), "has_token": bool(c.secret_enc),
            "customer_id": c.customer_id, "customer": deliver.customer_name(db, c), "categories": c.categories, "min_severity": c.min_severity, "language": c.language,
            "enabled": c.enabled, "status": c.status, "last_error": c.last_error, "last_sent_at": c.last_sent_at}  # fmt: skip


def _channel(db: Session, channel_id: int) -> Channel:
    if (c := db.get(Channel, channel_id)) is None:
        raise HTTPException(404, "Channel not found")
    return c


def _store(db: Session, c: Channel, body: ChannelIn) -> None:
    if body.customer_id and db.get(Customer, body.customer_id) is None:
        raise HTTPException(404, "Customer not found")
    if c.id and c.kind != body.kind:
        raise HTTPException(409, "The type of a channel cannot change")
    if body.kind == "telegram":
        if body.token:
            if not deliver.TOKEN.fullmatch(body.token.strip()):
                raise HTTPException(422, "This is not a Telegram bot token. Copy it from @BotFather")
            c.secret_enc = encrypt(body.token.strip())
        elif not c.secret_enc:
            raise HTTPException(422, "Enter the bot token")
    if body.enabled and not c.enabled:
        c.since = now()  # nothing from the time it was off
    c.name, c.kind, c.enabled, c.language, c.min_severity = body.name.strip(), body.kind, body.enabled, body.language, body.min_severity
    c.customer_id, c.categories = body.customer_id, ["asset", "domain"] if body.customer_id else body.categories
    c.config = {"recipients": body.recipients} if body.kind == "email" else {"chat_id": body.chat_id}
    c.retry_at, c.failures = None, 0


@router.get("/channels", tags=["notifications"])
def list_channels(p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    return {"categories": CATEGORIES, "items": [channel_out(db, c) for c in db.scalars(select(Channel).order_by(Channel.id))]}


@router.get("/channels/names", tags=["notifications"])
def channel_names(p: Principal = Depends(require("reports.manage")), db: Session = Depends(get_db)):
    """What a schedule or a report can be sent to, without addresses."""
    return [{"id": c.id, "name": c.name, "kind": c.kind, "customer_id": c.customer_id} for c in db.scalars(select(Channel).where(Channel.enabled).order_by(Channel.name)) if c.customer_id is None or p.can("assets.read")]


@router.post("/channels", tags=["notifications"], status_code=201)
def create_channel(body: ChannelIn, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    c = Channel(enabled=False, created_by=p.user.id, since=now())
    _store(db, c, body)
    db.add(c)
    audit(db, "channel.create", user=p.user, request=request, target=c.name, kind=c.kind, to=body.recipients or body.chat_id)
    db.commit()
    return channel_out(db, c)


@router.put("/channels/{channel_id}", tags=["notifications"])
def update_channel(channel_id: int, body: ChannelIn, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    c = _channel(db, channel_id)
    _store(db, c, body)
    audit(db, "channel.update", user=p.user, request=request, target=c.name, to=body.recipients or body.chat_id)
    db.commit()
    return channel_out(db, c)


@router.delete("/channels/{channel_id}", tags=["notifications"], status_code=204)
def delete_channel(channel_id: int, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    c = _channel(db, channel_id)
    audit(db, "channel.delete", user=p.user, request=request, target=c.name)
    db.delete(c)
    db.commit()


@router.post("/channels/{channel_id}/test", tags=["notifications"])
def test_channel(channel_id: int, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    rate_limit(f"channel-test:{p.user.id}", 10, 60)
    c = _channel(db, channel_id)
    audit(db, "channel.test", user=p.user, request=request, target=c.name)
    try:
        deliver.test(db, c)
    except deliver.DeliveryError as exc:
        raise HTTPException(502, str(exc)) from exc
    return channel_out(db, c)


@router.get("/channels/{channel_id}/log", tags=["notifications"])
def channel_log(channel_id: int, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    rows = db.scalars(select(ChannelLog).where(ChannelLog.channel_id == channel_id).order_by(ChannelLog.id.desc()).limit(30))
    return [{"id": r.id, "subject": r.subject, "items": r.items, "error": r.error, "created_at": r.created_at} for r in rows]


class TokenIn(BaseModel):
    token: str = Field(max_length=200)


@router.post("/telegram/chats", tags=["notifications"])
def find_chats(body: TokenIn, p: Principal = Depends(require("integration.manage"))):
    rate_limit(f"channel-test:{p.user.id}", 10, 60)
    try:
        return deliver.telegram_chats(body.token.strip())
    except deliver.DeliveryError as exc:
        raise HTTPException(502, str(exc)) from exc


class SendIn(BaseModel):
    channel_id: int


@router.post("/reports/{report_id}/send", tags=["reports"], status_code=202)
def send_report(report_id: int, body: SendIn, request: Request, p: Principal = Depends(require("reports.manage")), db: Session = Depends(get_db)):
    r, c = db.get(Report, report_id), _channel(db, body.channel_id)
    if r is None or r.status != "completed" or (r.category == CUSTOMER and not p.can("assets.read")):
        raise HTTPException(404, "Report not found")
    if not c.enabled or not deliver.allowed(c, r.category, r.config):
        raise HTTPException(409, "This channel is off or belongs to another customer")
    enqueue(db, "deliver_report", {"report_id": r.id, "channel_id": c.id}, dedupe=f"deliver:{r.id}:{c.id}", priority=2)
    audit(db, "report.send", user=p.user, request=request, target=r.title, channel=c.name)
    db.commit()
    return {"queued": True}


# ----------------------------------------------------------------------- API keys
class KeyIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    permissions: list[str] = Field(min_length=1, max_length=20)
    expires_days: Literal[30, 90, 180, 365] | None = 365


def key_out(k: ApiKey, user: str | None) -> dict[str, Any]:
    state = "revoked" if k.revoked_at else "expired" if k.expires_at and k.expires_at <= now() else "active"
    return {"id": k.id, "name": k.name, "hint": f"{KEY_PREFIX}••••{k.hint}", "permissions": k.permissions, "created_by": user, "created_at": k.created_at,
            "expires_at": k.expires_at, "last_used_at": k.last_used_at, "last_used_ip": str(k.last_used_ip) if k.last_used_ip else None, "status": state}  # fmt: skip


@router.get("/api-keys", tags=["api keys"])
def list_keys(p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    rows = db.execute(select(ApiKey, User.username).outerjoin(User, User.id == ApiKey.created_by).order_by(ApiKey.id.desc()))
    return {"permissions": {k: PERMISSIONS[k] for k in KEY_PERMISSIONS}, "items": [key_out(k, u) for k, u in rows]}


@router.post("/api-keys", tags=["api keys"], status_code=201)
def create_key(body: KeyIn, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    """The key is part of this answer only. The database keeps a hash."""
    if bad := [x for x in body.permissions if x not in KEY_PERMISSIONS or not p.can(x)]:
        raise HTTPException(422, f"An API key cannot have this permission: {bad[0][:60]}")
    token = KEY_PREFIX + secrets.token_urlsafe(32)
    k = ApiKey(name=body.name.strip(), key_hash=token_hash(token), hint=token[-4:], permissions=sorted(set(body.permissions)), created_by=p.user.id,
               expires_at=now() + timedelta(days=body.expires_days) if body.expires_days else None)  # fmt: skip
    db.add(k)
    audit(db, "api_key.create", user=p.user, request=request, target=k.name, permissions=k.permissions)
    db.commit()
    return key_out(k, p.user.username) | {"key": token}


def _key(db: Session, key_id: int) -> ApiKey:
    if (k := db.get(ApiKey, key_id)) is None:
        raise HTTPException(404, "API key not found")
    return k


@router.post("/api-keys/{key_id}/revoke", tags=["api keys"])
def revoke_key(key_id: int, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    """Stop the key but keep it in the list."""
    k = _key(db, key_id)
    k.revoked_at = k.revoked_at or now()
    audit(db, "api_key.revoke", user=p.user, request=request, target=k.name)
    db.commit()
    return key_out(k, None)


@router.delete("/api-keys/{key_id}", tags=["api keys"], status_code=204)
def delete_key(key_id: int, request: Request, p: Principal = Depends(require("integration.manage")), db: Session = Depends(get_db)):
    """Remove the key. An active key stops at once. The audit log keeps its name."""
    k = _key(db, key_id)
    audit(db, "api_key.delete", user=p.user, request=request, target=k.name, hint=k.hint)
    db.delete(k)
    db.commit()
