"""AI Assistant, providers, models, token usage, limits, performance and AI audit."""

import csv
import io
import json
import logging
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import Float, case, cast, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.ai.assistant import ask
from app.ai.gateway import (
    AI_DEFAULTS,
    FEATURES,
    ai_settings,
    complete,
    current_pricing,
    embed_texts,
    model_for,
    used_tokens,
)
from app.ai.providers import KINDS, AiError, check
from app.api.common import csv_safe
from app.db import get_db, now, session_scope
from app.models import (
    AiConversation,
    AiMessage,
    AiModel,
    AiPricing,
    AiProvider,
    AiUsageLimit,
    AiUsageLog,
    AppSetting,
    IntelEmbedding,
    User,
)
from app.net import FetchError, check_url
from app.security import Principal, audit, decrypt, encrypt, mask, rate_limit, require
from app.worker.jobs import enqueue

log = logging.getLogger("citradar.api.ai")
router = APIRouter()
read_ai, manage_ai = require("ai.settings.read"), require("ai.settings.manage")


# ----------------------------------------------------------------------- assistant
class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    conversation_id: int | None = None


@router.get("/ai/status", tags=["assistant"])
def ai_status(p: Principal = Depends(require("ai.use")), db: Session = Depends(get_db)):
    m = model_for(db, "assistant")
    return {"enabled": ai_settings(db)["enabled"], "model": m.name if m else None, "provider": m.provider.name if m else None,
            "available": bool(m and m.available and m.provider.status == "connected")}  # fmt: skip


@router.post("/ai/chat", tags=["assistant"])
def chat(body: ChatIn, p: Principal = Depends(require("ai.use"))):
    """Server-sent events: conversation, step (repeated), then answer or error."""
    rate_limit(f"ai:{p.user.id}", 20, 60)
    user_id, can_report = p.user.id, p.can("reports.generate")

    def stream() -> Iterator[str]:
        # The request session is closed when streaming starts, so the stream uses its own.
        try:
            with session_scope() as db:
                for kind, data in ask(db, db.get(User, user_id), body.message.strip(), body.conversation_id, can_report):
                    yield f"event: {kind}\ndata: {json.dumps(data, default=str)}\n\n"
        except Exception:
            log.exception("assistant request failed")
            yield 'event: error\ndata: {"message": "The assistant could not finish this request."}\n\n'

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


def _conversation(db: Session, p: Principal, ident: int) -> AiConversation:
    c = db.get(AiConversation, ident)
    if c is None or c.user_id != p.user.id:
        raise HTTPException(404, "Conversation not found")
    return c


@router.get("/ai/conversations", tags=["assistant"])
def conversations(p: Principal = Depends(require("ai.use")), db: Session = Depends(get_db)):
    rows = db.scalars(select(AiConversation).where(AiConversation.user_id == p.user.id).order_by(AiConversation.updated_at.desc()).limit(50))
    return [{"id": c.id, "title": c.title, "updated_at": c.updated_at} for c in rows]


@router.get("/ai/conversations/{conversation_id}", tags=["assistant"])
def conversation(conversation_id: int, p: Principal = Depends(require("ai.use")), db: Session = Depends(get_db)):
    c = _conversation(db, p, conversation_id)
    rows = db.scalars(select(AiMessage).where(AiMessage.conversation_id == c.id).order_by(AiMessage.id))
    return {"id": c.id, "title": c.title, "messages": [
        {"id": m.id, "role": m.role, "content": m.content, "meta": m.meta, "created_at": m.created_at} for m in rows]}  # fmt: skip


@router.delete("/ai/conversations/{conversation_id}", tags=["assistant"], status_code=204)
def delete_conversation(conversation_id: int, p: Principal = Depends(require("ai.use")), db: Session = Depends(get_db)):
    db.delete(_conversation(db, p, conversation_id))
    db.commit()


# ----------------------------------------------------------------------- settings
class AiSettingsIn(BaseModel):
    enabled: bool
    default_model_id: int | None
    temperature: float = Field(ge=0, le=2)
    max_output_tokens: int = Field(ge=64, le=64000)
    context_window: int = Field(ge=2048, le=2_000_000)
    timeout_seconds: int = Field(ge=5, le=600)
    system_instructions: str = Field(max_length=4000)
    routing: dict[Literal["assistant", "report", "correlation", "news_summary"], int | None] = {}
    rag_enabled: bool
    rag_top_k: int = Field(ge=1, le=20)
    embedding_model_id: int | None


@router.get("/ai/settings", tags=["ai settings"])
def get_ai_settings(p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    return ai_settings(db)


@router.put("/ai/settings", tags=["ai settings"])
def put_ai_settings(body: AiSettingsIn, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    for ident in [body.default_model_id, body.embedding_model_id, *body.routing.values()]:
        if ident is not None and db.get(AiModel, ident) is None:
            raise HTTPException(422, "A selected model does not exist")
    before = ai_settings(db)
    values = AI_DEFAULTS | body.model_dump()
    db.merge(AppSetting(key="ai", value=values))
    if values["embedding_model_id"] and values["embedding_model_id"] != before["embedding_model_id"]:
        enqueue(db, "embed", dedupe="embed", priority=6)
    changed = [k for k in values if values[k] != before.get(k)]
    audit(db, "ai.settings", user=p.user, request=request, changed=changed)
    db.commit()
    return values


# ----------------------------------------------------------------------- providers
class ProviderIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    kind: Literal["ollama", "openai", "openai_compatible"]
    endpoint: str = Field(min_length=8, max_length=500)
    api_key: str | None = Field(None, max_length=1000)
    billing: Literal["local", "external"] | None = None
    enabled: bool = True


class ProviderPatch(BaseModel):
    name: str | None = Field(None, min_length=2, max_length=80)
    endpoint: str | None = Field(None, min_length=8, max_length=500)
    api_key: str | None = Field(None, max_length=1000)
    billing: Literal["local", "external"] | None = None
    enabled: bool | None = None


def provider_out(a: AiProvider) -> dict[str, Any]:
    return {"id": a.id, "name": a.name, "kind": a.kind, "kind_label": KINDS[a.kind][0], "endpoint": a.endpoint,
            "billing": a.billing, "enabled": a.enabled, "api_key_hint": mask(decrypt(a.api_key_enc)),
            "auth_status": "configured" if a.api_key_enc else "missing" if a.kind == "openai" else "not_set",
            "status": a.status if a.enabled else "disabled", "last_check_at": a.last_check_at, "last_error": a.last_error}  # fmt: skip


def _endpoint(url: str) -> str:
    try:
        return check_url(url.strip().rstrip("/"))
    except FetchError as exc:
        raise HTTPException(422, str(exc)) from exc


def _provider(db: Session, ident: int) -> AiProvider:
    a = db.get(AiProvider, ident)
    if a is None:
        raise HTTPException(404, "Provider not found")
    return a


@router.get("/ai/providers", tags=["ai settings"])
def list_providers(p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    return {"items": [provider_out(a) for a in db.scalars(select(AiProvider).order_by(AiProvider.id))],
            "kinds": [{"key": k, "label": v[0], "endpoint": v[1], "billing": v[2]} for k, v in KINDS.items()]}  # fmt: skip


@router.post("/ai/providers", tags=["ai settings"], status_code=201)
def create_provider(body: ProviderIn, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    a = AiProvider(name=body.name.strip(), kind=body.kind, endpoint=_endpoint(body.endpoint), enabled=body.enabled,
                   billing=body.billing or KINDS[body.kind][2], api_key_enc=encrypt(body.api_key) if body.api_key else None)  # fmt: skip
    db.add(a)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "A provider with this name already exists") from exc
    audit(db, "ai.provider.create", user=p.user, request=request, target=a.name)
    check(db, a, add_models=True)
    db.commit()
    return provider_out(a)


@router.patch("/ai/providers/{provider_id}", tags=["ai settings"])
def update_provider(provider_id: int, body: ProviderPatch, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    a = _provider(db, provider_id)
    if body.endpoint is not None and _endpoint(body.endpoint) != a.endpoint:
        if a.api_key_enc and body.api_key is None:
            raise HTTPException(422, "Enter the API key again when you change the endpoint")
        a.endpoint, a.status = _endpoint(body.endpoint), "unknown"
    if body.api_key is not None:
        a.api_key_enc = encrypt(body.api_key.strip()) if body.api_key.strip() else None
    for k in ("name", "billing", "enabled"):
        if (v := getattr(body, k)) is not None:
            setattr(a, k, v)
    audit(db, "ai.provider.update", user=p.user, request=request, target=a.name, changed=sorted(body.model_fields_set))
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "A provider with this name already exists") from exc
    return provider_out(a)


@router.delete("/ai/providers/{provider_id}", tags=["ai settings"], status_code=204)
def delete_provider(provider_id: int, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    a = _provider(db, provider_id)
    db.delete(a)
    audit(db, "ai.provider.delete", user=p.user, request=request, target=a.name)
    db.commit()


@router.post("/ai/providers/{provider_id}/check", tags=["ai settings"])
def check_provider(provider_id: int, discover: bool = True, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    """Health check and model discovery against the real endpoint."""
    rate_limit(f"ai-check:{p.user.id}", 20, 60)
    result = check(db, _provider(db, provider_id), add_models=discover)
    db.commit()
    return result


# ----------------------------------------------------------------------- models
class ModelIn(BaseModel):
    provider_id: int
    name: str = Field(min_length=1, max_length=200)
    version: str = Field("", max_length=80)
    context_window: int | None = Field(None, ge=512, le=10_000_000)
    capabilities: list[Literal["chat", "tools", "embedding", "vision", "thinking"]] = ["chat"]
    enabled: bool = True


class ModelPatch(BaseModel):
    context_window: int | None = Field(None, ge=512, le=10_000_000)
    capabilities: list[Literal["chat", "tools", "embedding", "vision", "thinking"]] | None = None
    enabled: bool | None = None


def model_out(db: Session, m: AiModel, cfg: dict[str, Any]) -> dict[str, Any]:
    price = current_pricing(db, m.id)
    return {"id": m.id, "name": m.name, "provider_id": m.provider_id, "provider": m.provider.name, "billing": m.provider.billing,
            "version": m.version, "context_window": m.context_window, "capabilities": m.capabilities, "available": m.available,
            "enabled": m.enabled, "is_default": cfg["default_model_id"] == m.id, "is_embedding": cfg["embedding_model_id"] == m.id,
            "last_seen_at": m.last_seen_at,
            "pricing": {"input_per_million": float(price.input_per_million), "output_per_million": float(price.output_per_million),
                        "currency": price.currency, "effective_from": price.effective_from} if price else None}  # fmt: skip


def _model(db: Session, ident: int) -> AiModel:
    m = db.get(AiModel, ident)
    if m is None:
        raise HTTPException(404, "Model not found")
    return m


@router.get("/ai/models", tags=["ai settings"])
def list_models(p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    cfg = ai_settings(db)
    return [model_out(db, m, cfg) for m in db.scalars(select(AiModel).order_by(AiModel.provider_id, AiModel.name))]


@router.post("/ai/models", tags=["ai settings"], status_code=201)
def create_model(body: ModelIn, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    _provider(db, body.provider_id)
    m = AiModel(**body.model_dump())
    db.add(m)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "This model is already registered") from exc
    audit(db, "ai.model.create", user=p.user, request=request, target=m.name)
    db.commit()
    db.refresh(m)
    return model_out(db, m, ai_settings(db))


@router.patch("/ai/models/{model_id}", tags=["ai settings"])
def update_model(model_id: int, body: ModelPatch, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    m = _model(db, model_id)
    for k in body.model_fields_set:
        if (v := getattr(body, k)) is not None or k == "context_window":
            setattr(m, k, v)
    audit(db, "ai.model.update", user=p.user, request=request, target=m.name, changed=sorted(body.model_fields_set))
    db.commit()
    return model_out(db, m, ai_settings(db))


@router.delete("/ai/models/{model_id}", tags=["ai settings"], status_code=204)
def delete_model(model_id: int, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    m = _model(db, model_id)
    db.delete(m)
    audit(db, "ai.model.delete", user=p.user, request=request, target=m.name)
    db.commit()


@router.post("/ai/models/{model_id}/test", tags=["ai settings"])
def test_model(model_id: int, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    """A real minimal request. Its tokens are recorded like any other request."""
    rate_limit(f"ai-check:{p.user.id}", 20, 60)
    m = _model(db, model_id)
    began = now()
    try:
        if "embedding" in m.capabilities and "chat" not in m.capabilities:
            if ai_settings(db)["embedding_model_id"] != m.id:
                return {"ok": False, "error": "Select this model as the embedding model first"}
            vectors, _ = embed_texts(db, ["connection test"], p.user)
            reply = f"Embedding with {len(vectors[0])} dimensions"
        else:
            result, _ = complete(db, "connection_test", p.user, [{"role": "user", "content": "Reply with the single word: ready"}],
                                 model=m, max_tokens=64)  # fmt: skip
            reply = result.text.strip()[:200]
    except AiError as exc:
        return {"ok": False, "error": str(exc)}
    m.available, m.last_seen_at = True, now()
    db.commit()
    return {"ok": True, "reply": reply, "latency_ms": int((now() - began).total_seconds() * 1000)}


# ----------------------------------------------------------------------- pricing
class PricingIn(BaseModel):
    input_per_million: float = Field(ge=0, le=100000)
    output_per_million: float = Field(ge=0, le=100000)
    currency: str = Field("USD", pattern="^[A-Z]{3}$")
    effective_from: datetime | None = None


@router.get("/ai/models/{model_id}/pricing", tags=["ai settings"])
def pricing_history(model_id: int, p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    rows = db.scalars(select(AiPricing).where(AiPricing.model_id == model_id).order_by(AiPricing.effective_from.desc()))
    return [{"id": r.id, "input_per_million": float(r.input_per_million), "output_per_million": float(r.output_per_million),
             "currency": r.currency, "effective_from": r.effective_from} for r in rows]  # fmt: skip


@router.post("/ai/models/{model_id}/pricing", tags=["ai settings"], status_code=201)
def add_pricing(model_id: int, body: PricingIn, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    """Prices are added, never edited, so earlier costs keep the price they were calculated with."""
    m = _model(db, model_id)
    if m.provider.billing == "local":
        raise HTTPException(409, "Local models have no API price")
    start = body.effective_from or now()
    if start.tzinfo is None or start < now() - timedelta(minutes=5):
        raise HTTPException(422, "The effective date must not be in the past")
    other = db.scalar(select(AiPricing.currency).where(AiPricing.currency != body.currency).limit(1))
    if other:
        raise HTTPException(409, f"Prices are kept in one currency ({other}), so that totals can be added up")
    row = AiPricing(model_id=m.id, effective_from=start, **body.model_dump(exclude={"effective_from"}))
    db.add(row)
    audit(db, "ai.pricing.create", user=p.user, request=request, target=m.name, input=body.input_per_million,
          output=body.output_per_million, currency=body.currency)  # fmt: skip
    db.commit()
    return {"id": row.id}


# ----------------------------------------------------------------------- usage
L = AiUsageLog


def usage_where(request: Request) -> tuple[list, datetime, datetime]:
    qp, t = request.query_params, now()
    midnight = t.replace(hour=0, minute=0, second=0, microsecond=0)
    try:
        if qp.get("start"):
            start = datetime.fromisoformat(qp["start"].replace("Z", "+00:00"))
            end = datetime.fromisoformat(qp["end"].replace("Z", "+00:00")) if qp.get("end") else t
            if start.tzinfo is None or end.tzinfo is None or start >= end:
                raise ValueError
        else:
            days = {"today": 0, "7d": 6, "30d": 29, "90d": 89}[qp.get("range", "7d")]
            start, end = midnight - timedelta(days=days), t
    except (KeyError, ValueError) as exc:
        raise HTTPException(422, "Invalid time range") from exc
    where = [L.created_at >= start, L.created_at <= end]
    for col in ("provider", "model", "username", "feature", "status", "usage_source", "billing"):
        if value := qp.get(col):
            where.append(getattr(L, col) == value)
    if value := qp.get("request_id"):
        where.append(L.request_id == value)
    return where, start, end


def _cost():
    return func.sum(func.coalesce(L.input_cost, 0) + func.coalesce(L.output_cost, 0))


@router.get("/ai/usage/summary", tags=["ai usage"])
def usage_summary(request: Request, p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    where, start, end = usage_where(request)
    t = db.execute(select(
        func.count(), func.coalesce(func.sum(L.total_tokens), 0), func.coalesce(func.sum(L.input_tokens), 0),
        func.coalesce(func.sum(L.output_tokens), 0), func.sum(L.input_cost), func.sum(L.output_cost),
        func.count().filter(L.usage_source == "estimated"), func.count().filter(L.usage_source == "reported"),
        func.count().filter(L.billing == "external", L.status == "success", L.pricing_id.is_(None)),
        func.coalesce(func.sum(L.total_tokens).filter(L.billing == "local"), 0),
        func.count().filter(L.total_tokens > 0)).where(*where)).one()  # fmt: skip
    hourly = end - start <= timedelta(days=2)
    bucket = func.date_trunc("hour" if hourly else "day", L.created_at)
    points = [{"t": b, "input": i, "output": o, "requests": n, "cost": float(c or 0)} for b, i, o, n, c in db.execute(
        select(bucket, func.sum(L.input_tokens), func.sum(L.output_tokens), func.count(), _cost()).where(*where).group_by(bucket).order_by(bucket))]  # fmt: skip

    def rollup(unit: str, n: int) -> list[dict[str, Any]]:
        b = func.date_trunc(unit, L.created_at)
        rows = db.execute(select(b, func.sum(L.total_tokens), _cost()).where(*where[2:]).group_by(b).order_by(b.desc()).limit(n)).all()
        return [{"t": x, "tokens": int(y), "cost": float(z or 0)} for x, y, z in reversed(rows)]

    def group(col) -> list[dict[str, Any]]:
        rows = db.execute(select(col, L.billing, func.sum(L.input_tokens), func.sum(L.output_tokens), func.sum(L.total_tokens), func.count(), _cost())
                          .where(*where).group_by(col, L.billing).order_by(func.sum(L.total_tokens).desc()).limit(30))  # fmt: skip
        return [{"name": n, "billing": b, "input": i, "output": o, "total": tt, "requests": c, "cost": float(k or 0)} for n, b, i, o, tt, c, k in rows]

    features = group(L.feature)
    for f in features:
        f["name"] = FEATURES.get(f["name"], f["name"])
    return {
        "start": start, "end": end, "requests": t[0], "total_tokens": t[1], "input_tokens": t[2], "output_tokens": t[3],
        "avg_tokens": round(t[1] / t[10], 1) if t[10] else None, "input_cost": float(t[4]) if t[4] is not None else None,
        "output_cost": float(t[5]) if t[5] is not None else None,
        "total_cost": float((t[4] or 0) + (t[5] or 0)) if t[4] is not None else None,
        "currency": db.scalar(select(AiPricing.currency).limit(1)) or "USD", "estimated_requests": t[6], "reported_requests": t[7],
        "unpriced_requests": t[8], "local_tokens": t[9], "bucket": "hour" if hourly else "day", "over_time": points,
        "daily": rollup("day", 30), "weekly": rollup("week", 12), "monthly": rollup("month", 12), "by_provider": group(L.provider),
        "by_model": group(L.model), "by_user": group(L.username), "by_feature": features,
    }  # fmt: skip


def usage_row(u: AiUsageLog) -> dict[str, Any]:
    cost = None if u.input_cost is None else float(u.input_cost + u.output_cost)
    return {"id": u.id, "created_at": u.created_at, "username": u.username, "user_id": u.user_id, "provider": u.provider, "model": u.model,
            "feature": u.feature, "feature_label": FEATURES.get(u.feature, u.feature), "request_id": u.request_id,
            "input_tokens": u.input_tokens, "output_tokens": u.output_tokens, "total_tokens": u.total_tokens,
            "usage_source": u.usage_source, "billing": u.billing, "cost": cost, "pricing_id": u.pricing_id, "status": u.status,
            "latency_ms": u.latency_ms}  # fmt: skip


@router.get("/ai/usage/logs", tags=["ai usage"])
def usage_logs(request: Request, page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=200), p: Principal = Depends(read_ai),
               db: Session = Depends(get_db)):  # fmt: skip
    where, _s, _e = usage_where(request)
    total = db.scalar(select(func.count()).select_from(L).where(*where))
    rows = db.scalars(select(L).where(*where).order_by(L.id.desc()).offset((page - 1) * size).limit(size))
    return {"total": total, "page": page, "size": size, "items": [usage_row(u) for u in rows]}


@router.get("/ai/usage/filters", tags=["ai usage"])
def usage_filters(p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    def values(col):
        return sorted(v for v in db.scalars(select(col).distinct()) if v)

    return {"providers": values(L.provider), "models": values(L.model), "users": values(L.username),
            "features": [{"key": k, "label": v} for k, v in FEATURES.items()]}  # fmt: skip


@router.get("/ai/usage/export.csv", tags=["ai usage"])
def usage_export(request: Request, p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    where, _s, _e = usage_where(request)
    rows = db.scalars(select(L).where(*where).order_by(L.id.desc()).limit(100_000)).all()
    audit(db, "ai.usage.export", user=p.user, request=request, rows=len(rows))
    db.commit()
    cols = ["created_at", "username", "provider", "model", "feature_label", "request_id", "input_tokens", "output_tokens", "total_tokens",
            "usage_source", "billing", "cost", "status", "latency_ms"]  # fmt: skip

    def generate() -> Iterator[str]:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        for u in rows:
            r = usage_row(u)
            w.writerow([csv_safe(r[c]) for c in cols])
            if buf.tell() > 65536:
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue()

    return StreamingResponse(generate(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="cit-radar-ai-usage.csv"'})


# ----------------------------------------------------------------------- limits
class LimitIn(BaseModel):
    scope: Literal["global", "user", "model"]
    scope_value: str = Field("", max_length=200)
    period: Literal["day", "month", "request"]
    max_tokens: int = Field(ge=100, le=10**13)
    action: Literal["warn", "throttle", "block"] = "warn"
    thresholds: list[int] = Field([50, 75, 90, 100], max_length=8)
    enabled: bool = True

    def values(self) -> dict[str, Any]:
        out = self.model_dump()
        out["thresholds"] = sorted({t for t in self.thresholds if 1 <= t <= 100})
        out["scope_value"] = "" if self.scope == "global" else self.scope_value
        return out


def limit_out(db: Session, x: AiUsageLimit) -> dict[str, Any]:
    used = None
    if x.period != "request" and (x.scope == "global" or x.scope_value):
        used = used_tokens(db, x, x.scope_value, x.scope_value)
    return {"id": x.id, "scope": x.scope, "scope_value": x.scope_value, "period": x.period, "max_tokens": x.max_tokens, "action": x.action,
            "thresholds": x.thresholds, "enabled": x.enabled, "used": used, "used_pct": round(100 * used / x.max_tokens, 1) if used is not None else None}  # fmt: skip


@router.get("/ai/limits", tags=["ai usage"])
def list_limits(p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    return [limit_out(db, x) for x in db.scalars(select(AiUsageLimit).order_by(AiUsageLimit.id))]


@router.post("/ai/limits", tags=["ai usage"], status_code=201)
def create_limit(body: LimitIn, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    x = AiUsageLimit(**body.values())
    db.add(x)
    audit(db, "ai.limit.create", user=p.user, request=request, **body.values())
    db.commit()
    return limit_out(db, x)


@router.put("/ai/limits/{limit_id}", tags=["ai usage"])
def update_limit(limit_id: int, body: LimitIn, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    x = db.get(AiUsageLimit, limit_id)
    if x is None:
        raise HTTPException(404, "Limit not found")
    for k, v in body.values().items():
        setattr(x, k, v)
    audit(db, "ai.limit.update", user=p.user, request=request, target=str(limit_id), **body.values())
    db.commit()
    return limit_out(db, x)


@router.delete("/ai/limits/{limit_id}", tags=["ai usage"], status_code=204)
def delete_limit(limit_id: int, request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    x = db.get(AiUsageLimit, limit_id)
    if x is None:
        raise HTTPException(404, "Limit not found")
    db.delete(x)
    audit(db, "ai.limit.delete", user=p.user, request=request, target=str(limit_id))
    db.commit()


# ----------------------------------------------------------------------- performance and audit
@router.get("/ai/performance", tags=["ai usage"])
def performance(request: Request, p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    where, _s, _e = usage_where(request)
    ok = L.status == "success"
    latency = cast(L.latency_ms, Float)

    def cols():
        return (func.count(), func.count().filter(ok), func.count().filter(L.status == "failed"), func.count().filter(L.status == "timeout"),
                func.count().filter(L.status == "blocked"), func.avg(case((ok, latency))),
                func.percentile_cont(0.5).within_group(case((ok, latency))), func.percentile_cont(0.95).within_group(case((ok, latency))))  # fmt: skip

    def shape(r) -> dict[str, Any]:
        tried = r[0] - r[4]
        return {"requests": r[0], "success": r[1], "failed": r[2], "timeout": r[3], "blocked": r[4],
                "success_rate": round(100 * r[1] / tried, 1) if tried else None,
                "avg_ms": round(r[5]) if r[5] is not None else None, "p50_ms": round(r[6]) if r[6] is not None else None,
                "p95_ms": round(r[7]) if r[7] is not None else None}  # fmt: skip

    models = [{"provider": r[0], "model": r[1], **shape(r[2:])} for r in db.execute(select(L.provider, L.model, *cols()).where(*where).group_by(L.provider, L.model))]
    errors = db.execute(select(L.error, func.count()).where(*where, L.error.is_not(None)).group_by(L.error).order_by(func.count().desc()).limit(10))
    return {**shape(db.execute(select(*cols()).where(*where)).one()), "models": models, "errors": [{"error": e, "count": n} for e, n in errors],
            "providers": [provider_out(a) for a in db.scalars(select(AiProvider))],
            "model_availability": [{"model": m.name, "provider": m.provider.name, "available": m.available, "last_seen_at": m.last_seen_at}
                                   for m in db.scalars(select(AiModel).where(AiModel.enabled))]}  # fmt: skip


@router.get("/ai/audit", tags=["ai usage"])
def ai_audit(request: Request, page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=200), p: Principal = Depends(require("ai.audit.read")),
             db: Session = Depends(get_db)):  # fmt: skip
    """Metadata of every AI request. Prompts and answers stay private to the conversation owner."""
    where, _s, _e = usage_where(request)
    total = db.scalar(select(func.count()).select_from(L).where(*where))
    rows = db.scalars(select(L).where(*where).order_by(L.id.desc()).offset((page - 1) * size).limit(size))
    return {"total": total, "page": page, "size": size, "items": [usage_row(u) | {"error": u.error} for u in rows]}


# ----------------------------------------------------------------------- RAG
@router.get("/ai/rag", tags=["ai settings"])
def rag_status(p: Principal = Depends(read_ai), db: Session = Depends(get_db)):
    m = model_for(db, "embedding")
    rows = db.execute(select(IntelEmbedding.entity_type, func.count()).where(IntelEmbedding.model == (m.name if m else "")).group_by(IntelEmbedding.entity_type))
    return {"vector_store": "PostgreSQL pgvector", "full_text": "PostgreSQL full-text search", "embedding_model": m.name if m else None,
            "embedded": dict(rows.tuples().all())}  # fmt: skip


@router.post("/ai/rag/reindex", tags=["ai settings"], status_code=202)
def reindex(request: Request, p: Principal = Depends(manage_ai), db: Session = Depends(get_db)):
    if model_for(db, "embedding") is None:
        raise HTTPException(409, "Select an embedding model first")
    job = enqueue(db, "embed", dedupe="embed", priority=4)
    audit(db, "ai.rag.reindex", user=p.user, request=request)
    db.commit()
    return {"queued": job is not None}
