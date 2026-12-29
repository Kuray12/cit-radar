"""The only way to an LLM: model routing, usage limits, token accounting, cost and threshold alerts."""

import time
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.providers import AiBlocked, AiError, ChatResult, chat, embed
from app.db import now, session_scope
from app.models import AiModel, AiPricing, AiUsageLimit, AiUsageLog, AppSetting, User
from app.notify import notify
from app.security import rate_limit

FEATURES = {
    "assistant": "AI Assistant", "report": "Report Generator", "correlation": "AI Correlation Engine",
    "news_summary": "News Summaries", "embedding": "RAG Embeddings", "connection_test": "Connection Test",
}  # fmt: skip
AI_DEFAULTS: dict[str, Any] = {
    "enabled": True, "default_model_id": None, "temperature": 0.2, "max_output_tokens": 1500, "context_window": 8192,
    "timeout_seconds": 120, "system_instructions": "", "routing": {}, "rag_enabled": True, "rag_top_k": 8,
    "embedding_model_id": None,
}  # fmt: skip


def ai_settings(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, "ai")
    return AI_DEFAULTS | (row.value if row else {})


def model_for(db: Session, feature: str) -> AiModel | None:
    cfg = ai_settings(db)
    if not cfg["enabled"]:
        return None
    if feature == "embedding":
        ident = cfg["embedding_model_id"]
    else:
        ident = (cfg["routing"] or {}).get(feature) or cfg["default_model_id"]
    model = db.get(AiModel, ident) if ident else None
    return model if model and model.enabled and model.provider.enabled else None


def estimate_tokens(messages: list[dict] | list[str]) -> int:
    """Rough size used for limits and as a labelled estimate when a provider reports no usage."""
    text = "".join(m if isinstance(m, str) else str(m.get("content") or "") for m in messages)
    return max(1, round(len(text.encode()) / 3.6))


# ----------------------------------------------------------------------- limits
def period_start(period: str, at: datetime | None = None) -> datetime:
    t = (at or now()).replace(hour=0, minute=0, second=0, microsecond=0)
    return t.replace(day=1) if period == "month" else t


def _applies(limit: AiUsageLimit, username: str, model: str) -> bool:
    return limit.scope == "global" or limit.scope_value in ("", username if limit.scope == "user" else model)


def used_tokens(db: Session, limit: AiUsageLimit, username: str, model: str) -> int:
    stmt = select(func.coalesce(func.sum(AiUsageLog.total_tokens), 0)).where(
        AiUsageLog.created_at >= period_start(limit.period)
    )
    if limit.scope == "user":
        stmt = stmt.where(AiUsageLog.username == username)
    elif limit.scope == "model":
        stmt = stmt.where(AiUsageLog.model == model)
    return int(db.scalar(stmt))


def enforce_limits(db: Session, username: str, model: str, input_estimate: int, max_output: int) -> int:
    """Apply limits before the request. Returns the output tokens it may still use."""
    for limit in db.scalars(select(AiUsageLimit).where(AiUsageLimit.enabled)):
        if not _applies(limit, username, model):
            continue
        if limit.period == "request":
            room = limit.max_tokens - input_estimate
            if room < 64 and limit.action == "block":
                raise AiBlocked(f"The request is larger than the limit of {limit.max_tokens:,} tokens per request")
            if limit.action != "warn":
                max_output = max(64, min(max_output, room))
            continue
        used = used_tokens(db, limit, username, model)
        if used < limit.max_tokens:
            continue
        if limit.action == "block":
            raise AiBlocked(f"The {limit.scope} token limit for this {limit.period} is used up "
                            f"({used:,} of {limit.max_tokens:,})")  # fmt: skip
        if limit.action == "throttle":
            try:
                rate_limit(f"ai-throttle:{limit.id}:{username}", 1, 60)
            except Exception as exc:
                raise AiBlocked("The token limit is reached, so requests are limited to one per minute") from exc
    return max_output


def alert_thresholds(db: Session, username: str, model: str) -> None:
    for limit in db.scalars(select(AiUsageLimit).where(AiUsageLimit.enabled, AiUsageLimit.period != "request")):
        if not _applies(limit, username, model) or not limit.max_tokens:
            continue
        used = used_tokens(db, limit, username, model)
        pct = 100 * used / limit.max_tokens
        reached = max((t for t in limit.thresholds if pct >= t), default=None)
        if reached is None:
            continue
        who = {"global": "Platform", "user": f"User {username}", "model": f"Model {model}"}[limit.scope]
        stamp = f"{period_start(limit.period):%Y%m%d}"
        subject = "" if limit.scope == "global" else username if limit.scope == "user" else model
        notify(db, "ai_tokens", "critical" if reached >= 100 else "high" if reached >= 90 else "medium",
               f"AI token usage at {reached}% ({who}, {limit.period})",
               f"{used:,} of {limit.max_tokens:,} tokens used. Policy: {limit.action}.", "/settings/ai?tab=usage",
               f"ai:{limit.id}:{subject}:{stamp}:{reached}", permission="ai.settings.read")  # fmt: skip


# ----------------------------------------------------------------------- accounting
def current_pricing(db: Session, model_id: int, at: datetime | None = None) -> AiPricing | None:
    return db.scalar(
        select(AiPricing).where(AiPricing.model_id == model_id, AiPricing.effective_from <= (at or now()))
        .order_by(AiPricing.effective_from.desc(), AiPricing.id.desc()).limit(1)
    )  # fmt: skip


def _record(*, request_id: str, user: User | None, model: AiModel, feature: str, tokens_in: int | None,
            tokens_out: int | None, estimate: tuple[int, int], status: str, latency_ms: int,
            error: str | None = None) -> None:  # fmt: skip
    """Written in its own transaction, so consumption is kept even when the calling request fails."""
    with session_scope() as db:
        reported = tokens_in is not None or tokens_out is not None
        source = "reported" if reported else "estimated" if status == "success" else "none"
        tin, tout = (tokens_in or 0, tokens_out or 0) if reported else estimate if status == "success" else (0, 0)
        price = current_pricing(db, model.id) if model.provider.billing == "external" else None
        username = user.username if user else "system"
        db.add(AiUsageLog(
            request_id=request_id, user_id=user.id if user else None, username=username, provider=model.provider.name,
            model=model.name, feature=feature, input_tokens=tin, output_tokens=tout, total_tokens=tin + tout,
            usage_source=source, billing=model.provider.billing, pricing_id=price.id if price else None,
            input_cost=tin * float(price.input_per_million) / 1e6 if price else None,
            output_cost=tout * float(price.output_per_million) / 1e6 if price else None,
            status=status, latency_ms=latency_ms, error=error[:500] if error else None))  # fmt: skip
        db.flush()
        alert_thresholds(db, username, model.name)


def complete(
    db: Session, feature: str, user: User | None, messages: list[dict], *, tools: list[dict] | None = None,
    model: AiModel | None = None, max_tokens: int | None = None, temperature: float | None = None,
) -> tuple[ChatResult, AiModel]:  # fmt: skip
    if feature not in FEATURES:
        raise ValueError(feature)
    cfg = ai_settings(db)
    model = model or model_for(db, feature)
    if model is None:
        raise AiError("No AI model is configured or AI is turned off")
    username = user.username if user else "system"
    request_id, estimate = str(uuid.uuid4()), estimate_tokens(messages)
    window = min(cfg["context_window"], model.context_window or cfg["context_window"])
    common = {"request_id": request_id, "user": user, "model": model, "feature": feature}
    began = time.monotonic()
    try:
        limit = enforce_limits(db, username, model.name, estimate, max_tokens or cfg["max_output_tokens"])
        db.commit()  # do not hold a transaction open while the model is thinking
        result = chat(model.provider, model.name, messages, tools=tools, temperature=cfg["temperature"] if temperature is None else temperature,
                      max_tokens=limit, context_window=window, timeout=cfg["timeout_seconds"])  # fmt: skip
    except AiError as exc:
        _record(**common, tokens_in=None, tokens_out=None, estimate=(0, 0), status=exc.status,
                latency_ms=int((time.monotonic() - began) * 1000), error=str(exc))  # fmt: skip
        raise
    _record(**common, tokens_in=result.input_tokens, tokens_out=result.output_tokens,
            estimate=(estimate, estimate_tokens([result.text])), status="success",
            latency_ms=int((time.monotonic() - began) * 1000))  # fmt: skip
    return result, model


def embed_texts(db: Session, texts: list[str], user: User | None = None) -> tuple[list[list[float]], AiModel]:
    model = model_for(db, "embedding")
    if model is None:
        raise AiError("No embedding model is configured")
    request_id, estimate, began = str(uuid.uuid4()), estimate_tokens(texts), time.monotonic()
    common = {"request_id": request_id, "user": user, "model": model, "feature": "embedding"}
    try:
        enforce_limits(db, user.username if user else "system", model.name, estimate, 0)
        db.commit()
        vectors, used = embed(model.provider, model.name, texts, timeout=ai_settings(db)["timeout_seconds"])
    except AiError as exc:
        _record(**common, tokens_in=None, tokens_out=None, estimate=(0, 0), status=exc.status,
                latency_ms=int((time.monotonic() - began) * 1000), error=str(exc))  # fmt: skip
        raise
    _record(**common, tokens_in=used, tokens_out=0 if used is not None else None, estimate=(estimate, 0),
            status="success", latency_ms=int((time.monotonic() - began) * 1000))  # fmt: skip
    return vectors, model
