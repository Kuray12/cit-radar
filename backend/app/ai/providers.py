"""LLM provider adapters: Ollama native API and OpenAI-compatible APIs."""

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import now
from app.models import AiModel, AiProvider
from app.net import FetchError, check_url, make_client
from app.security import decrypt

KINDS = {
    "ollama": ("Ollama", "http://host.docker.internal:11434", "local"),
    "openai": ("OpenAI", "https://api.openai.com/v1", "external"),
    "openai_compatible": ("OpenAI-compatible", "", "external"),
}


class AiError(Exception):
    """Provider failure with a message that is safe to show."""

    status = "failed"


class AiTimeout(AiError):
    status = "timeout"


class AiBlocked(AiError):
    status = "blocked"


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ChatResult:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int | None = None  # None: the provider did not report usage
    output_tokens: int | None = None
    truncated: bool = False


def _request(provider: AiProvider, method: str, path: str, *, timeout: float, body: dict | None = None) -> dict:
    url = check_url(provider.endpoint.rstrip("/") + path)
    key = decrypt(provider.api_key_enc)
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    try:
        with make_client(allow_private=get_settings().ai_allow_private, timeout=timeout) as client:
            resp = client.request(method, url, json=body, headers=headers)
    except httpx.TimeoutException as exc:
        raise AiTimeout(f"{provider.name} did not answer within {timeout:.0f}s") from exc
    except (httpx.HTTPError, FetchError) as exc:
        raise AiError(f"Cannot connect to {provider.name}") from exc
    if resp.status_code in (401, 403):
        raise AiError(f"{provider.name} rejected the API key (HTTP {resp.status_code})")
    if resp.status_code == 429:
        raise AiError(f"{provider.name} rate limit or quota reached (HTTP 429)")
    if resp.status_code >= 400:
        try:
            err = resp.json().get("error")
            detail = err.get("message") if isinstance(err, dict) else err
        except (ValueError, AttributeError):
            detail = ""
        message = f"{provider.name} returned HTTP {resp.status_code}: {str(detail or '')[:200]}".rstrip(": ")
        raise AiError(message.replace(key, "[redacted]") if key else message)
    try:
        return resp.json()
    except ValueError as exc:
        raise AiError(f"{provider.name} returned an invalid response") from exc


def _arguments(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(value or "{}")
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def chat(
    provider: AiProvider, model: str, messages: list[dict], *, tools: list[dict] | None = None,
    temperature: float = 0.2, max_tokens: int = 1500, context_window: int = 8192, timeout: float = 120,
) -> ChatResult:  # fmt: skip
    if provider.kind == "ollama":
        converted = []
        for m in messages:
            m = dict(m)
            if m.get("tool_calls"):
                m["tool_calls"] = [{"function": {"name": c["function"]["name"],
                                                 "arguments": _arguments(c["function"]["arguments"])}}
                                   for c in m["tool_calls"]]  # fmt: skip
            m.pop("tool_call_id", None)
            converted.append(m)
        body: dict[str, Any] = {
            "model": model, "messages": converted, "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens, "num_ctx": context_window},
        }  # fmt: skip
        if tools:
            body["tools"] = tools
        data = _request(provider, "POST", "/api/chat", timeout=timeout, body=body)
        msg = data.get("message") or {}
        calls = [ToolCall(f"call_{i}", c["function"]["name"], _arguments(c["function"].get("arguments")))
                 for i, c in enumerate(msg.get("tool_calls") or [])]  # fmt: skip
        return ChatResult(msg.get("content") or "", calls, data.get("prompt_eval_count"), data.get("eval_count"),
                          data.get("done_reason") == "length")  # fmt: skip

    limit = "max_completion_tokens" if provider.kind == "openai" else "max_tokens"
    body = {"model": model, "messages": messages, "temperature": temperature, limit: max_tokens}
    if tools:
        body["tools"] = tools
    try:
        data = _request(provider, "POST", "/chat/completions", timeout=timeout, body=body)
    except AiError as exc:
        # Reasoning models accept only their default temperature.
        if "temperature" not in str(exc).lower() or "HTTP 400" not in str(exc):
            raise
        body.pop("temperature")
        data = _request(provider, "POST", "/chat/completions", timeout=timeout, body=body)
    choices = data.get("choices") or []
    if not choices:
        raise AiError(f"{provider.name} returned no answer")
    msg, usage = choices[0].get("message") or {}, data.get("usage") or {}
    calls = [ToolCall(c.get("id") or f"call_{i}", c["function"]["name"], _arguments(c["function"].get("arguments")))
             for i, c in enumerate(msg.get("tool_calls") or [])]  # fmt: skip
    return ChatResult(msg.get("content") or "", calls, usage.get("prompt_tokens"), usage.get("completion_tokens"),
                      choices[0].get("finish_reason") == "length")  # fmt: skip


def embed(provider: AiProvider, model: str, texts: list[str], timeout: float = 120) -> tuple[list[list[float]], int | None]:
    if provider.kind == "ollama":
        data = _request(provider, "POST", "/api/embed", timeout=timeout, body={"model": model, "input": texts})
        vectors, used = data.get("embeddings") or [], data.get("prompt_eval_count")
    else:
        data = _request(provider, "POST", "/embeddings", timeout=timeout, body={"model": model, "input": texts})
        rows = sorted(data.get("data") or [], key=lambda r: r.get("index", 0))
        vectors, used = [r["embedding"] for r in rows], (data.get("usage") or {}).get("prompt_tokens")
    if len(vectors) != len(texts):
        raise AiError(f"{provider.name} returned an incomplete embedding response")
    return vectors, used


def discover(provider: AiProvider) -> list[dict[str, Any]]:
    """Models the provider reports, with only the properties it actually states."""
    if provider.kind == "ollama":
        out = []
        for m in _request(provider, "GET", "/api/tags", timeout=15).get("models") or []:
            info: dict[str, Any] = {"name": m["name"], "version": (m.get("digest") or "")[:12],
                                    "context_window": None, "capabilities": []}  # fmt: skip
            try:
                show = _request(provider, "POST", "/api/show", timeout=15, body={"model": m["name"]})
            except AiError:
                show = {}
            ctx = next((v for k, v in (show.get("model_info") or {}).items() if k.endswith(".context_length")), None)
            caps = {"completion": "chat"}
            info["context_window"] = ctx
            info["capabilities"] = [caps.get(c, c) for c in show.get("capabilities") or []]
            out.append(info)
        return out
    data = _request(provider, "GET", "/models", timeout=20)
    return [{"name": m["id"], "version": str(m.get("created") or ""),
             "context_window": m.get("context_length") or (m.get("meta") or {}).get("n_ctx_train"),
             "capabilities": []} for m in data.get("data") or [] if m.get("id")]  # fmt: skip


def check(db: Session, provider: AiProvider, *, add_models: bool = False) -> dict[str, Any]:
    """Real health check. It also refreshes which registered models are available."""
    began = time.monotonic()
    provider.last_check_at = now()
    try:
        found = {m["name"]: m for m in discover(provider)}
    except AiError as exc:
        provider.status, provider.last_error = "error", str(exc)
        for m in db.scalars(select(AiModel).where(AiModel.provider_id == provider.id)):
            m.available = False
        return {"ok": False, "error": str(exc)}
    provider.status, provider.last_error = "connected", None
    known = {m.name: m for m in db.scalars(select(AiModel).where(AiModel.provider_id == provider.id))}
    for name, m in known.items():
        m.available = name in found
        if m.available:
            m.last_seen_at = now()
            m.version = found[name]["version"] or m.version
            m.context_window = m.context_window or found[name]["context_window"]
    if add_models:
        for name, info in found.items():
            if name not in known:
                db.add(AiModel(provider_id=provider.id, name=name, version=info["version"], available=True,
                               context_window=info["context_window"], capabilities=info["capabilities"] or ["chat"],
                               last_seen_at=now()))  # fmt: skip
    db.flush()
    return {"ok": True, "latency_ms": int((time.monotonic() - began) * 1000), "models": sorted(found)}


def check_all(db: Session) -> dict[str, Any]:
    out = {}
    for p in db.scalars(select(AiProvider).where(AiProvider.enabled)):
        out[p.name] = check(db, p)["ok"]
    db.commit()
    return out
