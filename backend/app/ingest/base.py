"""Connector contract, normalization helpers and the traceable upsert used by every connector."""

import csv
import hashlib
import html
import io
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any
from urllib.parse import urlsplit

import pycountry
from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from app.db import now
from app.models import INTEL_MODELS, IntelligenceSource, SourceRecord
from app.net import fetch

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unrated")
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


class ConnectorError(Exception):
    """Expected connector failure with a message that is safe to show."""


# ----------------------------------------------------------------------- normalization
def clean(value: Any, limit: int = 5000) -> str:
    """Plain text: markup removed, entities decoded, NUL and control characters dropped."""
    if value is None:
        return ""
    text = _CTRL_RE.sub("", html.unescape(_TAG_RE.sub(" ", str(value))))
    return re.sub(r"[ \t\r\f\v]+", " ", text).strip()[:limit]


def printable(value: Any) -> Any:
    """Drop control characters from every string in a structure. XML-based formats cannot hold them."""
    if isinstance(value, str):
        return _CTRL_RE.sub("", value)
    if isinstance(value, dict):
        return {k: printable(v) for k, v in value.items()}
    return [printable(v) for v in value] if isinstance(value, list) else value


def slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower()) or hashlib.sha256(value.encode()).hexdigest()[:16]


def parse_dt(value: Any) -> datetime | None:
    if value in (None, "", 0):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit() and len(value) >= 9):
        return datetime.fromtimestamp(int(value), UTC)
    text = str(value).strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def not_future(value: datetime | None, fallback: datetime | None = None) -> datetime:
    """Event times from the future are source errors, so they are capped at the current time."""
    t = now()
    return min(value or fallback or t, t)


def country_code(value: Any) -> str | None:
    text = clean(value, 80)
    if not text or text.upper() in {"ZZ", "XX", "UNKNOWN", "N/A"}:
        return None
    if len(text) == 2:
        code = {"UK": "GB", "EL": "GR"}.get(text.upper(), text.upper())
        return code if pycountry.countries.get(alpha_2=code) else None
    try:
        return pycountry.countries.lookup(text).alpha_2
    except LookupError:
        return {"russia": "RU", "south korea": "KR", "iran": "IR", "taiwan": "TW", "vietnam": "VN",
                "turkey": "TR", "syria": "SY", "north korea": "KP"}.get(text.lower())  # fmt: skip


def country_name(code: str | None) -> str:
    match = pycountry.countries.get(alpha_2=code) if code else None
    return getattr(match, "common_name", match.name) if match else (code or "Unknown")


def host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else f"http://{url}").hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def severity_from_score(score: float | None) -> str:
    if score is None or score <= 0:
        return "unrated"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def cves_in(*texts: str) -> list[str]:
    return sorted({m.upper() for t in texts for m in CVE_RE.findall(t or "")})


def digest(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def _json_safe(value: Any) -> Any:
    """PostgreSQL JSONB rejects NUL characters."""
    return json.loads(json.dumps(value, default=str).replace("\\u0000", ""))


def csv_rows(text: str, comment: str = "#") -> Iterator[dict[str, str]]:
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith(comment)]
    yield from csv.DictReader(io.StringIO("\n".join(lines)))


# ----------------------------------------------------------------------- context
@dataclass
class SyncStats:
    fetched: int = 0
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    rejected: int = 0


@dataclass
class Context:
    db: Session
    source: IntelligenceSource
    api_key: str | None
    stats: SyncStats = field(default_factory=SyncStats)
    new_ids: dict[str, list[int]] = field(default_factory=dict)
    coverage_from: datetime | None = None  # start of the period the first sync loaded completely
    _known: dict[str, dict[str, SourceRecord]] = field(default_factory=dict)
    _objects: dict[tuple[str, str], dict[Any, Any]] = field(default_factory=dict)
    _pending: list[tuple[str, Any, SourceRecord, bool]] = field(default_factory=list)

    @property
    def first_sync(self) -> bool:
        return self.source.last_success_at is None

    @property
    def key(self) -> str:
        return self.source.key

    def get(self, url: str | None = None, **kw):
        return fetch(url or self.source.endpoint, **kw)

    def known(self, entity_type: str, external_ids: Iterable[str]) -> None:
        """Preload source records of a batch, so unchanged rows cost no query."""
        cache = self._known.setdefault(entity_type, {})
        ids = [i[:300] for i in external_ids if i[:300] not in cache]
        for i in range(0, len(ids), 5000):
            rows = self.db.scalars(
                select(SourceRecord).where(
                    SourceRecord.source_key == self.key,
                    SourceRecord.entity_type == entity_type,
                    SourceRecord.external_id.in_(ids[i : i + 5000]),
                )
            )
            cache.update({r.external_id: r for r in rows})

    def preload(self, entity_type: str, column: str, values: Iterable[Any]) -> None:
        """Preload entities of a batch by their natural key, so new and changed rows need no lookup query."""
        model, cache = INTEL_MODELS[entity_type], self._objects.setdefault((entity_type, column), {})
        todo = [v for v in dict.fromkeys(values) if v not in cache]
        for i in range(0, len(todo), 5000):
            part = todo[i : i + 5000]
            cache.update(dict.fromkeys(part))
            rows = self.db.scalars(select(model).where(getattr(model, column).in_(part)))
            cache.update({getattr(o, column): o for o in rows})

    def _find(self, entity_type: str, lookup: dict[str, Any]):
        if len(lookup) == 1:
            ((column, value),) = lookup.items()
            cache = self._objects.get((entity_type, column), {})
            if value in cache:
                return cache[value]
        return self.db.scalar(select(INTEL_MODELS[entity_type]).filter_by(**lookup))

    def settle(self) -> None:
        """Insert pending entities in bulk, then the source records that point at them."""
        self.db.flush()
        for entity_type, obj, rec, is_new in self._pending:
            rec.entity_id = obj.id
            self.db.add(rec)
            if is_new:
                self.new_ids.setdefault(entity_type, []).append(obj.id)
        self._pending.clear()
        self.db.flush()

    def save(
        self,
        entity_type: str,
        external_id: str,
        lookup: dict[str, Any],
        values: dict[str, Any],
        *,
        url: str = "",
        payload: Any = None,
        owner: bool = True,
        fill_only: Iterable[str] = (),
        union: Iterable[str] = (),
    ):
        """Insert or update one normalized record together with its raw source record.

        owner=False: another source may own the row, so only empty columns are filled.
        fill_only: columns that never replace an existing value.
        union: array columns that accumulate values across sources.
        Returns the entity, or None when the source has not changed it since the last sync.
        """
        self.stats.fetched += 1
        external_id = external_id[:300]
        payload = _json_safe(payload if payload is not None else values)
        content_hash = digest(payload)
        cache = self._known.setdefault(entity_type, {})
        rec = cache.get(external_id)
        if rec is None:
            self.known(entity_type, [external_id])
            rec = cache.get(external_id)
        if rec is not None and rec.content_hash == content_hash:
            rec.last_seen = now()
            self.stats.unchanged += 1
            return None

        model = INTEL_MODELS[entity_type]
        obj = self._find(entity_type, lookup)
        fill, merge = set(fill_only), set(union)
        is_new = obj is None
        if is_new:
            obj = model(**lookup, **{k: v for k, v in values.items() if k not in lookup})
            obj.source_key = self.key
            obj.source_url = url
            self.db.add(obj)
            if len(lookup) == 1:
                ((column, value),) = lookup.items()
                cached = self._objects.get((entity_type, column))
                if cached is not None:
                    cached[value] = obj
            self.stats.created += 1
        else:
            mine = owner or obj.source_key == self.key
            for k, v in values.items():
                old = getattr(obj, k)
                if k in merge:
                    setattr(obj, k, sorted(set(old or []) | set(v or [])))
                elif k == "last_seen" and old and v:
                    obj.last_seen = max(old, v)
                elif k == "first_seen" and old and v:
                    obj.first_seen = min(old, v)
                elif old in (None, "", [], {}, "unrated") or (mine and k not in fill and v not in (None, "", [])):
                    setattr(obj, k, v)
            self.stats.updated += 1
        if rec is None:
            rec = SourceRecord(source_key=self.key, entity_type=entity_type, external_id=external_id,
                               url=url, content_hash=content_hash, payload=payload)  # fmt: skip
            self._pending.append((entity_type, obj, rec, is_new))
            cache[external_id] = rec
        else:
            rec.content_hash, rec.payload, rec.last_seen, rec.url = content_hash, payload, now(), url
        return obj

    def reject(self) -> None:
        self.stats.fetched += 1
        self.stats.rejected += 1

    def commit(self) -> None:
        self.settle()
        self.db.commit()


def source_count(db: Session, key: str) -> int:
    return db.scalar(select(func.count()).select_from(SourceRecord).where(SourceRecord.source_key == key)) or 0


__all__ = ["tuple_"]
