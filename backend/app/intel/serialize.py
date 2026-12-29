"""Serialization of intelligence records for the API, the assistant and reports."""

from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.ingest.base import country_name
from app.intel.relations import BASES
from app.models import (
    INTEL_MODELS,
    ExploitReference,
    IntelligenceSource,
    IntelRelationship,
    KevEntry,
    SourceRecord,
)

# Path of each entity's detail page in the web application.
PATHS = {
    "vulnerability": "/vulnerabilities/{cve_id}", "advisory": "/vulnerabilities/advisories/{id}",
    "ransomware_group": "/ransomware/groups/{id}", "victim": "/ransomware/{id}", "phishing": "/phishing/{id}",
    "incident": "/cyber-attacks/{id}", "news": "/news/{id}", "ioc": "/iocs/{id}", "actor": "/threat-actors/{id}",
    "malware": "/malware/{id}", "campaign": "/campaigns/{id}",
}  # fmt: skip
_TITLE = {
    "vulnerability": "cve_id", "advisory": "ghsa_id", "ransomware_group": "name", "victim": "victim",
    "phishing": "value", "incident": "title", "news": "title", "ioc": "value", "actor": "name", "malware": "name",
    "campaign": "name",
}  # fmt: skip
_HEAVY = {"description", "references", "techniques", "ttps", "enrichment", "search_text", "score_components"}


def plain(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    return value if isinstance(value, (str, int, float, bool, list, dict, type(None))) else str(value)


def title_of(etype: str, obj) -> str:
    return getattr(obj, _TITLE[etype])


def path_of(etype: str, obj) -> str:
    return PATHS[etype].format(id=obj.id, cve_id=getattr(obj, "cve_id", ""))


def row(etype: str, obj, *, heavy: bool = False) -> dict[str, Any]:
    out = {c.key: plain(getattr(obj, c.key)) for c in obj.__table__.columns
           if c.key != "search_text" and (heavy or c.key not in _HEAVY)}  # fmt: skip
    out |= {"type": etype, "title": title_of(etype, obj), "path": path_of(etype, obj)}
    if etype == "vulnerability":
        out["cvss_score"] = obj.cvss_v3_score or obj.cvss_v4_score
        out["description"] = obj.description if heavy else obj.description[:280]
        if not heavy:
            out["products"] = [p | {"affected": p.get("affected", [])[:8], "fixed": p.get("fixed", [])[:8]} for p in obj.products[:3]]
    elif etype == "victim":
        out["group_name"] = obj.group.name
    elif etype in ("actor", "campaign", "malware", "ransomware_group", "incident") and not heavy:
        out["description"] = (getattr(obj, "description", "") or "")[:280]
        out["technique_count"] = len(getattr(obj, "techniques", None) or getattr(obj, "ttps", None) or [])
    if etype == "incident":
        out["title"] = obj.title
    if "country" in out:
        out["country_name"] = country_name(out["country"]) if out["country"] else None
    return out


def get_entity(db: Session, etype: str, ident: str | int):
    model = INTEL_MODELS[etype]
    if etype == "vulnerability" and str(ident).upper().startswith("CVE-"):
        return db.scalar(select(model).where(model.cve_id == str(ident).upper()))
    return db.get(model, int(ident)) if str(ident).isdigit() else None


def relations_of(db: Session, etype: str, ident: int, limit: int = 200, per_type: bool = False) -> list[dict[str, Any]]:
    """Relationships of one record, newest first.

    per_type: the limit counts for each type of linked record and the order depends only on the data. Without it,
    thousands of leak-site claims push out everything else, and each correlation run changes the order.
    """
    R = IntelRelationship
    here = (R.src_type == etype) & (R.src_id == ident)
    stmt = select(R).where(or_(here, (R.dst_type == etype) & (R.dst_id == ident)))
    if per_type:
        other = case((here, R.dst_type), else_=R.src_type)
        rank = func.row_number().over(partition_by=other, order_by=R.id.desc()).label("n")
        ranked = stmt.with_only_columns(R.id, rank).subquery()
        stmt = select(R).where(R.id.in_(select(ranked.c.id).where(ranked.c.n <= limit))).order_by(R.id.desc())
    else:
        stmt = stmt.order_by(R.last_seen.desc(), R.id.desc()).limit(limit)
    rels = db.scalars(stmt).all()
    wanted: dict[str, set[int]] = {}
    ends = []
    for r in rels:
        out = r.src_type == etype and r.src_id == ident
        other = (r.dst_type, r.dst_id) if out else (r.src_type, r.src_id)
        ends.append((r, out, other))
        wanted.setdefault(other[0], set()).add(other[1])
    objs = {}
    for t, ids in wanted.items():
        model = INTEL_MODELS[t]
        objs |= {(t, o.id): o for o in db.scalars(select(model).where(model.id.in_(ids)))}
    result = []
    for r, out, other in ends:
        obj = objs.get(other)
        if obj is None:
            continue
        result.append({
            "id": r.id, "direction": "out" if out else "in", "rel_type": r.rel_type, "basis": r.basis,
            "basis_label": BASES.get(r.basis, r.basis), "confidence": r.confidence, "type": other[0],
            "entity_id": other[1], "title": title_of(other[0], obj), "path": path_of(other[0], obj),
            "severity": obj.severity, "observed_at": plain(obj.observed_at),
            "evidence": [{"source": e.source_key, "url": e.url, "excerpt": e.excerpt,
                          "published_at": plain(e.published_at)} for e in r.evidence]})  # fmt: skip
    return result


def detail(db: Session, etype: str, obj) -> dict[str, Any]:
    out = row(etype, obj, heavy=True)
    names = dict(db.execute(select(IntelligenceSource.key, IntelligenceSource.name)).tuples().all())
    out["source_records"] = [
        {"source": s.source_key, "source_name": names.get(s.source_key, s.source_key), "external_id": s.external_id,
         "url": s.url, "first_seen": plain(s.first_seen), "last_seen": plain(s.last_seen), "payload": s.payload}
        for s in db.scalars(select(SourceRecord).where(SourceRecord.entity_type == etype,
                                                       SourceRecord.entity_id == obj.id).limit(20))
    ]  # fmt: skip
    out["relationships"] = relations_of(db, etype, obj.id)
    if etype == "vulnerability":
        kev = db.scalar(select(KevEntry).where(KevEntry.cve_id == obj.cve_id))
        out["kev"] = {c.key: plain(getattr(kev, c.key)) for c in kev.__table__.columns} if kev else None
        out["exploits"] = [
            {"edb_id": e.edb_id, "title": e.title, "type": e.exploit_type, "platform": e.platform,
             "verified": e.verified, "published": plain(e.published), "url": e.url}
            for e in db.scalars(select(ExploitReference).where(ExploitReference.cve_id == obj.cve_id))
        ]  # fmt: skip
    return out
