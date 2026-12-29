"""Read-only intelligence tools for the assistant. Each result becomes numbered, traceable evidence."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import func, or_, select, true
from sqlalchemy.orm import Session

from app.ai import rag
from app.db import now
from app.ingest.base import clean, country_code, cves_in, slug
from app.ingest.threats import FINANCIAL_BRANDS, ioc_type_of
from app.intel.serialize import get_entity, plain, relations_of, row
from app.intel.stats import THREATS, compare, count
from app.models import (
    INTEL_MODELS,
    Campaign,
    CyberIncident,
    ExploitReference,
    IntelligenceSource,
    Ioc,
    KevEntry,
    Malware,
    NewsArticle,
    PhishingIndicator,
    RansomwareGroup,
    RansomwareVictim,
    ThreatActor,
    Vulnerability,
)


def claim_type(etype: str, obj) -> str:
    """How far a record may be trusted: confirmed, reported or unverified."""
    status = getattr(obj, "verification", None)
    if status:
        return {"verified": "confirmed", "reported": "reported"}.get(status, "unverified")
    if etype in ("vulnerability", "advisory"):
        return "confirmed"
    return "confirmed" if etype == "actor" and obj.source_key == "mitre_attack" else "reported"


@dataclass
class Evidence:
    db: Session
    items: list[dict[str, Any]] = field(default_factory=list)
    _index: dict[str, int] = field(default_factory=dict)
    _names: dict[str, str] | None = None

    def source_name(self, key: str) -> str:
        if self._names is None:
            self._names = dict(self.db.execute(select(IntelligenceSource.key, IntelligenceSource.name)).tuples().all())
        return self._names.get(key, key)

    def add(self, key: str, **item) -> str:
        if key not in self._index:
            self._index[key] = len(self.items)
            self.items.append({"ref": f"E{len(self.items) + 1}", "key": key, **item})
        else:
            self.items[self._index[key]]["facts"].update(item.get("facts") or {})
        return self.items[self._index[key]]["ref"]

    def add_entity(self, etype: str, obj, **extra) -> dict[str, Any]:
        r = row(etype, obj)
        facts = {k: v for k, v in r.items() if v not in (None, "", [], {}) and k not in {
            "id", "type", "title", "path", "source_key", "source_url", "created_at", "updated_at", "slug",
            "external_id", "group_id", "title_key", "duplicate_of", "ai_summary"}}  # fmt: skip
        published = getattr(obj, "published_at", None) or getattr(obj, "first_seen", None) or obj.observed_at
        ref = self.add(
            f"{etype}:{obj.id}", type=etype, id=obj.id, title=r["title"], source=self.source_name(obj.source_key),
            url=obj.source_url, path=r["path"], published_at=plain(published), severity=obj.severity,
            confidence=obj.confidence, claim=claim_type(etype, obj), facts=facts | extra,
        )  # fmt: skip
        return {"ref": ref}

    def add_stat(self, key: str, title: str, facts: dict[str, Any], path: str = "/dashboard") -> dict[str, Any]:
        ref = self.add(f"stat:{key}", type="statistic", id=None, title=title, source="CIT RADAR database aggregate",
                       url="", path=path, published_at=now().isoformat(), severity="info", confidence="high",
                       claim="confirmed", facts=facts)  # fmt: skip
        return {"ref": ref}


def _days(value: Any, default: int = 7) -> int:
    try:
        return max(1, min(int(value), 3650))
    except (TypeError, ValueError):
        return default


def _limit(value: Any, default: int = 10) -> int:
    return min(_days(value, default), 20)


def _since(days: Any, default: int = 7):
    return now() - timedelta(days=_days(days, default))


# ----------------------------------------------------------------------- tools
def get_vulnerability(ev: Evidence, cve_id: str = "", **_) -> list[dict]:
    ids = cves_in(str(cve_id))
    v = get_entity(ev.db, "vulnerability", ids[0]) if ids else None
    if v is None:
        return []
    extra: dict[str, Any] = {"full_description": v.description[:1200], "cvss_v3_vector": v.cvss_v3_vector}
    kev = ev.db.scalar(select(KevEntry).where(KevEntry.cve_id == v.cve_id))
    extra["cisa_kev"] = {"listed": True, "date_added": plain(kev.date_added), "due_date": plain(kev.due_date),
                         "required_action": kev.required_action, "used_in_ransomware_campaigns": kev.known_ransomware,
                         } if kev else {"listed": False}  # fmt: skip
    exploits = ev.db.scalars(select(ExploitReference).where(ExploitReference.cve_id == v.cve_id).limit(5)).all()
    extra["public_exploits"] = [{"id": f"EDB-{e.edb_id}", "title": e.title, "verified": e.verified} for e in exploits]
    out = [ev.add_entity("vulnerability", v, **extra)]
    if kev:
        out.append({"ref": ev.add(
            f"kev:{v.cve_id}", type="kev", id=None, title=f"CISA KEV: {v.cve_id}", source="CISA KEV",
            url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={v.cve_id}",
            path=f"/vulnerabilities/{v.cve_id}", published_at=plain(kev.date_added), severity="critical",
            confidence="high", claim="confirmed", facts=extra["cisa_kev"] | {"name": kev.name})})  # fmt: skip
    return out + related_entities(ev, "vulnerability", v.id, limit=6)


def list_vulnerabilities(ev: Evidence, days=None, severity="", kev=None, min_epss=None, product="", limit=10, **_):
    """KEV and EPSS questions concern the whole catalog, so days applies only when it is given."""
    stmt = select(Vulnerability)
    where = []
    if days:
        where.append(Vulnerability.observed_at > _since(days))
    if severity in ("critical", "high", "medium", "low"):
        where.append(Vulnerability.severity == severity)
    if kev:
        where.append(Vulnerability.is_kev)
    if min_epss is not None:
        where.append(Vulnerability.epss_score >= float(min_epss))
    if product:
        where.append(Vulnerability.search_text.ilike(f"%{clean(product, 80)}%"))
    n = ev.db.scalar(select(func.count()).select_from(Vulnerability).where(*where)) or 0
    filters = {k: v for k, v in {"days": days, "severity": severity, "kev": kev, "min_epss": min_epss,
                                 "product": product}.items() if v}  # fmt: skip
    label = ", ".join(f"{k}={v}" for k, v in filters.items()) or "all"
    out = [ev.add_stat(f"vulns:{label}", f"Vulnerabilities matching {label}", {"count": n, "filters": filters},
                       "/vulnerabilities")]  # fmt: skip
    order = (Vulnerability.epss_score.desc().nulls_last(), Vulnerability.cvss_v3_score.desc().nulls_last())
    return out + [ev.add_entity("vulnerability", v)
                  for v in ev.db.scalars(stmt.where(*where).order_by(*order).limit(_limit(limit)))]  # fmt: skip


def lookup_ioc(ev: Evidence, value: str = "", **_) -> list[dict]:
    value = str(value).strip().replace("[.]", ".").replace("hxxp", "http")
    out = []
    for i in ev.db.scalars(select(Ioc).where(func.lower(Ioc.value) == value.lower()).limit(3)):
        out += [ev.add_entity("ioc", i, enrichment=i.enrichment[-3:]), *related_entities(ev, "ioc", i.id, limit=8)]
    stmt = select(PhishingIndicator).where(or_(PhishingIndicator.value == value, PhishingIndicator.domain == value.lower()))
    out += [ev.add_entity("phishing", p) for p in ev.db.scalars(stmt.limit(5))]
    if not out:
        out.append(ev.add_stat(f"ioc-miss:{value}", f"No record of {value[:120]}",
                               {"result": "not found in the collected intelligence",
                                "meaning": "absence from the database does not mean the indicator is safe"}, "/iocs"))  # fmt: skip
    return out


def _named(db: Session, model, name: str):
    key = slug(str(name))
    hit = db.scalar(select(model).where(model.slug == key))
    if hit or not hasattr(model, "aliases"):
        return hit
    alias = func.unnest(model.aliases).table_valued("name").render_derived(name="alias")
    same = func.regexp_replace(func.lower(alias.c.name), "[^a-z0-9]+", "", "g") == key
    ids = db.scalars(select(model.id).join(alias, true()).where(same)).all()
    return db.get(model, ids[0]) if len(set(ids)) == 1 else None


def get_threat_actor(ev: Evidence, name: str = "", **_) -> list[dict]:
    out = []
    for etype, model in (("actor", ThreatActor), ("ransomware_group", RansomwareGroup), ("malware", Malware)):
        obj = _named(ev.db, model, name)
        if obj is None:
            continue
        extra: dict[str, Any] = {"full_description": obj.description[:1200]}
        if etype == "actor":
            extra |= {"techniques": [f"{t['id']} {t['name']}" for t in obj.techniques[:25]],
                      "attribution_note": "Suspected origin as published by the source, not established fact"}  # fmt: skip
        if etype == "ransomware_group":
            extra["victims_claimed_30d"] = count(ev.db, RansomwareVictim, _since(30), now(),
                                                 RansomwareVictim.group_id == obj.id)  # fmt: skip
        out += [ev.add_entity(etype, obj, **extra), *related_entities(ev, etype, obj.id, limit=8)]
    return out


def _breakdown(db: Session, col, model, where, n: int = 8) -> dict[str, int]:
    stmt = select(col, func.count()).select_from(model).where(*where, col.is_not(None), col != "")
    return dict(db.execute(stmt.group_by(col).order_by(func.count().desc()).limit(n)).tuples().all())


def ransomware_activity(ev: Evidence, days=7, group="", country="", sector="", limit=8, **_) -> list[dict]:
    V, days = RansomwareVictim, _days(days)
    where = [V.observed_at > _since(days)]
    if group and (g := _named(ev.db, RansomwareGroup, group)):
        where.append(V.group_id == g.id)
    if code := country_code(country):
        where.append(V.country == code)
    if sector:
        where.append(V.sector.ilike(f"%{clean(sector, 60)}%"))
    top = dict(ev.db.execute(select(RansomwareGroup.name, func.count()).join(V, V.group_id == RansomwareGroup.id)
                             .where(*where).group_by(RansomwareGroup.name).order_by(func.count().desc()).limit(8)).tuples().all())  # fmt: skip
    n = ev.db.scalar(select(func.count()).select_from(V).where(*where)) or 0
    label = " ".join(x for x in (group, country, sector) if x)
    out = [ev.add_stat(f"ransom:{days}:{label}", f"Ransomware claims, last {days} days {label}".strip(),
                       {"claimed_victims": n, "top_groups": top, "top_countries": _breakdown(ev.db, V.country, V, where),
                        "top_sectors": _breakdown(ev.db, V.sector, V, where),
                        "note": "Leak-site claims are allegations until corroborated"}, "/ransomware")]  # fmt: skip
    return out + [ev.add_entity("victim", v) for v in ev.db.scalars(
        select(V).where(*where).order_by((V.verification == "reported").desc(), V.observed_at.desc()).limit(_limit(limit)))]  # fmt: skip


def phishing_activity(ev: Evidence, days=7, brand="", financial=False, limit=8, **_) -> list[dict]:
    P, days = PhishingIndicator, _days(days)
    where = [P.observed_at > _since(days)]
    if brand:
        where.append(P.brand.ilike(f"%{clean(brand, 60)}%"))
    if financial:
        where.append(P.brand.in_(FINANCIAL_BRANDS))
    n = ev.db.scalar(select(func.count()).select_from(P).where(*where)) or 0
    label = brand or ("financial brands" if financial else "all")
    out = [ev.add_stat(f"phish:{days}:{label}", f"Phishing indicators, last {days} days, {label}",
                       {"indicators": n, "top_brands": _breakdown(ev.db, P.brand, P, where),
                        "by_verification": _breakdown(ev.db, P.verification, P, where),
                        "note": "The brand is derived from the hostname unless the source names it"}, "/phishing")]  # fmt: skip
    named = (P.brand != "").desc()
    return out + [ev.add_entity("phishing", p) for p in ev.db.scalars(
        select(P).where(*where).order_by(named, P.observed_at.desc()).limit(_limit(limit)))]  # fmt: skip


def cyber_incidents(ev: Evidence, days=14, kind="", country="", limit=8, **_) -> list[dict]:
    C, days = CyberIncident, _days(days, 14)
    where = [C.observed_at > _since(days)]
    if kind:
        where.append(C.kind == kind)
    if code := country_code(country):
        where.append(C.country == code)
    n = ev.db.scalar(select(func.count()).select_from(C).where(*where)) or 0
    out = [ev.add_stat(f"incidents:{days}:{kind}:{country}", f"Cyber incidents, last {days} days {kind} {country}".strip(),
                       {"incidents": n, "by_kind": _breakdown(ev.db, C.kind, C, where),
                        "by_verification": _breakdown(ev.db, C.verification, C, where),
                        "top_countries": _breakdown(ev.db, C.country, C, where)}, "/cyber-attacks")]  # fmt: skip
    return out + [ev.add_entity("incident", i) for i in ev.db.scalars(
        select(C).where(*where).order_by(C.observed_at.desc()).limit(_limit(limit)))]  # fmt: skip


def latest_news(ev: Evidence, days=7, query="", category="", limit=8, **_) -> list[dict]:
    if query:
        hits = rag.search(ev.db, str(query), ("news",), _limit(limit), _since(days))
        return [ev.add_entity("news", ev.db.get(NewsArticle, i)) for _, i, _s in hits]
    stmt = select(NewsArticle).where(NewsArticle.observed_at > _since(days), NewsArticle.duplicate_of.is_(None))
    if category:
        stmt = stmt.where(NewsArticle.category == category)
    return [ev.add_entity("news", a) for a in ev.db.scalars(stmt.order_by(NewsArticle.observed_at.desc()).limit(_limit(limit)))]


def active_campaigns(ev: Evidence, days=90, query="", limit=8, **_) -> list[dict]:
    if query:
        hits = rag.search(ev.db, str(query), ("campaign",), _limit(limit))
        return [ev.add_entity("campaign", ev.db.get(Campaign, i)) for _, i, _s in hits]
    stmt = select(Campaign).where(Campaign.last_seen > _since(days, 90)).order_by(Campaign.last_seen.desc())
    rows = ev.db.scalars(stmt.limit(_limit(limit))).all()
    if not rows:
        return [ev.add_stat(f"campaigns:{days}", f"Campaigns active in the last {_days(days, 90)} days",
                            {"count": 0}, "/campaigns")]  # fmt: skip
    return [ev.add_entity("campaign", c) for c in rows]


def related_entities(ev: Evidence, entity_type: str = "", entity_id: Any = 0, limit: int = 10, **_) -> list[dict]:
    if entity_type not in INTEL_MODELS or not str(entity_id).isdigit():
        return []
    subject = ev.db.get(INTEL_MODELS[entity_type], int(entity_id))
    if subject is None:
        return []
    order = {"actor": 0, "campaign": 1, "malware": 2, "ransomware_group": 2, "advisory": 3, "news": 4}
    rels = sorted(relations_of(ev.db, entity_type, subject.id), key=lambda r: order.get(r["type"], 5))[:_limit(limit)]
    out = []
    for r in rels:
        e = r["evidence"][0] if r["evidence"] else {}
        out.append({"ref": ev.add(
            f"rel:{r['id']}", type="relationship", id=r["id"], path=r["path"], url=e.get("url", ""),
            title=f"{row(entity_type, subject)['title']} — {r['rel_type']} — {r['title']}",
            source=ev.source_name(e.get("source", "")), published_at=e.get("published_at") or r["observed_at"],
            severity=r["severity"], confidence=r["confidence"],
            claim="unverified" if r["basis"] == "leak_site_claim" else "reported",
            facts={"relationship": r["rel_type"], "related_type": r["type"], "related": r["title"],
                   "basis": r["basis_label"], "excerpt": e.get("excerpt", "")[:400]})})  # fmt: skip
    return out


def threat_statistics(ev: Evidence, days=30, **_) -> list[dict]:
    days, end = _days(days, 30), now()
    span = timedelta(days=days)
    facts = {}
    for name, model in THREATS.items():
        facts[name] = compare(ev.db, model, end - span, end)
    gaps = [k for k, v in facts.items() if v["previous"] is None]
    note = f"The earlier period is not completely collected, so there is no comparison for: {', '.join(gaps)}" if gaps else ""
    return [ev.add_stat(f"stats:{days}", f"Threat counts: last {days} days against the {days} days before",
                        facts | ({"limitation": note} if note else {}))]  # fmt: skip


def search_intelligence(ev: Evidence, query: str = "", types=None, days=None, limit=8, **_) -> list[dict]:
    kinds = tuple(t for t in (types or []) if t in rag.SEARCHABLE) or rag.SEARCHABLE
    hits = rag.search(ev.db, str(query), kinds, _limit(limit), _since(days) if days else None)
    return [ev.add_entity(t, ev.db.get(INTEL_MODELS[t], i)) for t, i, _s in hits]


def _p(**props) -> dict:
    kinds = {int: "integer", str: "string", bool: "boolean", float: "number"}
    return {k: {"type": kinds[v[0]], "description": v[1]} for k, v in props.items()}


_DAYS = (int, "Look-back period in days")
SPECS: dict[str, tuple[Callable[..., list[dict]], str, dict, list[str]]] = {
    "get_vulnerability": (get_vulnerability, "Full record of one CVE with KEV, EPSS, exploits and relationships",
                          _p(cve_id=(str, "CVE identifier")), ["cve_id"]),
    "list_vulnerabilities": (list_vulnerabilities, "Filter vulnerabilities. Sorted by EPSS, then CVSS",
                             _p(days=_DAYS, severity=(str, "critical, high, medium or low"),
                                kev=(bool, "Only CISA KEV entries"), min_epss=(float, "Minimum EPSS from 0 to 1"),
                                product=(str, "Vendor or product name")), []),
    "lookup_ioc": (lookup_ioc, "Look up an IP, domain, URL, hash or email in collected intelligence",
                   _p(value=(str, "Indicator value")), ["value"]),
    "get_threat_actor": (get_threat_actor, "Profile of a threat actor, ransomware group or malware family",
                         _p(name=(str, "Name or alias")), ["name"]),
    "ransomware_activity": (ransomware_activity, "Ransomware claims with top groups, countries and sectors",
                            _p(days=_DAYS, group=(str, "Group name"), country=(str, "Country"),
                               sector=(str, "Industry sector")), []),
    "phishing_activity": (phishing_activity, "Phishing indicators by brand",
                          _p(days=_DAYS, brand=(str, "Brand"), financial=(bool, "Only financial brands")), []),
    "cyber_incidents": (cyber_incidents, "Reported and verified cyber incidents",
                        _p(days=_DAYS, kind=(str, "data_breach, ddos, defacement, cyberattack, botnet or exploitation"),
                           country=(str, "Country")), []),
    "latest_news": (latest_news, "Cybersecurity news", _p(days=_DAYS, query=(str, "Search words")), []),
    "active_campaigns": (active_campaigns, "Campaigns", _p(days=_DAYS, query=(str, "Search words")), []),
    "threat_statistics": (threat_statistics, "Counts for a period compared with the period before it",
                          _p(days=_DAYS), []),
    "search_intelligence": (search_intelligence, "Free-text search over all intelligence records",
                            _p(query=(str, "Search words"), days=_DAYS), ["query"]),
}  # fmt: skip
TOOL_SCHEMAS = [
    {"type": "function", "function": {"name": n, "description": d,
                                      "parameters": {"type": "object", "properties": p, "required": r}}}
    for n, (_, d, p, r) in SPECS.items()
]  # fmt: skip


def run_tool(ev: Evidence, name: str, args: dict[str, Any]) -> list[str]:
    """Run a whitelisted tool. Unknown names and arguments do nothing."""
    if name not in SPECS:
        return []
    fn, _d, props, _r = SPECS[name]
    return [r["ref"] for r in fn(ev, **{k: v for k, v in args.items() if k in props})]


# ----------------------------------------------------------------------- deterministic planning
_WINDOW = [
    (r"\b(\d{1,3})\s*(?:days?|hari)\b", 1), (r"\b(\d{1,2})\s*(?:weeks?|minggu)\b", 7),
    (r"\b(\d{1,2})\s*(?:months?|bulan)\b", 30), (r"\b(\d{1,3})\s*(?:hours?|jam)\b", 0),
]  # fmt: skip
_WORDS = {"one": 1, "two": 2, "three": 3, "five": 5, "seven": 7, "ten": 10, "fourteen": 14, "thirty": 30,
          "satu": 1, "dua": 2, "tiga": 3, "lima": 5, "tujuh": 7, "sepuluh": 10}  # fmt: skip


def window_days(q: str) -> int | None:
    q = re.sub(r"\b(" + "|".join(_WORDS) + r")\b", lambda m: str(_WORDS[m[1]]), q.lower())
    for pattern, mult in _WINDOW:
        if m := re.search(pattern, q):
            return max(1, int(m[1]) * mult) if mult else max(1, round(int(m[1]) / 24))
    if re.search(r"today|hari ini|24h|semalam|yesterday|kemarin", q):
        return 1
    if re.search(r"(this|last|past) week|minggu (ini|lalu)|weekly|mingguan", q):
        return 7
    if re.search(r"(this|last|past|previous) month|bulan (ini|lalu)|monthly|bulanan", q):
        return 30
    return None


def indicators_in(q: str) -> list[str]:
    text = q.replace("[.]", ".").replace("hxxp", "http")
    found = []
    for token in re.split(r"[\s,;\"'<>()]+", text):
        token = token.strip(".?!:")
        if token and (kind := ioc_type_of(token)) and not (kind == "domain" and token.rsplit(".", 1)[-1].lower() in {
            "pdf", "docx", "json", "exe", "js", "net", "csv"} and token.lower() in {"asp.net", "report.pdf"}):  # fmt: skip
            found.append(token)
    return list(dict.fromkeys(found))[:5]


def names_in(db: Session, q: str) -> list[str]:
    """Known actor, group and malware names that appear in the question."""
    words = re.findall(r"[A-Za-z0-9][\w.\-]*", q)
    common = {"ransomware", "phishing", "malware", "threat", "actor", "group", "groups", "campaign", "attack", "report",
              "global", "play", "dark", "at", "net", "analysis", "critical", "data", "this", "that", "with", "team"}  # fmt: skip
    cands: dict[str, str] = {}
    for size in (3, 2, 1):
        for i in range(len(words) - size + 1):
            phrase = " ".join(words[i : i + size])
            if size > 1 or (len(phrase) >= 4 and phrase.lower() not in common) or re.fullmatch(r"(?i)(apt|fin|ta)\d+", phrase):
                cands.setdefault(slug(phrase), phrase)
    if not cands:
        return []
    keys, out = list(cands), []
    for model in (ThreatActor, RansomwareGroup, Malware):
        out += [cands[s] for s in db.scalars(select(model.slug).where(model.slug.in_(keys)))]
        if hasattr(model, "aliases"):
            alias = func.unnest(model.aliases).table_valued("name").render_derived(name="alias")
            key = func.regexp_replace(func.lower(alias.c.name), "[^a-z0-9]+", "", "g")
            sub = select(model.id, key.label("k")).join(alias, true()).subquery()
            out += [cands[s] for s in db.scalars(select(sub.c.k).where(sub.c.k.in_(keys)).distinct())]
    return list(dict.fromkeys(out))[:4]


def plan(db: Session, question: str) -> list[tuple[str, dict[str, Any]]]:
    """Queries that the question clearly asks for. They run before the model, so answers never start from memory."""
    q, days = question.lower(), window_days(question)
    steps: list[tuple[str, dict[str, Any]]] = [("get_vulnerability", {"cve_id": c}) for c in cves_in(question)[:4]]
    steps += [("lookup_ioc", {"value": v}) for v in indicators_in(question)]
    steps += [("get_threat_actor", {"name": n}) for n in names_in(db, question)]
    specific = bool(steps)
    if re.search(r"\bkev\b|known exploited", q) or (re.search(r"\bepss\b", q) and not specific):
        steps.append(("list_vulnerabilities", {
            "kev": "kev" in q or "known exploited" in q, "days": days,
            "min_epss": 0.5 if re.search(r"(high|tinggi).{0,20}epss|epss.{0,20}(high|tinggi)", q) else None}))  # fmt: skip
    elif re.search(r"\bcves?\b|vulnerabilit|kerentanan|celah", q) and not cves_in(question):
        sev = "critical" if re.search(r"critical|kritis", q) else "high" if re.search(r"\bhigh\b|\btinggi\b", q) else ""
        steps.append(("list_vulnerabilities", {"days": days or 7, "severity": sev}))
    if "ransomware" in q:
        steps.append(("ransomware_activity", {"days": days or 7}))
    if re.search(r"phish|smishing", q):
        fin = bool(re.search(r"financ|bank|keuangan", q))
        steps.append(("phishing_activity", {"days": days or 7, "financial": fin}))
    if re.search(r"incident|insiden|breach|kebocoran|\bddos\b|deface|cyber ?attack|serangan", q):
        kind = "data_breach" if re.search(r"breach|kebocoran", q) else "ddos" if "ddos" in q else ""
        steps.append(("cyber_incidents", {"days": days or 14, "kind": kind}))
    if re.search(r"campaign|kampanye", q):
        steps.append(("active_campaigns", {"days": days or 180}))
    if re.search(r"\bnews\b|berita|headline", q):
        steps.append(("latest_news", {"days": days or 3}))
    if re.search(r"compare|bandingkan|versus|trend|tren\b|landscape|lanskap|statisti|ringkasan|summary|executive", q):
        steps.append(("threat_statistics", {"days": days or 30}))
        if "ransomware" not in q:
            steps.append(("ransomware_activity", {"days": days or 30, "limit": 4}))
        steps.append(("list_vulnerabilities", {"days": days or 30, "severity": "critical", "limit": 5}))
    if not specific:
        steps.append(("search_intelligence", {"query": question, "limit": 6}))
    return steps[:9]
