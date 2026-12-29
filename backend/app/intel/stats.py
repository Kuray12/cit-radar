"""Dashboard aggregates. Every number is computed from database records."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text, true
from sqlalchemy.orm import Session

from app.db import now
from app.ingest.base import country_name
from app.intel.serialize import plain, row
from app.models import (
    AppSetting,
    Campaign,
    CyberIncident,
    IntelligenceSource,
    IntelRelationship,
    Ioc,
    PhishingIndicator,
    RansomwareGroup,
    RansomwareVictim,
    Report,
    ThreatActor,
    Vulnerability,
)

WINDOWS = {"1h": timedelta(hours=1), "6h": timedelta(hours=6), "24h": timedelta(hours=24),
           "7d": timedelta(days=7), "30d": timedelta(days=30)}  # fmt: skip
BUCKETS = {"1h": 300, "6h": 1800, "24h": 3600, "7d": 21600, "30d": 86400}  # seconds
THREATS = {"cve": Vulnerability, "ransomware": RansomwareVictim, "phishing": PhishingIndicator,
           "cyber_attack": CyberIncident}  # fmt: skip
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def count(db: Session, model, start: datetime, end: datetime, *where) -> int:
    return db.scalar(select(func.count()).select_from(model)
                     .where(model.observed_at >= start, model.observed_at < end, *where)) or 0  # fmt: skip


def change(current: int, previous: int | None) -> float | None:
    """Percentage change; None when there is no earlier value to compare with."""
    return round(100 * (current - previous) / previous, 1) if previous else None


# The feed that decides how far back each category is complete.
_COVERAGE = {Vulnerability: "nvd", RansomwareVictim: "ransomware_live", PhishingIndicator: "cert_pl",
             CyberIncident: "ransomware_live_attacks"}  # fmt: skip


def covered(db: Session, model, start: datetime) -> bool:
    """Whether the data is complete from this time on. Without that, a comparison would only show the backfill edge."""
    if model not in _COVERAGE:
        return True
    r = db.get(AppSetting, f"coverage:{_COVERAGE[model]}")
    return bool(r and datetime.fromisoformat(r.value["from"]) <= start)


def compare(db: Session, model, start: datetime, end: datetime, *where) -> dict[str, Any]:
    """Count of a period and of the period before it. The earlier count is None when it is incomplete."""
    span = end - start
    cur = count(db, model, start, end, *where)
    prev = count(db, model, start - span, start, *where) if covered(db, model, start - span) else None
    return {"current": cur, "previous": prev, "change_pct": change(cur, prev)}


def series(db: Session, model, start: datetime, end: datetime, seconds: int, *where) -> list[dict[str, Any]]:
    bucket = func.date_bin(text(f"interval '{seconds} seconds'"), model.observed_at, start)
    found = dict(db.execute(select(bucket, func.count()).where(model.observed_at >= start, model.observed_at < end,
                                                               *where).group_by(bucket)).all())  # fmt: skip
    out, t = [], start
    while t < end:
        out.append({"t": t.isoformat(), "v": found.get(t, 0)})
        t += timedelta(seconds=seconds)
    return out


@dataclass(frozen=True)
class Period:
    """The time range of the dashboard. Without a choice every card keeps the range named on it."""

    start: datetime
    end: datetime
    label: str
    chosen: bool = False

    def of(self, days: float, label: str) -> "Period":
        """This range when the user chose one, otherwise the usual range of a card."""
        return self if self.chosen else Period(self.end - timedelta(days=days), self.end, label)

    @property
    def names(self) -> dict[str, str]:
        return {"period": self.label, "compare": f"previous {self.label}"}


def metric(db: Session, models: list, period: Period, *, where: dict | None = None, points: int = 12) -> dict[str, Any]:
    start, end = period.start, period.end
    span, where = end - start, where or {}
    cur = sum(count(db, m, start, end, *where.get(m, ())) for m in models)
    complete = all(covered(db, m, start - span) for m in models)
    prev = sum(count(db, m, start - span, start, *where.get(m, ())) for m in models) if complete else None
    step = int(span.total_seconds() // points)
    merged = [0] * points
    for m in models:
        for i, p in enumerate(series(db, m, start, end, step, *where.get(m, ()))[:points]):
            merged[i] += p["v"]
    return {"value": cur, "previous": prev, "change_pct": change(cur, prev), "sparkline": merged} | period.names


def has_data(db: Session, *models) -> bool:
    return any(db.scalar(select(m.id).limit(1)) for m in models)


def _distinct(db: Session, col, model, period: Period, points: int = 12) -> dict[str, Any]:
    start, end = period.start, period.end

    def n(a, b):
        return db.scalar(select(func.count(func.distinct(col))).select_from(model)
                         .where(model.observed_at >= a, model.observed_at < b)) or 0  # fmt: skip

    span = end - start
    cur, prev, step = n(start, end), n(start - span, start), span / points
    return {"value": cur, "previous": prev, "change_pct": change(cur, prev),
            "sparkline": [n(start + step * i, start + step * (i + 1)) for i in range(points)]} | period.names  # fmt: skip


def active_campaigns(db: Session, period: Period) -> dict[str, Any]:
    """Campaigns with recorded activity in the window, compared with the window before it."""
    start, end = period.start, period.end

    def n(a, b):
        return db.scalar(select(func.count()).select_from(Campaign)
                         .where(Campaign.last_seen >= a, Campaign.last_seen < b)) or 0  # fmt: skip

    span = end - start
    cur, prev, step = n(start, end), n(start - span, start), span / 12
    return {"value": cur, "previous": prev, "change_pct": change(cur, prev),
            "sparkline": [n(start + step * i, start + step * (i + 1)) for i in range(12)]} | period.names  # fmt: skip


def kpis(db: Session, period: Period) -> dict[str, Any]:
    every = [*THREATS.values(), Ioc]
    critical = {m: (m.severity == "critical",) for m in every}
    out = {
        "total_threats": metric(db, every, period),
        "critical_alerts": metric(db, every, period, where=critical),
        "active_campaigns": active_campaigns(db, period.of(90, "90 days")),
        "new_cves": metric(db, [Vulnerability], period),
        "ransomware_groups": _distinct(db, RansomwareVictim.group_id, RansomwareVictim, period.of(7, "7 days")),
    }
    available = {"total_threats": every, "critical_alerts": every, "active_campaigns": [Campaign],
                 "new_cves": [Vulnerability], "ransomware_groups": [RansomwareVictim]}  # fmt: skip
    for k, models in available.items():
        out[k]["available"] = has_data(db, *models)
    return out


def trends(db: Session, window: str, start: datetime | None = None, end: datetime | None = None) -> dict[str, Any]:
    """Aggregates of a named window, or of an explicit range in about 30 steps."""
    if start and end:
        window, seconds = "custom", max(int((end - start).total_seconds() // 30) + 1, 60)  # rounded up: no short step at the end
    else:
        end, seconds = now(), BUCKETS[window]
        start = end - WINDOWS[window]
    columns = {k: series(db, m, start, end, seconds) for k, m in THREATS.items()}
    points = [{"t": p["t"], **{k: columns[k][i]["v"] for k in THREATS}} for i, p in enumerate(columns["cve"])]
    return {"window": window, "bucket_seconds": seconds, "points": points,
            "totals": {k: sum(p["v"] for p in v) for k, v in columns.items()}}  # fmt: skip


def summaries(db: Session, period: Period) -> dict[str, Any]:
    week, month = period.of(7, "7d"), period.of(30, "30d")

    def distinct(col, model) -> int:
        return db.scalar(select(func.count(func.distinct(col)))
                         .where(model.observed_at >= week.start, model.observed_at < week.end)) or 0  # fmt: skip

    in_kev = db.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.is_kev)) or 0
    specs = {
        "cve": (Vulnerability, period, "in KEV", in_kev),
        "ransomware": (RansomwareVictim, period, f"Active Groups ({week.label})", distinct(RansomwareVictim.group_id, RansomwareVictim)),
        "phishing": (PhishingIndicator, period, f"Malicious Domains ({week.label})", distinct(PhishingIndicator.domain, PhishingIndicator)),
        "cyber_attack": (CyberIncident, week, f"Incidents ({month.label})", count(db, CyberIncident, month.start, month.end)),
    }  # fmt: skip
    return {k: metric(db, [m], p) | {"available": has_data(db, m), "secondary": [{"label": label, "value": value}]}
            for k, (m, p, label, value) in specs.items()}  # fmt: skip


def distribution(db: Session, period: Period) -> dict[str, Any]:
    labels = {"cve": "Vulnerability", "ransomware": "Ransomware", "phishing": "Phishing", "cyber_attack": "Cyber Attack"}
    counts = {k: count(db, m, period.start, period.end) for k, m in THREATS.items()}
    total = sum(counts.values())
    return {"period": period.label, "total": total, "items": [
        {"key": k, "label": labels[k], "count": n, "pct": round(100 * n / total, 1) if total else 0}
        for k, n in counts.items()]}  # fmt: skip


def linked_counts(db: Session, etype: str, ids: list[int]) -> dict[int, dict[str, int]]:
    out: dict[int, dict[str, int]] = defaultdict(dict)
    r = IntelRelationship
    for mine_t, mine_i, other_t, other_i in ((r.src_type, r.src_id, r.dst_type, r.dst_id),
                                             (r.dst_type, r.dst_id, r.src_type, r.src_id)):  # fmt: skip
        stmt = (select(mine_i, other_t, func.count(func.distinct(other_i))).where(mine_t == etype, mine_i.in_(ids))
                .group_by(mine_i, other_t))  # fmt: skip
        for ident, t, n in db.execute(stmt):
            out[ident][t] = out[ident].get(t, 0) + n
    return out


def top_actors(db: Session, limit: int = 5) -> list[dict[str, Any]]:
    actors = db.scalars(select(ThreatActor).where(ThreatActor.activity_score > 0)
                        .order_by(ThreatActor.activity_score.desc(), ThreatActor.name).limit(limit)).all()  # fmt: skip
    linked = linked_counts(db, "actor", [a.id for a in actors])
    return [row("actor", a) | {"score_components": a.score_components, "campaign_count": linked[a.id].get("campaign", 0),
                               "malware_count": linked[a.id].get("malware", 0)} for a in actors]  # fmt: skip


# ----------------------------------------------------------------------- map
def attack_flows(db: Session, start: datetime, end: datetime) -> dict[str, list[dict[str, Any]]]:
    """Directions that sources state. No direction is ever derived from where an IP address is registered.

    claims: ransomware group -> country of the victims it claimed in the window. The group's location is unknown.
    targeting: country an actor is suspected to work from -> country it targets, as published in actor catalogs.
    """
    V, G, A = RansomwareVictim, RansomwareGroup, ThreatActor
    window = (V.observed_at >= start, V.observed_at < end, V.country.is_not(None))
    top = db.execute(select(G.id, G.name, func.count()).join(V, V.group_id == G.id).where(*window)
                     .group_by(G.id, G.name).order_by(func.count().desc(), G.name).limit(6)).all()  # fmt: skip
    names = {i: (name, n) for i, name, n in top}
    ranked = (select(V.group_id, V.country, func.count().label("n"), func.max(V.observed_at).label("last"),
                     func.row_number().over(partition_by=V.group_id, order_by=(func.count().desc(), V.country)).label("rn"))
              .where(*window, V.group_id.in_(names)).group_by(V.group_id, V.country).subquery())  # fmt: skip
    claims = []
    for gid, code, n, last, _rn in db.execute(select(ranked).where(ranked.c.rn <= 5)):
        recent = db.scalars(select(V).where(*window, V.group_id == gid, V.country == code)
                            .order_by(V.observed_at.desc()).limit(5)).all()  # fmt: skip
        claims.append({
            "group": names[gid][0], "path": f"/ransomware/groups/{gid}", "group_total": names[gid][1], "to": code,
            "to_name": country_name(code), "count": n, "last": plain(last),
            "items": [{"title": v.victim, "path": f"/ransomware/{v.id}", "note": v.verification, "at": plain(v.observed_at)}
                      for v in recent]})  # fmt: skip
    target = func.unnest(A.target_countries).table_valued("code").render_derived(name="target")
    pairs: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for origin, code, ident, name, conf, source in db.execute(
        select(A.attribution, target.c.code, A.id, A.name, A.attribution_confidence, A.source_key).join(target, true())
        .where(func.length(A.attribution) == 2, target.c.code != A.attribution).order_by(A.activity_score.desc(), A.name)):  # fmt: skip
        pairs[origin, code].append((ident, name, conf, source))
    targeting, used = [], defaultdict(int)
    for (origin, code), actors in sorted(pairs.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if used[origin] >= 5 or len(targeting) >= 16:
            continue
        used[origin] += 1
        targeting.append({
            "from": origin, "from_name": country_name(origin), "to": code, "to_name": country_name(code), "count": len(actors),
            "items": [{"title": name, "path": f"/threat-actors/{i}", "note": f"{conf} attribution confidence"}
                      for i, name, conf, _s in actors[:8]]})  # fmt: skip
    return {"claims": claims, "targeting": targeting}


LOCATION_KINDS = {
    "victim": "Victim location", "reported_incident": "Reported incident location",
    "hosting": "Hosting location", "source_ip": "Source IP geolocation (not proof of the attacker's location)",
}  # fmt: skip


def threat_map(db: Session, start: datetime, end: datetime, kinds: set[str] | None = None) -> dict[str, Any]:
    """Events with a location that a source states or that an IP range supports, grouped by country."""
    specs = [
        ("victim", "ransomware", RansomwareVictim, RansomwareVictim.country, ()),
        ("reported_incident", "cyber_attack", CyberIncident, CyberIncident.country, ()),
        ("hosting", "phishing", PhishingIndicator, PhishingIndicator.hosting_country, ()),
        ("hosting", "ioc", Ioc, Ioc.country, (Ioc.location_kind == "hosting",)),
        ("source_ip", "ioc", Ioc, Ioc.country, (Ioc.location_kind == "source_ip",)),
    ]
    etypes = {RansomwareVictim: "victim", CyberIncident: "incident", PhishingIndicator: "phishing", Ioc: "ioc"}
    countries: dict[str, dict[str, Any]] = {}
    located = total = 0
    for kind, category, model, col, where in specs:
        if kinds and kind not in kinds:
            continue
        base = (model.observed_at >= start, model.observed_at < end, *where)
        total += db.scalar(select(func.count()).select_from(model).where(*base)) or 0
        for code, sev, n in db.execute(select(col, model.severity, func.count()).where(*base, col.is_not(None))
                                       .group_by(col, model.severity)):  # fmt: skip
            c = countries.setdefault(code, {"country": code, "name": country_name(code), "count": 0,
                                            "severities": {}, "location_kinds": {}, "categories": {}, "events": []})  # fmt: skip
            located += n
            c["count"] += n
            for group, key in (("severities", sev), ("location_kinds", kind), ("categories", category)):
                c[group][key] = c[group].get(key, 0) + n
        ranked = select(model.id, func.row_number().over(partition_by=col, order_by=model.observed_at.desc()).label("rn")
                        ).where(*base, col.is_not(None)).subquery()  # fmt: skip
        for obj in db.scalars(select(model).join(ranked, ranked.c.id == model.id).where(ranked.c.rn <= 6)
                              .order_by(model.observed_at.desc())):  # fmt: skip
            r = row(etypes[model], obj)
            code = obj.hosting_country if model is PhishingIndicator else obj.country
            countries[code]["events"].append({
                "type": etypes[model], "title": r["title"], "path": r["path"], "severity": obj.severity,
                "observed_at": plain(obj.observed_at), "source": obj.source_key, "location_kind": kind,
                "verification": getattr(obj, "verification", None)})  # fmt: skip
    for c in countries.values():
        c["top_severity"] = max(c["severities"], key=lambda s: SEV_RANK.get(s, 0))
        c["events"] = sorted(c["events"], key=lambda e: e["observed_at"], reverse=True)[:12]
    return {
        "start": start.isoformat(), "end": end.isoformat(), "located": located, "without_location": total - located,
        "location_kinds": LOCATION_KINDS, "countries": sorted(countries.values(), key=lambda c: -c["count"]),
        "flows": attack_flows(db, start, end),
    }  # fmt: skip


def latest_reports(db: Session, limit: int = 3) -> list[dict[str, Any]]:
    rows = db.scalars(select(Report).where(Report.status == "completed", Report.category != "customer").order_by(Report.completed_at.desc()).limit(limit))
    return [{"id": r.id, "title": r.title, "category": r.category, "summary": r.summary[:200], "severity": r.severity,
             "completed_at": plain(r.completed_at), "verification_status": r.verification_status,
             "correlation_status": r.correlation_status} for r in rows]  # fmt: skip


def freshness(db: Session) -> dict[str, Any]:
    last = db.scalar(select(func.max(IntelligenceSource.last_success_at)))
    enabled = db.scalar(select(func.count()).select_from(IntelligenceSource).where(IntelligenceSource.enabled)) or 0
    failing = db.scalar(select(func.count()).select_from(IntelligenceSource)
                        .where(IntelligenceSource.enabled, IntelligenceSource.status == "error")) or 0  # fmt: skip
    live = bool(last and now() - last < timedelta(minutes=90))
    return {"last_update": plain(last), "live": live, "sources_enabled": enabled, "sources_failing": failing}


def dashboard(db: Session, window: str = "24h", start: datetime | None = None, end: datetime | None = None) -> dict[str, Any]:
    if start and end:
        period = Period(start, end, "range", True)
    else:
        end = now()
        period = Period(end - WINDOWS[window], end, window, window != "24h")
    return {
        "kpis": kpis(db, period), "summaries": summaries(db, period), "distribution": distribution(db, period.of(7, "7 days")),
        "top_actors": top_actors(db), "latest_reports": latest_reports(db), "freshness": freshness(db),
        "groups_total": db.scalar(select(func.count()).select_from(RansomwareGroup)) or 0,
        "generated_at": now().isoformat(),
    }  # fmt: skip
