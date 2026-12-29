"""Live lookups: ask every connector that can answer about one CVE, indicator or name, and store what it returns.

Requests run in parallel and touch no database. Answers are then saved one connector at a time through the same
normalization as a scheduled sync, so each stored fact keeps its source record.
"""

import ipaddress
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from typing import Any
from urllib.parse import quote, urlsplit

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db import now
from app.ingest.actors import _OTX_TYPES, _lookup, save_misp_event
from app.ingest.base import ConnectorError, Context, clean, parse_dt, slug
from app.ingest.registry import missing_setup, safe_message
from app.ingest.threats import _group, _save_victim, _victim_id, rl_headers, rl_rows, save_ioc
from app.ingest.vulns import _save_ghsa, _save_nvd, apply_flags
from app.intel.correlate import correlate_indicators, correlate_vulnerabilities
from app.intel.relations import RelationBatch
from app.models import Campaign, EpssScore, IntelligenceSource, Ioc, RansomwareGroup, RansomwareVictim, Vulnerability
from app.net import FetchError, fetch
from app.security import decrypt

log = logging.getLogger("citradar.lookup")
HASHES = ("md5", "sha1", "sha256")
IPS = ("ipv4", "ipv6")
NAMES = ("actor", "campaign", "name")
VICTIMS = 25  # newest claims stored by one group lookup; the scheduled sync keeps the full history

Answer = tuple[bool, str, str]  # found, what the source said, link for the analyst


@dataclass(frozen=True)
class Subject:
    """What to look up. kind is cve, name, actor, campaign or an indicator type such as ipv4."""

    kind: str
    value: str


@dataclass(frozen=True)
class Handler:
    request: Callable[[Subject, str, str], dict[str, Any]]  # subject, endpoint, key -> arguments of fetch
    save: Callable[[Context, Subject, Any], Answer]
    kinds: tuple[str, ...]


def _mark(ctx: Context, s: Subject, result: dict[str, Any]) -> None:
    """Keep the answer in the enrichment history of an indicator that is stored."""
    ctx.settle()
    ioc = ctx.db.scalar(select(Ioc).where(Ioc.ioc_type == s.kind, Ioc.value == s.value))
    if ioc:
        ioc.sources = sorted({*ioc.sources, ctx.key})
        ioc.enrichment = [*ioc.enrichment, {"source": ctx.key, "at": now().isoformat(), "result": result}][-40:]


# ----------------------------------------------------------------------- vulnerabilities
def _nvd(ctx: Context, s: Subject, body: Any) -> Answer:
    rows = [v["cve"] for v in body.get("vulnerabilities") or [] if v["cve"]["id"] == s.value]
    if not rows:
        return False, "No record", ""
    _save_nvd(ctx, rows[0])
    ctx.settle()
    v = ctx.db.scalar(select(Vulnerability).where(Vulnerability.cve_id == s.value))
    if v is None:
        return False, f"Status {clean(rows[0].get('vulnStatus'), 40)}", ""
    score = v.cvss_v3_score or v.cvss_v4_score
    return True, f"CVSS {score}, {v.severity}" if score else "Record without a CVSS score", f"https://nvd.nist.gov/vuln/detail/{s.value}"


def _epss(ctx: Context, s: Subject, body: Any) -> Answer:
    row = next((r for r in body.get("data") or [] if r.get("cve") == s.value), None)
    if row is None:
        return False, "No score", ""
    score, pct, day = float(row["epss"]), float(row["percentile"]), date.fromisoformat(row["date"])
    v = ctx.db.scalar(select(Vulnerability).where(Vulnerability.cve_id == s.value))
    if v:
        stmt = insert(EpssScore).values(cve_id=s.value, score_date=day, score=score, percentile=pct)
        ctx.db.execute(stmt.on_conflict_do_update(index_elements=["cve_id", "score_date"],
                                                  set_={"score": score, "percentile": pct}))  # fmt: skip
        v.epss_score, v.epss_percentile = score, pct
    return True, f"{score:.1%} probability of exploitation in 30 days ({day})", f"https://api.first.org/data/v1/epss?cve={s.value}"


def _ghsa(ctx: Context, s: Subject, body: Any) -> Answer:
    rows = [r for r in body if r.get("cve_id") == s.value]
    for r in rows:
        _save_ghsa(ctx, r)
    if not rows:
        return False, "No advisory", ""
    return True, ", ".join(r["ghsa_id"] for r in rows[:4]), rows[0].get("html_url", "")


def _osv(ctx: Context, s: Subject, body: Any) -> Answer:
    names = sorted({f"{p.get('ecosystem', '')} {p.get('name', '')}".strip()
                    for a in body.get("affected") or [] if (p := a.get("package"))})  # fmt: skip
    return True, clean(f"Affected packages: {', '.join(names[:5])}" if names else "Record without packages", 200), f"https://osv.dev/vulnerability/{s.value}"


def _vulncheck(ctx: Context, s: Subject, body: Any) -> Answer:
    rows = [r for r in body.get("data") or [] if s.value in (r.get("cve") or [])]
    if not rows:
        return False, "Not listed as exploited", ""
    r = rows[0]
    refs = [x["url"] for x in r.get("vulncheck_reported_exploitation") or [] if x.get("url")]
    if r.get("vulncheck_xdb"):
        ctx.db.execute(text("UPDATE vulnerabilities SET has_exploit = true WHERE cve_id = :c"), {"c": s.value})
    return True, f"Listed as exploited since {str(r.get('date_added'))[:10]}, {len(refs)} reports", f"https://vulncheck.com/browse/cve/{s.value}"


# ----------------------------------------------------------------------- indicators
def _isc(ctx: Context, s: Subject, body: Any) -> Answer:
    ip = body.get("ip") or {}
    url = f"https://isc.sans.edu/ipinfo/{s.value}"
    feeds = sorted(ip.get("threatfeeds") or {}) if isinstance(ip.get("threatfeeds"), dict) else []
    reports = int(ip.get("count") or 0)
    facts = {"reports": reports, "targets": int(ip.get("attacks") or 0), "threat_feeds": feeds, "network": ip.get("network"),
             "as_name": ip.get("asname")}  # fmt: skip
    network = clean(f"AS{ip.get('as')} {ip.get('asname') or ''}".strip(), 120) if ip.get("as") else ""
    if not feeds and not reports:
        return False, f"No attack reports{f' ({network})' if network else ''}", url
    parts = ([f"{reports:,} attack reports"] if reports else []) + ([f"in feeds {', '.join(feeds[:6])}"] if feeds else [])
    save_ioc(ctx, s.value, ioc_type=s.kind, label=f"DShield: {', '.join(parts)}", severity="low", reputation="suspicious",
             country=ip.get("ascountry"), location_kind="hosting", asn=network, tags=feeds, url=url,
             first=ip.get("mindate"), last=ip.get("maxdate"), payload=facts)  # fmt: skip
    _mark(ctx, s, facts)
    return True, clean(", ".join(parts), 240), url


def _abuseipdb(ctx: Context, s: Subject, body: Any) -> Answer:
    d = body.get("data") or {}
    score, total = d.get("abuseConfidenceScore") or 0, d.get("totalReports") or 0
    url = f"https://www.abuseipdb.com/check/{s.value}"
    if score >= 25:
        save_ioc(ctx, s.value, ioc_type=s.kind, label=f"Abuse confidence {score}%", confidence="high" if score >= 75 else "medium",
                 reputation="malicious" if score >= 75 else "suspicious", country=d.get("countryCode"), location_kind="source_ip",
                 last=d.get("lastReportedAt"), tags=["abuse"], url=url, payload={"ip": s.value, "score": score})  # fmt: skip
    _mark(ctx, s, {"abuse_confidence": score, "reports": total})
    return total > 0, f"Abuse confidence {score}%, {total:,} reports in 90 days", url


_VT = {"ipv4": "ip_addresses", "ipv6": "ip_addresses", "domain": "domains", "md5": "files", "sha1": "files", "sha256": "files"}
_VT_GUI = {"ip_addresses": "ip-address", "domains": "domain", "files": "file"}


def _virustotal(ctx: Context, s: Subject, body: Any) -> Answer:
    a = body["data"]["attributes"]
    stats = {k: v for k, v in (a.get("last_analysis_stats") or {}).items() if isinstance(v, int)}
    bad, total = stats.get("malicious", 0), sum(stats.values())
    label = clean((a.get("popular_threat_classification") or {}).get("suggested_threat_label"), 120)
    url = f"https://www.virustotal.com/gui/{_VT_GUI[_VT[s.kind]]}/{s.value}"
    if bad:
        save_ioc(ctx, s.value, ioc_type=s.kind, label=label or f"{bad} of {total} engines flag this indicator",
                 confidence="high" if bad >= 5 else "low", severity="high" if bad >= 5 else "medium",
                 reputation="malicious" if bad >= 5 else "suspicious", url=url, payload={"value": s.value, "stats": stats})  # fmt: skip
    _mark(ctx, s, stats)
    return True, f"{bad} of {total} engines flag it{f' ({label})' if label else ''}", url


def _threatfox(ctx: Context, s: Subject, body: Any) -> Answer:
    rows = body.get("data") if body.get("query_status") == "ok" else None
    if not isinstance(rows, list) or not rows:
        return False, "Not listed", ""
    r = max(rows, key=lambda x: x.get("confidence_level") or 0)
    level, url = r.get("confidence_level") or 0, f"https://threatfox.abuse.ch/ioc/{r.get('id')}/"
    malware = clean(r.get("malware_printable"), 120)
    save_ioc(ctx, s.value, ioc_type=s.kind, malware=malware, label=r.get("threat_type_desc") or "", severity="high",
             confidence="high" if level >= 75 else "medium" if level >= 40 else "low", first=r.get("first_seen"),
             last=r.get("last_seen"), tags=r.get("tags") or [], url=url, payload=r)  # fmt: skip
    _mark(ctx, s, {"malware": malware, "confidence_level": level})
    return True, f"{malware or 'Malicious'}, confidence {level}%", url


def _urlhaus(ctx: Context, s: Subject, body: Any) -> Answer:
    if body.get("query_status") != "ok":
        return False, "Not listed", ""
    url = str(body.get("urlhaus_reference") or "https://urlhaus.abuse.ch/")
    malware = clean(body.get("signature"), 120)
    count = body.get("url_count")
    detail = f"{count} malware URLs" if count else clean(body.get("threat") or "Malware distribution", 80)
    save_ioc(ctx, s.value, ioc_type=s.kind, malware=malware, label=detail, confidence="high", severity="high",
             first=body.get("firstseen") or body.get("date_added"), tags=body.get("tags") or [], url=url,
             payload={k: body.get(k) for k in ("url_status", "threat", "signature", "url_count", "firstseen", "date_added")})  # fmt: skip
    _mark(ctx, s, {"listing": detail, "malware": malware})
    return True, f"{detail}{f', {malware}' if malware else ''}", url


def _bazaar(ctx: Context, s: Subject, body: Any) -> Answer:
    rows = body.get("data") if body.get("query_status") == "ok" else None
    if not isinstance(rows, list) or not rows:
        return False, "No sample", ""
    r, malware = rows[0], clean(rows[0].get("signature"), 120)
    url = f"https://bazaar.abuse.ch/sample/{r['sha256_hash']}/"
    save_ioc(ctx, s.value, ioc_type=s.kind, malware=malware, label=f"Malware sample ({r.get('file_type')})", confidence="high",
             severity="high", first=r.get("first_seen"), last=r.get("last_seen"), tags=r.get("tags") or [], url=url,
             payload={k: r.get(k) for k in ("sha256_hash", "file_name", "file_type", "signature", "tags")})  # fmt: skip
    _mark(ctx, s, {"malware": malware, "file_type": r.get("file_type")})
    return True, f"{malware or 'Unnamed'} sample, {clean(r.get('file_type'), 20)}", url


# ----------------------------------------------------------------------- shared context: OTX and MISP
def _attr(s: Subject) -> list[dict]:
    """The subject as a MISP attribute, so the event that names it is linked to it."""
    if s.kind == "cve":
        return [{"type": "vulnerability", "value": s.value}]
    kind = {"ipv4": "ip-dst", "ipv6": "ip-dst", "email": "email-src"}.get(s.kind, s.kind)
    return [] if s.kind in NAMES else [{"type": kind, "value": s.value, "to_ids": True}]


def _otx(ctx: Context, s: Subject, body: Any) -> Answer:
    pulses = (body.get("results") if s.kind in NAMES else (body.get("pulse_info") or {}).get("pulses")) or []
    if s.kind in NAMES:  # the text search is fuzzy; keep pulses that really name the subject
        key = slug(s.value)
        pulses = [p for p in pulses if key and (key == slug(p.get("adversary") or "") or key in slug(p.get("name") or ""))]
    if not pulses:
        return False, "No pulse", ""
    ids = [f"misp:otx-{p['id']}" for p in pulses[:10]]
    known = set(ctx.db.scalars(select(Campaign.external_id).where(Campaign.external_id.in_(ids))))
    lookup = _lookup(ctx)
    for p in pulses[:10]:
        if f"misp:otx-{p['id']}" in known:
            continue  # the scheduled sync stored this pulse with all its indicators
        families = [m.get("display_name") if isinstance(m, dict) else m for m in p.get("malware_families") or []]
        tags = [f'misp-galaxy:threat-actor="{p["adversary"]}"'] if p.get("adversary") else []
        tags += [f'misp-galaxy:malpedia="{m}"' for m in families if m]
        save_misp_event(ctx, {"uuid": f"otx-{p['id']}", "info": p.get("name"), "date": (p.get("created") or "")[:10],
                              "timestamp": p.get("modified"), "Tag": [{"name": t} for t in tags], "Attribute": _attr(s),
                              "threat_level_id": 2, "Orgc": {"name": (p.get("author") or {}).get("username")
                                                             if isinstance(p.get("author"), dict) else p.get("author_name")}},
                        f"https://otx.alienvault.com/pulse/{p['id']}", lookup)  # fmt: skip
    return True, clean(f"{len(pulses)} pulses, newest: {pulses[0].get('name')}", 200), f"https://otx.alienvault.com/pulse/{pulses[0]['id']}"


def _otx_request(s: Subject, endpoint: str, key: str) -> dict[str, Any]:
    p = urlsplit(endpoint)
    base, headers = f"{p.scheme}://{p.netloc}/api/v1", {"X-OTX-API-KEY": key}
    if s.kind in NAMES:
        return {"url": f"{base}/search/pulses", "params": {"q": s.value, "limit": 10, "sort": "-modified"}, "headers": headers}
    section = "cve" if s.kind == "cve" else "file" if s.kind in HASHES else {v: k for k, v in _OTX_TYPES.items() if k != "hostname"}[s.kind].replace("URL", "url")
    return {"url": f"{base}/indicators/{section}/{quote(s.value, safe='')}/general", "headers": headers}


def _misp(ctx: Context, s: Subject, body: Any) -> Answer:
    rows = body.get("response") or []
    lookup, base = _lookup(ctx), ctx.source.endpoint.rstrip("/")
    for r in rows:
        save_misp_event(ctx, r["Event"], f"{base}/events/view/{r['Event'].get('id')}", lookup)
    if not rows:
        return False, "No event", ""
    return True, clean(f"{len(rows)} events, first: {rows[0]['Event'].get('info')}", 200), f"{base}/events/view/{rows[0]['Event'].get('id')}"


# ----------------------------------------------------------------------- ransomware groups
def _ransomware(ctx: Context, s: Subject, body: Any) -> Answer:
    try:
        rows = [r for r in rl_rows(body) if r.get("victim") and slug(r.get("group") or "") == slug(s.value)]
    except ConnectorError:
        rows = []
    if not rows:
        return False, "No claim", ""
    rows.sort(key=lambda r: str(r.get("discovered") or ""), reverse=True)
    g = _group(ctx, rows[0]["group"])
    ctx.known("victim", [_victim_id(r) for r in rows[:VICTIMS]])
    for r in rows[:VICTIMS]:
        _save_victim(ctx, r, g)
    ctx.settle()
    batch = RelationBatch(ctx.db)
    for v in _group_victims(ctx, [_victim_id(r) for r in rows[:VICTIMS]]):
        batch.add(("victim", v.id), ("ransomware_group", g.id), "claimed-by", "leak_site_claim", "medium" if v.press else "low",
                  source=v.source_key, url=v.source_url, excerpt=f"{g.name} lists {v.victim} as a victim", published=v.observed_at)  # fmt: skip
    batch.flush()
    newest = parse_dt(rows[0].get("discovered"))
    return True, f"{len(rows):,} leak-site claims, newest {newest:%d %b %Y}" if newest else f"{len(rows):,} leak-site claims", f"https://www.ransomware.live/group/{quote(g.name)}"


def _group_victims(ctx: Context, ids: list[str]):
    return ctx.db.scalars(select(RansomwareVictim).where(RansomwareVictim.external_id.in_(ids)))


# ----------------------------------------------------------------------- dispatch
def _bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"} if key else {}


def _origin(endpoint: str) -> str:
    p = urlsplit(endpoint)
    return f"{p.scheme}://{p.netloc}"


def _urlhaus_request(s: Subject, endpoint: str, key: str) -> dict[str, Any]:
    path, name = ("url", "url") if s.kind == "url" else ("payload", f"{s.kind}_hash") if s.kind in HASHES else ("host", "host")
    return {"url": f"{_origin(endpoint)}/v1/{path}/", "method": "POST", "data": {name: s.value}, "headers": {"Auth-Key": key}}


def _ransomware_request(s: Subject, endpoint: str, key: str) -> dict[str, Any]:
    base = endpoint.rstrip("/")
    if key:
        return {"url": f"{base}/victims/", "params": {"group": s.value}, "headers": rl_headers(key)}
    return {"url": f"{base}/groupvictims/{quote(s.value, safe='')}"}


def _threatfox_request(s: Subject, endpoint: str, key: str) -> dict[str, Any]:
    query = {"query": "search_hash", "hash": s.value} if s.kind in HASHES else {"query": "search_ioc", "search_term": s.value}
    return {"url": endpoint, "method": "POST", "json": query, "headers": {"Auth-Key": key}}


def _misp_request(s: Subject, endpoint: str, key: str) -> dict[str, Any]:
    term = {"eventinfo": f"%{s.value}%"} if s.kind in NAMES else {"value": s.value}
    return {"url": f"{endpoint.rstrip('/')}/events/restSearch", "method": "POST",
            "json": {"returnFormat": "json", "limit": 10, "published": True, **term},
            "headers": {"Authorization": key, "Accept": "application/json"}}  # fmt: skip


HANDLERS: dict[str, Handler] = {  # keyed by source kind; NVD first, because EPSS and advisories attach to its record
    "nvd": Handler(lambda s, e, k: {"url": e, "params": {"cveId": s.value}, "headers": {"apiKey": k} if k else {}}, _nvd, ("cve",)),
    "epss": Handler(lambda s, e, k: {"url": "https://api.first.org/data/v1/epss", "params": {"cve": s.value}}, _epss, ("cve",)),
    "ghsa": Handler(lambda s, e, k: {"url": e, "params": {"cve_id": s.value},
                                     "headers": {"Accept": "application/vnd.github+json", **_bearer(k)}}, _ghsa, ("cve",)),
    "osv": Handler(lambda s, e, k: {"url": f"{e.rstrip('/')}/{s.value}"}, _osv, ("cve",)),
    "vulncheck": Handler(lambda s, e, k: {"url": e, "params": {"cve": s.value}, "headers": _bearer(k)}, _vulncheck, ("cve",)),
    "isc": Handler(lambda s, e, k: {"url": f"{_origin(e)}/api/ip/{s.value}?json"}, _isc, ("ipv4",)),
    "abuseipdb": Handler(lambda s, e, k: {"url": f"{e.rsplit('/', 1)[0]}/check", "params": {"ipAddress": s.value, "maxAgeInDays": 90},
                                          "headers": {"Key": k, "Accept": "application/json"}}, _abuseipdb, IPS),
    "virustotal": Handler(lambda s, e, k: {"url": f"{e.rstrip('/')}/{_VT[s.kind]}/{s.value}", "headers": {"x-apikey": k}},
                          _virustotal, tuple(_VT)),
    "threatfox": Handler(_threatfox_request, _threatfox, ("ipv4", "domain", "url", *HASHES)),
    "urlhaus": Handler(_urlhaus_request, _urlhaus, ("ipv4", "domain", "url", "md5", "sha256")),
    "bazaar": Handler(lambda s, e, k: {"url": e, "method": "POST", "data": {"query": "get_info", "hash": s.value},
                                       "headers": {"Auth-Key": k}}, _bazaar, HASHES),
    "ransomware_live": Handler(_ransomware_request, _ransomware, ("actor", "name")),
    "otx": Handler(_otx_request, _otx, ("cve", *IPS, "domain", "url", *HASHES, *NAMES)),
    "misp": Handler(_misp_request, _misp, ("cve", *IPS, "domain", "url", "email", *HASHES, *NAMES)),
}  # fmt: skip


def plan(db: Session, subject: Subject) -> list[tuple[IntelligenceSource, str | None]]:
    """Connectors that can answer about the subject, each with the reason it cannot be asked now, if any."""
    if subject.kind in IPS and not ipaddress.ip_address(subject.value).is_global:
        return []  # an internal address means nothing to an outside service and must not leave the network
    rows = db.scalars(select(IntelligenceSource).where(IntelligenceSource.kind.in_(HANDLERS))).all()
    order = list(HANDLERS)
    if subject.kind in NAMES and not _known_group(db, subject):
        rows = [r for r in rows if r.kind != "ransomware_live"]  # it answers about group names only
    return [(r, missing_setup(r) or (None if r.enabled else "The source is turned off"))
            for r in sorted(rows, key=lambda r: order.index(r.kind)) if subject.kind in HANDLERS[r.kind].kinds]  # fmt: skip


def _known_group(db: Session, s: Subject) -> bool:
    return db.scalar(select(RansomwareGroup.id).where(RansomwareGroup.slug == slug(s.value))) is not None


def look_up(db: Session, subjects: list[Subject]) -> list[dict[str, Any]]:
    """Ask all configured connectors about the subjects. Every connector gets a result, also when it could not be asked."""
    results, todo = [], []
    for s in subjects:
        for source, problem in plan(db, s):
            entry = {"source": source.name, "source_key": source.key, "subject": s.value, "status": "skipped",
                     "detail": problem or "", "url": "", "at": now().isoformat()}  # fmt: skip
            results.append(entry)
            if problem is None:
                key = decrypt(source.api_key_enc) or ""
                request = HANDLERS[source.kind].request(s, source.endpoint, key)
                if source.kind == "misp":
                    request["verify"] = source.config.get("verify_tls", True)
                todo.append((entry, source.id, s, key, request))
    db.commit()  # no transaction stays open while the network is slow

    def ask(job: tuple) -> tuple[Any, str | None]:
        entry, _id, _s, key, request = job
        try:
            return fetch(timeout=25, retries=2, max_bytes=20 * 1024 * 1024, **request).json(), None
        except FetchError as exc:
            if "HTTP 404" in str(exc):
                return None, None
            return None, safe_message(exc, key or None)
        except ValueError:
            return None, f"{entry['source']} did not return JSON"

    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(ask, todo))
    for (entry, source_id, s, key, _request), (body, error) in zip(todo, answers, strict=True):
        if error or body is None:
            entry.update(status="error" if error else "not_found", detail=error or "No record")
            continue
        entry.update(_store(db, source_id, s, key, body))
    for s in subjects:
        _relate(db, s)
    return results


def _store(db: Session, source_id: int, s: Subject, key: str, body: Any) -> dict[str, Any]:
    """Save one answer. A scheduled sync may write the same rows at that moment, so a collision is tried again."""
    problem = ""
    for _attempt in range(2):
        try:
            db.execute(text("SET LOCAL lock_timeout = '10s'"))
            source = db.get(IntelligenceSource, source_id)
            ctx = Context(db, source, key or None)
            found, detail, url = HANDLERS[source.kind].save(ctx, s, body)
            ctx.commit()
            return {"status": "found" if found else "not_found", "detail": detail, "url": url}
        except DBAPIError:
            db.rollback()
            problem = "The answer arrived, but another synchronization was writing the same records"
        except ConnectorError as exc:
            db.rollback()
            return {"status": "error", "detail": safe_message(exc, key or None)}
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
            db.rollback()
            log.warning("unexpected lookup answer", extra={"source_id": source_id, "error": type(exc).__name__})
            return {"status": "error", "detail": "The source answered in an unexpected format"}
    return {"status": "error", "detail": problem}


def _relate(db: Session, s: Subject) -> None:
    """Apply the correlation rules to the subject right away instead of waiting for the next correlation run."""
    if s.kind in NAMES:
        return
    batch = RelationBatch(db)
    if s.kind == "cve":
        source = db.scalar(select(IntelligenceSource).where(IntelligenceSource.kind == "nvd"))
        apply_flags(Context(db, source, None), s.value)
        correlate_vulnerabilities(db, batch, s.value)
    else:
        correlate_indicators(db, batch, s.value)
    batch.flush()
    db.commit()


__all__ = ["Subject", "look_up", "plan"]
