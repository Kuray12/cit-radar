"""Ransomware, phishing, incident, news and IOC connectors."""

import csv
import gzip
import io
import ipaddress
import re
from datetime import timedelta
from typing import Any
from urllib.parse import quote

import feedparser
from sqlalchemy import select, text

from app.db import now
from app.ingest.base import (
    ConnectorError,
    Context,
    clean,
    country_code,
    csv_rows,
    cves_in,
    digest,
    host_of,
    not_future,
    parse_dt,
    slug,
)
from app.intel.relations import RelationBatch
from app.models import (
    CyberIncident,
    Ioc,
    NewsArticle,
    PhishingIndicator,
    RansomwareGroup,
    RansomwareVictim,
    Vulnerability,
)
from app.net import FetchError

# ----------------------------------------------------------------------- ransomware.live
RL = "https://api.ransomware.live/v2"
RL_PRO = "https://api-pro.ransomware.live"  # needs a key, and adds indicators, exploited CVEs and a longer history
RL_ENDPOINTS = {"ransomware_live": (RL, RL_PRO), "cyberattacks": (f"{RL}/recentcyberattacks", f"{RL_PRO}/press/recent")}
GROUPS_PER_SYNC = 40  # two requests each, below the limit of 60 a minute together with the lists
GROUP_REFRESH = timedelta(days=7)
HISTORY_MONTHS = 12


def rl_headers(key: str | None) -> dict[str, str]:
    return {"X-API-KEY": key, "Accept": "application/json"} if key else {}


def rl_rows(body: Any) -> list[dict]:
    """The public API answers with a list. API Pro wraps it, for example {"victims": [...]}."""
    if isinstance(body, dict):
        body = next((body[k] for k in ("victims", "groups", "press", "data", "results") if isinstance(body.get(k), list)), None)
    if not isinstance(body, list) or not all(isinstance(r, dict) for r in body):
        raise ConnectorError("ransomware.live returned an unexpected response")
    return body


def _group(ctx: Context, name: str) -> RansomwareGroup:
    name = clean(name, 120) or "unknown"
    row = ctx.db.scalar(select(RansomwareGroup).where(RansomwareGroup.slug == slug(name)))
    if row is None:
        row = RansomwareGroup(
            name=name, slug=slug(name), severity="high", confidence="medium", observed_at=now(), source_key=ctx.key,
            source_url=f"https://www.ransomware.live/group/{name}", search_text=name)  # fmt: skip
        ctx.db.add(row)
        ctx.db.flush()
    return row


def _texts(value: Any) -> set[str]:
    """All strings in a nested list or object."""
    if isinstance(value, str):
        return {clean(value, 120)} - {""}
    parts = value.values() if isinstance(value, dict) else value if isinstance(value, list) else []
    return {t for p in parts for t in _texts(p)}


def _save_group(ctx: Context, g: dict, name: str) -> None:
    tools = sorted({t for block in g.get("tools") or [] for t in _texts(list(block.values()) if isinstance(block, dict) else block)})
    ttps = [{"id": t.get("technique_id"), "name": t.get("technique_name"), "tactic": tac.get("tactic_name")}
            for tac in g.get("ttps") or [] if isinstance(tac, dict) for t in tac.get("techniques") or []]  # fmt: skip
    desc = clean(g.get("description"))
    # Leak-site onion addresses are deliberately not stored.
    ctx.save("ransomware_group", slug(name), {"slug": slug(name)},
             {"name": name, "description": desc, "tools": tools[:60], "ttps": ttps[:150], "severity": "high",
              "observed_at": not_future(parse_dt(g.get("added_date") or g.get("firstseen"))),
              "search_text": f"{name} {g.get('altname') or ''} {' '.join(tools)} {desc}"[:6000]},
             url=f"https://www.ransomware.live/group/{name}",
             payload={"name": name, "tools": tools, "ttps": ttps, "description": desc},
             fill_only=("observed_at",))  # fmt: skip


def group_indicators(body: Any) -> list[str]:
    """Indicator values in the answer of /iocs/{group}, which sorts them by type. Onion addresses are left out."""
    out: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            hit = next((value[k] for k in ("value", "ioc", "indicator") if isinstance(value.get(k), str)), None)
            for part in [hit] if hit else value.values():
                walk(part)
        elif isinstance(value, list):
            for part in value:
                walk(part)
        elif isinstance(value, str):
            text = re.sub(r"^hxxp", "http", value.strip(), flags=re.I).replace("[.]", ".")
            text = re.sub(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$", r"\1", text)
            if text and ".onion" not in text.lower() and ioc_type_of(text) in ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"):
                out.append(text)

    walk({k: v for k, v in body.items() if k not in ("client", "group", "description", "url", "permalink")} if isinstance(body, dict) else body)
    return list(dict.fromkeys(out))[:2000]


def _pro_group(ctx: Context, base: str, name: str) -> None:
    """Profile, exploited CVEs and indicators of one group."""
    path, url = quote(name, safe=""), f"https://www.ransomware.live/group/{quote(name)}"

    def ask(part: str) -> Any:
        try:
            return ctx.get(f"{base}/{part}/{path}", headers=rl_headers(ctx.api_key)).json()
        except FetchError as exc:
            if "HTTP 404" in str(exc):  # nothing is recorded about this group
                return {}
            raise

    detail = ask("groups")
    detail = detail.get("group") if isinstance(detail.get("group"), dict) else detail
    _save_group(ctx, detail, name)
    ctx.settle()
    group, batch = _group(ctx, name), RelationBatch(ctx.db)
    node = ("ransomware_group", group.id)
    for v in ctx.db.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(cves_in(*_texts(detail.get("vulnerabilities")))))):
        batch.add(node, ("vulnerability", v.id), "exploits", "cve_listed_by_source", "medium", source=ctx.key, url=url,
                  excerpt=f"{v.cve_id} is listed as exploited by {name}")  # fmt: skip
    found = [i for value in group_indicators(ask("iocs"))
             if (i := save_ioc(ctx, value, label=f"Used by the ransomware group {name}", tags=["ransomware", name], url=url))]  # fmt: skip
    ctx.settle()
    for i in found:
        batch.add(("ioc", i.id), node, "indicates", "group_indicator", "medium", source=ctx.key, url=url,
                  excerpt=f"{i.value} is listed as an indicator of {name}")  # fmt: skip
    batch.flush()


def _pro_groups(ctx: Context, base: str) -> None:
    """Refresh the details of some groups in each run, the most active first, so that a run stays short."""
    done = dict(ctx.source.cursor.get("groups") or {})
    due = (now() - GROUP_REFRESH).isoformat()
    rows = ctx.db.scalars(select(RansomwareGroup.name).order_by(RansomwareGroup.last_seen.desc().nulls_last(), RansomwareGroup.name))
    for name in [n for n in rows if done.get(slug(n), "") < due][:GROUPS_PER_SYNC]:
        _pro_group(ctx, base, name)
        done[slug(name)] = now().isoformat()
        ctx.source.cursor = {**ctx.source.cursor, "groups": dict(done)}
        ctx.commit()


def sync_ransomware(ctx: Context) -> None:
    base, headers, pro = ctx.source.endpoint.rstrip("/"), rl_headers(ctx.api_key), bool(ctx.api_key)
    for g in rl_rows(ctx.get(f"{base}/groups", headers=headers).json()):
        name = clean(g.get("name") or g.get("group"), 120)
        if name and pro:
            _group(ctx, name)  # the list has names only
        elif name:
            _save_group(ctx, g, name)
    ctx.commit()
    t = now()
    # A new key also loads the months before, once.
    history = pro and not ctx.source.cursor.get("history")
    pictures = not ctx.source.cursor.get("screenshots")  # claims collected before screenshots were supported get theirs once
    asked: list[tuple[str, dict]] = [(f"{base}/victims/recent" if pro else f"{base}/recentvictims", {})]
    if ctx.first_sync or history or pictures:
        months = [t.replace(day=1, hour=0, minute=0, second=0, microsecond=0)]
        while len(months) < (HISTORY_MONTHS if pro else 2):
            months.insert(0, (months[0] - timedelta(days=1)).replace(day=1))
        if ctx.first_sync or history:
            ctx.coverage_from = months[0]
        asked = [(f"{base}/victims/", {"year": m.year, "month": f"{m.month:02d}"}) if pro else (f"{base}/victims/{m.year}/{m.month:02d}", {}) for m in months]
    for url, params in asked:
        rows = rl_rows(ctx.get(url, params=params, headers=headers, timeout=90).json())
        ctx.known("victim", [_victim_id(r) for r in rows])
        ctx.preload("victim", "external_id", [_victim_id(r) for r in rows])
        groups: dict[str, RansomwareGroup] = {}
        for r in rows:
            if not r.get("victim") or not r.get("group"):
                ctx.reject()
                continue
            g = groups.setdefault(slug(r["group"]), None) or _group(ctx, r["group"])
            groups[slug(r["group"])] = g
            _save_victim(ctx, r, g)
        ctx.commit()
    if history:
        ctx.new_ids.pop("victim", None)  # old claims are not news
        ctx.source.cursor = {**ctx.source.cursor, "history": t.isoformat()}
    if pictures:
        ctx.source.cursor = {**ctx.source.cursor, "screenshots": t.isoformat()}
    _count_victims(ctx)
    if pro:
        ctx.commit()
        _pro_groups(ctx, base)


def _count_victims(ctx: Context) -> None:
    ctx.db.execute(text(
        "UPDATE ransomware_groups g SET victim_count = s.n, first_seen = LEAST(g.first_seen, s.lo), "
        "last_seen = GREATEST(g.last_seen, s.hi) FROM (SELECT group_id, count(*) n, min(observed_at) lo, "
        "max(observed_at) hi FROM ransomware_victims GROUP BY group_id) s WHERE s.group_id = g.id"))  # fmt: skip


_ONION = re.compile(r"(?:https?://)?[a-z2-7]{16,56}\.onion\S*", re.I)


def _victim_url(r: dict) -> str:
    """Page of a claim on ransomware.live. It is the same in both APIs, so changing the API creates no duplicates."""
    for link in (r.get("permalink"), r.get("url")):
        if isinstance(link, str) and re.match(r"https?://(?:www\.)?ransomware\.live/", link):
            return link
    return f"https://www.ransomware.live/id/{r['id']}" if r.get("id") else ""


def _victim_id(r: dict) -> str:
    return (_victim_url(r) or f"{r.get('group')}:{r.get('victim')}:{str(r.get('discovered'))[:10]}")[:300]


# Only pictures of ransomware.live itself. The address is requested by the server later, so nothing else may pass.
SCREENSHOT = re.compile(r"https://images\.ransomware\.live/(?!.*\.\.)[\w./%-]{1,200}\.(?:png|jpe?g|webp)", re.I)


def _screenshot(r: dict) -> str:
    link = r.get("screenshot")
    return link if isinstance(link, str) and SCREENSHOT.fullmatch(link) else ""


def _press(value: Any) -> list[dict]:
    rows = value if isinstance(value, list) else [value] if value else []
    out = []
    for r in rows:
        link = r.get("link") or r.get("url") if isinstance(r, dict) else r
        if isinstance(link, str) and link.startswith("http"):
            out.append({"url": link, "source": host_of(link)})
    return out


def _save_victim(ctx: Context, r: dict, g: RansomwareGroup) -> None:
    press = _press(r.get("press"))
    found = parse_dt(r.get("discovered")) or parse_dt(r.get("attackdate"))
    sector = clean(r.get("activity"), 80)
    victim = clean(r["victim"], 300)
    # Leak posts link to stolen data. Those links must not reach analysts or reports.
    desc = _ONION.sub("[leak link removed]", clean(r.get("description"), 1500))
    ctx.save(
        "victim", _victim_id(r), {"external_id": _victim_id(r)},
        {"victim": victim, "group_id": g.id, "domain": host_of(r.get("domain") or r.get("website") or ""),
         "country": country_code(r.get("country")), "sector": "" if sector == "Not Found" else sector,
         "description": desc, "attack_at": parse_dt(r.get("attackdate")), "press": press, "screenshot": _screenshot(r),
         # A leak-site post is only a claim. Press coverage makes it reported, never verified.
         "verification": "reported" if press else "unconfirmed", "confidence": "medium" if press else "low",
         "severity": "high", "observed_at": not_future(found),
         "search_text": f"{victim} {g.name} {r.get('domain') or r.get('website') or ''} {sector} {desc}"[:4000]},
        url=_victim_url(r) or "https://www.ransomware.live/",
        payload={"victim": victim, "group": r.get("group"), "domain": r.get("domain") or r.get("website") or "", "press": press,
                 "url": _victim_url(r), "screenshot": _screenshot(r), **{k: r.get(k) for k in ("country", "activity", "discovered", "attackdate")}},
        fill_only=("observed_at",),
    )  # fmt: skip


def sync_cyberattacks(ctx: Context) -> None:
    """Press-reported cyberattacks collected by ransomware.live."""
    rows = rl_rows(ctx.get(headers=rl_headers(ctx.api_key)).json())
    if ctx.first_sync:
        ctx.coverage_from = min((d for d in (parse_dt(r.get("added")) for r in rows) if d), default=None)
    for r in rows:
        victim = clean(r.get("victim") or r.get("title"), 300)
        link = r.get("url") or r.get("link") or ""
        if not victim:
            ctx.reject()
            continue
        title, summary = clean(r.get("title") or victim, 400), clean(r.get("summary") or r.get("description"), 2000)
        ext = next((x for x in (r.get("link"), r.get("permalink")) if isinstance(x, str) and "ransomware.live/" in x), None) or digest([victim, r.get("date")])
        # The two APIs may identify an entry differently. The article and the victim show that it is the same one.
        if link and (same := ctx.db.scalar(select(CyberIncident.external_id).where(
                CyberIncident.source_key == ctx.key, CyberIncident.source_url == link, CyberIncident.victim == victim).limit(1))):  # fmt: skip
            ext = same.removeprefix("rl:")
        ctx.save(
            "incident", ext, {"external_id": f"rl:{ext}"[:300]},
            {"kind": incident_kind(f"{title} {summary}") or "cyberattack", "title": title, "summary": summary,
             "victim": victim, "domain": host_of(r.get("domain") or r.get("website") or ""), "country": country_code(r.get("country")),
             "verification": "reported", "confidence": "medium", "severity": "medium",
             "occurred_at": parse_dt(r.get("date")),
             "observed_at": not_future(parse_dt(r.get("added") or r.get("date"))),
             "search_text": f"{victim} {title} {r.get('domain') or ''} {summary}"[:5000]},
            url=link,
            payload={k: r.get(k) for k in ("victim", "title", "country", "date", "added", "domain", "url", "link")},
            fill_only=("observed_at",),
        )  # fmt: skip


def sync_hibp(ctx: Context) -> None:
    rows = ctx.get().json()
    ctx.known("incident", [r["Name"] for r in rows])
    ctx.preload("incident", "external_id", [f"hibp:{r['Name']}" for r in rows])
    for r in rows:
        if r.get("IsFabricated") or r.get("IsRetired"):
            ctx.reject()
            continue
        verified, count = bool(r.get("IsVerified")), r.get("PwnCount") or 0
        title, summary = f"Data breach: {clean(r['Title'], 200)}", clean(r.get("Description"), 2500)
        ctx.save(
            "incident", r["Name"], {"external_id": f"hibp:{r['Name']}"},
            {"kind": "data_breach", "title": title, "summary": summary, "victim": clean(r["Title"], 200),
             "domain": host_of(r.get("Domain") or ""), "country": None,
             "verification": "verified" if verified else "unconfirmed", "confidence": "high" if verified else "low",
             "severity": "critical" if count >= 50_000_000 else "high" if count >= 1_000_000 else "medium",
             "occurred_at": parse_dt(r.get("BreachDate")), "observed_at": not_future(parse_dt(r.get("AddedDate"))),
             "records_affected": count, "data_classes": r.get("DataClasses") or [],
             "search_text": f"{title} {r.get('Domain')} {summary}"[:5000]},
            url=f"https://haveibeenpwned.com/Breach/{r['Name']}",
            payload={k: v for k, v in r.items() if k not in ("Description", "LogoPath")},
        )  # fmt: skip


# ----------------------------------------------------------------------- phishing
BRANDS: dict[str, tuple[str, ...]] = {
    "Microsoft": ("microsoft", "office365", "outlook", "onedrive", "sharepoint"),
    "Google": ("google", "gmail"), "Apple": ("apple", "icloud", "appleid"), "Amazon": ("amazon",),
    "PayPal": ("paypal",), "Facebook": ("facebook",), "Instagram": ("instagram",), "WhatsApp": ("whatsapp",),
    "Telegram": ("telegram",), "Netflix": ("netflix",), "DHL": ("dhl",), "FedEx": ("fedex",), "USPS": ("usps",),
    "InPost": ("inpost",), "Allegro": ("allegro",), "OLX": ("olx",), "Vinted": ("vinted",), "Booking.com": ("booking",),
    "LinkedIn": ("linkedin",), "Steam": ("steamcommunity", "steampowered"), "Roblox": ("roblox",),
    "Coinbase": ("coinbase",), "Binance": ("binance",), "MetaMask": ("metamask",), "Trezor": ("trezor",),
    "Ledger": ("ledger",), "DocuSign": ("docusign",), "Dropbox": ("dropbox",), "Adobe": ("adobe",),
    "OpenAI": ("openai", "chatgpt"), "Santander": ("santander",), "ING": ("ingbank",), "mBank": ("mbank",),
    "HSBC": ("hsbc",), "Chase": ("chasebank",), "Wells Fargo": ("wellsfargo",), "BCA": ("klikbca", "bcamobile"),
    "BRI": ("brimo", "bankbri"), "Mandiri": ("bankmandiri", "livinmandiri"), "BNI": ("bankbni",), "DANA": ("danaid",),
    "Shopee": ("shopee",), "Tokopedia": ("tokopedia",),
}  # fmt: skip
FINANCIAL_BRANDS = {
    "PayPal", "Santander", "ING", "mBank", "HSBC", "Chase", "Wells Fargo", "BCA", "BRI", "Mandiri", "BNI", "DANA",
    "Coinbase", "Binance", "MetaMask", "Trezor", "Ledger",
}  # fmt: skip


def detect_brand(host: str) -> str:
    """Brand whose name is a whole hostname token (short names) or part of one (seven letters or more)."""
    tokens = [t for t in re.split(r"[.\-_0-9]+", host) if t]
    joined = re.sub(r"[^a-z0-9.]", "", host)
    for brand, words in BRANDS.items():
        for w in words:
            if w in tokens or (len(w) >= 7 and w in joined):
                return brand
    return ""


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def save_phish(ctx: Context, value: str, *, seen=None, last=None, url="", verification="reported", brand="",
               status="active", ip=None, country=None, payload=None):  # fmt: skip
    value = clean(value, 2000)
    host = host_of(value)
    if not host or "." not in host:
        ctx.reject()
        return None
    first = not_future(parse_dt(seen))
    found = brand or detect_brand(host)
    ip = ip or (host if is_ip(host) else None)
    return ctx.save(
        "phishing", digest(value), {"value": value},
        {"indicator_type": "url" if "://" in value else "domain", "domain": host, "brand": found,
         "brand_basis": "source" if brand else "brand name in hostname" if found else "",
         "hosting_ip": ip, "hosting_country": country, "status": status, "verification": verification,
         "confidence": "high" if verification == "verified" else "medium",
         "severity": "high" if found in FINANCIAL_BRANDS else "medium", "first_seen": first,
         "last_seen": not_future(parse_dt(last), first), "observed_at": first, "sources": [ctx.key],
         "search_text": f"{value} {found}"[:2100]},
        url=url, payload=payload or {"value": value, "status": status, "verification": verification},
        owner=False, union=("sources",),
    )  # fmt: skip


def sync_openphish(ctx: Context) -> None:
    urls = [u.strip() for u in ctx.get().text.splitlines() if u.strip().startswith("http")]
    if not urls:
        raise ConnectorError("OpenPhish returned an empty feed")
    # The community feed has no timestamps, so first seen is when CIT RADAR first observed the URL.
    ctx.known("phishing", [digest(clean(u, 2000)) for u in urls])
    ctx.preload("phishing", "value", [clean(u, 2000) for u in urls])
    for u in dict.fromkeys(urls):
        save_phish(ctx, u, url="https://openphish.com/")


def sync_certpl(ctx: Context) -> None:
    since = parse_dt(ctx.source.cursor.get("until")) or now() - timedelta(days=30)
    rows = [r for r in ctx.get(timeout=120).json() if (parse_dt(r.get("InsertDate")) or since) > since]
    rows.sort(key=lambda r: r["InsertDate"])
    if len(rows) > 6000:
        rows = rows[-6000:]
    if ctx.first_sync and rows:
        ctx.coverage_from = parse_dt(rows[0]["InsertDate"])
    ctx.known("phishing", [digest(clean(r["DomainAddress"])) for r in rows])
    ctx.preload("phishing", "value", [clean(r["DomainAddress"]) for r in rows])
    for r in rows:
        save_phish(ctx, r["DomainAddress"], seen=r["InsertDate"], verification="verified",
                   url="https://cert.pl/en/warning-list/", payload=r,
                   status="inactive" if r.get("DeleteDate") else "active")  # fmt: skip
    if rows:
        ctx.source.cursor = {"until": rows[-1]["InsertDate"]}


def sync_phishtank(ctx: Context) -> None:
    url = f"{ctx.source.endpoint.rstrip('/')}/{ctx.api_key}/online-valid.json"
    rows = sorted(ctx.get(url, timeout=120).json(), key=lambda r: r["submission_time"], reverse=True)[:5000]
    for r in rows:
        detail = (r.get("details") or [{}])[0]
        save_phish(ctx, r["url"], seen=r.get("submission_time"), url=r.get("phish_detail_url", ""),
                   verification="verified" if r.get("verified") == "yes" else "reported",
                   brand="" if r.get("target") in ("Other", None) else clean(r["target"], 80),
                   ip=detail.get("ip_address"), country=country_code(detail.get("country")),
                   payload={k: r.get(k) for k in ("phish_id", "url", "verified", "online", "target")})  # fmt: skip


# ----------------------------------------------------------------------- IOCs
_HASH = {32: "md5", 40: "sha1", 64: "sha256"}


def ioc_type_of(value: str) -> str | None:
    v = value.strip()
    if is_ip(v):
        return "ipv6" if ":" in v else "ipv4"
    if re.fullmatch(r"[0-9a-fA-F]+", v) and len(v) in _HASH:
        return _HASH[len(v)]
    if re.match(r"https?://", v, re.I):
        return "url"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}", v):
        return "email"
    if re.fullmatch(r"(?=.{4,253}$)([a-zA-Z0-9_-]{1,63}\.)+[a-zA-Z]{2,63}", v):
        return "domain"
    return None


def save_ioc(ctx: Context, value: str, *, ioc_type=None, malware="", label="", confidence="medium",
             severity="medium", first=None, last=None, country=None, location_kind=None, asn="", tags=(),
             url="", reputation="malicious", payload=None) -> Ioc | None:  # fmt: skip
    value = clean(value, 2000).replace("[.]", ".")
    kind = ioc_type or ioc_type_of(value)
    if not value or not kind:
        ctx.reject()
        return None
    if kind in ("domain", "md5", "sha1", "sha256", "email"):
        value = value.lower()
    if kind in ("ipv4", "ipv6") and not (is_ip(value) and ipaddress.ip_address(value).is_global):
        ctx.reject()
        return None
    seen = not_future(parse_dt(first))
    tags = sorted({clean(t, 80) for t in tags if t})[:30]
    return ctx.save(
        "ioc", f"{kind}:{digest(value)}", {"ioc_type": kind, "value": value},
        {"malware": clean(malware, 120), "threat_label": clean(label, 200), "confidence": confidence,
         "severity": severity, "reputation": reputation, "country": country_code(country),
         "location_kind": location_kind, "asn": clean(asn, 160), "tags": tags, "sources": [ctx.key],
         "first_seen": seen, "last_seen": not_future(parse_dt(last), seen), "observed_at": seen,
         "search_text": f"{value} {malware} {label} {' '.join(tags)}"[:3000]},
        url=url,
        # Last-seen alone changes every poll; it is part of the payload so the row still refreshes.
        payload=payload or {"value": value, "malware": malware, "label": label, "last": str(last or "")},
        owner=False, union=("sources", "tags"),
    )  # fmt: skip


def sync_feodo(ctx: Context) -> None:
    for r in ctx.get().json():
        online = r.get("status") == "online"
        save_ioc(ctx, r["ip_address"], malware=r.get("malware", ""), label="Botnet C2 server", confidence="high",
                 severity="high" if online else "medium", first=r.get("first_seen"), last=r.get("last_online"),
                 country=r.get("country"), location_kind="hosting", tags=["botnet", "c2", r.get("status", "")],
                 asn=f"AS{r.get('as_number')} {r.get('as_name', '')}",
                 url=f"https://feodotracker.abuse.ch/browse/host/{r['ip_address']}/", payload=r)  # fmt: skip


def sync_isc(ctx: Context) -> None:
    for r in ctx.get().json():
        if not r.get("source"):
            continue
        # Targets are normalized as counts; the rank changes daily and is kept in the raw record.
        save_ioc(ctx, r["source"], label="Scanning source reported to DShield", confidence="medium",
                 severity="low", tags=["scanner"], location_kind="source_ip", reputation="suspicious",
                 url=f"https://isc.sans.edu/ipinfo/{r['source']}", payload=r)  # fmt: skip


def _auth(ctx: Context) -> dict:
    return {"Auth-Key": ctx.api_key or ""}


def sync_urlhaus(ctx: Context) -> None:
    body = ctx.get(headers=_auth(ctx)).json()
    if body.get("query_status") not in ("ok", "no_results"):
        raise ConnectorError(f"URLhaus: {clean(body.get('query_status'), 80)}")
    for r in body.get("urls") or []:
        save_ioc(ctx, r["url"], ioc_type="url", label=r.get("threat") or "malware distribution", confidence="high",
                 severity="high" if r.get("url_status") == "online" else "medium", first=r.get("date_added"),
                 tags=r.get("tags") or [], url=r.get("urlhaus_reference", ""),
                 payload={k: r.get(k) for k in ("url", "url_status", "threat", "tags", "date_added")})  # fmt: skip


def sync_threatfox(ctx: Context) -> None:
    days = 7 if ctx.first_sync else 1
    body = ctx.get(method="POST", json={"query": "get_iocs", "days": days}, headers=_auth(ctx)).json()
    if body.get("query_status") != "ok":
        raise ConnectorError(f"ThreatFox: {clean(body.get('query_status'), 80)}")
    for r in body.get("data") or []:
        value = r["ioc"]
        if r.get("ioc_type") == "ip:port":
            value = value.rsplit(":", 1)[0].strip("[]")
        level = r.get("confidence_level") or 0
        save_ioc(ctx, value, malware=r.get("malware_printable") or "", label=r.get("threat_type_desc") or "",
                 confidence="high" if level >= 75 else "medium" if level >= 40 else "low", severity="high",
                 first=r.get("first_seen"), last=r.get("last_seen"), tags=r.get("tags") or [],
                 url=f"https://threatfox.abuse.ch/ioc/{r.get('id')}/", payload=r)  # fmt: skip


def sync_bazaar(ctx: Context) -> None:
    body = ctx.get(method="POST", data={"query": "get_recent", "selector": "100"}, headers=_auth(ctx)).json()
    if body.get("query_status") != "ok":
        raise ConnectorError(f"MalwareBazaar: {clean(body.get('query_status'), 80)}")
    for r in body.get("data") or []:
        sha = r["sha256_hash"]
        save_ioc(ctx, sha, malware=r.get("signature") or "", label=f"Malware sample ({r.get('file_type')})",
                 confidence="high", severity="high", first=r.get("first_seen"), last=r.get("last_seen"),
                 tags=r.get("tags") or [], url=f"https://bazaar.abuse.ch/sample/{sha}/",
                 payload={k: r.get(k) for k in ("sha256_hash", "file_name", "file_type", "signature", "tags")})  # fmt: skip


def sync_abuseipdb(ctx: Context) -> None:
    body = ctx.get(params={"confidenceMinimum": 90, "limit": 1000},
                   headers={"Key": ctx.api_key or "", "Accept": "application/json"}).json()  # fmt: skip
    for r in body.get("data") or []:
        save_ioc(ctx, r["ipAddress"], label=f"Abuse confidence {r['abuseConfidenceScore']}%", confidence="high",
                 severity="medium", first=r.get("lastReportedAt"), last=r.get("lastReportedAt"),
                 country=r.get("countryCode"), location_kind="source_ip", tags=["abuse"],
                 url=f"https://www.abuseipdb.com/check/{r['ipAddress']}",
                 payload={"ip": r["ipAddress"], "score": r["abuseConfidenceScore"]})  # fmt: skip


def sync_virustotal(ctx: Context) -> None:
    """Enrich recent hashes, addresses and domains. The batch is small because public quotas are."""
    paths = {"ipv4": "ip_addresses", "ipv6": "ip_addresses", "domain": "domains",
             "md5": "files", "sha1": "files", "sha256": "files"}  # fmt: skip
    rows = ctx.db.scalars(
        select(Ioc).where(Ioc.ioc_type.in_(paths), ~Ioc.sources.any(ctx.key)).order_by(Ioc.observed_at.desc()).limit(4)
    ).all()
    for ioc in rows:
        try:
            body = ctx.get(f"{ctx.source.endpoint.rstrip('/')}/{paths[ioc.ioc_type]}/{ioc.value}",
                           headers={"x-apikey": ctx.api_key or ""}, retries=1).json()  # fmt: skip
        except FetchError as exc:
            if "HTTP 404" not in str(exc):
                raise
            ctx.reject()
            continue
        stats = body["data"]["attributes"].get("last_analysis_stats") or {}
        ctx.stats.fetched += 1
        ctx.stats.updated += 1
        ioc.sources = sorted({*ioc.sources, ctx.key})
        ioc.enrichment = [*ioc.enrichment, {"source": ctx.key, "at": now().isoformat(), "result": stats}]
        if stats.get("malicious", 0) >= 5:
            ioc.confidence = "high"


# ----------------------------------------------------------------------- news
CATEGORIES: list[tuple[str, str]] = [
    ("ransomware", r"ransomware|extortion gang|leak site"),
    ("phishing", r"phish|smishing|vishing|credential[- ]theft|social engineering"),
    ("data_breach", r"data breach|breach(ed|es)?\b|data leak|stolen data|exposed records"),
    ("ddos", r"\bddos\b|denial[- ]of[- ]service"),
    ("vulnerability", r"vulnerabilit|\bCVE-|zero[- ]day|0[- ]day|\bpatch(es|ed)?\b|\bRCE\b|\bflaws?\b|exploit"),
    ("malware", r"malware|trojan|botnet|backdoor|infostealer|stealer|spyware|rootkit|loader"),
    ("threat_actor", r"\bAPT\d*\b|state[- ]sponsored|nation[- ]state|espionage|threat actor|hacking group"),
    ("policy", r"\blaw\b|regulation|sanction|arrest|indict|sentenced|court|police"),
]
_INCIDENT = [
    ("ddos", r"\bddos attack|hit by (a )?ddos|\bddos\b.*(disrupt|outage|offline|knock)"),
    ("defacement", r"\bdeface(d|ment)"),
    ("data_breach", r"(confirms?|discloses?|reports?|suffers?|reveals?|says)\b.{0,60}\b(data )?breach|"
                    r"\bdata breach (at|affects|impacts|exposes|hits)|breach (exposes|affects|impacts)"),
    ("cyberattack", r"(hit|disrupted|crippled|struck|shut down) by (a |an )?(cyber ?attack|ransomware)|"
                    r"cyber ?attack (on|hits|disrupts|cripples|forces|against)"),
    ("botnet", r"\bbotnet\b.{0,80}(infect|compromis|hijack|target)|(infect|compromis|hijack).{0,80}\bbotnet"),
    ("exploitation", r"(actively|under active) exploit|exploited in (the wild|attacks|zero-day)|"
                     r"hackers (are )?(now )?exploit"),
]  # fmt: skip


def classify(value: str) -> str:
    return next((name for name, pattern in CATEGORIES if re.search(pattern, value, re.I)), "general")


def incident_kind(value: str) -> str | None:
    return next((name for name, pattern in _INCIDENT if re.search(pattern, value, re.I)), None)


def title_key(title: str) -> str:
    stop = {"a", "an", "the", "in", "on", "of", "to", "for", "and", "with", "by", "via", "is", "are", "new", "from"}
    return " ".join(sorted({w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in stop}))[:400]


def find_duplicate(recent: list[tuple[int, str]], key: str) -> int | None:
    words = set(key.split())
    if len(words) < 4:
        return None
    for ident, other in recent:
        o = set(other.split())
        if len(words & o) / len(words | o) >= 0.7:
            return ident
    return None


def sync_rss(ctx: Context) -> None:
    resp = ctx.get()
    feed = feedparser.parse(resp.content)
    if not feed.entries:
        raise ConnectorError("The feed has no entries or is not valid RSS/Atom")
    recent = [
        (i, k) for i, k in ctx.db.execute(
            select(NewsArticle.id, NewsArticle.title_key).where(
                NewsArticle.duplicate_of.is_(None), NewsArticle.source_key != ctx.key,
                NewsArticle.observed_at > now() - timedelta(days=5)))
    ]  # fmt: skip
    is_advisory = ctx.source.config.get("content") == "advisory"
    for e in feed.entries[:150]:
        link, title = e.get("link", ""), clean(e.get("title"), 400)
        if not link.startswith("http") or not title:
            ctx.reject()
            continue
        when = None
        for k in ("published_parsed", "updated_parsed"):
            if e.get(k):
                when = parse_dt("{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}".format(*e[k][:6]))
                break
        # Only an excerpt is kept. The full article stays with its publisher.
        full = clean(e.get("summary"), 6000)
        summary = full[:500].rsplit(" ", 1)[0] + "…" if len(full) > 500 else full
        key = title_key(title)
        cves = cves_in(title, full)
        category = "advisory" if is_advisory else classify(f"{title} {summary}")
        art = ctx.save(
            "news", link, {"url": link},
            {"title": title, "title_key": key, "summary": summary, "author": clean(e.get("author"), 120),
             "category": category, "cves": cves, "duplicate_of": find_duplicate(recent, key),
             "published_at": when, "observed_at": not_future(when), "severity": "info",
             "confidence": "high" if is_advisory else "medium",
             "search_text": f"{title} {summary} {' '.join(cves)}"[:4000]},
            url=link, payload={"title": title, "link": link, "published": str(when), "cves": cves},
        )  # fmt: skip
        kind = None if is_advisory or art is None or art.duplicate_of else incident_kind(title)
        if kind:
            ctx.save(
                "incident", link, {"external_id": f"news:{digest(link)}"},
                {"kind": kind, "title": title, "summary": summary, "verification": "reported",
                 "confidence": "medium", "severity": "high" if kind == "exploitation" else "medium",
                 "occurred_at": when, "observed_at": not_future(when), "search_text": f"{title} {summary}"},
                url=link, payload={"title": title, "link": link},
            )  # fmt: skip


# ----------------------------------------------------------------------- generic custom feeds
def _pick(row: dict, path: str) -> Any:
    value: Any = row
    for part in [p for p in path.split(".") if p]:
        value = value.get(part) if isinstance(value, dict) else None
    return value


def sync_generic(ctx: Context) -> None:
    """Custom JSON or CSV feed. The mapping says which field holds the indicator."""
    cfg = ctx.source.config
    headers = {cfg.get("auth_header") or "Authorization": ctx.api_key} if ctx.api_key else {}
    resp = ctx.get(headers=headers)
    if cfg.get("format") == "csv":
        rows: list = list(csv_rows(resp.text))
    else:
        try:
            body = resp.json()
        except ValueError as exc:
            raise ConnectorError("The response is not valid JSON") from exc
        rows = _pick(body, cfg["root"]) if cfg.get("root") else body
    if not isinstance(rows, list):
        raise ConnectorError("The feed is not a list; set the root path in the mapping")
    field = cfg.get("value_field") or "value"
    for r in rows[:20000]:
        r = r if isinstance(r, dict) else {field: r}
        value = _pick(r, field)
        if not value:
            ctx.reject()
            continue
        if cfg.get("entity") == "phishing":
            save_phish(ctx, str(value), seen=_pick(r, cfg.get("date_field") or ""), url=ctx.source.homepage)
        else:
            save_ioc(ctx, str(value), malware=str(_pick(r, cfg.get("malware_field") or "") or ""),
                     first=_pick(r, cfg.get("date_field") or ""), url=ctx.source.homepage)  # fmt: skip
    if rows and ctx.stats.rejected == ctx.stats.fetched:
        raise ConnectorError(f"No row had a usable '{field}' value")


# ----------------------------------------------------------------------- IP geolocation (DB-IP Lite)
def sync_geoip(ctx: Context) -> None:
    t = now()
    if ctx.source.cursor.get("month") == f"{t:%Y-%m}":
        geolocate(ctx.db)
        return
    data = gzip.decompress(ctx.get(ctx.source.endpoint.replace("{month}", f"{t:%Y-%m}"), timeout=120).content)
    rows = [r for r in csv.reader(io.StringIO(data.decode())) if len(r) == 3 and r[2] != "ZZ"]
    if len(rows) < 100_000:
        raise ConnectorError("DB-IP file is smaller than expected; the current table was kept")
    raw = ctx.db.connection().connection.cursor()
    raw.execute("TRUNCATE ip_country_ranges")
    with raw.copy("COPY ip_country_ranges (start_ip, end_ip, country) FROM STDIN") as copy:
        for r in rows:
            copy.write_row(r)
    ctx.stats.fetched = ctx.stats.created = len(rows)
    ctx.source.cursor = {"month": f"{t:%Y-%m}"}
    geolocate(ctx.db)


def geolocate(db) -> int:
    """Fill in the country of IP indicators. The location kind keeps saying what that country means."""
    lookup = (
        "(SELECT r.country FROM ip_country_ranges r WHERE r.start_ip <= {ip} AND family(r.start_ip) = family({ip}) "
        "ORDER BY r.start_ip DESC LIMIT 1)"
    )
    n = db.execute(text(
        "UPDATE iocs SET country = " + lookup.format(ip="value::inet")
        + ", location_kind = COALESCE(location_kind, 'hosting') "
        "WHERE country IS NULL AND ioc_type IN ('ipv4','ipv6') AND EXISTS (SELECT 1 FROM ip_country_ranges)"
    )).rowcount  # fmt: skip
    n += db.execute(text(
        "UPDATE phishing_indicators SET hosting_country = " + lookup.format(ip="hosting_ip")
        + " WHERE hosting_country IS NULL AND hosting_ip IS NOT NULL AND EXISTS (SELECT 1 FROM ip_country_ranges)"
    )).rowcount  # fmt: skip
    return n


__all__ = ["PhishingIndicator", "RansomwareVictim"]
