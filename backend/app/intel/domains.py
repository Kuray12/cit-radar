"""Domain monitoring: find registered names that resemble a customer's domain and collect what is publicly known about them.

DNS goes over HTTPS to two public resolvers, because office networks and providers often filter plain DNS or answer for
names that do not exist. A look-alike site gets one ordinary visit without data, and nothing it sends is executed.
"""

import html
import ipaddress
import logging
import random
import re
import string
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import httpx
from cryptography import x509
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db import now
from app.intel import lookalike, whois
from app.intel.assets import LEGAL
from app.models import Customer, CustomerDomain, DomainLookalike
from app.net import FetchError, ResolveError, check_url, make_client
from app.notify import notify

log = logging.getLogger("citradar.domains")
RESOLVERS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query")
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"
DETAILS = 400  # registered look-alikes that are examined per domain
WHOIS_AGE = timedelta(days=7)
_PARKED = re.compile(r"domain (?:name )?(?:is|may be) (?:for sale|parked)|buy this domain|parked (?:free|domain)|sedoparking|parkingcrew|hugedomains|afternic|dan\.com|bodis\.com|this domain is registered|domain ini dijual", re.I)
_LOGIN = re.compile(r"<input[^>]{0,400}type\s*=\s*[\"']?password", re.I)


# --------------------------------------------------------------------------- DNS
class Doh:
    """DNS over HTTPS. `ask` returns (code, records) and never raises; the code FAILED means that nobody answered."""

    def __init__(self) -> None:
        self.client = make_client(timeout=6)

    def ask(self, name: str, kind: str) -> tuple[str, list[str]]:
        wire = dns.message.make_query(name, kind).to_wire()
        code = "FAILED"
        for url in RESOLVERS:
            try:
                r = self.client.post(url, content=wire, headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"})
                if r.status_code != 200:
                    continue
                m = dns.message.from_wire(r.content)
            except (httpx.HTTPError, FetchError, dns.exception.DNSException, ValueError):
                continue
            code = dns.rcode.to_text(m.rcode())
            if code in ("NOERROR", "NXDOMAIN"):
                want = dns.rdatatype.from_text(kind)
                return code, [x.to_text() for rr in m.answer if rr.rdtype == want for x in rr]
        return code, []

    def addresses(self, host: str, _port: int = 0) -> list[str]:
        try:
            return [str(ipaddress.ip_address(host))]
        except ValueError:
            pass
        ips = self.ask(host, "A")[1] or self.ask(host, "AAAA")[1]
        if not ips:
            raise ResolveError(f"Cannot resolve {host}")
        return ips


def _records(doh: Doh, name: str) -> dict[str, Any]:
    mx = [x.split(maxsplit=1)[-1].rstrip(".").lower() for x in doh.ask(name, "MX")[1]]
    txt = [x.replace('" "', "").strip('"') for x in doh.ask(name, "TXT")[1]]
    policy = [x.replace('" "', "").strip('"') for x in doh.ask(f"_dmarc.{name}", "TXT")[1]]
    return {"a": doh.ask(name, "A")[1][:8], "aaaa": doh.ask(name, "AAAA")[1][:8], "ns": sorted(x.rstrip(".").lower() for x in doh.ask(name, "NS")[1])[:12],
            "mx": sorted(x for x in mx if x)[:8], "spf": next((x[:300] for x in txt if x.lower().startswith("v=spf1")), ""), "dmarc": next((x[:300] for x in policy if x.lower().startswith("v=dmarc1")), "")}  # fmt: skip


def _network(doh: Doh, ip: str) -> dict[str, str]:
    """Who runs the network of an address, from the DNS service of Team Cymru."""
    addr = ipaddress.ip_address(ip)
    if not addr.is_global:
        return {}
    rev = addr.reverse_pointer.rsplit(".", 2)[0]
    rows = doh.ask(f"{rev}.origin{'6' if addr.version == 6 else ''}.asn.cymru.com", "TXT")[1]
    if not rows:
        return {}
    parts = [x.strip() for x in rows[0].strip('"').split("|")]
    asn = parts[0].split()[0] if parts[0] else ""
    name = doh.ask(f"AS{asn}.asn.cymru.com", "TXT")[1] if asn.isdigit() else []
    owner = name[0].strip('"').split("|")[-1].strip() if name else ""
    return {"asn": f"AS{asn}" if asn else "", "network": parts[1] if len(parts) > 1 else "", "country": parts[2] if len(parts) > 2 else "", "owner": owner[:160]}


# --------------------------------------------------------------------------- website
def _certificate(resp: httpx.Response) -> dict[str, Any]:
    stream = resp.extensions.get("network_stream")
    ssl = stream.get_extra_info("ssl_object") if stream else None
    if ssl is None or not (der := ssl.getpeercert(True)):
        return {}
    try:
        c = x509.load_der_x509_certificate(der)

        def first(n: x509.Name, oid: x509.ObjectIdentifier) -> str:
            return next((str(a.value) for a in n.get_attributes_for_oid(oid)), "")

        o, cn = x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME
        try:
            names = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = []
        return {"issuer": " ".join(x for x in (first(c.issuer, o), first(c.issuer, cn)) if x)[:160], "subject": first(c.subject, cn)[:160], "names": names[:12],
                "from": c.not_valid_before_utc.isoformat(), "until": c.not_valid_after_utc.isoformat()}  # fmt: skip
    except ValueError:
        return {}


def _page(body: bytes, kind: str) -> str:
    charset = re.search(r"charset=[\"']?([\w-]+)", kind) or re.search(r"charset=[\"']?([\w-]+)", body[:2048].decode("latin-1"))
    try:
        return body.decode(charset[1] if charset else "utf-8", "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def _visit(doh: Doh, url: str) -> dict[str, Any]:
    hops, end, cert, server, target = [], time.monotonic() + 20, {}, "", url
    with make_client(timeout=8, verify=False, resolve=doh.addresses) as client:
        for _ in range(6):
            with client.stream("GET", target, headers={"User-Agent": BROWSER, "Accept": "text/html,*/*;q=0.8", "Accept-Language": "id,en;q=0.8"}) as r:
                if not hops:
                    cert, server = _certificate(r), r.headers.get("server", "")[:120]
                hops.append({"url": target[:400], "status": r.status_code})
                if r.is_redirect and len(hops) < 6 and time.monotonic() < end:
                    target = check_url(urljoin(target, r.headers.get("location", "")))
                    continue
                body = b""
                for part in r.iter_bytes():
                    body += part
                    if len(body) > 300_000 or time.monotonic() > end:
                        break
                page = _page(body, r.headers.get("content-type", "")).replace("\0", "")
                break
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    return {"status": hops[0]["status"], "final_status": hops[-1]["status"], "final_url": hops[-1]["url"], "hops": hops, "server": server, "certificate": cert,
            "title": " ".join(html.unescape(title[1]).split())[:200] if title else "", "page": page}  # fmt: skip


def website(doh: Doh, name: str, official: str, brands: list[str]) -> dict[str, Any]:
    """What a visitor of the site gets. HTTPS first, then HTTP."""
    error = ""
    for scheme in ("https", "http"):
        try:
            out = _visit(doh, f"{scheme}://{name}/")
        except (httpx.HTTPError, httpx.InvalidURL, FetchError, ValueError, OSError) as exc:
            error = type(exc).__name__
            continue
        page, host = out.pop("page"), (urlsplit(out["final_url"]).hostname or "").lower()
        # The site's own address is no mention of the brand.
        words = re.sub(r"\s+", " ", page.lower().replace(name, " ").replace(lookalike.display(name), " "))
        home = host == official or host.endswith(f".{official}")
        out |= {"scheme": scheme, "official": home and name != official, "login": bool(_LOGIN.search(page)), "parked": bool(_PARKED.search(page) or _PARKED.search(host)),
                "brand": [] if home else [b for b in brands if re.search(rf"(?<![a-z0-9]){re.escape(b)}(?![a-z0-9])", words)]}  # fmt: skip
        return out
    return {"status": None, "error": error}


def inspect(doh: Doh, name: str, official: str, brands: list[str], known: dict[str, Any] | None) -> dict[str, Any]:
    """Everything about one name. `known` is registration data that is still fresh."""
    records = _records(doh, name)
    ip = next(iter(records["a"] + records["aaaa"]), None)
    out = {"dns": records, "ip": ip, "hosting": _network(doh, ip) if ip else {}, "web": website(doh, name, official, brands) if ip else {"status": None, "error": "no address"}}
    if known:
        return out | {"whois": known}
    try:
        return out | {"whois": whois.registration(name) or {"error": "not in the registry"}}
    except FetchError as exc:
        return out | {"whois": {"error": str(exc)[:200]}}


# --------------------------------------------------------------------------- scan
def registered(doh: Doh, names: list[str]) -> tuple[set[str], set[str]]:
    """(registered names, names without a clear answer). Endings that answer for every name are left out."""
    noise = "".join(random.choices(string.ascii_lowercase, k=22))
    with ThreadPoolExecutor(24) as pool:
        ends = sorted({lookalike.split(n)[1] for n in names})
        wild = {e for e, (_c, r) in zip(ends, pool.map(lambda e: doh.ask(f"{noise}.{e}", "NS"), ends), strict=True) if r}
        asked = [n for n in names if lookalike.split(n)[1] not in wild]
        answers = list(zip(asked, pool.map(lambda n: doh.ask(n, "NS"), asked), strict=True))
    failed = {n for n, (c, _r) in answers if c == "FAILED"}
    if len(failed) * 5 > max(len(asked), 1):
        raise FetchError("The DNS resolvers cannot be reached. The server needs HTTPS access to cloudflare-dns.com or dns.google")
    return {n for n, (c, r) in answers if c == "NOERROR" and r}, {n for n, (c, _r) in answers if c not in ("NOERROR", "NXDOMAIN")}


def brands_of(customer: Customer, domain: str) -> list[str]:
    """Words that show a page is about the customer. Short names are left out: they occur everywhere."""
    label = lookalike.split(domain)[0]
    name = " ".join(re.sub(rf"{LEGAL}|[^\w\s]", " ", customer.name.lower()).split())
    return [x for x in dict.fromkeys([domain, name, label]) if len(x) > 4]


def _country(db: Session, ip: str | None, fallback: str) -> str | None:
    found = db.scalar(text("SELECT country FROM ip_country_ranges WHERE start_ip <= CAST(:ip AS inet) AND family(start_ip) = family(CAST(:ip AS inet)) "
                           "AND end_ip >= CAST(:ip AS inet) ORDER BY start_ip DESC LIMIT 1"), {"ip": ip}) if ip else None  # fmt: skip
    code = (found or fallback or "").strip().upper()
    return code if re.fullmatch(r"[A-Z]{2}", code) else None


def _date(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _listed(db: Session, names: list[str]) -> set[str]:
    """Names that a threat feed reports."""
    return set(db.scalars(text("SELECT domain FROM phishing_indicators WHERE domain = ANY(:n) UNION SELECT value FROM iocs WHERE ioc_type = 'domain' AND value = ANY(:n)"), {"n": names}))


def _store(db: Session, row: DomainLookalike, data: dict[str, Any], listed: set[str]) -> bool:
    """Save new facts. Returns whether the risk rose."""
    w, web = data["whois"], data["web"]
    if w.get("error") and row.data.get("whois", {}).get("created"):
        data["whois"] = w = row.data["whois"]  # an unreachable registry does not erase what is known
    row.registered_at, row.expires_at, row.registrar = _date(w.get("created")), _date(w.get("expires")), w.get("registrar", "")
    row.http_status, row.ip = web.get("status"), data["ip"]
    row.country = _country(db, data["ip"], data["hosting"].get("country", ""))
    before = lookalike.RISKS.get(row.risk, 0)
    row.risk, row.reasons = lookalike.rate(data, row.technique, row.registered_at, row.name in listed, now())
    row.data, row.checked_at = data, now()
    return lookalike.RISKS[row.risk] > before


def _whois_fresh(data: dict[str, Any], at: datetime | None) -> dict[str, Any] | None:
    w = data.get("whois") or {}
    return w if w and not w.get("error") and at and at > now() - WHOIS_AGE else None


def scan(db: Session, domain_id: int, stop: Callable[[], bool] = lambda: False) -> dict[str, Any]:
    d = db.get(CustomerDomain, domain_id)
    if d is None:
        return {"skipped": "deleted"}
    first, name, customer = d.checked_at is None, d.name, db.get(Customer, d.customer_id)
    brands, title = brands_of(customer, name), customer.name
    own = set(db.scalars(select(CustomerDomain.name).where(CustomerDomain.customer_id == d.customer_id)))
    d.status, d.attempted_at, d.error = "scanning", now(), ""
    db.commit()
    doh = Doh()
    try:
        names = {n: k for n, k in lookalike.variants(name).items() if n not in own}
        there, unclear = registered(doh, list(names))
    except FetchError as exc:
        d.status, d.error = "error", str(exc)[:300]
        db.commit()
        return {"error": d.error}
    d.candidates = len(names)
    rows = {x.name: x for x in db.scalars(select(DomainLookalike).where(DomainLookalike.domain_id == d.id))}
    for n in sorted(there, key=list(names).index):
        if n not in rows:
            rows[n] = DomainLookalike(domain_id=d.id, name=n, technique=names[n])
            db.add(rows[n])
        elif rows[n].gone_at:
            rows[n].gone_at, rows[n].status = None, "open"  # registered again, maybe by someone else
    for n, x in rows.items():
        if n not in there and n not in unclear and x.gone_at is None:
            x.gone_at = now()
    db.commit()

    order = {k: i for i, k in enumerate(names)}
    todo = sorted((x for n, x in rows.items() if x.gone_at is None and n in there), key=lambda x: (x.checked_at is not None, order.get(x.name, 9999)))[:DETAILS]
    jobs = [(None, name, _whois_fresh(d.profile, _date(d.profile.get("whois_at"))))]
    jobs += [(x.id, x.name, _whois_fresh(x.data, x.whois_at)) for x in todo]
    listed, by_id, rose = _listed(db, [x.name for x in todo]), {x.id: x for x in todo}, []
    db.commit()
    gate = threading.Event()

    def work(job: tuple[int | None, str, dict | None]) -> tuple[int | None, bool, dict | None]:
        if gate.is_set() or stop():
            return job[0], False, None
        try:
            return job[0], job[2] is None, inspect(doh, job[1], name, brands, job[2])
        except Exception:
            log.exception("cannot examine a look-alike domain")
            return job[0], False, None

    try:
        with ThreadPoolExecutor(8) as pool:
            for i, (key, fresh, data) in enumerate(pool.map(work, jobs), 1):
                if data is None:
                    continue
                if key is None:
                    d.profile = data | {"country": _country(db, data["ip"], data["hosting"].get("country", "")), "whois_at": now().isoformat() if fresh else d.profile.get("whois_at")}
                else:
                    x = by_id[key]
                    if fresh and not data["whois"].get("error"):
                        x.whois_at = now()
                    if _store(db, x, data, listed):
                        rose.append(x)
                if i % 10 == 0:
                    db.commit()
    except BaseException:
        gate.set()
        raise
    if stop():
        d.status = "pending"
        db.commit()
        return {"interrupted": True}
    d.status, d.checked_at = "ok", now()
    told = _tell(db, d, title, rose, first)
    db.commit()
    return {"candidates": len(names), "registered": len(there), "examined": len(todo), "notifications": told}


def _tell(db: Session, d: CustomerDomain, customer: str, rose: list[DomainLookalike], first: bool) -> int:
    """The first scan gives one summary. After that, every dangerous newcomer is reported."""
    link, n = f"/assets?customer={d.customer_id}&view=domains", 0
    bad = sorted((x for x in rose if x.risk in ("critical", "high") and x.status in ("open", "acknowledged")), key=lambda x: (-lookalike.RISKS[x.risk], x.name))
    if bad and (first or len(bad) > 5):
        n += notify(db, "domain", bad[0].risk, f"{len(bad)} dangerous look-alikes of {d.name} ({customer})", ", ".join(x.name for x in bad[:8]), link, f"domain:{d.id}:{now():%Y%m%d%H%M%S}", "assets.read", d.customer_id)
    else:
        for x in bad:
            facts = [f"registered {x.registered_at:%d %b %Y}" if x.registered_at else "", x.registrar, f"HTTP {x.http_status}" if x.http_status else "", x.country or ""]
            n += notify(db, "domain", x.risk, f"{x.name} resembles {d.name} of {customer}", ", ".join(f for f in facts if f), link, f"lookalike:{x.id}:{x.risk}:{x.first_seen:%Y%m%d}", "assets.read", d.customer_id)
    ends = _date((d.profile.get("whois") or {}).get("expires"))
    if ends and ends < now() + timedelta(days=30):
        n += notify(db, "domain", "high", f"The registration of {d.name} of {customer} ends on {ends:%d %b %Y}", "Renew it, otherwise someone else can register it.", link, f"domain-end:{d.id}:{ends:%Y%m%d}", "assets.read", d.customer_id)
    return n


def due(db: Session) -> list[int]:
    """Domains to scan again: once a day, one hour after a failure."""
    return list(db.scalars(select(CustomerDomain.id).where(
        CustomerDomain.attempted_at.is_(None) | (CustomerDomain.attempted_at < now() - timedelta(days=1))
        | ((CustomerDomain.status.in_(["error", "pending"])) & (CustomerDomain.attempted_at < now() - timedelta(hours=1)))).order_by(CustomerDomain.attempted_at.nulls_first())))  # fmt: skip
