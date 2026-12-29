"""Customer assets: recognise the product behind an asset and find the intelligence that matters to it.

An asset is "affected" only when a CVE record states a range that contains its version. Actors, campaigns and
incidents follow from evidence-backed relationships of such a CVE. Everything weaker is labelled as such.
"""

import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db import now
from app.ingest.base import ConnectorError, Context
from app.ingest.registry import missing_setup
from app.ingest.vulns import _save_nvd, apply_flags, normalize_nvd
from app.intel import score
from app.intel.serialize import title_of
from app.intel.versions import Verdict, comparable, evaluate
from app.models import INTEL_MODELS, AppSetting, Asset, AssetAlert, Customer, IntelligenceSource
from app.notify import notify
from app.security import decrypt

RECENT = timedelta(days=90)  # how far back a mere mention in news or incidents counts
SEVERITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
LINKED = ("actor", "campaign", "ransomware_group", "incident", "news")

# ----------------------------------------------------------------------- product names
# Different names of one product in CVE records.
_SAME = {
    "asa": "adaptivesecurityappliance", "securefirewalladaptivesecurityappliance": "adaptivesecurityappliance",
    "securefirewallthreatdefense": "firepowerthreatdefense", "vcenter": "vcenterserver", "esx": "esxi", "junos": "junosos",
    "netscalerapplicationdeliverycontroller": "netscaleradc", "applicationdeliverycontroller": "netscaleradc",
    "linuxkernel": "linux", "enterpriselinuxserver": "enterpriselinux", "ubuntulinux": "ubuntu", "debianlinux": "debian",
}  # fmt: skip
# Names of devices and the software they run: (pattern in the asset text, vendor, product name in CVE records).
_RUNS = [(re.compile(p, re.I), v, n) for p, v, n in [
    (r"\bforti\s?gate|\bfg[t-]?-?\d{2,4}[a-z]\b", "Fortinet", "FortiOS"), (r"\bpalo\s?alto\b|\bpa-\d{3,4}\b", "Palo Alto Networks", "PAN-OS"),
    (r"\bcatalyst\b|\bisr\s?\d|\basr\s?\d", "Cisco", "IOS XE"), (r"\bnexus\s?\d", "Cisco", "NX-OS"),
    (r"\basa\s?-?55|\bcisco asa\b", "Cisco", "Adaptive Security Appliance"), (r"\bfirepower\b|\bcisco ftd\b", "Cisco", "Firepower Threat Defense"),
    (r"\bmikro\s?tik\b|\brouter\s?board\b", "MikroTik", "RouterOS"), (r"\bjuniper\b|\bsrx\s?\d|\bmx\s?\d{2}|\bex\d{4}", "Juniper Networks", "Junos OS"),
    (r"\bcitrix adc\b", "Citrix", "NetScaler ADC"), (r"\bsophos xgs?\b", "Sophos", "Sophos Firewall"),
    (r"\baruba\b", "Hewlett Packard Enterprise", "ArubaOS"), (r"\bsonicwall\b(?!.*\bsma)", "SonicWall", "SonicOS"),
    (r"\bnginx\b", "F5", "NGINX Open Source"), (r"\bnginx plus\b", "F5", "NGINX Plus"), (r"\bmysql\b", "Oracle Corporation", "MySQL Server"),
    (r"\bconfluence\b", "Atlassian", "Confluence Data Center"), (r"\bconfluence\b", "Atlassian", "Confluence Server"),
    (r"\bjira\b", "Atlassian", "Jira Data Center"), (r"\bjira\b", "Atlassian", "Jira Server"), (r"\bweblogic\b", "Oracle Corporation", "WebLogic Server"),
    (r"\bzimbra\b", "Zimbra", "Zimbra Collaboration Suite"), (r"\bzimbra\b", "Synacor", "Zimbra Collaboration Suite"),
]]  # fmt: skip
# Words that name a kind of product. Alone they identify nothing, so the vendor has to be named too.
_GENERIC = {
    "server", "client", "agent", "gateway", "manager", "firewall", "router", "switch", "controller", "platform",
    "service", "services", "web", "portal", "mobile", "desktop", "core", "common", "system", "systems", "application",
    "app", "api", "plugin", "module", "engine", "console", "monitor", "analytics", "cloud", "enterprise", "network",
    "security", "office", "database", "access", "connect", "director", "center", "suite", "framework", "library",
    "kernel", "device", "devices", "motors", "business", "sites", "forms", "calendar", "storage", "backup", "virtual",
    "workspace", "dashboard", "admin", "administration", "support", "mail", "email", "messaging", "video", "camera",
    "printer", "phone", "ios", "data",
}  # fmt: skip
_DROP = re.compile(r"\([^)]*\)|\bfor (?:x64|x86|arm64|32-bit|64-bit)[\w -]*|\b(?:cumulative update|service pack|cu|sp)\s*\d+\b"
                   r"|\bversions?\b|\b(?:edition|rtm)\b|[™®©]", re.I)  # fmt: skip


def words(value: str) -> list[str]:
    return re.findall(r"[a-z]+|\d+", _DROP.sub(" ", value.lower().replace("_", " ")))


def squash(value: str) -> str:
    return "".join(words(value))


def _vendor_words(vendor: str) -> list[str]:
    return words(re.sub(r"\b(?:inc|corporation|corp|ltd|llc|gmbh|software foundation|foundation|project)\b\.?", " ", vendor.lower()))


def product_key(vendor: str, product: str) -> str:
    """The name without vendor, edition notes and spelling differences: "Cisco IOS XE Software" and "ios_xe" are both "iosxe"."""
    ws, vs = words(product), _vendor_words(vendor)
    for lead in (vs, vs[:1]):
        if lead and ws[: len(lead)] == lead and len(ws) > len(lead):
            ws = ws[len(lead) :]
            break
    if len(ws) > 1 and ws[-1] == "software":
        ws = ws[:-1]
    key = "".join(ws)
    return _SAME.get(key, key)


def product_keys(vendor: str, product: str) -> set[str]:
    """A record can name several products at once, such as "FortiOS, FortiProxy"."""
    parts = [p for p in re.split(r",|\band\b|/", product, flags=re.I) if len(squash(p)) >= 4]
    return {product_key(vendor, product)} | ({product_key(vendor, p) for p in parts} if len(parts) > 1 else set())


def same_vendor(a: str, b: str) -> bool:
    x, y = squash(a), squash(b)
    if x in ("", "na") or y in ("", "na"):
        return True  # the record does not say; the product name has to be enough
    first = _vendor_words(a)[:1], _vendor_words(b)[:1]
    return x.startswith(y) or y.startswith(x) or (first[0] == first[1] and len(first[0][0]) >= 4 if first[0] and first[1] else False)


@dataclass
class Product:
    key: str
    vendor: str
    product: str
    cves: int = 0
    names: Counter = field(default_factory=Counter)  # spelling in the records -> number of CVEs

    def out(self) -> dict[str, Any]:
        return {"key": self.key, "vendor": self.vendor, "product": self.product, "cves": self.cves}


Catalog = dict[str, list[Product]]
_cache: tuple[float, Catalog] | None = None


def catalog(db: Session, fresh: bool = False) -> Catalog:
    """Every product named in a stored CVE, grouped by key and vendor."""
    global _cache
    if not fresh and _cache and time.monotonic() - _cache[0] < 300:
        return _cache[1]
    out: Catalog = {}
    makers: set[str] = set()
    for vendor, product, n in db.execute(text(
        "SELECT p->>'vendor', p->>'product', count(*) FROM vulnerabilities, jsonb_array_elements(products) p "
        "GROUP BY 1, 2 ORDER BY (lower(p->>'vendor') = 'n/a'), 3 DESC")):
        first = (_vendor_words(vendor or "") or [""])[0]
        if (vendor or "").lower() != "n/a":
            makers.add(first)
        elif (named := words(product)[:1]) and named[0] in makers and len(named[0]) >= 4:
            vendor = named[0]  # "n/a" with "Cisco IOS XE": the product field names the vendor
        for key in product_keys(vendor or "", product):
            if len(key) < 2:
                continue
            group = out.setdefault(key, [])
            hit = next((g for g in group if same_vendor(g.vendor, vendor or "")), None)
            if hit is None:
                hit = Product(key, vendor or "", " ".join(_DROP.sub(" ", product.replace("_", " ")).split()).strip(" ,-"))
                group.append(hit)
            hit.cves += n
            hit.names[product] += n
    for group in out.values():
        group.sort(key=lambda g: -g.cves)
    _cache = (time.monotonic(), out)
    return out


def _grams(ws: list[str], size: int = 8) -> dict[str, tuple[int, int]]:
    return {"".join(ws[i:j]): (i, j) for i in range(len(ws)) for j in range(i + 1, min(i + size, len(ws)) + 1)}


def recognise(cat: Catalog, name: str, model: str = "") -> list[Product]:
    """Products that the asset text names. A name that several vendors use needs the vendor in the text as well."""
    asset = f"{name} {model}".strip()
    ws = words(asset)
    grams = _grams(ws)
    hits: list[tuple[int, int, Product]] = []
    for pattern, vendor, product in _RUNS:
        if m := pattern.search(asset):
            key = product_key(vendor, product)
            found = next((p for p in cat.get(key, []) if same_vendor(p.vendor, vendor)), Product(key, vendor, product))
            span = grams.get(squash(m[0]), (0, 1))
            hits.append((*span, found))
    for gram, (i, j) in grams.items():
        group = cat.get(_SAME.get(gram, gram), [])
        named = [p for p in group if (v := _vendor_words(p.vendor)) and v != ["n", "a"] and ("".join(v) in grams or v[0] in grams)]
        # The vendor's own name is no proof that the text names the vendor: "GitLab" by GitLab is a product name.
        if not named and group and not set(ws[i:j]) <= _GENERIC and len(gram) >= 3 and not gram.isdigit():
            total = sum(p.cves for p in group)
            named = group[:1] if group[0].cves >= max(2, 0.6 * total) else []
        hits += [(i, j, p) for p in named]
    longest = [(i, j, p) for i, j, p in hits if not any((a <= i and j <= b and (b - a) > (j - i)) for a, b, _ in hits)]
    return sorted({(p.key, p.vendor): p for _, _, p in longest}.values(), key=lambda p: -p.cves)[:6]


def search(cat: Catalog, query: str, limit: int = 12) -> list[Product]:
    ws = words(query)
    if not ws:
        return []
    whole = "".join(ws)
    found = [p for group in cat.values() for p in group if all(w in f"{squash(p.vendor)} {p.key}" for w in ws)]
    return sorted(found, key=lambda p: (p.key != whole, not p.key.startswith(whole), -p.cves))[:limit]


# ----------------------------------------------------------------------- CVE history of a product
def _nvd(db: Session) -> IntelligenceSource:
    source = db.scalar(select(IntelligenceSource).where(IntelligenceSource.kind == "nvd"))
    if source is None or not source.enabled or missing_setup(source):
        raise ConnectorError("The NVD source is turned off")
    return source


def _params(source: IntelligenceSource) -> dict[str, Any]:
    key = decrypt(source.api_key_enc)
    return {"headers": {"apiKey": key} if key else {}, "timeout": 90, "retries": 4}


def ask_nvd(db: Session, query: str) -> list[dict[str, Any]]:
    """Products that NVD knows under a name the stored records do not contain. Only the typed words are sent."""
    source = _nvd(db)
    ctx = Context(db, source, None)
    request = _params(source) | {"timeout": 25, "retries": 1}
    db.commit()  # no transaction stays open while the network is slow
    rows = ctx.get(params={"keywordSearch": " ".join(query.split())[:80], "resultsPerPage": 300}, **request).json()
    found: dict[str, Product] = {}
    ws = words(query)
    for row in rows.get("vulnerabilities") or []:
        for p in normalize_nvd(row["cve"])["products"]:
            key = product_key(p["vendor"], p["product"])
            if len(key) > 1 and any(w in f"{squash(p['vendor'])} {key}" for w in ws):
                found.setdefault(key, Product(key, p["vendor"], p["product"])).cves += 1
    return [p.out() for p in sorted(found.values(), key=lambda p: -p.cves)[:12]]


def _is(product: dict[str, Any], entry: dict[str, Any]) -> bool:
    vendor = entry["vendor"] if squash(entry["vendor"]) not in ("", "na") else product["vendor"]
    return product["key"] in product_keys(vendor, entry["product"]) and same_vendor(vendor, product["vendor"])


def _cpe_names(p: dict[str, Any], known: Product | None) -> list[str]:
    """Ways NVD may spell the product, the most used first."""
    names = [n for n, _ in known.names.most_common(6)] if known else []
    out: list[str] = ["netscaler_application_delivery_controller"] if p["key"] == "netscaleradc" else []
    for name in [*names, p["product"]]:
        plain = [w for w in re.findall(r"[a-z0-9.+-]+", _DROP.sub(" ", name.lower().replace("_", " "))) if w != "-"]
        lead = _vendor_words(p["vendor"])[:1]
        for ws in (plain[1:] if plain[:1] == lead and len(plain) > 1 else plain, plain):
            out += ["_".join(ws), "_".join(ws[:-1]) if ws[-1:] and re.fullmatch(r"\d{4}|software", ws[-1]) else "", "_".join([*ws, "software"])]
    return [n for n in dict.fromkeys(out) if len(n) > 1 and re.fullmatch(r"[a-z0-9_.+-]+", n)][:8]


def load_history(db: Session, product: dict[str, Any], pages: int = 6) -> dict[str, Any]:
    """Load the older CVEs of a product, because scheduled syncs keep only recent ones and the KEV catalog.

    The product name is all that leaves this installation; neither the customer nor the version is sent.
    """
    source, setting = _nvd(db), history_key(product["key"])
    ctx, request = Context(db, source, None), _params(source)
    pause = 0.7 if request["headers"] else 6.2
    known = next((p for p in catalog(db, fresh=True).get(product["key"], []) if same_vendor(p.vendor, product["vendor"])), None)
    seen = stored = 0
    asked = ""
    for asked in _cpe_names(product, known):
        start = total = 0
        for _page in range(pages):
            db.commit()
            body = ctx.get(params={"virtualMatchString": f"cpe:2.3:*:*:{asked}", "startIndex": start, "resultsPerPage": 2000}, **request).json()
            rows, total = [v["cve"] for v in body.get("vulnerabilities") or []], body.get("totalResults", 0)
            mine = [c for c in rows if any(_is(product, p) for p in normalize_nvd(c)["products"])]
            ctx.known("vulnerability", [c["id"] for c in mine])
            ctx.preload("vulnerability", "cve_id", [c["id"] for c in mine])
            for c in mine:
                _save_nvd(ctx, c)
            ctx.commit()
            seen, stored, start = seen + len(rows), stored + len(mine), start + len(rows)
            time.sleep(pause)
            if not rows or start >= total:
                break
        if stored:
            break
    apply_flags(ctx)
    if ctx.stats.created:  # scores are kept for known CVEs only, so they are loaded again
        db.execute(update(IntelligenceSource).where(IntelligenceSource.kind == "epss").values(last_attempt_at=None))
    db.merge(AppSetting(key=setting, value={"at": now().isoformat(), "cves": stored, "name": asked}))
    db.commit()
    return {"product": product["product"], "read": seen, "matching": stored, "created": ctx.stats.created}


def history_key(key: str) -> str:
    return f"asset_history:{key}"[:120]


def missing_history(db: Session) -> list[dict[str, Any]]:
    """Products of assets whose older CVEs were never loaded, for example because NVD was unreachable."""
    done = set(db.scalars(select(AppSetting.key).where(AppSetting.key.startswith("asset_history:"))))
    wanted = {p["key"]: p for products in db.scalars(select(Asset.products)) for p in products}
    return [p for k, p in wanted.items() if history_key(k) not in done]


# ----------------------------------------------------------------------- matching
@dataclass
class Finding:
    customer_id: int
    asset_id: int | None
    item_type: str
    item_id: int
    title: str
    state: str
    severity: str
    observed_at: datetime
    detail: dict[str, Any]
    is_kev: bool = False


LEGAL = r"\b(?:pt|tbk|persero|cv|ltd|limited|inc|incorporated|corp|corporation|co|company|llc|gmbh|plc|pte|sdn|bhd|group)\b|\([^)]*\)"


def company(value: str) -> str:
    """A company name without its legal form, to compare a customer with the names on leak sites."""
    v = re.sub(LEGAL, " ", value.lower())
    return re.sub(r"[\W_]+", "", v)


def _vulnerabilities(db: Session, assets: list[Asset], cat: Catalog) -> tuple[list[Finding], dict[int, str]]:
    """Compare the version of every asset with the ranges of the CVEs that name its product."""
    wanted: dict[str, list[tuple[Asset, str]]] = defaultdict(list)  # spelling in the records -> assets
    for a in assets:
        for p in a.products:
            for known in cat.get(p["key"], []):
                if same_vendor(known.vendor, p["vendor"]):
                    for name in known.names:
                        wanted[name].append((a, p["key"]))
    if not wanted:
        return [], {}
    best: dict[tuple[int, int], tuple[Verdict, Any]] = {}
    for row in db.execute(text(
        "SELECT v.id, v.cve_id, v.severity, v.is_kev, v.has_exploit, v.observed_at, v.epss_score, "
        "COALESCE(v.cvss_v3_score, v.cvss_v4_score) AS cvss, p AS product FROM vulnerabilities v, jsonb_array_elements(v.products) p "
        "WHERE p->>'product' = ANY(:names)"), {"names": list(wanted)}):
        for asset, key in wanted[row.product["product"]]:
            if not any(p["key"] == key and same_vendor(row.product["vendor"] or "", p["vendor"]) for p in asset.products):
                continue
            verdict = evaluate(asset.version, key, row.product)
            old = best.get((asset.id, row.id))
            if verdict and (old is None or (verdict.state == "affected" and old[0].state != "affected")):
                best[(asset.id, row.id)] = (verdict, row)
    out, vague = [], defaultdict(Counter)
    owner, sure = {a.id: a.customer_id for a in assets}, Counter()
    for (asset_id, _), (verdict, row) in best.items():
        sure[asset_id] += verdict.state == "affected"
        if verdict.state == "check":
            vague[asset_id][verdict.why] += 1
            # An unreadable range is worth a look only when the CVE is exploited or new; the rest would bury the real findings.
            if not (row.is_kev or (verdict.why == "no_range" and row.observed_at > now() - RECENT)):
                continue
        p = row.product
        out.append(Finding(owner[asset_id], asset_id, "vulnerability", row.id, row.cve_id, verdict.state, row.severity, row.observed_at, {
            "why": verdict.why, "product": f"{p['vendor']} {p['product']}".strip(), "range": verdict.spec, "cvss": row.cvss, "epss": row.epss_score,
            "exploit": row.has_exploit, "fixed": [f for f in p.get("fixed") or [] if comparable(f)][:6]}, row.is_kev))  # fmt: skip
    notes = {}
    for a in assets:
        # Worth telling only when the version itself is the problem, not when a single record is odd.
        why, n = max(vague[a.id].items(), key=lambda x: (x[0] != "no_range", x[1]), default=("", 0))
        notes[a.id] = why if why != "no_range" and n > sure[a.id] else ""
    return out, notes


def _linked(db: Session, found: list[Finding]) -> list[Finding]:
    """Actors, campaigns, groups, incidents and news tied by evidence to a CVE that concerns an asset."""
    by_cve: dict[int, list[Finding]] = defaultdict(list)
    for f in found:
        by_cve[f.item_id].append(f)
    if not by_cve:
        return []
    pairs = db.execute(text(
        "SELECT src_type AS kind, src_id AS other, dst_id AS cve, rel_type, basis, confidence FROM intelligence_relationships "
        "WHERE dst_type = 'vulnerability' AND src_type = ANY(:kinds) AND dst_id = ANY(:ids) UNION ALL "
        "SELECT dst_type, dst_id, src_id, rel_type, basis, confidence FROM intelligence_relationships "
        "WHERE src_type = 'vulnerability' AND dst_type = ANY(:kinds) AND src_id = ANY(:ids)"), {"kinds": list(LINKED), "ids": list(by_cve)}).all()  # fmt: skip
    links: dict[tuple[int, str, int], list[tuple[Finding, Any]]] = defaultdict(list)
    for r in pairs:
        for f in by_cve[r.cve]:
            links[(f.asset_id, r.kind, r.other)].append((f, r))
    objects = _objects(db, {(kind, other) for _, kind, other in links})
    out = []
    for (asset_id, kind, other), hits in links.items():
        obj = objects.get((kind, other))
        if obj is None or (kind == "news" and obj.observed_at < now() - RECENT):
            continue
        sure = [f for f, _ in hits if f.state == "affected"]
        use = sure or [f for f, _ in hits]
        top = max(use, key=lambda f: SEVERITY.get(f.severity, 0))
        out.append(Finding(top.customer_id, asset_id, kind, other, title_of(kind, obj), "affected" if sure else "check", top.severity,
                           obj.observed_at, {"why": "linked", "cves": sorted({f.title for f in use}, reverse=True)[:12], "basis": hits[0][1].basis,
                                             "relation": hits[0][1].rel_type}, any(f.is_kev for f in use)))  # fmt: skip
    return out


def _objects(db: Session, wanted: set[tuple[str, int]]) -> dict[tuple[str, int], Any]:
    out = {}
    for kind in {k for k, _ in wanted}:
        model = INTEL_MODELS[kind]
        out |= {(kind, o.id): o for o in db.scalars(select(model).where(model.id.in_([i for k, i in wanted if k == kind])))}
    return out


def _terms(asset: Asset) -> list[re.Pattern]:
    """Phrases that name the product in running text: the vendor with the product, or a product name that stands alone."""
    out = []
    names = {(p["vendor"], p["product"]) for p in asset.products}
    names |= {(v, m[0]) for pattern, v, _ in _RUNS if (m := pattern.search(f"{asset.name} {asset.model}"))}
    for vendor, product in names:
        ws = re.findall(r"[a-z0-9]+", _DROP.sub(" ", product.lower().replace("_", " ")))
        lead = _vendor_words(vendor)[:1]
        ws = ws[1:] if ws[:1] == lead and len(ws) > 1 else ws
        if not ws or ws == lead or not lead:
            continue
        phrase = r"[\s_-]*".join(map(re.escape, ws))
        alone = len("".join(ws)) >= 6 and not set(ws) <= _GENERIC
        out.append(re.compile(rf"\b{phrase}\b" if alone else rf"\b{re.escape(lead[0])}\b[\w\s]{{0,20}}\b{phrase}\b", re.I))
    return out


def _mentions(db: Session, assets: list[Asset], taken: set[tuple[int | None, str, int]]) -> list[Finding]:
    """Recent reports that name the product without a CVE. They are a hint to read, not a finding about the version."""
    terms = {a.id: _terms(a) for a in assets}
    if not any(terms.values()):
        return []
    rows = db.execute(text(
        "SELECT 'news' AS kind, id, title, title || ' ' || summary AS body, severity, observed_at FROM cybersecurity_news "
        "WHERE observed_at > :since AND duplicate_of IS NULL UNION ALL "
        "SELECT 'incident', id, title, title || ' ' || summary, severity, observed_at FROM cyber_incidents WHERE observed_at > :since UNION ALL "
        "SELECT 'campaign', id, name, name || ' ' || description, severity, observed_at FROM campaigns WHERE COALESCE(last_seen, observed_at) > :since"),
        {"since": now() - RECENT}).all()  # fmt: skip
    out = []
    for a in assets:
        for r in rows:
            if (a.id, r.kind, r.id) in taken:
                continue
            if hit := next((m for t in terms[a.id] if (m := t.search(r.body))), None):
                out.append(Finding(a.customer_id, a.id, r.kind, r.id, r.title, "mention", r.severity, r.observed_at,
                                   {"why": "mention", "text": hit[0]}))  # fmt: skip
    return out


def _claims(db: Session, customers: list[Customer]) -> list[Finding]:
    """Ransomware claims and incidents whose victim has the customer's name."""
    names: dict[str, list[Customer]] = defaultdict(list)
    for c in customers:
        if len(company(c.name)) >= 4:
            names[company(c.name)].append(c)
    if not names:
        return []
    rows = db.execute(text(
        "SELECT 'victim' AS kind, v.id, v.victim, g.name AS title, v.severity, v.observed_at, v.verification FROM ransomware_victims v "
        "JOIN ransomware_groups g ON g.id = v.group_id UNION ALL "
        "SELECT 'incident', id, victim, title, severity, observed_at, verification FROM cyber_incidents WHERE victim <> ''")).all()  # fmt: skip
    return [Finding(c.id, None, r.kind, r.id, f"{r.victim} ({r.title})" if r.kind == "victim" else r.title, "claim",
                    r.severity if SEVERITY.get(r.severity, 0) >= 4 else "high", r.observed_at,
                    {"why": "claim", "victim": r.victim, "verification": r.verification})
            for r in rows for c in names.get(company(r.victim), [])]  # fmt: skip


def _save(db: Session, found: list[Finding], assets: list[Asset], customers: list[Customer], whole: bool) -> list[int]:
    """Store the findings, close alerts that no longer hold, and return the alerts that are new or open again."""
    db.execute(text("CREATE TEMP TABLE IF NOT EXISTS _keep (id bigint) ON COMMIT DROP"))
    fresh: list[int] = []
    for i in range(0, len(found), 1000):
        rows = [{**f.__dict__} for f in found[i : i + 1000]]
        stmt = insert(AssetAlert).values(rows)
        again = AssetAlert.auto_closed.is_(True)
        stmt = stmt.on_conflict_do_update(
            index_elements=["customer_id", "asset_id", "item_type", "item_id"],
            set_={c: stmt.excluded[c] for c in ("title", "state", "severity", "is_kev", "detail", "observed_at")}
            | {"status": case((again, "open"), else_=AssetAlert.status), "auto_closed": False,
               "created_at": case((again, now()), else_=AssetAlert.created_at), "due_at": case((again, None), else_=AssetAlert.due_at),
               "resolution": case((again, ""), else_=AssetAlert.resolution)},
        ).returning(AssetAlert.id, AssetAlert.created_at)  # fmt: skip
        ids = db.execute(stmt).all()
        db.execute(text("INSERT INTO _keep SELECT unnest(CAST(:ids AS bigint[]))"), {"ids": [r.id for r in ids]})
        start = db.scalar(text("SELECT now()"))
        fresh += [r.id for r in ids if r.created_at >= start]
    scope = "(asset_id = ANY(:assets) OR (:whole AND asset_id IS NULL AND customer_id = ANY(:customers)))"
    db.execute(text(f"UPDATE asset_alerts SET status = 'resolved', auto_closed = true, handled_at = now(), handled_by = NULL "
                    f"WHERE {scope} AND status <> 'resolved' AND id NOT IN (SELECT id FROM _keep)"),
               {"assets": [a.id for a in assets], "customers": [c.id for c in customers], "whole": whole})  # fmt: skip
    return fresh


def _facts(a: AssetAlert) -> str:
    d = a.detail
    return ", ".join(x for x in (d.get("product") or ", ".join(d.get("cves", [])[:5]), f"CVSS {d['cvss']}" if d.get("cvss") else "", "CISA KEV" if a.is_kev else "",
                                 f"fixed: {' / '.join(d['fixed'][:3])}" if d.get("fixed") else "") if x)  # fmt: skip


def _tell(db: Session, ids: list[int], first: set[int]) -> int:
    """Notify about new alerts that are certain. One by one while they are few, otherwise as a summary per asset."""
    rows = db.execute(select(AssetAlert, Customer.name, Asset.name.label("asset")).join(Customer, Customer.id == AssetAlert.customer_id)
                      .outerjoin(Asset, Asset.id == AssetAlert.asset_id)
                      .where(AssetAlert.id.in_(ids), AssetAlert.state.in_(["affected", "claim"]), AssetAlert.status == "open")).all()  # fmt: skip
    groups: dict[tuple[int, int | None], list[Any]] = defaultdict(list)
    for r in rows:
        groups[(r.AssetAlert.customer_id, r.AssetAlert.asset_id)].append(r)
    n = 0
    for (customer_id, asset_id), hits in groups.items():
        link = f"/assets/alerts?customer={customer_id}" + (f"&asset={asset_id}" if asset_id else "")
        name, asset = hits[0][1], hits[0][2]
        top = max((r.AssetAlert.severity for r in hits), key=lambda s: SEVERITY.get(s, 0))
        if asset_id is None:
            for r in hits[:5]:
                a = r.AssetAlert
                n += notify(db, "asset", "critical", f"{name} is named in a reported attack", a.title, link, f"asset:{a.id}:{a.created_at:%Y%m%d%H%M%S}", "assets.read", customer_id)
        elif len(hits) > (1 if asset_id in first else 3):
            order = [r.AssetAlert for r in sorted(hits, key=lambda r: (r.AssetAlert.item_type != "vulnerability", -r.AssetAlert.is_kev, -SEVERITY.get(r.AssetAlert.severity, 0)))]
            worst = ", ".join([f"{order[0].title} ({_facts(order[0])})", *(a.title for a in order[1:5])])
            n += notify(db, "asset", top if top in SEVERITY else "info", f"{len(hits)} threats affect {asset} of {name}", worst, link,
                        f"asset:{asset_id}:{max(r.AssetAlert.id for r in hits)}:{now():%Y%m%d%H%M%S}", "assets.read", customer_id)  # fmt: skip
        else:
            for r in hits:
                a = r.AssetAlert
                n += notify(db, "asset", a.severity if a.severity in SEVERITY else "info", f"{a.title} affects {asset} of {name}",
                            _facts(a), link, f"asset:{a.id}:{a.created_at:%Y%m%d%H%M%S}", "assets.read", customer_id)  # fmt: skip
    return n


def match(db: Session, asset_id: int | None = None) -> dict[str, Any]:
    """Compare one asset, or all assets and customers, with the stored intelligence."""
    db.execute(text("SELECT pg_advisory_xact_lock(727003)"))  # an edit and a scheduled run must not write the same alerts at once
    assets = list(db.scalars(select(Asset).where(Asset.id == asset_id) if asset_id else select(Asset)))
    customers = list(db.scalars(select(Customer)))
    if not customers:
        return {"assets": 0}
    cat = catalog(db, fresh=True)
    for a in assets:
        if a.auto:
            products = [{"key": p.key, "vendor": p.vendor, "product": p.product} for p in recognise(cat, a.name, a.model)]
            if products != a.products:
                a.products = products
    db.flush()
    found, notes = _vulnerabilities(db, assets, cat)
    found += _linked(db, found)
    found += _mentions(db, assets, {(f.asset_id, f.item_type, f.item_id) for f in found})
    if asset_id is None:
        found += _claims(db, customers)
    first = {a.id for a in assets if a.scanned_at is None}
    fresh = _save(db, found, assets, customers, asset_id is None)
    for a in assets:
        db.execute(update(Asset).where(Asset.id == a.id).values(scanned_at=now(), version_note=notes.get(a.id, ""), updated_at=a.updated_at))
    score.set_deadlines(db)
    told = _tell(db, fresh, first)
    score.snapshot(db, sorted({a.customer_id for a in assets}) if asset_id else None)
    db.commit()
    return {"assets": len(assets), "alerts": len(found), "new": len(fresh), "notifications": told}
