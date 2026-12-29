"""Vulnerability connectors: NVD, CISA KEV, EPSS, GitHub Advisories, OSV, Exploit-DB, VulnCheck."""

import csv
import gzip
import io
import re
import time
from datetime import date, timedelta

from sqlalchemy import select, text, update
from sqlalchemy.dialects.postgresql import insert

from app.config import get_settings
from app.db import now
from app.ingest.base import ConnectorError, Context, clean, csv_rows, not_future, parse_dt, severity_from_score
from app.models import EpssScore, ExploitReference, IntelligenceSource, KevEntry, SourceRecord, Vulnerability
from app.net import FetchError

_NVD_FMT = "%Y-%m-%dT%H:%M:%S.000Z"


# ----------------------------------------------------------------------- NVD
def _metric(metrics: dict, *names: str) -> dict:
    for name in names:
        rows = metrics.get(name) or []
        if rows:
            return next((r for r in rows if r.get("type") == "Primary"), rows[0]).get("cvssData", {})
    return {}


MAX_RANGES = 500  # Cisco lists every affected release, and a version missing here would look safe
_HASH = re.compile(r"[0-9a-f]{12}")


def _affected_products(cve: dict) -> list[dict]:
    """Affected products from CNA data, or from CPE configurations for older records."""
    out: dict[tuple, dict] = {}

    def add(vendor, product, affected, fixed, safe=()):
        vendor, product = clean(vendor, 120), clean(product, 160)
        if not product or product == "n/a":
            return
        row = out.setdefault((vendor.lower(), product.lower()),
                             {"vendor": vendor, "product": product, "affected": [], "fixed": []})  # fmt: skip
        if affected and affected not in row["affected"] and len(row["affected"]) < MAX_RANGES:
            row["affected"].append(affected)
        if fixed and fixed not in row["fixed"] and len(row["fixed"]) < 20:
            row["fixed"].append(fixed)
        if safe:
            row["unaffected"] = list(dict.fromkeys([*row.get("unaffected", []), *safe]))[:40]

    for block in cve.get("affected") or []:
        for item in block.get("affectedData") or []:
            # "Affected by default": the list then names the safe versions, and without them the entry is misleading.
            safe = [clean(f"{v.get('version', '')} {'<' if v.get('lessThan') else '≤'} {v.get('lessThan') or v['lessThanOrEqual']}", 120)
                    for v in item.get("versions") or [] if v.get("status") == "unaffected" and (v.get("lessThan") or v.get("lessThanOrEqual"))
                    and not _HASH.search(v.get("version", ""))] if item.get("defaultStatus") == "affected" else []  # fmt: skip
            for v in item.get("versions") or [{}]:
                if v.get("status", item.get("defaultStatus")) not in ("affected", None):
                    continue
                version, below, upto = v.get("version", ""), v.get("lessThan"), v.get("lessThanOrEqual")
                spec = f"{version} < {below}" if below else f"{version} ≤ {upto}" if upto else version
                fixed = next((c.get("at") for c in v.get("changes") or [] if c.get("status") == "unaffected"), None)
                add(item.get("vendor"), item.get("product"), clean(spec, 120), clean(fixed or below or "", 80), safe)
    if not out:
        for conf in cve.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    parts = re.split(r"(?<!\\):", m.get("criteria", ""))
                    if not m.get("vulnerable") or len(parts) < 6:
                        continue
                    lo = m.get("versionStartIncluding") or m.get("versionStartExcluding") or ""
                    end_ex, end_in = m.get("versionEndExcluding"), m.get("versionEndIncluding")
                    spec = f"{lo} < {end_ex}" if end_ex else f"{lo} ≤ {end_in}" if end_in else parts[5]
                    add(parts[3].replace("_", " "), parts[4].replace("_", " ").replace("\\", ""),
                        spec.strip(), end_ex or "")  # fmt: skip
    return list(out.values())[:40]


def normalize_nvd(cve: dict) -> dict:
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    metrics = cve.get("metrics") or {}
    v3, v4 = _metric(metrics, "cvssMetricV31", "cvssMetricV30"), _metric(metrics, "cvssMetricV40")
    v2 = _metric(metrics, "cvssMetricV2")
    score = v3.get("baseScore") or v4.get("baseScore") or v2.get("baseScore")
    refs = [{"url": r["url"], "tags": r.get("tags") or []} for r in cve.get("references", []) if r.get("url")]
    products = _affected_products(cve)
    published = parse_dt(cve.get("published"))
    names = " ".join(f"{p['vendor']} {p['product']}" for p in products)
    return {
        "description": clean(desc),
        "status": cve.get("vulnStatus", ""),
        "cvss_v3_score": v3.get("baseScore"),
        "cvss_v3_vector": v3.get("vectorString"),
        "cvss_v4_score": v4.get("baseScore"),
        "cvss_v4_vector": v4.get("vectorString"),
        "severity": severity_from_score(score),
        "confidence": "high" if v3 or v4 else "medium",
        "cwes": sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                        if d.get("value", "").startswith("CWE-")}),
        "products": products,
        "references": refs[:60],
        "has_exploit": any("Exploit" in r["tags"] for r in refs),
        "published_at": published,
        "modified_at": parse_dt(cve.get("lastModified")),
        "observed_at": not_future(published),
        "search_text": f"{cve['id']} {names} {clean(desc)}"[:8000],
    }  # fmt: skip


def _save_nvd(ctx: Context, cve: dict) -> None:
    values = normalize_nvd(cve)
    if values["status"] == "Rejected":
        ctx.reject()
        return
    # An exploit already known from Exploit-DB must not be reset because NVD has no exploit reference.
    if not values["has_exploit"]:
        values.pop("has_exploit")
    # Part of the payload, so records stored before long lists and safe versions were kept are updated when they are read again.
    ranges = sum(len(p["affected"]) + len(p.get("unaffected", [])) for p in values["products"] if len(p["affected"]) > 20 or p.get("unaffected"))
    ctx.save("vulnerability", cve["id"], {"cve_id": cve["id"]}, values,
             url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
             payload={k: cve.get(k) for k in ("id", "published", "lastModified", "vulnStatus", "metrics",
                                              "weaknesses", "sourceIdentifier")}
             | ({"ranges": ranges} if ranges else {}))  # fmt: skip


def sync_nvd(ctx: Context) -> None:
    headers = {"apiKey": ctx.api_key} if ctx.api_key else {}
    pause = 0.7 if ctx.api_key else 6.2  # published limits: 50 or 5 requests in 30 seconds
    end = now()

    def pages(params: dict) -> None:
        start = 0
        while True:
            body = ctx.get(params={**params, "startIndex": start, "resultsPerPage": 2000}, headers=headers,
                           timeout=90, retries=4).json()  # fmt: skip
            rows = [v["cve"] for v in body.get("vulnerabilities", [])]
            ctx.known("vulnerability", [r["id"] for r in rows])
            ctx.preload("vulnerability", "cve_id", [r["id"] for r in rows])
            for cve in rows:
                _save_nvd(ctx, cve)
            ctx.commit()
            start += len(rows)
            if not rows or start >= body.get("totalResults", 0):
                return
            time.sleep(pause)

    since = parse_dt(ctx.source.cursor.get("modified_until"))
    if since is None or end - since > timedelta(days=119):
        # Newest first, so the dashboard is useful minutes before the backfill is complete.
        upper, begin = end, end - timedelta(days=min(get_settings().nvd_backfill_days, 119))
        ctx.coverage_from = begin
        while upper > begin:
            lower = max(upper - timedelta(days=3), begin)
            pages({"pubStartDate": lower.strftime(_NVD_FMT), "pubEndDate": upper.strftime(_NVD_FMT)})
            time.sleep(pause)
            upper = lower
        pages({"hasKev": ""})  # every CVE in CISA KEV, whatever its age
        # EPSS scores only known CVEs, so it must run again now that they exist.
        ctx.db.execute(update(IntelligenceSource).where(IntelligenceSource.kind == "epss").values(last_attempt_at=None))
    else:
        pages({"lastModStartDate": (since - timedelta(minutes=10)).strftime(_NVD_FMT),
               "lastModEndDate": end.strftime(_NVD_FMT)})  # fmt: skip
    ctx.source.cursor = {"modified_until": end.isoformat()}
    apply_flags(ctx)


def apply_flags(ctx: Context, cve: str | None = None) -> None:
    """Carry KEV and exploit facts over to CVEs that arrived after them."""
    one, args = (" AND v.cve_id = :cve", {"cve": cve}) if cve else ("", {})
    ctx.db.execute(text(
        "UPDATE vulnerabilities v SET is_kev = true FROM kev_entries k WHERE k.cve_id = v.cve_id AND NOT v.is_kev" + one), args)
    ctx.db.execute(text(
        "UPDATE vulnerabilities v SET has_exploit = true WHERE NOT has_exploit AND EXISTS "
        "(SELECT 1 FROM exploit_references e WHERE e.cve_id = v.cve_id)" + one), args)  # fmt: skip


# ----------------------------------------------------------------------- CISA KEV
def sync_kev(ctx: Context) -> None:
    rows = ctx.get(timeout=60).json().get("vulnerabilities")
    if not rows:
        raise ConnectorError("CISA KEV returned an empty catalog")
    existing = {k.cve_id: k for k in ctx.db.scalars(select(KevEntry))}
    ctx.known("vulnerability", [r["cveID"] for r in rows])
    ctx.preload("vulnerability", "cve_id", [r["cveID"].upper() for r in rows])
    for r in rows:
        cve = r["cveID"].upper()
        added = date.fromisoformat(r["dateAdded"])
        kev = existing.get(cve)
        if kev is None:
            kev = KevEntry(cve_id=cve)
            ctx.db.add(kev)
            ctx.new_ids.setdefault("kev", []).append(cve)
        kev.vendor, kev.product = clean(r.get("vendorProject"), 200), clean(r.get("product"), 200)
        kev.name = clean(r.get("vulnerabilityName"), 400)
        kev.description = clean(r.get("shortDescription"))
        kev.required_action = clean(r.get("requiredAction"))
        kev.date_added = added
        kev.due_date = date.fromisoformat(r["dueDate"]) if r.get("dueDate") else None
        kev.known_ransomware = r.get("knownRansomwareCampaignUse") == "Known"
        kev.notes = clean(r.get("notes"))
        products = [{"vendor": kev.vendor, "product": kev.product, "affected": [], "fixed": []}]
        ctx.save(
            "vulnerability", cve, {"cve_id": cve},
            {"is_kev": True, "description": kev.description, "products": products,
             "severity": "unrated", "confidence": "high", "observed_at": parse_dt(added),
             "search_text": f"{cve} {kev.vendor} {kev.product} {kev.name} {kev.description}"},
            url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cve}",
            payload=r, owner=False,
        )  # fmt: skip
    ctx.db.flush()
    apply_flags(ctx)


# ----------------------------------------------------------------------- EPSS
def sync_epss(ctx: Context) -> None:
    resp = ctx.get(timeout=120)
    raw = resp.content
    data = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
    head, _, body = data.decode().partition("\n")
    match = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", head)
    if not match:
        raise ConnectorError("EPSS file has no score_date header")
    score_date = date.fromisoformat(match.group(1))
    have = set(ctx.db.scalars(select(Vulnerability.cve_id)))
    rows = [
        {"cve_id": r["cve"], "score_date": score_date, "score": float(r["epss"]), "percentile": float(r["percentile"])}
        for r in csv.DictReader(io.StringIO(body))
        if r["cve"] in have
    ]
    ctx.stats.fetched = len(rows)
    for i in range(0, len(rows), 5000):
        stmt = insert(EpssScore).values(rows[i : i + 5000])
        ctx.db.execute(stmt.on_conflict_do_update(
            index_elements=["cve_id", "score_date"],
            set_={"score": stmt.excluded.score, "percentile": stmt.excluded.percentile}))  # fmt: skip
    changed = ctx.db.execute(text(
        "UPDATE vulnerabilities v SET epss_score = e.score, epss_percentile = e.percentile FROM epss_scores e "
        "WHERE e.cve_id = v.cve_id AND e.score_date = :d AND v.epss_score IS DISTINCT FROM e.score"),
        {"d": score_date}).rowcount  # fmt: skip
    ctx.stats.updated, ctx.stats.unchanged = changed, len(rows) - changed
    ctx.source.cursor = {"score_date": score_date.isoformat()}


# ----------------------------------------------------------------------- GitHub Security Advisories
def sync_ghsa(ctx: Context) -> None:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if ctx.api_key:
        headers["Authorization"] = f"Bearer {ctx.api_key}"
    since = parse_dt(ctx.source.cursor.get("updated_until"))
    started = now()
    if since:
        params = {"updated": f">={(since - timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}", "sort": "updated"}
    else:
        params = {"published": f">={(started - timedelta(days=30)).date()}", "sort": "published"}
    url, query = ctx.source.endpoint, {**params, "per_page": 100, "type": "reviewed"}
    for _page in range(30 if ctx.api_key else 12):
        resp = ctx.get(url, params=query, headers=headers)
        rows = resp.json()
        ctx.known("advisory", [r["ghsa_id"] for r in rows])
        ctx.preload("advisory", "ghsa_id", [r["ghsa_id"] for r in rows])
        for r in rows:
            _save_ghsa(ctx, r)
        ctx.commit()
        nxt = re.search(r'<([^>]+)>;\s*rel="next"', resp.headers.get("link", ""))
        if not nxt:
            break
        url, query = nxt.group(1), None
        time.sleep(0.5)
    ctx.source.cursor = {"updated_until": started.isoformat()}


def _save_ghsa(ctx: Context, r: dict) -> None:
    if r.get("withdrawn_at"):
        ctx.reject()
        return
    packages = [
        {"ecosystem": (v.get("package") or {}).get("ecosystem", ""), "name": (v.get("package") or {}).get("name", ""),
         "vulnerable": v.get("vulnerable_version_range") or "", "patched": v.get("first_patched_version") or ""}
        for v in r.get("vulnerabilities") or []
    ]  # fmt: skip
    severity = {"moderate": "medium"}.get(r.get("severity"), r.get("severity") or "unrated")
    sev = r.get("cvss_severities") or {}
    score = (sev.get("cvss_v3") or {}).get("score") or (sev.get("cvss_v4") or {}).get("score") or None
    published = parse_dt(r.get("published_at"))
    names = " ".join(p["name"] for p in packages)
    ctx.save(
        "advisory", r["ghsa_id"], {"ghsa_id": r["ghsa_id"]},
        {"cve_id": r.get("cve_id"), "summary": clean(r.get("summary"), 600),
         "description": clean(r.get("description"), 12000),
         "severity": severity if severity in ("critical", "high", "medium", "low") else "unrated",
         "confidence": "high", "ecosystems": sorted({p["ecosystem"] for p in packages if p["ecosystem"]}),
         "packages": packages, "cvss_score": score,
         "cwes": sorted({c["cwe_id"] for c in r.get("cwes") or []}),
         "references": [{"url": u, "tags": []} for u in (r.get("references") or [])[:40]],
         "published_at": published, "modified_at": parse_dt(r.get("updated_at")),
         "observed_at": not_future(published),
         "search_text": f"{r['ghsa_id']} {r.get('cve_id') or ''} {names} {clean(r.get('summary'))}"},
        url=r.get("html_url", ""),
        payload={k: r.get(k) for k in ("ghsa_id", "cve_id", "updated_at", "severity", "vulnerabilities")},
    )  # fmt: skip


# ----------------------------------------------------------------------- OSV.dev
def sync_osv(ctx: Context) -> None:
    """Enrich recent open-source vulnerabilities with OSV package ranges, a bounded batch per run."""
    checked = select(SourceRecord.external_id).where(SourceRecord.source_key == ctx.key)
    rows = ctx.db.execute(text(
        "SELECT a.ghsa_id FROM security_advisories a WHERE a.severity IN ('critical','high') "
        "AND a.source_key = 'github_advisories' "
        "AND a.ghsa_id NOT IN (SELECT external_id FROM source_records WHERE source_key = :k) "
        "ORDER BY a.observed_at DESC LIMIT 40"), {"k": ctx.key}).scalars().all()  # fmt: skip
    del checked
    for ghsa in rows:
        try:
            v = ctx.get(f"{ctx.source.endpoint.rstrip('/')}/{ghsa}", retries=2, timeout=20).json()
        except FetchError as exc:
            if "HTTP 404" in str(exc):
                ctx.reject()
                continue
            raise
        packages = []
        for a in v.get("affected") or []:
            pkg = a.get("package") or {}
            for rng in a.get("ranges") or []:
                events = rng.get("events") or []
                intro = next((e["introduced"] for e in events if "introduced" in e), "0")
                fixed = next((e["fixed"] for e in events if "fixed" in e), "")
                packages.append({"ecosystem": pkg.get("ecosystem", ""), "name": pkg.get("name", ""),
                                 "vulnerable": f">= {intro}" + (f", < {fixed}" if fixed else ""),
                                 "patched": fixed})  # fmt: skip
        ctx.save("advisory", ghsa, {"ghsa_id": ghsa},
                 {"packages": packages, "summary": clean(v.get("summary") or ghsa, 600),
                  "observed_at": not_future(parse_dt(v.get("published")))},
                 url=f"https://osv.dev/vulnerability/{ghsa}",
                 payload={"id": ghsa, "modified": v.get("modified"), "aliases": v.get("aliases"),
                          "packages": packages}, owner=False)  # fmt: skip


# ----------------------------------------------------------------------- Exploit-DB
def sync_exploitdb(ctx: Context) -> None:
    rows = []
    for r in csv_rows(ctx.get(timeout=120).text, comment="\0"):
        codes = {c.strip().upper() for c in (r.get("codes") or "").split(";") if c.strip().upper().startswith("CVE-")}
        published = parse_dt(r.get("date_published"))
        for cve in codes:
            if len(cve) <= 24:
                rows.append({
                    "edb_id": r["id"], "cve_id": cve, "title": clean(r.get("description"), 500),
                    "exploit_type": r.get("type") or "", "platform": r.get("platform") or "",
                    "verified": r.get("verified") == "1", "published": published.date() if published else None,
                    "url": f"https://www.exploit-db.com/exploits/{r['id']}"})  # fmt: skip
    if not rows:
        raise ConnectorError("Exploit-DB index has no CVE-mapped entries; its format may have changed")
    ctx.stats.fetched = len(rows)
    for i in range(0, len(rows), 3000):
        stmt = insert(ExploitReference).values(rows[i : i + 3000]).on_conflict_do_nothing()
        ctx.stats.created += len(ctx.db.execute(stmt.returning(ExploitReference.id)).all())
    ctx.stats.unchanged = len(rows) - ctx.stats.created
    ctx.db.flush()
    apply_flags(ctx)


# ----------------------------------------------------------------------- VulnCheck KEV (licensed)
def sync_vulncheck(ctx: Context) -> None:
    headers = {"Authorization": f"Bearer {ctx.api_key}", "Accept": "application/json"}
    page = 1
    while page <= 20:
        body = ctx.get(params={"limit": 300, "page": page}, headers=headers).json()
        for r in body.get("data") or []:
            for cve in r.get("cve") or []:
                refs = [{"url": x.get("url"), "tags": ["Exploitation"]}
                        for x in r.get("vulncheck_reported_exploitation") or [] if x.get("url")]  # fmt: skip
                desc = clean(r.get("shortDescription"))
                ctx.save("vulnerability", cve, {"cve_id": cve},
                         {"description": desc, "severity": "unrated", "references": refs[:40],
                          "observed_at": not_future(parse_dt(r.get("date_added"))),
                          "search_text": f"{cve} {r.get('vendorProject', '')} {r.get('product', '')} {desc}"},
                         url=f"https://vulncheck.com/browse/cve/{cve}", payload=r, owner=False)  # fmt: skip
                if r.get("vulncheck_xdb"):
                    ctx.db.execute(update(Vulnerability).where(Vulnerability.cve_id == cve).values(has_exploit=True))
        ctx.commit()
        if page >= (body.get("_meta") or {}).get("total_pages", 1):
            break
        page += 1
