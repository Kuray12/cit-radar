"""Source catalog and the synchronization runner."""

import base64
import logging
from collections.abc import Callable
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import now
from app.ingest import actors, threats, vulns
from app.ingest.base import ConnectorError, Context, clean, source_count
from app.models import AppSetting, IntelligenceSource, SourceSyncLog
from app.net import FetchError, probe
from app.notify import notify
from app.security import decrypt

log = logging.getLogger("citradar.ingest")

CONNECTORS: dict[str, Callable[[Context], None]] = {
    "nvd": vulns.sync_nvd, "kev": vulns.sync_kev, "epss": vulns.sync_epss, "ghsa": vulns.sync_ghsa,
    "osv": vulns.sync_osv, "exploitdb": vulns.sync_exploitdb, "vulncheck": vulns.sync_vulncheck,
    "ransomware_live": threats.sync_ransomware, "cyberattacks": threats.sync_cyberattacks,
    "hibp": threats.sync_hibp, "openphish": threats.sync_openphish, "certpl": threats.sync_certpl,
    "phishtank": threats.sync_phishtank, "feodo": threats.sync_feodo, "isc": threats.sync_isc,
    "urlhaus": threats.sync_urlhaus, "threatfox": threats.sync_threatfox, "bazaar": threats.sync_bazaar,
    "abuseipdb": threats.sync_abuseipdb, "virustotal": threats.sync_virustotal, "rss": threats.sync_rss,
    "generic": threats.sync_generic, "geoip": threats.sync_geoip,
    "mitre": actors.sync_mitre, "misp_galaxy": actors.sync_misp_galaxy, "misp_feed": actors.sync_misp_feed,
    "misp": actors.sync_misp, "otx": actors.sync_otx, "taxii": actors.sync_taxii, "opencti": actors.sync_opencti,
}  # fmt: skip

CUSTOM_KINDS = {"rss": "RSS / Atom feed", "generic": "JSON or CSV feed", "taxii": "STIX/TAXII 2.1 collection",
                "misp": "MISP instance", "misp_feed": "MISP feed directory", "opencti": "OpenCTI instance"}  # fmt: skip


def _src(key, name, category, kind, endpoint, minutes, description, homepage, auth="none", license_note="", **config):
    return {"key": key, "name": name, "category": category, "kind": kind, "endpoint": endpoint,
            "poll_minutes": minutes, "description": description, "homepage": homepage, "auth_required": auth,
            "license_note": license_note, "config": config}  # fmt: skip


def _news(key, name, endpoint, homepage, **config):
    return _src(key, name, "News", "rss", endpoint, 30, "Headlines and excerpts, linked to the original article.",
                homepage, license_note="Only headline, excerpt and link are stored.", **config)  # fmt: skip


# Order matters for the first run: reference catalogs come before the feeds that link to them.
CATALOG: list[dict[str, Any]] = [
    _src("cisa_kev", "CISA KEV", "Vulnerability", "kev",
         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 60,
         "Vulnerabilities known to be exploited in the wild.",
         "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", license_note="CC0"),
    _src("nvd", "NVD", "Vulnerability", "nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0", 60,
         "CVE records with CVSS, CWE and affected products. An API key raises the rate limit.",
         "https://nvd.nist.gov/", auth="optional", license_note="Public domain"),
    _src("first_epss", "FIRST EPSS", "Vulnerability", "epss",
         "https://epss.cyentia.com/epss_scores-current.csv.gz", 360,
         "Daily probability that a CVE will be exploited in the next 30 days.", "https://www.first.org/epss/"),
    _src("github_advisories", "GitHub Security Advisories", "Vulnerability", "ghsa",
         "https://api.github.com/advisories", 60, "Reviewed advisories with vulnerable and patched versions. "
         "A token raises the rate limit.", "https://github.com/advisories", auth="optional", license_note="CC BY 4.0"),
    _src("osv", "OSV.dev", "Vulnerability", "osv", "https://api.osv.dev/v1/vulns", 120,
         "Package version ranges for open-source vulnerabilities.", "https://osv.dev/"),
    _src("exploit_db", "Exploit-DB", "Vulnerability", "exploitdb",
         "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", 720,
         "Index of public exploits mapped to CVEs. Exploit code is not downloaded.",
         "https://www.exploit-db.com/", license_note="GPLv2 index"),
    _src("vulncheck", "VulnCheck KEV", "Vulnerability", "vulncheck", "https://api.vulncheck.com/v3/index/vulncheck-kev",
         360, "Extended exploitation evidence.", "https://vulncheck.com/kev", auth="required"),
    _src("mitre_attack", "MITRE ATT&CK", "Threat Actor", "mitre",
         "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
         10080, "Groups, software, campaigns, techniques and their relationships.", "https://attack.mitre.org/"),
    _src("misp_galaxy", "MISP Galaxy Threat Actors", "Threat Actor", "misp_galaxy",
         "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json", 10080,
         "Aliases, targeting and suspected attribution with confidence.", "https://www.misp-galaxy.org/"),
    _src("db_ip", "DB-IP Country Lite", "Geolocation", "geoip",
         "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz", 1440,
         "IP to country ranges for the threat map.", "https://db-ip.com/", license_note="CC BY 4.0, IP Geolocation by DB-IP"),
    _src("ransomware_live", "ransomware.live", "Ransomware", "ransomware_live", threats.RL, 30,
         "Ransomware groups and leak-site claims. Claims stay unverified until corroborated. With an API key, API Pro is "
         "used: it adds indicators, exploited CVEs and 12 months of history.",
         "https://www.ransomware.live/", auth="optional"),
    _src("ransomware_live_attacks", "ransomware.live Cyberattacks", "Cyber Attack", "cyberattacks",
         threats.RL_ENDPOINTS["cyberattacks"][0], 60, "Cyberattacks reported by the press. Uses the same API key as ransomware.live.",
         "https://www.ransomware.live/", auth="optional"),
    _src("hibp", "Have I Been Pwned", "Cyber Attack", "hibp", "https://haveibeenpwned.com/api/v3/breaches", 360,
         "Public catalog of disclosed data breaches.", "https://haveibeenpwned.com/", license_note="CC BY 4.0"),
    _src("cert_pl", "CERT Polska Warning List", "Phishing", "certpl", "https://hole.cert.pl/domains/v2/domains.json", 30,
         "Malicious domains confirmed by CERT Polska.", "https://cert.pl/en/warning-list/"),
    _src("openphish", "OpenPhish Community", "Phishing", "openphish", "https://openphish.com/feed.txt", 60,
         "Active phishing URLs.", "https://openphish.com/", license_note="Community feed, non-commercial use"),
    _src("phishtank", "PhishTank", "Phishing", "phishtank", "https://data.phishtank.com/data", 120,
         "Community-verified phishing URLs.", "https://phishtank.org/", auth="required"),
    _src("feodo_tracker", "Feodo Tracker", "IOC", "feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
         60, "Botnet command-and-control servers.", "https://feodotracker.abuse.ch/", license_note="CC0"),
    _src("sans_isc", "SANS ISC / DShield", "IOC", "isc", "https://isc.sans.edu/api/topips/records/100?json", 180,
         "Top scanning sources reported by DShield sensors.", "https://isc.sans.edu/", license_note="CC BY-NC-SA"),
    _src("circl_osint", "CIRCL OSINT Feed", "Campaign", "misp_feed", "https://www.circl.lu/doc/misp/feed-osint", 360,
         "Public MISP events with indicators, malware and actor context.", "https://www.circl.lu/"),
    _src("botvrij", "Botvrij.eu OSINT Feed", "Campaign", "misp_feed", "https://www.botvrij.eu/data/feed-osint", 360,
         "Public MISP events about current campaigns.", "https://www.botvrij.eu/"),
    _src("urlhaus", "URLhaus", "IOC", "urlhaus", "https://urlhaus-api.abuse.ch/v1/urls/recent/", 60,
         "Malware distribution URLs. Free Auth-Key from auth.abuse.ch.", "https://urlhaus.abuse.ch/", auth="required"),
    _src("threatfox", "ThreatFox", "IOC", "threatfox", "https://threatfox-api.abuse.ch/api/v1/", 60,
         "Indicators tied to malware families. Free Auth-Key from auth.abuse.ch.", "https://threatfox.abuse.ch/",
         auth="required"),
    _src("malware_bazaar", "MalwareBazaar", "IOC", "bazaar", "https://mb-api.abuse.ch/api/v1/", 60,
         "Recent malware sample hashes. Free Auth-Key from auth.abuse.ch.", "https://bazaar.abuse.ch/", auth="required"),
    _src("alienvault_otx", "AlienVault OTX", "IOC", "otx", "https://otx.alienvault.com/api/v1/pulses/subscribed", 60,
         "Indicators and context from subscribed pulses.", "https://otx.alienvault.com/", auth="required"),
    _src("abuseipdb", "AbuseIPDB", "IOC", "abuseipdb", "https://api.abuseipdb.com/api/v2/blacklist", 1440,
         "Most reported abusive IP addresses.", "https://www.abuseipdb.com/", auth="required"),
    _src("virustotal", "VirusTotal", "IOC", "virustotal", "https://www.virustotal.com/api/v3", 60,
         "Reputation enrichment of recent indicators.", "https://www.virustotal.com/", auth="required"),
    _src("misp", "MISP", "Platform", "misp", "", 60, "Your MISP instance.", "https://www.misp-project.org/",
         auth="required", verify_tls=True),
    _src("opencti", "OpenCTI", "Platform", "opencti", "", 60, "Your OpenCTI instance.", "https://filigran.io/",
         auth="required", verify_tls=True),
    _news("the_hacker_news", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "https://thehackernews.com/"),
    _news("bleepingcomputer", "BleepingComputer", "https://www.bleepingcomputer.com/feed/", "https://www.bleepingcomputer.com/"),
    _news("krebs", "Krebs on Security", "https://krebsonsecurity.com/feed/", "https://krebsonsecurity.com/"),
    _news("securityweek", "SecurityWeek", "https://www.securityweek.com/feed/", "https://www.securityweek.com/"),
    _news("dark_reading", "Dark Reading", "https://www.darkreading.com/rss.xml", "https://www.darkreading.com/"),
    _news("cisa_advisories", "CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml",
          "https://www.cisa.gov/news-events/cybersecurity-advisories", content="advisory"),
]  # fmt: skip


def seed_sources(db: Session) -> None:
    """Add catalog entries. Settings an administrator changed are never overwritten."""
    existing = {s.key: s for s in db.scalars(select(IntelligenceSource))}
    for spec in CATALOG:
        row = existing.get(spec["key"])
        if row is None:
            needs_setup = spec["auth_required"] == "required" or not spec["endpoint"]
            db.add(IntelligenceSource(**spec, enabled=not needs_setup,
                                      status="credentials_required" if needs_setup else "never_synced"))  # fmt: skip
        else:
            for k in ("name", "description", "homepage", "license_note", "category", "auth_required"):
                setattr(row, k, spec[k])
    db.flush()


def key_changed(db: Session, source: IntelligenceSource) -> None:
    """ransomware.live has a public API and one for keys. One key serves both of its sources, at the matching address."""
    if source.is_custom or source.kind not in threats.RL_ENDPOINTS:
        return
    for row in db.scalars(select(IntelligenceSource).where(IntelligenceSource.kind.in_(threats.RL_ENDPOINTS), IntelligenceSource.is_custom.is_(False))):
        public, pro = threats.RL_ENDPOINTS[row.kind]
        if row.endpoint.rstrip("/") in (public, pro):  # an address set by an administrator stays, and gets no key
            row.api_key_enc = source.api_key_enc
            row.endpoint = pro if source.api_key_enc else public


def missing_setup(source: IntelligenceSource) -> str | None:
    if not source.endpoint:
        return "Set the endpoint URL first"
    if source.auth_required == "required" and not source.api_key_enc:
        return "An API key is required"
    return None


def safe_message(exc: Exception, secret: str | None) -> str:
    text = str(exc) if isinstance(exc, (ConnectorError, FetchError)) else f"Unexpected {type(exc).__name__}"
    return text.replace(secret, "[redacted]")[:500] if secret else text[:500]


def close_interrupted(db: Session, source_ids: list[int]) -> None:
    """A run that never finished (the process stopped) must not look active for ever."""
    db.execute(update(SourceSyncLog).where(SourceSyncLog.source_id.in_(source_ids), SourceSyncLog.status == "running")
               .values(status="failed", finished_at=now(), error="The process stopped before this run finished"))  # fmt: skip


def run_sync(db: Session, source_id: int, trigger: str = "schedule") -> dict[str, Any]:
    """Synchronize one source and record the outcome. Raises after recording when the sync fails."""
    source = db.get(IntelligenceSource, source_id)
    if source is None:
        raise ConnectorError("Source no longer exists")
    if problem := missing_setup(source):
        source.status = "credentials_required"
        db.commit()
        raise ConnectorError(problem)
    secret = decrypt(source.api_key_enc)
    close_interrupted(db, [source.id])
    entry = SourceSyncLog(source_id=source.id, trigger=trigger, status="running", started_at=now())
    db.add(entry)
    source.last_attempt_at, source.status = now(), "syncing"
    db.commit()
    entry_id, key = entry.id, source.key
    ctx = Context(db, source, secret)
    first = ctx.first_sync
    try:
        CONNECTORS[source.kind](ctx)
        ctx.settle()
        s = ctx.stats
        source.record_count = s.fetched if source.kind in ("epss", "exploitdb", "geoip") else source_count(db, key)
        source.status, source.last_success_at = "connected", now()
        source.last_error, source.consecutive_failures = None, 0
        if ctx.coverage_from:
            db.merge(AppSetting(key=f"coverage:{key}", value={"from": ctx.coverage_from.isoformat()}))
        entry.status, entry.finished_at = "success", now()
        entry.fetched, entry.created_count, entry.updated_count = s.fetched, s.created, s.updated
        entry.unchanged_count, entry.rejected_count = s.unchanged, s.rejected
        db.commit()
    except Exception as exc:
        db.rollback()
        message = safe_message(exc, secret)
        log.warning("source sync failed", extra={"source": key, "error": message}, exc_info=not isinstance(
            exc, (ConnectorError, FetchError)))  # fmt: skip
        source = db.get(IntelligenceSource, source_id, populate_existing=True)
        entry = db.get(SourceSyncLog, entry_id, populate_existing=True)
        source.status, source.last_failure_at, source.last_error = "error", now(), message
        source.consecutive_failures += 1
        entry.status, entry.finished_at, entry.error = "failed", now(), message
        if source.consecutive_failures == 3:
            notify(db, "source_failure", "high", f"Source failing: {source.name}", message, "/integration/sources",
                   f"source-failure:{key}:{now():%Y%m%d}", permission="sources.read")  # fmt: skip
        db.commit()
        raise ConnectorError(message) from exc
    log.info("source synced", extra={"source": key, "new_records": s.created, "updated_records": s.updated})
    return {"source": key, "first_sync": first, "created": s.created, "updated": s.updated,
            "unchanged": s.unchanged, "rejected": s.rejected, "new": {k: v[:500] for k, v in ctx.new_ids.items()}}  # fmt: skip


def test_connection(source: IntelligenceSource) -> dict[str, Any]:
    """Send one small authenticated request to the real endpoint. Nothing is stored."""
    if problem := missing_setup(source):
        raise ConnectorError(problem)
    key, url = decrypt(source.api_key_enc) or "", source.endpoint.rstrip("/")
    req: dict[str, Any] = {"url": source.endpoint, "headers": {}}
    bearer = {"Authorization": f"Bearer {key}"}
    match source.kind:
        case "nvd":
            req |= {"params": {"resultsPerPage": 1}, "headers": {"apiKey": key} if key else {}}
        case "ghsa":
            req |= {"params": {"per_page": 1}, "headers": bearer if key else {}}
        case "osv":
            req["url"] = f"{url}/GHSA-jfh8-c2jp-5v3q"
        case "vulncheck":
            req |= {"params": {"limit": 1}, "headers": bearer}
        case "ransomware_live":
            req |= {"url": f"{url}/validate" if key else f"{url}/recentvictims", "headers": threats.rl_headers(key)}
        case "cyberattacks":
            req["headers"] = threats.rl_headers(key)
        case "phishtank":
            req["url"] = f"{url}/{key}/online-valid.json"
        case "urlhaus":
            req["headers"] = {"Auth-Key": key}
        case "threatfox":
            req |= {"method": "POST", "json": {"query": "get_iocs", "days": 1}, "headers": {"Auth-Key": key}}
        case "bazaar":
            req |= {"method": "POST", "data": {"query": "get_recent", "selector": "100"}, "headers": {"Auth-Key": key}}
        case "otx":
            req |= {"params": {"limit": 1}, "headers": {"X-OTX-API-KEY": key}}
        case "abuseipdb":
            req |= {"params": {"limit": 1}, "headers": {"Key": key, "Accept": "application/json"}}
        case "virustotal":
            req |= {"url": f"{url}/ip_addresses/8.8.8.8", "headers": {"x-apikey": key}}
        case "misp":
            req |= {"url": f"{url}/servers/getVersion", "headers": {"Authorization": key, "Accept": "application/json"}}
        case "misp_feed":
            req["url"] = f"{url}/manifest.json"
        case "opencti":
            req |= {"url": actors.opencti_url(source.endpoint), "method": "POST", "headers": bearer, "with_content": True,
                    "json": {"query": actors.OPENCTI_TEST, "variables": {"types": ["Intrusion-Set", "Malware", "Indicator"]}}}  # fmt: skip
        case "geoip":
            req["url"] = source.endpoint.replace("{month}", f"{now():%Y-%m}")
        case "taxii":
            auth = "Basic " + base64.b64encode(key.encode()).decode() if ":" in key else f"Bearer {key}"
            req["headers"] = {"Accept": "application/taxii+json;version=2.1"} | ({"Authorization": auth} if key else {})
        case "generic" if key:
            req["headers"] = {source.config.get("auth_header") or "Authorization": key}
    if source.kind in ("misp", "opencti"):
        req["verify"] = source.config.get("verify_tls", True)
    try:
        result = probe(**req)
        if source.kind == "opencti":
            data = actors.opencti_data(result.pop("content"))
            result |= {"version": clean((data.get("about") or {}).get("version"), 40),
                       "signed_in_as": clean((data.get("me") or {}).get("name"), 80)}  # fmt: skip
        return result
    except (ConnectorError, FetchError) as exc:
        raise ConnectorError(safe_message(exc, key or None)) from exc
