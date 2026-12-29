"""Plain-language guidance for one record: what it is, what it means, what to do and where to read more.

Everything is derived from stored facts, from MITRE's CWE list, or from general guidance written for a record type.
Each recommended action states the fact that triggers it. No language model is involved.
"""

import json
import math
import re
from collections import Counter, defaultdict
from datetime import timedelta
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import quote

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db import now
from app.ingest.base import country_name
from app.intel.serialize import path_of, plain, title_of
from app.models import (
    CyberIncident,
    NewsArticle,
    PhishingIndicator,
    RansomwareGroup,
    RansomwareVictim,
    SecurityAdvisory,
    Vulnerability,
)

RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
STOP_RANSOMWARE = ("CISA StopRansomware guide", "https://www.cisa.gov/stopransomware/ransomware-guide", "Prevention and response checklist")
NO_MORE_RANSOM = ("No More Ransom", "https://www.nomoreransom.org/en/decryption-tools.html", "Free decryption tools, when one exists")
NIST_IR = ("NIST SP 800-61 Rev. 3", "https://csrc.nist.gov/pubs/sp/800/61/r3/final", "Incident response recommendations")
PHISHING_GUIDE = ("CISA: Recognize and report phishing", "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing", "Advice for users")


@cache
def cwe_catalog() -> dict[str, Any]:
    return json.loads((Path(__file__).resolve().parent.parent / "data/cwe.json").read_text(encoding="utf-8"))


# MITRE uses formal names. These are the names people know.
_COMMON_NAMES = {
    "CWE-22": "Path Traversal", "CWE-77": "Command Injection", "CWE-78": "OS Command Injection", "CWE-79": "Cross-site Scripting, XSS", "CWE-89": "SQL Injection",
    "CWE-90": "LDAP Injection", "CWE-94": "Code Injection", "CWE-120": "Classic Buffer Overflow", "CWE-601": "Open Redirect", "CWE-611": "XXE", "CWE-918": "SSRF",
}  # fmt: skip


def cwe_name(cwe: str) -> str:
    name = cwe_catalog()["items"][cwe]["name"]
    common = _COMMON_NAMES.get(cwe)
    return f"{name} ({common})" if common and common.lower() not in name.lower() else name


class Guide:
    def __init__(self) -> None:
        self.summary: list[str] = []
        self.sections: list[dict[str, Any]] = []
        self.actions: list[dict[str, str]] = []
        self.references: list[dict[str, str]] = []
        self.related: list[dict[str, Any]] = []
        self.related_note = ""

    def section(self, title: str, items: list[tuple[str, str]], note: str = "") -> None:
        items = [(a, b) for a, b in items if b]
        if items or note:
            self.sections.append({"title": title, "note": note, "items": [{"label": a, "text": b} for a, b in items]})

    def do(self, priority: str, action: str, why: str) -> None:
        self.actions.append({"priority": priority, "action": action, "why": why})

    def ref(self, label: str, url: str | None, note: str = "") -> None:
        if url and re.match(r"https?://", url) and all(r["url"] != url for r in self.references):
            self.references.append({"label": label, "url": url, "note": note})

    def out(self) -> dict[str, Any]:
        return {"summary": " ".join(s for s in self.summary if s), "parts": [s for s in self.summary if s], "sections": self.sections,
                "actions": sorted(self.actions, key=lambda a: RANK[a["priority"]]), "references": self.references[:60],
                "related": self.related, "related_note": self.related_note}  # fmt: skip


def _list(values, limit: int = 5) -> str:
    values = [str(v) for v in values if v]
    more = len(values) - limit
    return ", ".join(values[:limit]) + (f" and {more} more" if more > 0 else "")


def _day(value) -> str:
    return f"{value:%d %b %Y}" if value else ""


def _nice(value: str) -> str:
    return (value or "").replace("_", " ").strip()


# ----------------------------------------------------------------------- weaknesses and CVSS
_VECTOR = {
    "AV": ("Where the attacker must be", {"N": "Anywhere with network access, including the internet if the service is exposed", "A": "On the same local network", "L": "Already on the system, or able to make a user run something", "P": "In physical contact with the device"}),
    "AC": ("Difficulty", {"L": "Low: works reliably without special conditions", "H": "High: depends on conditions the attacker does not control"}),
    "AT": ("Preconditions", {"N": "None", "P": "Needs a specific configuration or timing"}),
    "PR": ("Account needed", {"N": "None: no login is required", "L": "An ordinary user account", "H": "An administrator account"}),
    "UI": ("User action needed", {"N": "None", "R": "A user must open or click something", "P": "A user must use the system normally", "A": "A user must perform a specific action"}),
}  # fmt: skip
_IMPACT = {"H": "complete loss", "L": "limited loss"}


def vector_parts(vector: str | None) -> dict[str, str]:
    return dict(p.split(":", 1) for p in (vector or "").split("/")[1:] if ":" in p)


def _same(name: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _percent(value: float) -> str:
    """A model never gives certainty, so 0.9999 is not shown as 100%."""
    return "More than 99.9%" if value > 0.999 else "Less than 0.01%" if value < 0.0001 else f"{value * 100:.2f}%"


def _count(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _cvss(g: Guide, vector: str | None) -> dict[str, str]:
    parts = vector_parts(vector)
    if parts:
        items = [(label, values.get(parts.get(k, ""), "")) for k, (label, values) in _VECTOR.items()]
        for keys, label in ((("C", "VC"), "Confidentiality"), (("I", "VI"), "Integrity"), (("A", "VA"), "Availability")):
            level = next((parts[k] for k in keys if k in parts), "N")
            items.append((label, _IMPACT.get(level, "no loss").capitalize()))
        g.section("How it can be attacked", items, f"Decoded from the CVSS vector {vector.split('/E:X')[0]}")
    return parts


def _weaknesses(g: Guide, cwes: list[str], *, developer: bool = True) -> None:
    items = cwe_catalog()["items"]
    known = [(c, items[c]) for c in cwes if c in items][:3]
    for c, w in known:
        rows = [("What it is", w["description"])]
        rows += [(", ".join(impact.replace("Crash, Exit, or Restart", "Crash or restart").split(", ")[:2]) or scope, note or f"Affects {scope.lower()}") for scope, impact, note in w["impacts"]]
        g.section(f"Weakness {c}: {cwe_name(c)}", rows, "Explanation from MITRE's Common Weakness Enumeration")
        g.ref(f"{c}: {cwe_name(c)}", f"https://cwe.mitre.org/data/definitions/{c[4:]}.html", "Description of the weakness")
        if developer and w["mitigations"]:
            g.section(f"For developers: how to prevent {c}", [(_nice(p) or "Any phase", t) for p, t in w["mitigations"]],
                      "Applies when you build or maintain the affected software")  # fmt: skip


# ----------------------------------------------------------------------- vulnerability
def _vulnerability(db: Session, g: Guide, v: Vulnerability, d: dict) -> None:
    # NVD and the vendor often list the same product under two spellings.
    products = {_same(p.get("product") or p.get("vendor")): f"{_nice(p.get('vendor') or '')} {_nice(p.get('product') or '')}".strip()
                for p in reversed(v.products)}  # fmt: skip
    names = _list(list(products.values())[::-1], 3)
    g.ref("NVD", f"https://nvd.nist.gov/vuln/detail/{v.cve_id}", "Official record with scores and affected products")
    g.ref("CVE.org", f"https://www.cve.org/CVERecord?id={v.cve_id}", "Record of the organization that assigned the CVE")
    weak = [cwe_name(c) for c in v.cwes if c in cwe_catalog()["items"]]
    score = v.cvss_v3_score or v.cvss_v4_score
    g.summary.append(f"{v.cve_id} is a publicly registered vulnerability" + (f" in {names}" if names else "") + "."
                     + (f" The underlying weakness is {_list(weak, 2)}." if weak else "")
                     + (f" It is rated {v.severity} with a CVSS score of {score}." if score else " NVD has not published a CVSS score yet."))  # fmt: skip
    kev, exploits = d.get("kev"), d.get("exploits") or []
    if v.is_kev:
        g.summary.append("CISA has confirmed that attackers are using it in real attacks.")
    elif v.has_exploit:
        g.summary.append("A public exploit reference exists, but CISA has not confirmed attacks.")
    else:
        g.summary.append("No confirmed attack or public exploit is recorded here.")
    parts = _cvss(g, v.cvss_v3_vector or v.cvss_v4_vector)
    epss = f"{_percent(v.epss_score)} probability of being exploited in the next 30 days, higher than {min(int(v.epss_percentile * 100), 99)}% of all scored CVEs" if v.epss_score is not None and v.epss_percentile is not None else "Not scored yet by FIRST"  # fmt: skip
    g.section("How urgent it is", [
        ("Confirmed attacks", f"Yes. In the CISA KEV catalog since {_day_text(kev['date_added'])}" + (", also used by ransomware groups" if kev.get("known_ransomware") else "") if kev else "Not in the CISA KEV catalog"),
        ("Public exploit", f"{len(exploits)} listed in Exploit-DB" if exploits else "Referenced by a source" if v.has_exploit else "None recorded"),
        ("EPSS", epss)])  # fmt: skip
    _weaknesses(g, v.cwes)

    fixed = list({_same(p.get("product")): (p, [str(x) for x in p["fixed"]]) for p in reversed(v.products) if p.get("fixed")}.values())[::-1]
    urgency = "critical" if v.is_kev else "high" if v.has_exploit or (v.epss_score or 0) >= 0.1 or v.severity in ("critical", "high") else "medium"
    if kev:
        due = f" CISA's due date for US agencies is {_day_text(kev['due_date'])}." if kev.get("due_date") else ""
        g.do("critical", f"{kev.get('required_action') or 'Apply the vendor fix or stop using the product.'}{due}", "Listed in CISA KEV: attacks are confirmed")
    if fixed:
        text = "; ".join(f"{_nice(p.get('product') or p.get('vendor') or 'product')}: {_list(vs, 3)}" for p, vs in fixed[:4])
        g.do(urgency, f"Update to a fixed version. {text}.", "The source lists these versions as fixed")
    else:
        g.do(urgency, "Check the vendor advisory for a fixed version, and apply its workaround until you can update.", "The collected sources list no fixed version")
    g.do("high" if urgency == "critical" else "medium", f"Search your asset inventory for {names or 'the affected product'} and compare the installed versions with the affected versions below.",
         "Only installed and affected versions need action")  # fmt: skip
    if parts.get("AV") == "N":
        g.do(urgency if urgency != "critical" else "high", "Until it is patched, remove the service from the internet or limit access with a firewall, VPN or WAF.",
             "It can be attacked over the network" + (" without an account" if parts.get("PR") == "N" else ""))  # fmt: skip
    elif parts.get("AV") in ("L", "P"):
        g.do("medium", "Limit who can sign in to the affected systems and remove unneeded local rights.", "The attacker must first have access to the system")
    if parts.get("UI") in ("R", "A", "P"):
        g.do("medium", "Warn users about unexpected files and links that involve this product.", "The attack needs an action of a user")
    if v.is_kev or v.has_exploit:
        g.do("high", "Review logs of affected systems for signs of compromise from before the update. Patching does not remove an attacker who is already inside.",
             "Attacks or exploits exist")  # fmt: skip

    if v.is_kev:
        g.ref("CISA KEV catalog", f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={v.cve_id}", "Confirmed exploitation")
    for a in db.scalars(select(SecurityAdvisory).where(SecurityAdvisory.cve_id == v.cve_id).limit(3)):
        g.ref(f"GitHub {a.ghsa_id}", f"https://github.com/advisories/{a.ghsa_id}", "Affected packages and patched versions")
    _references(g, v.references)
    for e in exploits[:5]:
        g.ref(f"Exploit-DB {e['edb_id']}", e["url"], "Public exploit reference. Do not run it outside a test environment")


def _day_text(value) -> str:
    from datetime import date

    return _day(date.fromisoformat(value[:10])) if isinstance(value, str) else _day(value)


_TAG_ORDER = ["Vendor Advisory", "Patch", "Mitigation", "Release Notes", "US Government Resource", "Third Party Advisory", "Exploit"]


def _references(g: Guide, refs: list[Any]) -> None:
    """References of the source. Vendor advisories and patches come first; links known to be broken are left out."""
    rows = [r if isinstance(r, dict) else {"url": r} for r in refs or []]
    rows = [r for r in rows if r.get("url") and "Broken Link" not in (r.get("tags") or [])]
    rows.sort(key=lambda r: min((_TAG_ORDER.index(t) for t in r.get("tags") or [] if t in _TAG_ORDER), default=9))
    for r in rows[:40]:
        host = re.sub(r"^https?://(?:www\.)?([^/:?#]+).*$", r"\1", r["url"])
        g.ref(r.get("title") or host, r["url"], ", ".join(r.get("tags") or []))


def _advisory(db: Session, g: Guide, a: SecurityAdvisory, d: dict) -> None:
    packages = _list(dict.fromkeys(p.get("name") for p in a.packages), 3)
    g.summary.append(f"{a.ghsa_id} is a reviewed GitHub advisory about a vulnerability in {packages or 'an open-source package'}"
                     + (f" ({_list(a.ecosystems)})" if a.ecosystems else "") + ". Applications are affected when they use a vulnerable "
                     "version, directly or through another dependency.")  # fmt: skip
    for p in a.packages[:4]:
        fix = p.get("patched")
        g.do("high" if a.severity in ("critical", "high") else "medium",
             f"Update {p.get('name')} to {fix} or later." if fix else f"No fixed version of {p.get('name')} is published. Replace it or apply the workaround of the advisory.",
             f"Vulnerable versions: {p.get('vulnerable') or p.get('vulnerable_range') or 'see the advisory'}")  # fmt: skip
    g.do("medium", "Search lock files and software bills of materials for the package, then rebuild and redeploy the applications that contain it.", "Transitive dependencies are affected too")
    _weaknesses(g, a.cwes)
    g.ref(f"GitHub {a.ghsa_id}", f"https://github.com/advisories/{a.ghsa_id}", "Original advisory")
    if a.cve_id:
        g.ref(f"NVD {a.cve_id}", f"https://nvd.nist.gov/vuln/detail/{a.cve_id}", "Official CVE record")
    _references(g, a.references)


# ----------------------------------------------------------------------- techniques
_TACTICS = {
    "initial access": ("Enters through phishing, exposed services or stolen accounts", "Require MFA for remote access and mail, patch internet-facing systems, and filter mail attachments and links."),
    "execution": ("Runs scripts and commands on the system", "Allow only approved applications and scripts, and log PowerShell and command lines."),
    "persistence": ("Keeps access after a restart or password change", "Alert on new services, scheduled tasks, startup entries and accounts."),
    "privilege escalation": ("Gains administrator rights", "Remove local administrator rights and patch operating systems."),
    "credential access": ("Steals passwords and tokens", "Protect LSASS and domain controllers, use MFA, and rotate privileged credentials."),
    "discovery": ("Maps the network and its accounts", "Alert on network scans and mass directory queries from workstations."),
    "lateral movement": ("Moves to other systems", "Segment the network and restrict RDP, SMB and remote administration to jump hosts."),
    "collection": ("Gathers files and mail before stealing them", "Alert on large archives and unusual access to file shares and mailboxes."),
    "command and control": ("Controls infected systems remotely", "Filter outgoing traffic, inspect DNS, and block unapproved remote access tools."),
    "exfiltration": ("Sends data out", "Limit uploads to unapproved cloud storage and alert on large outgoing transfers."),
    "impact": ("Encrypts, deletes or disrupts", "Keep offline or immutable backups, and test the recovery."),
    "stealth": ("Hides its activity", "Send logs to a separate system and alert when security tools stop."),
    "defense evasion": ("Hides its activity", "Send logs to a separate system and alert when security tools stop."),
    "defense impairment": ("Disables security tools", "Enable tamper protection and alert when security tools stop."),
    "reconnaissance": ("Researches the target in advance", "Review what your organization exposes publicly."),
    "resource development": ("Prepares infrastructure and tools", "Watch for look-alike domains of your organization."),
}  # fmt: skip


def _techniques(g: Guide, techniques: list[dict]) -> None:
    by: dict[str, list[str]] = defaultdict(list)
    for t in techniques or []:
        for tactic in (t.get("tactic") or "").lower().split(","):
            if tactic.strip() in _TACTICS:
                by[tactic.strip()].append(f"{t.get('name')} ({t.get('id')})")
    ordered = [t for t in _TACTICS if t in by]
    g.section("How it works, step by step", [(t.capitalize(), f"{_TACTICS[t][0]}. Recorded: {_list(dict.fromkeys(by[t]), 4)}") for t in ordered],
              "Techniques recorded by the sources, grouped by MITRE ATT&CK tactic" if ordered else "")  # fmt: skip
    advice = [t for t in ("initial access", "credential access", "lateral movement", "command and control", "exfiltration", "impact", "execution") if t in by]
    if any(a["action"].startswith("Require MFA on VPN") for a in g.actions):
        advice = [t for t in advice if t != "initial access"]
    for t in advice[:5]:
        g.do("high" if t in ("initial access", "impact", "credential access") else "medium", _TACTICS[t][1], f"{_count(len(set(by[t])), 'recorded technique')} for {t}")


# ----------------------------------------------------------------------- ransomware
def _group_profile(db: Session, g: Guide, group: RansomwareGroup, *, profile: bool = True) -> None:
    v = RansomwareVictim
    since = now() - timedelta(days=90)
    recent = db.scalar(select(func.count()).select_from(v).where(v.group_id == group.id, v.observed_at >= since)) or 0

    def top(col) -> list[tuple[str, int]]:
        rows = db.execute(select(col, func.count()).where(v.group_id == group.id, col.is_not(None), col != "")
                          .group_by(col).order_by(func.count().desc(), col).limit(5))  # fmt: skip
        return [(k, n) for k, n in rows]

    g.section(f"About {group.name}", [
        ("Profile", group.description[:1200] if profile else ""),
        ("Activity", f"{_count(recent, 'claim')} in the last 90 days, {group.victim_count} in total in CIT RADAR"),
        ("Collected claims from", " to ".join(x for x in (_day(group.first_seen), _day(group.last_seen)) if x)),
        ("Countries claimed most", ", ".join(f"{country_name(c)} ({n})" for c, n in top(v.country))),
        ("Sectors claimed most", ", ".join(f"{s} ({n})" for s, n in top(v.sector))),
        ("Tools", _list(group.tools, 12))], "Countries and sectors are counted from the claims stored in CIT RADAR")  # fmt: skip
    _techniques(g, group.ttps)
    g.ref(f"ransomware.live: {group.name}", f"https://www.ransomware.live/group/{quote(group.name)}", "Claims, notes and techniques of the group")
    for r in (STOP_RANSOMWARE, NO_MORE_RANSOM):
        g.ref(*r)


def _ransomware_actions(g: Guide, basis: str) -> None:
    g.do("high", "Test the recovery of critical systems from an offline or immutable backup.", basis)
    g.do("high", "Require MFA on VPN, RDP, mail and administrator accounts, and close RDP to the internet.", "Stolen accounts and remote access are common entry points of ransomware")
    g.do("medium", "Check that endpoint protection covers all servers, and that its tamper protection is on.", "Ransomware groups try to switch off security tools before encrypting")


def _victim(db: Session, g: Guide, v: RansomwareVictim, d: dict) -> None:
    where = _list([v.sector and f"sector {v.sector}", v.country and country_name(v.country)])
    g.summary.append(f"The ransomware group {v.group.name} published {v.victim}{f' ({where})' if where else ''} on its leak site on {_day(v.observed_at)}. "
                     "Such a post is meant to pressure an organization into paying. It is a claim by criminals, not proof of an attack.")  # fmt: skip
    g.summary.append({"unconfirmed": "No independent source in CIT RADAR confirms it.", "reported": "Press coverage exists, but the organization has not confirmed it here.",
                      "verified": "It is confirmed by an independent source."}.get(v.verification, ""))  # fmt: skip
    g.section("What this usually means", [
        ("Double extortion", "Groups often copy data before encrypting it, then threaten to publish it. Backups restore systems but do not prevent the leak"),
        ("For customers and suppliers", "Contracts, invoices, personal data and credentials exchanged with the organization may be exposed"),
        ("Reliability", "Groups sometimes repost old data, exaggerate, or name the wrong organization")], "General guidance about leak-site claims")  # fmt: skip
    g.do("high", f"If {v.victim} is your organization, start incident response now: isolate affected systems, preserve evidence, and involve legal and data protection.",
         "The organization is named by the group")  # fmt: skip
    g.do("high", f"If you exchange data or have connections with {v.victim}, ask them for confirmation, review those connections, and change shared credentials.",
         "Stolen data can be used against partners")  # fmt: skip
    g.do("medium", f"Expect phishing that pretends to come from {v.victim}, and verify changed payment details by phone.", "Leaked correspondence makes such messages credible")
    _ransomware_actions(g, f"{v.group.name} is active")
    _group_profile(db, g, v.group)
    for p in v.press:
        if isinstance(p, dict):
            g.ref(p.get("source") or p.get("title") or "Press coverage", p.get("url"), "Coverage of the claim")
    g.ref(*NIST_IR)
    other = RansomwareVictim
    same = [other.domain == v.domain] if v.domain else [func.lower(other.victim) == v.victim.lower()]
    claims = db.scalars(select(other).where(other.id != v.id, or_(*same)).order_by(other.observed_at.desc()).limit(5)).all()
    recent = db.scalars(select(other).where(other.group_id == v.group_id, other.id != v.id).order_by(other.observed_at.desc()).limit(6)).all()
    g.related = [_rel("victim", o, f"Same organization, claimed by {o.group.name} on {_day(o.observed_at)}") for o in claims]
    g.related += [_rel("victim", o, f"Also claimed by {o.group.name} on {_day(o.observed_at)}") for o in recent if o.id not in {c.id for c in claims}]
    g.related_note = "Other claims about the same organization, and recent claims of the same group"


def _rel(etype: str, obj, note: str) -> dict[str, Any]:
    return {"type": etype, "title": title_of(etype, obj), "path": path_of(etype, obj), "severity": obj.severity, "note": note}


def _group(db: Session, g: Guide, group: RansomwareGroup, d: dict) -> None:
    g.summary.append(f"{group.name} is a ransomware or data extortion group. Such groups break into organizations, copy and often encrypt data, "
                     "and publish the names of victims who do not pay on a leak site.")  # fmt: skip
    _ransomware_actions(g, "Recovery without paying depends on backups the attacker cannot reach")
    g.do("medium", "Prepare who decides, who communicates and whom you must notify before an incident happens.", "Extortion works with short deadlines")
    _group_profile(db, g, group, profile=False)
    rows = db.scalars(select(RansomwareVictim).where(RansomwareVictim.group_id == group.id).order_by(RansomwareVictim.observed_at.desc()).limit(10))
    g.related = [_rel("victim", v, f"Claimed on {_day(v.observed_at)}, {_nice(v.verification)}") for v in rows]
    g.related_note = "Latest claims of the group. Claims are unverified unless marked otherwise"
    g.ref(*NIST_IR)


# ----------------------------------------------------------------------- phishing
def _phishing(db: Session, g: Guide, p: PhishingIndicator, d: dict) -> None:
    what = "web address" if p.indicator_type == "url" else "domain"
    g.summary.append(f"This {what} is reported as a phishing or fraud site" + (f" that imitates {p.brand}" if p.brand else "") + ". Such pages copy a trusted service to collect passwords, "
                     "payment card data or one-time codes, or to make the visitor install malware.")  # fmt: skip
    g.summary.append(f"Reported by {_list(d_names(d))}, first on {_day(p.first_seen)} and last on {_day(p.last_seen)}.")
    n = db.scalar(select(func.count()).select_from(PhishingIndicator).where(PhishingIndicator.domain == p.domain)) or 0
    brand = db.scalar(select(func.count()).select_from(PhishingIndicator).where(PhishingIndicator.brand == p.brand, PhishingIndicator.observed_at >= now() - timedelta(days=30))) or 0 if p.brand else 0  # fmt: skip
    g.section("Assessment", [
        ("Imitated brand", f"{p.brand}" + (f", recognized by {_nice(p.brand_basis)}" if p.brand_basis else "") + f"; {brand} addresses imitate it in the last 30 days" if p.brand else "Not recognized from the address"),
        ("Same domain", f"{n} reported addresses use this domain" if n > 1 else "No other reported address uses this domain"),
        ("Hosting", f"{country_name(p.hosting_country)}. This is where the server is registered, not where the attacker is" if p.hosting_country else ""),
        ("State", f"{_nice(p.status).capitalize()} according to the source. Phishing sites often disappear within days, and return elsewhere")])  # fmt: skip
    g.do("high", "Block the domain in DNS, web proxy and mail gateway.", f"Reported as {_nice(p.verification)} phishing")
    g.do("high", "Search mail, proxy and DNS logs for the domain to find who received or opened it.", "Shows whether your users are affected")
    g.do("high", "If somebody entered data: change the password, end all sessions, reset MFA, and check mailbox forwarding rules. For card data, call the bank.", "Collected credentials are used quickly")
    g.do("medium", f"Warn users{f' about messages that seem to come from {p.brand}' if p.brand else ''}, and tell them how to report such messages.", "The same campaign often reaches several people")
    if p.brand:
        g.do("low", f"Report the page to {p.brand} and to the hosting provider or registrar.", "They can take the page down")
    host = p.domain or p.value
    _lookup_domain(g, host)
    g.ref("Report to Google Safe Browsing", "https://safebrowsing.google.com/safebrowsing/report_phish/", "Protects users of most browsers")
    g.ref(*PHISHING_GUIDE)
    rows = db.scalars(select(PhishingIndicator).where(PhishingIndicator.id != p.id, or_(PhishingIndicator.domain == p.domain, PhishingIndicator.brand == p.brand) if p.brand else PhishingIndicator.domain == p.domain)
                      .order_by((PhishingIndicator.domain == p.domain).desc(), PhishingIndicator.observed_at.desc()).limit(8))  # fmt: skip
    g.related = [_rel("phishing", o, "Same domain" if o.domain == p.domain else f"Also imitates {o.brand}") for o in rows]
    g.related_note = "Other reported addresses with the same domain or brand"


def d_names(d: dict) -> list[str]:
    return list(dict.fromkeys(s["source_name"] for s in d["source_records"])) or [_nice(d.get("source_key") or "the source")]


def _lookup_domain(g: Guide, host: str) -> None:
    g.ref("VirusTotal", f"https://www.virustotal.com/gui/domain/{quote(host)}", "Verdicts of security vendors")
    g.ref("urlscan.io", f"https://urlscan.io/search/#domain%3A{quote(host)}", "Screenshots without opening the page yourself")
    g.ref("RDAP registration", f"https://rdap.org/domain/{quote(host)}", "Registrar and registration date")


# ----------------------------------------------------------------------- incidents and news
_KINDS = {
    "data_breach": ("a data breach: information left the control of the organization, through intrusion, misconfiguration or a supplier",
                    [("high", "Change passwords used at the organization, also where the same password is reused, and turn on MFA.", "Leaked passwords are tried at other services"),
                     ("high", "If you are a customer or partner, ask which of your data is affected and review shared accounts and API keys.", "Your data may be part of the breach"),
                     ("medium", "Expect targeted phishing and fraud that uses the leaked data.", "Personal details make messages credible")]),
    "cyberattack": ("a cyberattack that disrupted or compromised an organization. The technique is often not published at first",
                    [("high", "If you depend on the organization, check service availability and separate network connections until it reports recovery.", "Attacks can spread through trusted connections"),
                     ("medium", "Compare the published details with your own exposure, and repeat a recovery test.", "The same method is often used against similar organizations")]),
    "exploitation": ("active exploitation: attackers are using a vulnerability against real systems",
                     [("critical", "Find out whether you use the affected product, and patch or isolate it at once.", "The report describes ongoing attacks"),
                      ("high", "Search logs of exposed systems for the published indicators.", "Compromise may have happened before the patch")]),
    "ddos": ("a denial-of-service attack: traffic overloads a service so that users cannot reach it",
             [("high", "Check that DDoS protection and rate limits cover your public services, and that the provider contact works.", "Similar services are common next targets")]),
    "defacement": ("a website defacement: attackers changed public pages",
                   [("high", "Update the content management system and its plugins, and restore pages from a clean copy.", "Defacements usually use outdated web software")]),
    "botnet": ("a botnet: many infected devices controlled together for attacks, fraud or spam",
               [("high", "Block the published control servers and look for devices that contact them.", "Infected devices reveal themselves by this traffic"),
                ("medium", "Update routers, cameras and other connected devices, and replace default passwords.", "They are frequent botnet members")]),
}  # fmt: skip
_CLASSES = [
    (r"password", "Passwords", "Attackers test them at other services. Change them wherever they are reused"),
    (r"credit card|payment|bank", "Payment data", "Can be used for fraud. Watch statements and ask the bank for a new card"),
    (r"email", "Email addresses", "Used for phishing and spam"), (r"phone", "Phone numbers", "Used for fraud calls, SMS phishing and SIM swapping"),
    (r"passport|government|social security|identity|national", "Identity documents", "Can be used to open accounts in the name of the person"),
    (r"address|geographic|location", "Addresses and locations", "Make fraud more convincing and can endanger people"),
    (r"birth", "Dates of birth", "Often used as a security question"), (r"health|medical", "Health data", "Especially sensitive; legal notification duties may apply"),
]  # fmt: skip


def _incident(db: Session, g: Guide, i: CyberIncident, d: dict) -> None:
    text, actions = _KINDS.get(i.kind, _KINDS["cyberattack"])
    who = i.victim or ""
    g.summary.append(f"{_list(d_names(d), 1)} reports “{i.title}”. This is {text}." + (f" The organization concerned is {who}{f' in {country_name(i.country)}' if i.country else ''}." if who else ""))
    g.summary.append({"verified": "It is confirmed by a reliable source.", "reported": "It is reported by the press or a public catalog. Details can still change.",
                      "unconfirmed": "It is not confirmed."}.get(i.verification, ""))  # fmt: skip
    if i.records_affected:
        g.summary.append(f"{i.records_affected:,} accounts or records are affected.")
    classes = [(label, note) for pattern, label, note in _CLASSES if any(re.search(pattern, c, re.I) for c in i.data_classes)]
    g.section("What the exposed data means", classes, f"Exposed: {_list(i.data_classes, 25)}" if i.data_classes else "")
    g.section("What is known", [
        ("Organization", who), ("Date", _day(i.occurred_at)), ("Country", country_name(i.country) if i.country else ""), ("Sector", i.sector),
        ("Not stated by the source", _list([not who and "organization as a separate field", not i.country and "country", not i.sector and "sector", not i.records_affected and "number of records"]))],
        "Facts stated by the source. Open the original article for the full report")  # fmt: skip
    for a in actions:
        g.do(*a)
    _links(g, d)
    if i.kind == "data_breach":
        g.ref("Have I Been Pwned", "https://haveibeenpwned.com/", "Check whether an email address is in a known breach")
    g.ref(*NIST_IR)
    _coverage(db, g, i.title, i.victim, exclude=("incident", i.id), urls={i.source_url})


def _links(g: Guide, d: dict) -> None:
    for s in d["source_records"]:
        g.ref(f"{s['source_name']}: original", s["url"], "Original report")
        payload = s["payload"] if isinstance(s["payload"], dict) else {}
        for key in ("url", "link"):
            if isinstance(payload.get(key), str):
                g.ref("Statement or article named by the source", payload[key], "")


_CATEGORIES = {"vulnerability": "a vulnerability or a security update", "ransomware": "ransomware", "phishing": "phishing or fraud", "malware": "malware", "data_breach": "a data breach",
               "threat_actor": "a threat actor", "policy": "law, policy or an arrest", "general": "a general security topic"}  # fmt: skip
_NEWS_ACTIONS = {
    "vulnerability": ("high", "Check whether you use the named product, and follow the vendor's update instructions.", "The article is about a vulnerability"),
    "ransomware": ("high", "Check whether the organization is a supplier or customer, and review your backups and remote access.", "The article is about ransomware"),
    "phishing": ("medium", "Tell users about the described trick, and block the published addresses.", "The article is about phishing"),
    "malware": ("medium", "Search for the published indicators, and check that endpoint protection detects the malware.", "The article is about malware"),
    "data_breach": ("high", "Change credentials used at the organization, and expect phishing that uses the leaked data.", "The article is about a data breach"),
    "threat_actor": ("medium", "Compare the described techniques with your detection rules.", "The article is about a threat actor"),
}  # fmt: skip


def _news(db: Session, g: Guide, n: NewsArticle, d: dict) -> None:
    g.summary.append(f"An article by {_list(d_names(d), 1)} from {_day(n.published_at)} about {_CATEGORIES.get(n.category, 'cybersecurity')}. "
                     "CIT RADAR stores the headline and the excerpt of the feed; the full text is at the publisher.")  # fmt: skip
    cves = db.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(n.cves))).all() if n.cves else []
    g.section("Vulnerabilities named in the article", [
        (v.cve_id, f"{v.severity.capitalize()}, CVSS {v.cvss_v3_score or v.cvss_v4_score or 'not scored'}{', confirmed attacks (CISA KEV)' if v.is_kev else ''}. {v.description[:260]}") for v in cves])  # fmt: skip
    for v in cves[:3]:
        g.do("critical" if v.is_kev else "high" if v.severity in ("critical", "high") else "medium", f"Open {v.cve_id} for affected versions and patches, and update.",
             "Confirmed attacks" if v.is_kev else f"Rated {v.severity}")  # fmt: skip
        g.ref(f"NVD {v.cve_id}", f"https://nvd.nist.gov/vuln/detail/{v.cve_id}", "Official CVE record")
    if n.category in _NEWS_ACTIONS and not cves:
        g.do(*_NEWS_ACTIONS[n.category])
    _links(g, d)
    _coverage(db, g, n.title, "", exclude=("news", n.id), urls={n.url})


_COMMON = {"about", "after", "against", "attack", "attacks", "attackers", "and", "are", "been", "behind", "breach", "breached", "breaches", "campaign", "claims", "company", "confirms", "could", "critical", "customer", "customers", "cyber", "cyberattack", "cybersecurity", "data", "disclosed", "disclose", "exploit", "exploited", "exploits", "flaw", "flaws", "for", "from", "global", "group", "hack", "hacked", "hacker", "hackers", "has", "have", "hit", "how", "impacted", "impacts", "into", "its", "leak", "leaked", "malware", "million", "more", "new", "online", "outage", "over", "patch", "patches", "people", "phishing", "ransomware", "records", "says", "security", "service", "services", "stolen", "systems", "targets", "that", "the", "their", "theft", "this", "through", "update", "urgent", "users", "using", "victims", "vulnerability", "warns", "was", "week", "what", "when", "which", "with", "zero", "day", "days"}  # fmt: skip


def _coverage(db: Session, g: Guide, title: str, victim: str, *, exclude: tuple[str, int], urls: set[str]) -> None:
    """Headlines that share rare words. This helps reading on; it is no relationship and never counts as evidence."""
    since = now() - timedelta(days=60)
    pool = [("news", n.id, n.title, n) for n in db.scalars(select(NewsArticle).where(NewsArticle.observed_at >= since).order_by(NewsArticle.id.desc()).limit(3000))]
    pool += [("incident", i.id, f"{i.title} {i.victim}", i) for i in db.scalars(select(CyberIncident).where(CyberIncident.observed_at >= since).limit(1000))]

    def words(value: str) -> set[str]:
        return {w for w in re.findall(r"[a-z0-9][a-z0-9.\-]{2,}", value.lower()) if w not in _COMMON}

    mine = words(f"{title} {victim}")
    seen = Counter(w for *_x, t, _o in pool for w in words(t))
    # Names decide: a shared word counts only when it is rare and written with a capital or a digit in this title.
    names = {w for w in mine if re.search(r"(?<!\w)(?:[A-Z]|\d)[\w.\-]*", _original(title + " " + victim, w))}
    # In a headline that capitalizes every word, a capital does not mark a name, so one shared word is not enough.
    long = re.findall(r"[A-Za-z]{4,}", title)
    needed = 2 if long and sum(w[0].isupper() for w in long) / len(long) > 0.7 else 1
    scored = []
    for etype, ident, t, obj in pool:
        if (etype, ident) == exclude or obj.source_url in urls or getattr(obj, "url", None) in urls:
            continue
        shared = words(t) & names
        if len(shared) < needed:
            continue
        weight = sum(math.log((len(pool) + 1) / seen[w]) for w in shared)
        if shared and weight >= math.log((len(pool) + 1) / 6):
            scored.append((weight, obj.observed_at, etype, obj, shared))
    scored.sort(key=lambda x: (-x[0], -x[1].timestamp()))
    titles: set[str] = set()
    for _w, when, etype, obj, shared in scored:
        if obj.title not in titles and len(titles) < 6:
            titles.add(obj.title)
            g.related.append(_rel(etype, obj, f"{_day(when)}, shares: {', '.join(sorted(shared))}"))
    g.related_note = "Found by names shared in the headlines. Not a confirmed relationship"


def _original(text: str, word: str) -> str:
    m = re.search(rf"(?<!\w){re.escape(word)}", text, re.I)
    return m.group() if m else ""


# ----------------------------------------------------------------------- IOC
_IOC = {
    "ipv4": "an IP address", "ipv6": "an IP address", "domain": "a domain", "url": "a web address", "md5": "a file fingerprint (MD5)", "sha1": "a file fingerprint (SHA-1)",
    "sha256": "a file fingerprint (SHA-256)", "email": "an email address", "filename": "a file name",
}  # fmt: skip


def _ioc(db: Session, g: Guide, i, d: dict) -> None:
    kind = i.ioc_type
    scanner = i.source_key == "sans_isc" or i.location_kind == "source_ip"
    file = kind in ("md5", "sha1", "sha256", "filename")
    g.summary.append(f"This is {_IOC.get(kind, 'an indicator')} that sources connect with malicious activity" + (f", labelled “{i.threat_label}”" if i.threat_label else "") + (f". It is tied to the malware {i.malware}" if i.malware else "") + ".")  # fmt: skip
    g.summary.append("Seeing it in your logs is a reason to investigate, not proof of a compromise." if not file else "Finding this file on a system is a strong reason to investigate it.")
    age = (now() - i.last_seen).days
    g.section("How to read it", [
        ("What it stands for", "An address that scans or attacks systems on the internet. It may be a hijacked device of an uninvolved owner" if scanner else
         "Identifies one exact file. A changed copy has a different fingerprint" if kind in ("md5", "sha1", "sha256") else "File names are easy to change and can also be legitimate" if kind == "filename" else
         "Infrastructure used for malware, control or fraud. It may also host legitimate content"),
        ("Confidence", {"high": "High: suitable for blocking", "medium": "Medium: check it before blocking", "low": "Low: use it for monitoring only"}.get(i.confidence, "")),
        ("Age", f"Last reported {_day(i.last_seen)}, {age} days ago" + (". Addresses change owners, so check it again before blocking" if age > 60 and not file else "")),
        ("Sources", f"{len(i.sources)}: {_list(d_names(d))}" + (". Several independent sources strengthen the finding" if len(i.sources) > 1 else "")),
        ("Location", f"{country_name(i.country)}, where the address is registered. This does not show where the attacker is" if i.country else "")])  # fmt: skip
    if file:
        g.do("high", "Search endpoints for this file with your EDR or antivirus console.", "Shows affected systems")
        g.do("high", "If it is found: isolate the device, preserve the file and memory, and reinstall from a clean image.", "The file is linked to malicious activity")
        if kind != "filename":
            g.do("medium", "Add the fingerprint to the block list of your endpoint protection.", "Prevents this exact file from running")
    else:
        block = "high" if i.confidence == "high" else "medium"
        g.do(block, f"Search firewall, proxy, DNS and mail logs of the last 90 days for this {'address' if kind != 'domain' else 'domain'}.", "Shows whether there was contact")
        g.do(block, "Block it, with an expiry date." if i.confidence == "high" else "Check it in the services below, then block it with an expiry date.", f"Confidence is {i.confidence}")
        if scanner:
            g.do("medium", "Make sure that management ports and unneeded services are not reachable from the internet.", "Scanners look for exposed services")
        else:
            g.do("high", "If an internal device connected to it: isolate the device, look for the responsible process, and change the credentials used on it.", "Outgoing contact can mean an infection")
    value = quote(i.value, safe="")
    if kind in ("ipv4", "ipv6"):
        g.ref("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{value}", "Verdicts of security vendors")
        g.ref("AbuseIPDB", f"https://www.abuseipdb.com/check/{value}", "Reports about the address")
        g.ref("Shodan", f"https://www.shodan.io/host/{value}", "Open services")
        g.ref("RDAP registration", f"https://rdap.org/ip/{value}", "Network owner and abuse contact")
    elif kind == "domain":
        _lookup_domain(g, i.value)
    elif kind == "url":
        host = re.sub(r"^\w+://(?:[^/@]*@)?([^/:?#]+).*$", r"\1", i.value)
        _lookup_domain(g, host)
    elif kind in ("md5", "sha1", "sha256"):
        g.ref("VirusTotal", f"https://www.virustotal.com/gui/file/{value}", "Verdicts and behavior of the file")
        g.ref("MalwareBazaar", f"https://bazaar.abuse.ch/browse.php?search={kind}%3A{value}", "Sample and family")
    if i.malware:
        g.ref(f"Malpedia: {i.malware}", f"https://malpedia.caad.fkie.fraunhofer.de/library?search={quote(i.malware)}", "Reports about the malware")
    for s in d["source_records"]:
        if s["url"] and s["url"] != i.value:
            g.ref(f"{s['source_name']}: report", s["url"], "Where the indicator was published")


# ----------------------------------------------------------------------- actors, malware, campaigns
def _hunt(g: Guide, d: dict) -> None:
    if n := len(d["relationships"]):
        g.do("medium", "Search your logs and systems for the indicators and malware listed under Relationships.", f"{_count(n, 'relationship')} with evidence")


def _actor(db: Session, g: Guide, a, d: dict) -> None:
    if a.kind == "ransomware_group":
        g.summary.append(f"{a.name} is a ransomware or extortion group.")
    else:
        g.summary.append(f"{a.name} is a name that researchers use for a set of attacks believed to come from the same people" + (f", also called {_list(a.aliases, 4)}" if a.aliases else "") + ".")
    if a.attribution:
        g.summary.append(f"Sources suspect a link with {country_name(a.attribution) or a.attribution} ({a.attribution_confidence} confidence). This is an assessment, not an established fact.")
    g.section("Who should pay attention", [
        ("Sectors", _list(a.target_sectors, 15)), ("Countries", _list([country_name(c) for c in a.target_countries], 20)),
        ("Recent activity", f"Last recorded on {_day(a.last_seen)}" if a.last_seen else "No dated activity is recorded. The profile describes known history")])  # fmt: skip
    _techniques(g, a.techniques)
    if a.techniques:
        g.do("medium", "Test your detection rules against the techniques above" + (", first of all if you are in a listed sector or country." if a.target_sectors or a.target_countries else "."), f"{_count(len(a.techniques), 'technique')} recorded")
    else:
        g.do("low", "Read the references and note which systems and methods this actor uses.", "The sources record no techniques, so no specific defence can be derived")
    _hunt(g, d)
    if a.mitre_id:
        g.ref(f"MITRE ATT&CK {a.mitre_id}", f"https://attack.mitre.org/groups/{a.mitre_id}/", "Techniques, software and references")
    g.ref("MISP Galaxy threat actors", "https://www.misp-galaxy.org/threat-actor/", "Aliases and suspected attribution")
    _references(g, a.references)


def _malware(db: Session, g: Guide, m, d: dict) -> None:
    tool = m.kind == "tool"
    g.summary.append(f"{m.name} is " + ("a tool that attackers use. It may also have legitimate uses." if tool else "malicious software.") + (f" It runs on {_list(m.platforms)}." if m.platforms else ""))
    users = [r["title"] for r in d["relationships"] if r["type"] in ("actor", "ransomware_group")]
    g.section("Who uses it", [("Actors", _list(dict.fromkeys(users), 15))], "" if users else "No actor is linked to it with evidence")
    g.do("high", "Allow this tool only for approved administrators, and alert on every other use." if tool else "Check that endpoint protection detects this family, and search for it.",
         "Blocking by name alone breaks legitimate use" if tool else "Used in recorded attacks")  # fmt: skip
    _hunt(g, d)
    if not tool:
        g.do("high", "If it is found: isolate the device, find out how it arrived, change the credentials used there, and reinstall the device.", "Removing the file alone can leave access behind")
    if m.mitre_id:
        g.ref(f"MITRE ATT&CK {m.mitre_id}", f"https://attack.mitre.org/software/{m.mitre_id}/", "Description, techniques and users")
    g.ref(f"Malpedia: {m.name}", f"https://malpedia.caad.fkie.fraunhofer.de/library?search={quote(m.name)}", "Reports about the malware")


def _campaign(db: Session, g: Guide, c, d: dict) -> None:
    kinds = Counter(r["type"] for r in d["relationships"])
    g.summary.append("A campaign is a series of attacks with a common goal, method or infrastructure in a certain period." + (f" This one was recorded from {_day(c.first_seen)} to {_day(c.last_seen)}." if c.first_seen and c.last_seen else f" This one was recorded from {_day(c.first_seen)}." if c.first_seen else ""))  # fmt: skip
    g.section("Scope", [
        ("Actors", _list(dict.fromkeys(r["title"] for r in d["relationships"] if r["type"] == "actor"), 8)), ("Malware and tools", _list(dict.fromkeys(r["title"] for r in d["relationships"] if r["type"] == "malware"), 12)),
        ("Vulnerabilities", _list(dict.fromkeys(r["title"] for r in d["relationships"] if r["type"] == "vulnerability"), 12)), ("Indicators", f"{kinds['ioc']} listed below" if kinds["ioc"] else ""),
        ("Sectors", _list(c.target_sectors, 12)), ("Countries", _list([country_name(x) for x in c.target_countries], 15))])  # fmt: skip
    _techniques(g, c.techniques)
    if kinds["ioc"]:
        g.do("high", "Search your logs for the indicators of this campaign, and block those with high confidence.", f"{_count(kinds['ioc'], 'linked indicator')}")
    if kinds["vulnerability"]:
        g.do("high", "Patch the vulnerabilities used in this campaign first.", f"{_count(kinds['vulnerability'], 'linked vulnerability', 'linked vulnerabilities')}")
    g.do("medium", "Compare the period with your own incidents and alerts.", "An old alert can turn out to be part of the campaign")
    _links(g, d)
    _references(g, c.references)


_HANDLERS = {"vulnerability": _vulnerability, "advisory": _advisory, "victim": _victim, "ransomware_group": _group, "phishing": _phishing, "incident": _incident,
             "news": _news, "ioc": _ioc, "actor": _actor, "malware": _malware, "campaign": _campaign}  # fmt: skip


def explain(db: Session, etype: str, obj, detail: dict[str, Any]) -> dict[str, Any]:
    g = Guide()
    _HANDLERS[etype](db, g, obj, detail)
    return plain(g.out())
