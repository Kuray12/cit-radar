"""Subject investigation: resolve what the analyst typed, query connectors live and follow evidence-backed relationships."""

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import any_, func, literal, or_, select
from sqlalchemy.orm import Session

from app.ai.tools import _named
from app.db import now
from app.ingest.base import clean, cves_in, parse_dt
from app.ingest.lookup import Subject
from app.ingest.threats import ioc_type_of
from app.intel.serialize import get_entity, relations_of, title_of
from app.models import (
    INTEL_MODELS,
    Campaign,
    CyberIncident,
    IntelRelationship,
    Ioc,
    Malware,
    PhishingIndicator,
    RansomwareGroup,
    RansomwareVictim,
    ThreatActor,
)
from app.reports.lang import num

INVESTIGATION = "investigation"
LABEL = "Threat Investigation Report"
SUBJECT_TYPES = ("auto", "cve", "actor", "campaign", "ioc")
MAX_SUBJECTS = 5
SECTIONS = ["subject", "vulnerabilities", "kev", "actors", "malware", "campaigns", "iocs", "ransomware", "phishing",
            "incidents", "news"]  # fmt: skip
SECTION_OF = {"vulnerability": "vulnerabilities", "advisory": "vulnerabilities", "actor": "actors", "ransomware_group": "actors",
              "malware": "malware", "campaign": "campaigns", "ioc": "iocs", "victim": "ransomware", "phishing": "phishing",
              "incident": "incidents", "news": "news"}  # fmt: skip
CAPS = {"summary": 4, "standard": 8, "detailed": 15}
# Shared tools such as Mimikatz connect dozens of unrelated actors, so a path through them means nothing.
HUB = {"malware": 6, "vulnerability": 25, "ioc": 25, "campaign": 10_000, "actor": 10_000, "ransomware_group": 10_000}
_WHO = {"actor", "ransomware_group"}
_RANK = {"high": 2, "medium": 1, "low": 0}


@dataclass
class Resolved:
    subject: Subject
    label: str  # cve, ioc, actor, campaign, malware or name
    seeds: list[tuple[str, Any]] = field(default_factory=list)
    match: str = "none"  # exact, partial or none


def parse_subjects(values: list[str]) -> list[str]:
    """Split on lines and commas, undo defanging and drop repeats."""
    out: dict[str, str] = {}
    for value in values:
        for part in re.split(r"[\n\r;]+|,(?!\S*=)", value):
            part = clean(part, 400).strip(" \"'")
            part = re.sub(r"^hxxp", "http", part.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":"), flags=re.I)
            if part:
                out.setdefault(part.lower(), part)
    return list(out.values())


def resolve(db: Session, value: str, kind: str = "auto") -> Resolved:
    """Find the records that are the subject itself. Raises ValueError when the text cannot be of the chosen type."""
    cves = cves_in(value)
    if kind == "cve" or (kind == "auto" and cves and len(value) < 24):
        if not cves:
            raise ValueError(f"{value} is not a CVE identifier")
        v = get_entity(db, "vulnerability", cves[0])
        return Resolved(Subject("cve", cves[0]), "cve", [("vulnerability", v)] if v else [], "exact" if v else "none")
    ioc = ioc_type_of(value) if kind in ("auto", "ioc") else None
    if kind == "ioc" and not ioc:
        raise ValueError(f"{value} is not an IP address, domain, URL, e-mail address or file hash")
    if ioc:
        return _indicator(db, value if ioc == "url" else value.lower(), ioc)
    if len(value) < 2:
        raise ValueError("Give at least two characters")
    return _name(db, value, kind)


def _indicator(db: Session, value: str, kind: str) -> Resolved:
    seeds: list[tuple[str, Any]] = [("ioc", i) for i in db.scalars(select(Ioc).where(Ioc.ioc_type == kind, Ioc.value == value))]
    P = PhishingIndicator
    seeds += [("phishing", p) for p in db.scalars(select(P).where(or_(P.value == value, P.domain == value)).limit(10))]
    if kind == "domain":  # the domain may also belong to an organization that was attacked
        for etype, model in (("victim", RansomwareVictim), ("incident", CyberIncident)):
            seeds += [(etype, o) for o in db.scalars(select(model).where(model.domain == value).limit(5))]
    return Resolved(Subject(kind, value), "ioc", seeds, "exact" if seeds else "none")


def _identity(db: Session, value: str) -> list[tuple[str, Any]]:
    """All catalog records of one actor, group or malware family.

    The result is the same for each of its names and for each subject type, so that two reports about it agree.
    """
    catalogs = (("actor", ThreatActor), ("ransomware_group", RansomwareGroup), ("malware", Malware))
    order = [t for t, _m in catalogs]
    start = next((o for _t, m in catalogs if (o := _named(db, m, value))), None)
    seeds: list[tuple[str, Any]] = []
    # What was typed only chooses the starting record. An alias such as Cozy Bear also belongs to a malware family,
    # and following it from there would add records that the main name does not lead to.
    for _ in range(3):
        if start is None:
            break
        found: dict[tuple[str, int], Any] = {}
        names = [start.name]
        for name in names:  # grows while records are found
            for etype, model in catalogs:
                o = _named(db, model, name)
                if o and (etype, o.id) not in found:
                    found[etype, o.id] = o
                    names.append(o.name)
                    names += [r["title"] for r in relations_of(db, etype, o.id, 50, per_type=True) if r["rel_type"] == "same-as"]
        seeds = [(t, o) for (t, _id), o in sorted(found.items(), key=lambda x: (order.index(x[0][0]), x[0][1]))]
        if not seeds or seeds[0][1] is start:
            break
        start = seeds[0][1]
    return seeds


def unique(items: list[tuple[str, Resolved]]) -> list[tuple[str, Resolved]]:
    """Two names of the same subject are one subject."""
    out: dict[Any, tuple[str, Resolved]] = {}
    for typed, r in items:
        out.setdefault(identity_key(r) if r.seeds else typed.lower(), (typed, r))
    return list(out.values())


def identity_key(r: Resolved) -> str:
    return " ".join(sorted(f"{t}:{o.id}" for t, o in r.seeds))


def _name(db: Session, value: str, kind: str) -> Resolved:
    seeds = _identity(db, value) if kind in ("auto", "actor") else []
    if kind == "actor" and not any(t in _WHO for t, _o in seeds):
        seeds = []
    match = "exact"
    if kind == "campaign" or (kind == "auto" and not seeds):
        same = or_(func.lower(Campaign.name) == value.lower(), Campaign.external_id == value, literal(value) == any_(Campaign.aliases))
        rows = db.scalars(select(Campaign).where(same).limit(5)).all()
        if not rows and len(value) >= 4:
            part = Campaign.name.icontains(value, autoescape=True)
            rows, match = db.scalars(select(Campaign).where(part).order_by(Campaign.last_seen.desc().nulls_last()).limit(5)).all(), "partial"
        seeds += [("campaign", c) for c in rows]
    label = seeds[0][0] if seeds else kind if kind != "auto" else "name"
    label = {"ransomware_group": "actor"}.get(label, label)
    # Connectors know the catalog name better than an alias.
    asked = title_of(*seeds[0]) if seeds and match == "exact" else value
    return Resolved(Subject(label if label in ("actor", "campaign") else "name", asked), label, seeds, match if seeds else "none")


# ----------------------------------------------------------------------- graph
def _degree(db: Session, etype: str, ident: int) -> int:
    r = IntelRelationship
    return db.scalar(select(func.count()).select_from(r).where(or_((r.src_type == etype) & (r.src_id == ident),
                                                                   (r.dst_type == etype) & (r.dst_id == ident)))) or 0  # fmt: skip


def _neighbours(db: Session, etype: str, ident: int, limit: int) -> list[dict[str, Any]]:
    rels = relations_of(db, etype, ident, limit=limit, per_type=True)
    # Stable sorts: newest first inside each confidence level.
    rels.sort(key=lambda r: r["observed_at"] or "", reverse=True)
    return sorted(rels, key=lambda r: -_RANK.get(r["confidence"], 0))


def expand(db: Session, resolved: list[Resolved], detail: str) -> tuple[list[tuple], dict[tuple[str, int], dict], dict[str, dict]]:
    """Walk the relationship graph two steps out.

    Returns rows for the report, the link that led to each record, and per type how many linked records exist and are shown.
    """
    cap = CAPS.get(detail, 8)
    rows: list[tuple] = []
    links: dict[tuple[str, int], dict] = {}
    for item in resolved:
        for etype, obj in item.seeds:
            if (etype, obj.id) not in links:
                links[etype, obj.id] = {"hops": 0, "subject": item.subject.value, "path": []}
                rows.append(("subject", etype, obj))
    # The same entity in two catalogs is one subject.
    for _section, etype, obj in list(rows):
        for r in relations_of(db, etype, obj.id, limit=50, per_type=True) if etype in ("actor", "ransomware_group", "malware") else []:
            node = (r["type"], r["entity_id"])
            if r["rel_type"] == "same-as" and node not in links and (o := db.get(INTEL_MODELS[node[0]], node[1])):
                links[node] = {"hops": 0, "subject": links[etype, obj.id]["subject"], "path": []}
                rows.append(("subject", node[0], o))
    totals: dict[str, dict] = {}
    frontier = [(e, o) for _s, e, o in rows]
    for hop, limit, room in ((1, 600, cap), (2, 60, max(cap // 2, 2))):
        used, found = Counter(), []
        for etype, obj in frontier:
            if hop == 2 and (etype not in HUB or _degree(db, etype, obj.id) > HUB[etype]):
                continue
            here = links[etype, obj.id]
            for r in _neighbours(db, etype, obj.id, limit):
                node = (r["type"], r["entity_id"])
                if node in links or r["rel_type"] == "same-as" or (hop == 2 and r["confidence"] == "low"):
                    continue
                if hop == 1:
                    totals.setdefault(r["type"], {"linked": set(), "shown": 0})["linked"].add(node)
                if used[r["type"]] >= room:
                    continue
                if hop == 2 and etype in ("vulnerability", "malware") and {here["path"][0]["from_type"], r["type"]} <= _WHO:
                    continue  # two actors using the same flaw or tool are not thereby connected
                other = db.get(INTEL_MODELS[node[0]], node[1])
                if other is None:
                    continue
                used[r["type"]] += 1
                step = {"from": title_of(etype, obj), "from_type": etype, "rel": r["rel_type"], "direction": r["direction"],
                        "to": r["title"], "to_type": r["type"], "basis": r["basis_label"], "confidence": r["confidence"],
                        "source": r["evidence"][0]["source"] if r["evidence"] else "",
                        "evidence_url": r["evidence"][0]["url"] if r["evidence"] else ""}  # fmt: skip
                links[node] = {"hops": hop, "subject": here["subject"], "path": [*here["path"], step]}
                found.append((SECTION_OF[node[0]], node[0], other))
                if hop == 1:
                    totals[r["type"]]["shown"] += 1
        rows += found
        frontier = [(e, o) for _s, e, o in found]
    return rows, links, {k: {"linked": len(v["linked"]), "shown": v["shown"]} for k, v in totals.items()}


# ----------------------------------------------------------------------- narrative without a model
_NOUN = {  # English, Indonesian
    "vulnerability": ("vulnerabilities", "kerentanan"), "advisory": ("advisories", "advisory"), "actor": ("threat actors", "threat actor"),
    "ransomware_group": ("ransomware groups", "grup ransomware"), "malware": ("malware and tools", "malware dan tool"),
    "campaign": ("campaigns", "campaign"), "ioc": ("indicators", "indikator"), "victim": ("leak-site claims", "klaim leak site"),
    "phishing": ("phishing indicators", "indikator phishing"), "incident": ("incidents", "insiden"), "news": ("articles", "artikel"),
}  # fmt: skip


def _describe(f: dict[str, Any], i: int) -> str:
    x, bits = f["facts"], []
    if f["type"] == "vulnerability":
        if x.get("cvss_score"):
            bits.append(f"CVSS {x['cvss_score']}")
        if x.get("epss_score") is not None:
            bits.append(f"EPSS {x['epss_score']:.1%}")
        bits.append((f"in CISA KEV since {x['kev_date_added']}", f"tercantum di CISA KEV sejak {x['kev_date_added']}")[i]
                    if x.get("kev_date_added") else ("not in CISA KEV", "tidak tercantum di CISA KEV")[i])  # fmt: skip
        if x.get("has_exploit"):
            bits.append(("public exploit reference", "ada referensi exploit publik")[i])
    elif f["type"] == "actor":
        if x.get("attribution"):
            bits.append((f"suspected origin {x['attribution']}, not established", f"dugaan asal {x['attribution']}, belum pasti")[i])
        if x.get("activity_score"):
            bits.append((f"CIT RADAR activity score {x['activity_score']}", f"skor aktivitas CIT RADAR {x['activity_score']}")[i])
    elif f["type"] == "ioc":
        bits += [str(x[k]) for k in ("reputation", "threat_label", "malware", "country_name") if x.get(k)]
    elif f["type"] in ("ransomware_group", "malware"):
        bits.append({"ransomware_group": ("ransomware group", "grup ransomware"), "malware": ("malware or tool", "malware atau tool")}[f["type"]][i])
    elif f["type"] == "phishing":
        bits += [str(x[k]) for k in ("verification", "brand", "status") if x.get(k)]
    return f"{f['title']} ({', '.join(bits)})" if bits else f["title"]


def summarize(content: dict[str, Any], lang: str, described: bool = False) -> str:
    """How the subject was looked up and what it is linked to. described: the text about the subject itself comes first already."""
    i = 1 if lang == "id" else 0
    inv, findings = content["investigation"], content["findings"]
    seeds = [f for f in findings if f["section"] == "subject"]
    asked = [x for x in inv["lookups"] if x["status"] != "skipped"]
    hits = [x["source"] for x in asked if x["status"] == "found"]
    parts = []
    if seeds and not described:
        parts.append(("Subject: ", "Subjek: ")[i] + "; ".join(_describe(f, i) for f in seeds[:6]) + ".")
    missing = [s["value"] for s in inv["subjects"] if s["match"] == "none"]
    if missing:
        parts.append((f"No record was found for {', '.join(missing)}. That does not prove it is harmless.",
                      f"Tidak ada catatan untuk {', '.join(missing)}. Itu bukan bukti bahwa subjek ini aman.")[i])  # fmt: skip
    if inv["linked"]:
        counts = ", ".join(f"{num(v['linked'], lang)} {_NOUN[k][i]}" for k, v in sorted(inv["linked"].items(), key=lambda kv: -kv[1]["linked"]))
        parts.append((f"Directly linked by recorded evidence: {counts}.", f"Terhubung langsung lewat bukti yang tercatat: {counts}.")[i])
    elif seeds:
        parts.append(("No relationship to other records has recorded evidence.", "Belum ada relasi berbukti ke catatan lain.")[i])
    if any(f["type"] == "victim" for f in findings):
        parts.append(("Leak-site claims are unverified.", "Klaim leak site belum terverifikasi.")[i])
    if asked:
        names = ", ".join(dict.fromkeys(hits)) or "—"
        parts.append((f"{len(asked)} live connector queries were sent, {len(hits)} returned a record: {names}.",
                      f"{len(asked)} kueri langsung dikirim ke konektor, {len(hits)} mengembalikan catatan: {names}.")[i])  # fmt: skip
    return " ".join(parts)


def timeline(findings: list[dict[str, Any]], limit: int = 24) -> list[dict[str, str]]:
    """Dated events of the findings. Dates come from sources; nothing is interpolated."""
    kinds = {"vulnerability": "Published", "advisory": "Advisory published", "news": "Article published", "victim": "Leak-site claim",
             "incident": "Incident", "campaign": "Campaign first seen", "ioc": "Indicator first seen",
             "phishing": "Phishing first seen"}  # fmt: skip
    events: set[tuple[str, str, str, str]] = set()
    for f in findings:
        if (f.get("link") or {}).get("hops", 0) > 1:
            continue  # dates of records two steps away say little about the subject
        when = parse_dt(f["first_seen"])
        if when and f["type"] in kinds:
            events.add((when.isoformat(), kinds[f["type"]], f["title"], f["id"]))
        for key, name in (("kev_date_added", "Added to CISA KEV"), ("kev_due_date", "CISA KEV due date")):
            if d := parse_dt(f["facts"].get(key)):
                events.add((d.isoformat(), name, f["title"], f["id"]))
    subject = {f["id"] for f in findings if f["section"] == "subject"}
    # Events of the subject always stay; the newest others fill the rest.
    keep = sorted(events, key=lambda e: (e[3] in subject, e[0]), reverse=True)[:limit]
    return [{"date": d, "event": n, "title": t, "finding": i} for d, n, t, i in sorted(keep)]


def subject_rows(resolved: list[Resolved]) -> list[dict[str, Any]]:
    return [{"value": r.subject.value, "type": r.label, "match": r.match,
             "records": [{"type": t, "title": title_of(t, o)} for t, o in r.seeds]} for r in resolved]  # fmt: skip


def bounds(findings: list[dict[str, Any]]) -> tuple[datetime, datetime]:
    """An investigation has no reporting period; it spans the dates of its evidence."""
    dates = [d for f in findings if (d := parse_dt(f["first_seen"])) and d <= now()]
    return min(dates, default=now()), now()
