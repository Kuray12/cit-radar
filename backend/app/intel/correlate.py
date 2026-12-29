"""Correlation engine: explicit rules over normalized records, each with a basis, evidence and confidence."""

import math
import re
from collections import defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db import now
from app.ingest.actors import Names
from app.ingest.base import digest, slug
from app.intel.relations import RelationBatch, corroborate, prune
from app.models import (
    CyberIncident,
    Malware,
    NewsArticle,
    PhishingIndicator,
    RansomwareGroup,
    RansomwareVictim,
    SourceRecord,
    ThreatActor,
)
from app.notify import notify

# Names that are ordinary words. They only count when a qualifier such as "ransomware" is next to them.
AMBIGUOUS = {
    "play", "royal", "hive", "cuba", "snatch", "conti", "medusa", "everest", "qilin", "eraser", "silence", "inception",
    "strider", "leviathan", "patchwork", "platinum", "machete", "orangeworm", "elderwood", "sandworm", "carbon", "net",
    "ping", "at", "reg", "tor", "page", "epic", "power", "remote", "space", "rat", "loader", "ransom", "crypto",
    "abyss", "anubis", "arena", "blackout", "blackwater", "brain", "cloak", "crosslock", "dark", "embargo", "global",
    "hunters", "interlock", "kraken", "lynx", "money", "monti", "morpheus", "nova", "orca", "pear", "quantum",
    "radar", "safepay", "sinobi", "sarcoma", "stormous", "termite", "trinity", "underground", "vanir", "warlock",
    "worldleaks", "beast", "bert", "chaos", "devman", "direwolf", "frag", "gunra", "nitrogen", "team", "karma",
    "mimic", "metador", "gallium", "equation", "wizard", "dragon", "bluesky", "rocke", "scarlet", "charon", "apache",
}  # fmt: skip
_QUALIFIER = r"(ransomware|gang|group|threat actor|hackers|malware|apt|operators|affiliate)"


def _entity_patterns(db: Session, model, min_len: int) -> list[tuple[int, re.Pattern]]:
    """Distinctive names only: aliases shared by several entities and short or generic words are left out."""
    names = Names(db, model)
    out: dict[int, list[str]] = defaultdict(list)
    for ident, name, aliases in db.execute(select(model.id, model.name, model.aliases)):
        for n in {name, *(aliases or [])}:
            n = n.strip()
            if len(n) < min_len or names.get(n) != ident:
                continue
            esc = re.escape(n)
            single = re.fullmatch(r"[A-Za-z]+", n)
            if n.lower() in AMBIGUOUS or (single and len(n) < 6):
                out[ident].append(rf"\b{esc}\s+{_QUALIFIER}\b|\b{_QUALIFIER}\s+{esc}\b")
            else:
                out[ident].append(rf"(?<![\w-]){esc}(?![\w-])")
    return [(i, re.compile("|".join(p))) for i, p in out.items()]


def correlate_vulnerabilities(db: Session, batch: RelationBatch, cve: str | None = None) -> None:
    one, args = (" WHERE v.cve_id = :cve", {"cve": cve}) if cve else ("", {})
    for vid, aid, url, summary, src, pub in db.execute(text(
        "SELECT v.id, a.id, a.source_url, a.summary, a.source_key, a.published_at FROM security_advisories a "
        "JOIN vulnerabilities v ON v.cve_id = a.cve_id" + one), args):
        batch.add(("advisory", aid), ("vulnerability", vid), "describes", "shared_cve_identifier", "high",
                  source=src, url=url, excerpt=summary, published=pub)
    for nid, vid, url, title, src, pub in db.execute(text(
        "SELECT n.id, v.id, n.url, n.title, n.source_key, n.published_at FROM cybersecurity_news n "
        "CROSS JOIN LATERAL unnest(n.cves) c JOIN vulnerabilities v ON v.cve_id = c" + one), args):
        batch.add(("news", nid), ("vulnerability", vid), "mentions", "cve_named_in_article", "high",
                  source=src, url=url, excerpt=title, published=pub)  # fmt: skip


def correlate_named_entities(db: Session, batch: RelationBatch, days: int) -> None:
    since = now() - timedelta(days=days)
    articles = db.execute(
        select(NewsArticle.id, NewsArticle.title, NewsArticle.summary, NewsArticle.url, NewsArticle.source_key,
               NewsArticle.published_at).where(NewsArticle.observed_at > since)
    ).all()  # fmt: skip
    if not articles:
        return
    for etype, model in (("actor", ThreatActor), ("malware", Malware)):
        everything = "\n\n".join(f"{a.title}\n{a.summary}" for a in articles)
        for ident, pattern in _entity_patterns(db, model, 4):
            if not pattern.search(everything):
                continue
            for a in articles:
                m = pattern.search(f"{a.title}\n{a.summary}")
                if m:
                    body = f"{a.title}\n{a.summary}"
                    batch.add(("news", a.id), (etype, ident), "mentions", "entity_named_in_article", "medium",
                              source=a.source_key, url=a.url, published=a.published_at,
                              excerpt=body[max(0, m.start() - 120) : m.end() + 120])  # fmt: skip


def correlate_ransomware(db: Session, batch: RelationBatch) -> None:
    for v in db.scalars(select(RansomwareVictim)):
        batch.add(("victim", v.id), ("ransomware_group", v.group_id), "claimed-by", "leak_site_claim",
                  "medium" if v.press else "low", source=v.source_key, url=v.source_url,
                  excerpt=f"{v.group.name} lists {v.victim} as a victim", published=v.observed_at)  # fmt: skip
    actors, malware = Names(db, ThreatActor), Names(db, Malware)
    for g in db.scalars(select(RansomwareGroup)):
        ev = {"source": g.source_key, "url": g.source_url}
        node = ("ransomware_group", g.id)
        ident = actors.get(g.name)
        if ident:
            batch.add(node, ("actor", ident), "same-as", "identical_name", "medium",
                      excerpt=f"Both catalogs name this entity '{g.name}'", **ev)  # fmt: skip
        ident = malware.get(g.name) or malware.get(f"{g.name} ransomware")
        if ident:
            batch.add(node, ("malware", ident), "uses", "identical_name", "medium",
                      excerpt=f"The group and the malware family share the name '{g.name}'", **ev)  # fmt: skip
        for t in g.tools:
            ident = malware.get(t)
            if ident:
                batch.add(node, ("malware", ident), "uses", "tool_listed_by_source", "medium",
                          excerpt=f"{t} is listed as a tool used by {g.name}", **ev)  # fmt: skip


def correlate_incidents(db: Session, batch: RelationBatch) -> None:
    rows = db.execute(text(
        "SELECT i.id iid, v.id vid, i.source_key isrc, i.source_url iurl, v.source_key vsrc, v.source_url vurl, "
        "i.title, v.victim, i.observed_at FROM cyber_incidents i JOIN ransomware_victims v "
        "ON v.domain = i.domain AND i.domain <> '' "
        "WHERE abs(extract(epoch FROM (COALESCE(i.occurred_at, i.observed_at) - v.observed_at))) < 45*86400"))
    for r in rows:
        for src, url, text_ in ((r.isrc, r.iurl, r.title), (r.vsrc, r.vurl, f"Leak-site listing: {r.victim}")):
            batch.add(("incident", r.iid), ("victim", r.vid), "related-to", "same_victim_domain", "medium",
                      source=src, url=url, excerpt=text_, published=r.observed_at)  # fmt: skip


def correlate_indicators(db: Session, batch: RelationBatch, value: str | None = None) -> None:
    one, host, args = (" AND i.value = :v", " AND a.domain = :v", {"v": value}) if value else ("", "", {})
    for iid, mid, src, url, mal in db.execute(text(
        "SELECT i.id, m.id, i.source_key, i.source_url, i.malware FROM iocs i JOIN malware m "
        "ON m.slug = regexp_replace(lower(i.malware), '[^a-z0-9]+', '', 'g') WHERE i.malware <> ''" + one), args):
        batch.add(("ioc", iid), ("malware", mid), "indicates", "source_attribution", "medium",
                  source=src, url=url, excerpt=f"The source labels this indicator as {mal}")
    for pid, iid, psrc, purl, isrc, iurl, dom in db.execute(text(
        "SELECT p.id, i.id, p.source_key, p.source_url, i.source_key, i.source_url, p.domain "
        "FROM phishing_indicators p JOIN iocs i ON i.ioc_type IN ('domain','ipv4') AND i.value = p.domain" + one), args):
        for src, url in ((psrc, purl), (isrc, iurl)):
            batch.add(("phishing", pid), ("ioc", iid), "related-to", "same_host", "medium",
                      source=src, url=url, excerpt=f"Host {dom} appears in both feeds")
    # The same host in two phishing feeds is independent confirmation.
    for a, b, asrc, aurl, bsrc, burl, dom in db.execute(text(
        "SELECT a.id, b.id, a.source_key, a.source_url, b.source_key, b.source_url, a.domain "
        "FROM phishing_indicators a JOIN phishing_indicators b ON a.domain = b.domain AND a.id < b.id "
        "AND a.source_key <> b.source_key" + host + " LIMIT 20000"), args):
        for src, url in ((asrc, aurl), (bsrc, burl)):
            batch.add(("phishing", a), ("phishing", b), "related-to", "same_host", "medium",
                      source=src, url=url, excerpt=f"Host {dom} appears in both feeds")  # fmt: skip


def verify_phishing(db: Session) -> int:
    return db.execute(text(
        "UPDATE phishing_indicators p SET confidence = 'high', verification = 'verified' "
        "WHERE confidence <> 'high' AND (cardinality(sources) >= 2 OR EXISTS (SELECT 1 FROM phishing_indicators q "
        "WHERE q.domain = p.domain AND q.source_key <> p.source_key))")).rowcount  # fmt: skip


# ----------------------------------------------------------------------- scoring
SCORE_WEIGHTS = {
    "victims_30d": (0.22, "Leak-site victims claimed in the last 30 days"),
    "news_30d": (0.35, "Distinct articles naming the actor in the last 30 days"),
    "campaigns": (0.25, "Linked campaigns"),
    "exploited_cves": (0.15, "Linked exploited CVEs"),
    "malware": (0.06, "Linked malware and tools"),
}
SCORE_FORMULA = "100 × (1 − e^(−Σ weight × log₂(1 + count))); internally derived by CIT RADAR, not a source rating"


def activity_score(counts: dict[str, int]) -> float:
    raw = sum(w * math.log2(1 + counts.get(k, 0)) for k, (w, _) in SCORE_WEIGHTS.items())
    return round(100 * (1 - math.exp(-raw)), 1)


def threat_level(score: float) -> str:
    return "critical" if score >= 85 else "high" if score >= 60 else "medium" if score >= 30 else "low"


def ensure_group_actors(db: Session) -> None:
    """Every ransomware group with victims in the last 90 days also exists as an actor, so rankings include it."""
    actors = Names(db, ThreatActor)
    for g in db.scalars(select(RansomwareGroup).where(RansomwareGroup.last_seen > now() - timedelta(days=90))):
        if slug(g.name) not in actors.map:
            actor = ThreatActor(
                name=g.name, slug=slug(g.name), kind="ransomware_group", description=g.description,
                attribution_confidence="unknown", severity="medium", confidence=g.confidence, observed_at=g.last_seen,
                source_key=g.source_key, source_url=g.source_url, search_text=g.search_text or g.name,
                first_seen=g.first_seen, last_seen=g.last_seen)  # fmt: skip
            db.add(actor)
            db.flush()
            payload = {"derived_from": "ransomware_group", "name": g.name}
            db.add(SourceRecord(source_key=g.source_key, external_id=slug(g.name), entity_type="actor", entity_id=actor.id,
                                url=g.source_url, content_hash=digest(payload), payload=payload))  # fmt: skip
            actors.map[slug(g.name)].add(-1)
    db.flush()


def score_actors(db: Session) -> None:
    counts: dict[int, dict[str, int]] = defaultdict(dict)
    since = now() - timedelta(days=30)
    queries = {
        "victims_30d": "SELECT r.dst_id, count(DISTINCT v.id) FROM intelligence_relationships r "
        "JOIN ransomware_victims v ON v.group_id = r.src_id WHERE r.src_type = 'ransomware_group' "
        "AND r.dst_type = 'actor' AND v.observed_at > :s GROUP BY 1",
        "news_30d": "SELECT r.dst_id, count(DISTINCT n.id) FROM intelligence_relationships r "
        "JOIN cybersecurity_news n ON n.id = r.src_id AND n.duplicate_of IS NULL WHERE r.src_type = 'news' "
        "AND r.dst_type = 'actor' AND n.observed_at > :s GROUP BY 1",
        "campaigns": "SELECT dst_id, count(DISTINCT src_id) FROM intelligence_relationships "
        "WHERE src_type = 'campaign' AND dst_type = 'actor' GROUP BY 1",
        "exploited_cves": "SELECT src_id, count(DISTINCT dst_id) FROM intelligence_relationships "
        "WHERE src_type = 'actor' AND dst_type = 'vulnerability' GROUP BY 1",
        "malware": "SELECT src_id, count(DISTINCT dst_id) FROM intelligence_relationships "
        "WHERE src_type = 'actor' AND dst_type = 'malware' GROUP BY 1",
    }
    for name, sql in queries.items():
        for ident, n in db.execute(text(sql), {"s": since} if ":s" in sql else {}):
            counts[ident][name] = n
    for actor in db.scalars(select(ThreatActor)):
        c = {k: counts[actor.id].get(k, 0) for k in SCORE_WEIGHTS} if actor.id in counts else {}
        actor.score_components = c
        actor.activity_score = activity_score(c)
        actor.severity = threat_level(actor.activity_score)
    db.execute(text(
        "UPDATE threat_actors a SET last_seen = GREATEST(a.last_seen, g.last_seen), "
        "first_seen = LEAST(a.first_seen, g.first_seen) FROM ransomware_groups g JOIN intelligence_relationships r "
        "ON r.src_type = 'ransomware_group' AND r.src_id = g.id AND r.dst_type = 'actor' WHERE r.dst_id = a.id"))  # fmt: skip


# ----------------------------------------------------------------------- run
def run_correlation(db: Session, news_days: int = 45) -> dict[str, Any]:
    batch = RelationBatch(db)
    removed = prune(db)
    ensure_group_actors(db)
    correlate_vulnerabilities(db, batch)
    correlate_named_entities(db, batch, news_days)
    correlate_ransomware(db, batch)
    correlate_incidents(db, batch)
    correlate_indicators(db, batch)
    batch.flush()
    raised = corroborate(db)
    verified = verify_phishing(db)
    score_actors(db)
    db.commit()
    return {"relationships": batch.stored, "raised_to_high": raised, "phishing_verified": verified, "pruned": removed}


# ----------------------------------------------------------------------- alerts on new intelligence
def alert_new(db: Session, result: dict[str, Any]) -> int:
    """Notify about records created by a sync. The first sync of a source is history, not news."""
    if result.get("first_sync"):
        return 0
    n, new = 0, result.get("new", {})
    for cve, title, vendor in db.execute(text(
        "SELECT cve_id, name, vendor FROM kev_entries WHERE cve_id = ANY(:ids)"), {"ids": new.get("kev", [])}):
        n += notify(db, "kev", "critical", f"New CISA KEV entry: {cve}", f"{vendor}: {title}",
                    f"/vulnerabilities/{cve}", f"kev:{cve}")
    for cve, score, _epss, desc in db.execute(text(
        "SELECT cve_id, COALESCE(cvss_v3_score, cvss_v4_score), epss_score, left(description, 240) FROM vulnerabilities "
        "WHERE id = ANY(:ids) AND severity = 'critical' ORDER BY 2 DESC NULLS LAST LIMIT 20"),
        {"ids": new.get("vulnerability", [])}):
        n += notify(db, "critical_cve", "critical", f"New critical CVE: {cve} (CVSS {score})", desc,
                    f"/vulnerabilities/{cve}", f"cve:{cve}")
    victims = db.scalars(select(RansomwareVictim).where(RansomwareVictim.id.in_(new.get("victim", [])))).all()
    if victims:
        names = ", ".join(f"{v.victim} ({v.group.name})" for v in victims[:5])
        n += notify(db, "ransomware", "high", f"{len(victims)} new ransomware claim(s)", f"Unverified: {names}",
                    "/ransomware", f"victims:{max(v.id for v in victims)}")
    for i in db.scalars(select(CyberIncident).where(
        CyberIncident.id.in_(new.get("incident", [])), CyberIncident.severity.in_(["critical", "high"]))):
        n += notify(db, "incident", i.severity, i.title, f"Status: {i.verification}. {i.summary[:200]}",
                    f"/cyber-attacks/{i.id}", f"incident:{i.id}")
    fin = db.scalars(select(PhishingIndicator.brand).where(
        PhishingIndicator.id.in_(new.get("phishing", [])), PhishingIndicator.severity == "high")).all()
    if len(fin) >= 5:
        n += notify(db, "phishing", "high", f"{len(fin)} new phishing indicators target financial brands",
                    ", ".join(sorted(set(fin))), "/phishing?severity=high", f"phish:{now():%Y%m%d%H}")  # fmt: skip
    db.commit()
    return n


def alert_epss(db: Session) -> int:
    n = 0
    for cve, score in db.execute(text(
        "SELECT cve_id, epss_score FROM vulnerabilities WHERE epss_score >= 0.5 "
        "AND published_at > now() - interval '30 days' ORDER BY epss_score DESC LIMIT 20")):
        n += notify(db, "high_risk_vuln", "high", f"High exploitation probability: {cve}",
                    f"EPSS {score:.1%} within 30 days", f"/vulnerabilities/{cve}", f"epss:{cve}")  # fmt: skip
    db.commit()
    return n
