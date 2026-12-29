"""Evidence-backed relationship storage. A relationship cannot be stored without a basis and evidence."""

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db import now
from app.models import EvidenceRecord, IntelRelationship

# What each basis means, shown to analysts next to the relationship.
BASES: dict[str, str] = {
    "shared_cve_identifier": "Both records carry the same CVE identifier",
    "mitre_stix_relationship": "Relationship published in the MITRE ATT&CK STIX data",
    "source_attribution": "The source itself attributes the indicator to this malware family",
    "misp_event_context": "Both objects are recorded in the same MISP event",
    "stix_relationship": "Relationship object published by the STIX/TAXII source",
    "leak_site_claim": "Claim published on the group's leak site; an allegation, not a verified fact",
    "cve_named_in_article": "The article names the CVE identifier",
    "entity_named_in_article": "The article names the entity by a distinctive name or alias",
    "same_victim_domain": "The same victim domain was reported independently within 45 days",
    "same_host": "Both indicators use the same host",
    "identical_name": "Both catalogs use the same name or alias for the entity",
    "tool_listed_by_source": "The source lists the tool as used by the group",
    "group_indicator": "The source lists the indicator for this ransomware group",
    "cve_listed_by_source": "The source lists the CVE as exploited by the group",
    "kev_ransomware_flag": "CISA KEV flags the CVE as used in ransomware campaigns",
}
_ORDER = "(CASE {0} WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END)"


@dataclass
class RelationBatch:
    db: Session
    rows: dict[tuple, dict] = field(default_factory=dict)
    evidence: dict[tuple, dict[tuple, dict]] = field(default_factory=dict)
    stored: int = 0

    def add(
        self, src: tuple[str, int], dst: tuple[str, int], rel_type: str, basis: str, confidence: str,
        *, source: str, url: str = "", excerpt: str = "", published: datetime | None = None,
    ) -> None:  # fmt: skip
        if basis not in BASES:
            raise ValueError(f"Undefined relationship basis: {basis}")
        if not (url or excerpt):
            raise ValueError("A relationship needs evidence: a URL or an excerpt")
        if src == dst:
            return
        key = (*src, *dst, rel_type, basis)
        self.rows[key] = {
            "src_type": src[0], "src_id": src[1], "dst_type": dst[0], "dst_id": dst[1], "rel_type": rel_type,
            "basis": basis, "confidence": confidence, "last_seen": now(),
        }  # fmt: skip
        self.evidence.setdefault(key, {})[(source, url)] = {
            "source_key": source, "url": url, "excerpt": excerpt[:600], "published_at": published,
        }  # fmt: skip
        if len(self.rows) >= 1000:
            self.flush()

    def flush(self) -> None:
        if not self.rows:
            return
        cols = ("src_type", "src_id", "dst_type", "dst_id", "rel_type", "basis")
        stmt = insert(IntelRelationship).values(list(self.rows.values()))
        stmt = stmt.on_conflict_do_update(
            index_elements=list(cols), set_={"last_seen": stmt.excluded.last_seen}
        ).returning(IntelRelationship.id, *(getattr(IntelRelationship, c) for c in cols))
        ids = {tuple(r[1:]): r[0] for r in self.db.execute(stmt)}
        ev = [{"relationship_id": ids[k], **e} for k, group in self.evidence.items() for e in group.values()]
        for i in range(0, len(ev), 2000):
            self.db.execute(insert(EvidenceRecord).values(ev[i : i + 2000]).on_conflict_do_nothing())
        self.stored += len(ids)
        self.rows.clear()
        self.evidence.clear()


def corroborate(db: Session) -> int:
    """Raise medium to high when two independent sources support the same relationship.

    Leak-site claims are excluded: repeating a claim does not corroborate it.
    """
    return db.execute(text(
        "UPDATE intelligence_relationships r SET confidence = 'high' WHERE confidence = 'medium' "
        "AND basis <> 'leak_site_claim' AND (SELECT count(DISTINCT source_key) FROM evidence_records e "
        "WHERE e.relationship_id = r.id) >= 2")).rowcount  # fmt: skip


def prune(db: Session) -> int:
    """Drop relationships whose endpoints were removed by retention."""
    from app.models import INTEL_MODELS

    n = 0
    for side in ("src", "dst"):
        for etype, model in INTEL_MODELS.items():
            n += db.execute(text(
                f"DELETE FROM intelligence_relationships r WHERE r.{side}_type = :t AND NOT EXISTS "
                f"(SELECT 1 FROM {model.__tablename__} x WHERE x.id = r.{side}_id)"), {"t": etype}).rowcount  # fmt: skip
    return n
