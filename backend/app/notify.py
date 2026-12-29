"""Notification engine. A dedupe key makes every event notify once."""

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import Notification

CATEGORIES: dict[str, str] = {
    "critical_cve": "New critical CVEs",
    "kev": "New CISA KEV entries",
    "high_risk_vuln": "High-risk vulnerabilities (high EPSS)",
    "ransomware": "New ransomware disclosures",
    "phishing": "Critical phishing campaigns",
    "incident": "Significant cyber incidents",
    "asset": "Customer assets at risk",
    "domain": "Look-alike domains of customers",
    "source_failure": "Source integration failures",
    "ai_tokens": "AI token threshold alerts",
    "report_failure": "Failed reports",
    "report_ready": "Reports ready",
    "system": "System health alerts",
}


def notify(
    db: Session, category: str, severity: str, title: str, body: str, link: str, dedupe: str,
    permission: str = "intel.read", customer_id: int | None = None,
) -> bool:  # fmt: skip
    if category not in CATEGORIES:
        raise ValueError(category)
    stmt = insert(Notification).values(
        category=category, severity=severity, title=title[:300], body=body[:1000], link=link,
        dedupe_key=dedupe[:200], permission=permission, customer_id=customer_id,
    ).on_conflict_do_nothing(index_elements=["dedupe_key"]).returning(Notification.id)  # fmt: skip
    return db.scalar(stmt) is not None
