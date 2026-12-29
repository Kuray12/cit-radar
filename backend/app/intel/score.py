"""Risk score of a customer: 0 to 100, from the active alerts, with every input visible.

Each vulnerability gives points once, by the strongest thing known about it. The logarithm keeps the scale useful: one
exploited flaw already counts, and a long list of minor ones does not hide it. The riskiest asset weighs most.
"""

from collections import defaultdict
from datetime import timedelta
from math import log10
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db import now
from app.models import AppSetting, Asset, AssetAlert, Customer, CustomerScore

POINTS = {"kev": 100, "exploit": 30, "critical": 10, "high": 4, "medium": 1}
LINKED, CLAIM = 20, 200  # an actor or campaign that uses a flaw of the asset; a report that names the customer
SLA_DEFAULTS = {"critical": 3, "high": 7, "medium": 30, "low": 90}

# An accepted risk is still a risk: closing the alert that way must not improve the score.
COUNTS = and_(AssetAlert.state.in_(["affected", "claim"]),
              or_(AssetAlert.status != "resolved", and_(AssetAlert.resolution == "accepted", AssetAlert.auto_closed.is_(False))))  # fmt: skip


def level(score: int) -> str:
    return "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"


def scale(points: float) -> int:
    return min(100, round(25 * log10(1 + points)))


def points_of(kind: str, severity: str, is_kev: bool, exploit: bool) -> float:
    if kind != "vulnerability":
        return 0
    return POINTS["kev"] if is_kev else POINTS["exploit"] if exploit else POINTS.get(severity, 0.25)


def scores(db: Session, customer_ids: list[int] | None = None) -> dict[int, dict[str, Any]]:
    """Customer -> {score, level, assets: {asset: score}}. A customer without assets has no score."""
    of = [] if customer_ids is None else [Asset.customer_id.in_(customer_ids)]
    points: dict[int, dict[int, float]] = defaultdict(dict)
    for asset, customer in db.execute(select(Asset.id, Asset.customer_id).where(*of)):
        points[customer][asset] = 0
    linked, claims = set(), set()
    where = [COUNTS] + ([] if customer_ids is None else [AssetAlert.customer_id.in_(customer_ids)])
    rows = db.execute(select(AssetAlert.customer_id, AssetAlert.asset_id, AssetAlert.item_type, AssetAlert.severity, AssetAlert.is_kev,
                             AssetAlert.detail["exploit"].as_boolean().label("exploit"), func.count().label("n")).where(*where)
                      .group_by(AssetAlert.customer_id, AssetAlert.asset_id, AssetAlert.item_type, AssetAlert.severity, AssetAlert.is_kev, "exploit"))  # fmt: skip
    for r in rows:
        if r.asset_id is None:
            claims.add(r.customer_id)
        elif r.asset_id in points[r.customer_id]:
            points[r.customer_id][r.asset_id] += r.n * points_of(r.item_type, r.severity, r.is_kev, bool(r.exploit))
            if r.item_type in ("actor", "ransomware_group", "campaign"):
                linked.add((r.customer_id, r.asset_id))
    out = {}
    for customer, assets in points.items():
        each = {a: scale(p + LINKED * ((customer, a) in linked)) for a, p in assets.items()}
        values = list(each.values()) or [0]
        total = round(0.7 * max(values) + 0.3 * sum(values) / len(values))
        if customer in claims:
            total = max(total, scale(CLAIM))
        if each or customer in claims:
            out[customer] = {"score": total, "level": level(total), "assets": each, "claimed": customer in claims}
    return out


def snapshot(db: Session, customer_ids: list[int] | None = None) -> None:
    """Keep one value per day. The last calculation of a day stays."""
    today = now().date()
    for customer, s in scores(db, customer_ids).items():
        stmt = insert(CustomerScore).values(customer_id=customer, day=today, score=s["score"], assets={str(k): v for k, v in s["assets"].items()})
        db.execute(stmt.on_conflict_do_update(index_elements=["customer_id", "day"], set_={"score": stmt.excluded.score, "assets": stmt.excluded.assets}))


def history(db: Session, customer_id: int, days: int = 90) -> list[tuple[Any, int]]:
    return [(d, s) for d, s in db.execute(select(CustomerScore.day, CustomerScore.score).where(
        CustomerScore.customer_id == customer_id, CustomerScore.day >= (now() - timedelta(days=days)).date()).order_by(CustomerScore.day))]


def before(db: Session, days: int = 30) -> dict[int, tuple[Any, int]]:
    """The oldest score of the last days for every customer, to compare today with."""
    rows = db.execute(select(CustomerScore.customer_id, CustomerScore.day, CustomerScore.score).distinct(CustomerScore.customer_id).where(
        CustomerScore.day >= (now() - timedelta(days=days)).date(), CustomerScore.day < now().date()).order_by(CustomerScore.customer_id, CustomerScore.day))  # fmt: skip
    return {c: (d, s) for c, d, s in rows}


# ----------------------------------------------------------------------- deadlines
def sla(db: Session) -> dict[str, int]:
    row = db.get(AppSetting, "sla")
    return SLA_DEFAULTS | (row.value if row else {})


def set_deadlines(db: Session) -> None:
    """Give certain alerts without a deadline one that follows from their severity. An exploited flaw counts as critical."""
    for key, days in sla(db).items():
        kind = {"critical": or_(AssetAlert.is_kev, AssetAlert.severity == "critical"), "low": and_(~AssetAlert.is_kev, AssetAlert.severity.not_in(["critical", "high", "medium"]))}.get(
            key, and_(~AssetAlert.is_kev, AssetAlert.severity == key))  # fmt: skip
        db.query(AssetAlert).filter(AssetAlert.due_at.is_(None), AssetAlert.status != "resolved", AssetAlert.state.in_(["affected", "claim"]), kind).update(
            {"due_at": now() + timedelta(days=int(days))}, synchronize_session=False)  # fmt: skip


def workload(db: Session, customer_id: int) -> dict[str, Any]:
    """How the alerts of a customer are handled: open, overdue, and the median days to a fix in the last 90 days."""
    active = and_(AssetAlert.customer_id == customer_id, AssetAlert.status != "resolved", AssetAlert.state.in_(["affected", "claim"]))
    total, late, mine = db.execute(select(func.count(), func.count().filter(AssetAlert.due_at < now()), func.count().filter(AssetAlert.assigned_to.is_not(None))).where(active)).one()
    done, days = db.execute(select(func.count(), func.percentile_cont(0.5).within_group(func.extract("epoch", AssetAlert.handled_at - AssetAlert.created_at))).where(
        AssetAlert.customer_id == customer_id, AssetAlert.status == "resolved", AssetAlert.state.in_(["affected", "claim"]), AssetAlert.handled_at > now() - timedelta(days=90))).one()  # fmt: skip
    return {"active": total, "overdue": late, "assigned": mine, "resolved_90d": done, "median_days": round(float(days) / 86400, 1) if days is not None else None}


def customers_overdue(db: Session, hours: int = 24) -> list[tuple[Customer, int]]:
    """Customers with alerts whose deadline passed in the last hours."""
    rows = db.execute(select(Customer, func.count(AssetAlert.id)).join(AssetAlert, AssetAlert.customer_id == Customer.id).where(
        AssetAlert.status != "resolved", AssetAlert.due_at.between(now() - timedelta(hours=hours), now())).group_by(Customer.id).order_by(Customer.id))  # fmt: skip
    return [(c, n) for c, n in rows]
