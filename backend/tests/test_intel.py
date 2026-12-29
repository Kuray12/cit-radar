from datetime import date, timedelta

import pytest
from sqlalchemy import func, select

from app.db import now
from app.intel.correlate import run_correlation
from app.intel.relations import RelationBatch
from app.models import (
    AppSetting,
    EvidenceRecord,
    IntelRelationship,
    Ioc,
    KevEntry,
    NewsArticle,
    PhishingIndicator,
    RansomwareGroup,
    RansomwareVictim,
    SecurityAdvisory,
    ThreatActor,
    Vulnerability,
)  # fmt: skip

SRC = {"source_key": "test", "source_url": "https://example.com/x", "observed_at": now()}


def cve(db, n=1, **kw):
    kw = {"search_text": f"CVE-2026-{n:04}"} | kw
    v = Vulnerability(
        **(
            SRC
            | {
                "cve_id": f"CVE-2026-{n:04}",
                "severity": "critical",
                "cvss_v3_score": 9.8,
                "description": f"Flaw number {n}",
                "published_at": now(),
            }
            | kw
        )
    )
    db.add(v)
    db.flush()
    return v


def test_relationships_need_a_basis_and_evidence(db):
    b = RelationBatch(db)
    with pytest.raises(ValueError):
        b.add(("ioc", 1), ("actor", 1), "x", "keywords_look_alike", "high", source="t", url="u")
    with pytest.raises(ValueError):
        b.add(("ioc", 1), ("actor", 1), "x", "identical_name", "high", source="t")


def test_correlation_links_by_identifier_not_by_similar_words(db):
    v = cve(db)
    cve(db, 2, description="Flaw number 1 in the same product")
    db.add(SecurityAdvisory(**SRC, ghsa_id="GHSA-aaaa-bbbb-cccc", cve_id=v.cve_id, summary="Flaw"))
    db.add(NewsArticle(**SRC, url="https://example.com/n", title="Attack uses CVE-2026-0001", title_key="attack uses", published_at=now(),
                       cves=["CVE-2026-0001"]))  # fmt: skip
    db.commit()
    run_correlation(db)
    db.commit()
    run_correlation(db)
    db.commit()
    rows = db.scalars(select(IntelRelationship)).all()
    linked = {(r.src_type, r.dst_id) for r in rows if r.dst_type == "vulnerability"}
    assert linked == {("advisory", v.id), ("news", v.id)}
    assert len(rows) == 2, "a second run must not duplicate links"
    for r in rows:
        assert db.scalar(select(func.count()).select_from(EvidenceRecord).where(EvidenceRecord.relationship_id == r.id))


def test_leak_site_claim_stays_unconfirmed(db):
    g = RansomwareGroup(**SRC, name="examplelock", slug="examplelock")
    db.add(g)
    db.flush()
    db.add(RansomwareVictim(**SRC, external_id="1", victim="Acme", group_id=g.id, attack_at=now()))
    db.commit()
    run_correlation(db)
    db.commit()
    r = db.scalar(select(IntelRelationship).where(IntelRelationship.basis == "leak_site_claim"))
    assert r.confidence == "low"
    assert db.scalar(select(RansomwareVictim.verification)) == "unconfirmed"


def test_dashboard_is_empty_not_invented(sign_in):
    d = sign_in("viewer").get("/dashboard").json()
    assert len(d["kpis"]) == 5 and all(not k["value"] and k["change_pct"] is None for k in d["kpis"].values())


def test_no_percentage_without_a_complete_earlier_period(sign_in, db):
    cve(db)
    cve(db, 2, published_at=now() - timedelta(hours=30), observed_at=now() - timedelta(hours=30))
    db.commit()
    c = sign_in("viewer")
    kpi = lambda: c.get("/dashboard").json()["kpis"]["new_cves"]  # noqa: E731
    assert kpi()["value"] == 1 and kpi()["change_pct"] is None
    db.merge(AppSetting(key="coverage:nvd", value={"from": (now() - timedelta(days=30)).isoformat()}))
    db.commit()
    from app.db import redis_client

    redis_client().flushdb()
    assert kpi()["change_pct"] == 0


def test_list_filters_search_pagination_and_detail(sign_in, db):
    for i in range(1, 31):
        cve(db, i, severity="critical" if i <= 5 else "low", is_kev=i == 1, epss_score=i / 100)
    db.add(KevEntry(cve_id="CVE-2026-0001", vendor="A", product="B", name="N", date_added=date.today()))
    db.add(
        PhishingIndicator(
            **SRC, value="bad.example", indicator_type="domain", domain="bad.example", first_seen=now(), last_seen=now()
        )
    )
    db.add(ThreatActor(**SRC, name="Test Bear", slug="test-bear", search_text="Test Bear"))
    db.commit()
    c = sign_in("viewer")
    get = lambda q: c.get(f"/intel/vulnerabilities?{q}").json()  # noqa: E731
    assert get("severity=critical")["total"] == 5 and get("is_kev=true")["total"] == 1
    assert get("min_epss=0.25")["total"] == 6
    page = get("page=2&size=25")
    assert (page["total"], len(page["items"])) == (30, 5)
    assert get("q=CVE-2026-0007")["total"] == 1
    assert c.get("/intel/vulnerabilities?sort=password_hash").status_code in (200, 400, 422)
    assert c.get("/intel/vulnerabilities?q=%27%3B%20DROP%20TABLE%20users%3B--").status_code == 200
    assert c.get("/intel/vulnerabilities/CVE-2026-0001").status_code == 200
    assert c.get("/intel/vulnerabilities/CVE-2026-9999").status_code == 404
    assert c.get("/search?q=test bear").json()["groups"]


def test_dashboard_range_applies_to_every_card(db, sign_in):
    cve(db, 1)
    cve(db, 2, observed_at=now() - timedelta(days=3))
    cve(db, 3, observed_at=now() - timedelta(days=20))
    db.commit()
    c = sign_in("viewer")
    new = lambda **q: c.get("/dashboard", params=q).json()["kpis"]["new_cves"]  # noqa: E731
    assert [new()["value"], new(window="7d")["value"], new(window="30d")["value"]] == [1, 2, 3]
    assert c.get("/dashboard").json()["kpis"]["active_campaigns"]["period"] == "90 days"
    assert c.get("/dashboard", params={"window": "7d"}).json()["kpis"]["active_campaigns"]["period"] == "7d"
    old = {"start": (now() - timedelta(days=25)).isoformat(), "end": (now() - timedelta(days=2)).isoformat()}
    assert new(**old)["value"] == 2
    assert c.get("/dashboard/trends", params=old).json()["totals"]["cve"] == 2
    ahead = {"start": old["start"], "end": (now() + timedelta(days=1)).isoformat()}
    assert c.get("/dashboard/trends", params=ahead).json()["points"][-1]["t"] < now().isoformat()
    for bad in ({"start": old["end"], "end": old["start"]}, {"end": old["end"]}, {"start": "2020-01-01T00:00:00Z"}, {"window": "1y"}):
        assert c.get("/dashboard", params=bad).status_code == 422, bad


def test_attack_directions_come_from_stated_facts_only(db, sign_in):
    g = RansomwareGroup(**SRC, name="qilin", slug="qilin")
    db.add(g)
    db.flush()
    for i, (country, age) in enumerate([("US", 0), ("US", 0), ("DE", 0), (None, 0), ("FR", 40)]):
        db.add(RansomwareVictim(**(SRC | {"observed_at": now() - timedelta(days=age, minutes=1)}), external_id=str(i), victim=f"V{i}",
                                group_id=g.id, country=country))  # fmt: skip
    for name, origin, targets in (("A1", "CN", ["US", "CN"]), ("A2", "CN", ["US"]), ("A3", "", ["US"])):
        db.add(ThreatActor(**SRC, name=name, slug=name.lower(), attribution=origin, target_countries=targets))
    # An address registered somewhere is not an attack direction.
    db.add(Ioc(**SRC, ioc_type="ipv4", value="8.8.8.8", country="RU", location_kind="source_ip", first_seen=now(), last_seen=now()))
    db.commit()
    flows = sign_in("viewer").get("/dashboard/map").json()["flows"]
    assert {(f["group"], f["to"], f["count"]) for f in flows["claims"]} == {("qilin", "US", 2), ("qilin", "DE", 1)}
    assert "from" not in flows["claims"][0] and flows["claims"][0]["group_total"] == 3
    assert [(f["from"], f["to"], f["count"]) for f in flows["targeting"]] == [("CN", "US", 2)]
    assert "attribution confidence" in flows["targeting"][0]["items"][0]["note"]


def test_every_record_explains_itself_from_recorded_facts(db, sign_in):
    cve(db, 1, is_kev=True, severity="critical", cwes=["CWE-79"], cvss_v3_score=9.8, epss_score=0.99995, epss_percentile=1.0,
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        products=[{"vendor": "Acme", "product": "Wid-Get", "affected": ["1"], "fixed": ["1.2"]}, {"vendor": "acme", "product": "widget", "affected": [], "fixed": ["1.2"]}],
        references=[{"url": "https://gone.example/", "tags": ["Broken Link"]}, {"url": "javascript:alert(1)", "tags": []}, {"url": "https://acme.example/fix", "tags": ["Patch"]}])  # fmt: skip
    db.add(KevEntry(cve_id="CVE-2026-0001", vendor="Acme", product="Widget", name="n", required_action="Apply updates.", date_added=now().date()))
    g = RansomwareGroup(**SRC, name="qilin", slug="qilin")
    db.add(g)
    db.flush()
    v = RansomwareVictim(**SRC, external_id="1", victim="Hospital A", group_id=g.id, country="US", sector="Healthcare")
    db.add_all([v, RansomwareVictim(**SRC, external_id="2", victim="Hospital B", group_id=g.id)])
    bare = Vulnerability(**SRC, cve_id="CVE-2026-0009")
    db.add(bare)
    db.commit()
    c = sign_in("viewer")
    guide = c.get("/intel/vulnerabilities/CVE-2026-0001").json()["guide"]
    text = str(guide)
    assert "Cross-site Scripting" in text and "without an account" in text and "More than 99.9%" in text
    assert guide["actions"][0]["priority"] == "critical" and "Apply updates." in guide["actions"][0]["action"]
    assert guide["summary"].count("Acme") == 1  # two spellings of one product
    urls = [r["url"] for r in guide["references"]]
    assert "https://acme.example/fix" in urls and "https://nvd.nist.gov/vuln/detail/CVE-2026-0001" in urls
    assert not any("gone.example" in u or u.startswith("javascript") for u in urls)
    plain = c.get("/intel/vulnerabilities/CVE-2026-0009").json()["guide"]
    assert "No confirmed attack" in plain["summary"] and "has not published a CVSS score" in plain["summary"]
    victim = c.get(f"/intel/ransomware/{v.id}").json()["guide"]
    assert "not proof of an attack" in victim["summary"] and [r["title"] for r in victim["related"]] == ["Hospital B"]
