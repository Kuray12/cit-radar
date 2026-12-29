"""Connectors run against recorded payload shapes. No test contacts a real source."""

import json
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import func, select

from app.db import now
from app.ingest import base, registry
from app.ingest.actors import _lookup, opencti_url, save_misp_event
from app.ingest.base import ConnectorError, Context
from app.ingest.registry import run_sync
from app.ingest.threats import detect_brand, find_duplicate, incident_kind, ioc_type_of, title_key
from app.ingest.vulns import normalize_nvd
from app.models import (
    Campaign,
    IntelRelationship,
    Ioc,
    KevEntry,
    Notification,
    SourceRecord,
    SourceSyncLog,
    Vulnerability,
)
from app.security import decrypt, encrypt
from app.worker.main import run_job, tick

NVD = {
    "id": "CVE-2026-0001", "vulnStatus": "Analyzed", "published": "2026-12-01T10:00:00.000",
    "lastModified": "2026-12-02T10:00:00.000",
    "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": "Overflow in Widget"}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
    "references": [{"url": "https://vendor.example/a"}],
}  # fmt: skip
KEV = {"vulnerabilities": [{
    "cveID": "CVE-2026-0001", "vendorProject": "Acme", "product": "Widget", "vulnerabilityName": "Acme Widget Overflow",
    "dateAdded": "2026-12-03", "shortDescription": "d", "requiredAction": "Patch", "dueDate": "2026-12-24",
    "knownRansomwareCampaignUse": "Known", "notes": ""}]}  # fmt: skip


@pytest.fixture
def feed(monkeypatch):
    """Replace the network with fixed answers."""

    def use(*answers):
        queue = list(answers)

        def fake(url, **kw):
            a = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(a, Exception):
                raise a
            return httpx.Response(200, json=a) if isinstance(a, dict | list) else httpx.Response(200, text=a)

        monkeypatch.setattr(base, "fetch", fake)

    return use


def test_nvd_normalization():
    v = normalize_nvd(NVD)
    assert (v["cvss_v3_score"], v["severity"], v["cwes"]) == (9.8, "critical", ["CWE-787"])
    assert v["description"] == "Overflow in Widget"
    assert normalize_nvd(NVD | {"metrics": {}})["severity"] == "unrated"


def test_kev_sync_is_idempotent_logged_and_keeps_its_source(db, source, feed):
    feed(KEV)
    sid = source("cisa_kev").id
    first, second = run_sync(db, sid, "manual"), run_sync(db, sid, "manual")
    assert first["created"] >= 1 and second["created"] == 0
    assert db.scalar(select(func.count()).select_from(KevEntry)) == 1
    logs = db.scalars(select(SourceSyncLog).order_by(SourceSyncLog.id)).all()
    assert [x.status for x in logs] == ["success", "success"] and logs[1].unchanged_count >= 1
    rec = db.scalar(select(SourceRecord))
    assert rec.source_key == "cisa_kev" and rec.url.startswith("https://www.cisa.gov/")
    v = db.scalar(select(Vulnerability))
    assert v.is_kev and not v.has_exploit  # known exploitation is not a public exploit reference


def test_failed_sync_is_recorded_and_notified_after_three(db, source, feed):
    feed(ConnectorError("HTTP 503"))
    sid = source("cisa_kev").id
    for _ in range(3):
        with pytest.raises(ConnectorError):
            run_sync(db, sid)
    db.expire_all()
    s = source("cisa_kev")
    assert (s.status, s.consecutive_failures, s.last_error) == ("error", 3, "HTTP 503")
    assert db.scalar(select(Notification.category)) == "source_failure"


def test_sync_job_succeeds_through_the_worker(db, source, feed):
    from app.models import Job
    from app.worker.jobs import claim, enqueue

    feed(KEV)
    enqueue(db, "sync_source", {"source_id": source("cisa_kev").id})
    db.commit()
    job = claim(db, "test")
    item = (job.id, job.kind, dict(job.payload))
    db.commit()
    run_job(*item)
    db.expire_all()
    assert db.get(Job, item[0]).status == "succeeded"


def test_interrupted_sync_recovers(db, source):
    s = source("osv")
    s.status, s.last_attempt_at = "syncing", now() - timedelta(minutes=30)
    db.add(SourceSyncLog(source_id=s.id, trigger="schedule", status="running", started_at=now()))
    db.commit()
    tick(db)
    db.expire_all()
    assert source("osv").status == "error"
    assert db.scalar(select(SourceSyncLog.status)) == "failed"


def test_source_without_key_is_never_queued(db, source):
    from app.models import Job

    s = source("urlhaus")
    s.enabled = True
    db.commit()
    tick(db)
    assert s.id not in [j.payload.get("source_id") for j in db.scalars(select(Job))]
    assert registry.missing_setup(s)


def test_misp_event_and_bulk_list(db, source):
    ctx = Context(db, source("circl_osint"), None)
    event = {
        "uuid": "5a3c0b1e-0000-4000-8000-000000000001",
        "info": "OSINT - Operation Test",
        "date": "2026-12-01",
        "timestamp": "1764547200",
        "Orgc": {"name": "CIRCL"},
        "Attribute": [{"type": "ip-dst", "value": "45.155.205.233", "to_ids": True, "timestamp": "1764547200"}],
    }
    lookup = _lookup(ctx)
    save_misp_event(ctx, event, "https://www.circl.lu/x", lookup)
    bulk = event | {"uuid": "5a3c0b1e-0000-4000-8000-000000000002", "info": "Maltrail IOC for 2026-12-01"}
    save_misp_event(ctx, bulk, "https://www.circl.lu/y", lookup)
    ctx.commit()
    assert [c.name for c in db.scalars(select(Campaign))] == ["OSINT - Operation Test"]
    assert db.scalar(select(func.count()).select_from(Ioc)) == 1


def test_untrusted_values():
    assert ioc_type_of("45.155.205.233") == "ipv4" and ioc_type_of("a" * 64) == "sha256"
    assert ioc_type_of("not an indicator") is None
    assert base.parse_dt("garbage") is None and base.not_future(now() + timedelta(days=9)) <= now()
    assert "<" not in base.clean("<script>alert(1)</script>Hi")
    assert base.country_code("Indonesia") == "ID"


def test_brand_detection_needs_the_brand_as_a_word():
    assert detect_brand("paypal.com-login.example.net") and not detect_brand("pineapple-farm.example")


def test_incident_kind_and_duplicates():
    assert incident_kind("Massive DDoS attack takes bank offline") == "ddos"
    assert incident_kind("Quarterly earnings call") is None
    a = title_key("Acme Corp confirms data breach affecting 2 million customers")
    assert find_duplicate([(1, a)], title_key("Acme Corp confirms data breach, 2 million customers affected")) == 1
    assert find_duplicate([(1, a)], title_key("Microsoft fixes 80 flaws in December")) is None


def test_first_run_starts_the_quick_feeds_before_nvd(db, source):
    from app.models import Job

    tick(db)
    jobs = db.scalars(select(Job).where(Job.kind == "sync_source").order_by(Job.priority, Job.run_after)).all()
    assert jobs[-1].payload["source_id"] == source("nvd").id and len(jobs) > 15


def test_worker_returns_its_jobs_when_it_stops(db):
    from app.models import Job
    from app.worker.jobs import claim, enqueue, release

    enqueue(db, "correlate", max_attempts=1)
    db.commit()
    claim(db, "host:7:0")
    assert release(db, "host:8:") == 0 and release(db, "host:7:") == 1
    db.expire_all()
    job = db.scalar(select(Job))
    assert (job.status, job.attempts) == ("queued", 0) and claim(db, "other:1:0") is not None


# ----------------------------------------------------------------------- OpenCTI
REFUSED = {"errors": [{"message": "You must be logged in to do this.", "extensions": {"code": "AUTH_REQUIRED"}}], "data": None}


def octi_page(*objects, more=False):
    return {"data": {"page": {"pageInfo": {"hasNextPage": more, "endCursor": "c"},
                              "edges": [{"node": {"toStix": json.dumps(o)}} for o in objects]}}}  # fmt: skip


@pytest.fixture
def opencti(db, source):
    s = source("opencti")
    s.endpoint, s.api_key_enc, s.enabled = "https://octi.example", encrypt("token-1"), True
    db.commit()
    return s


def test_opencti_relationships_connect_objects_of_different_pages(db, opencti, feed):
    when = {"modified": "2026-12-01T00:00:00Z", "created": "2026-12-01T00:00:00Z"}
    actor = {"type": "intrusion-set", "id": "intrusion-set--1", "name": "Test Bear", **when}
    malware = {"type": "malware", "id": "malware--1", "name": "TestLoader", **when}
    ioc = {"type": "indicator", "id": "indicator--1", "name": "c2", "pattern": "[domain-name:value = 'c2.example.net']", "confidence": 80, **when}
    uses = {"type": "relationship", "id": "relationship--1", "relationship_type": "uses", "source_ref": actor["id"], "target_ref": malware["id"], **when}
    points = {"type": "relationship", "id": "relationship--2", "relationship_type": "indicates", "source_ref": ioc["id"], "target_ref": malware["id"], **when}
    feed(octi_page(actor, more=True), octi_page(malware), octi_page(), octi_page(ioc), octi_page(uses, points))
    run_sync(db, opencti.id)
    kinds = set(db.scalars(select(IntelRelationship.rel_type).where(IntelRelationship.basis == "stix_relationship")))
    assert opencti.status == "connected" and kinds == {"uses", "indicates"}


def test_opencti_refusal_is_reported_by_the_test_and_by_the_sync(db, opencti, feed, monkeypatch, sign_in):
    answer = lambda body: monkeypatch.setattr(registry, "probe", lambda **_: {  # noqa: E731
        "status_code": 200, "latency_ms": 5, "bytes_read": 9, "content": body if isinstance(body, bytes) else json.dumps(body).encode()})  # fmt: skip
    c = sign_in("administrator")
    test = lambda: c.post(f"/sources/{opencti.id}/test").json()  # noqa: E731
    answer(REFUSED)
    assert test()["ok"] is False and "does not accept this API token" in test()["error"]
    answer({"errors": [{"message": "You are not allowed to do this.", "extensions": {"code": "FORBIDDEN_ACCESS"}}]})
    assert "may not read knowledge" in test()["error"]
    answer(b"<html>")
    assert "did not answer like OpenCTI" in test()["error"]
    answer({"data": {"about": {"version": "6.9.0"}, "me": {"name": "radar"}, "stixCoreObjects": {"edges": []}}})
    assert test() == {"ok": True, "status_code": 200, "latency_ms": 5, "bytes_read": 9, "version": "6.9.0", "signed_in_as": "radar"}
    feed(REFUSED)
    with pytest.raises(ConnectorError, match="does not accept this API token"):
        run_sync(db, opencti.id)


def test_masked_key_is_refused_and_pasted_forms_are_accepted(db, opencti, sign_in):
    c = sign_in("administrator")
    for masked in ("****P_Gf", "••••••••P_Gf"):
        r = c.patch(f"/sources/{opencti.id}", json={"api_key": masked})
        assert r.status_code == 422 and "masked version" in r.json()["detail"]
    assert c.patch(f"/sources/{opencti.id}", json={"api_key": " Bearer abc_123 "}).status_code == 200
    db.refresh(opencti)
    assert decrypt(opencti.api_key_enc) == "abc_123"
    for pasted in ("https://o.example", "https://o.example/", "https://o.example/graphql", "https://o.example/dashboard/profile/me?x=1"):
        assert opencti_url(pasted) == "https://o.example/graphql"
    assert opencti_url("https://o.example/cti/dashboard") == "https://o.example/cti/graphql"
