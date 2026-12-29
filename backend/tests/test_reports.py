import io
import json
from datetime import timedelta

import pytest
from docx import Document
from sqlalchemy import select

from app.db import now
from app.models import Report, ReportFile, ScheduledReport
from app.reports import pipeline, render
from app.worker.main import tick
from tests.test_intel import cve


@pytest.fixture
def built(db, make_user, monkeypatch):
    monkeypatch.setattr(pipeline, "validate_evidence", _offline(pipeline.validate_evidence))
    v = cve(db, is_kev=True, epss_score=0.9)
    cve(db, 2, description="<b>&amp; ]]> \x01 =cmd()</b>")
    db.commit()
    cfg = {"start": (now() - timedelta(days=7)).isoformat(), "end": now().isoformat(), "language": "en",
           "formats": ["pdf", "docx", "json"]}  # fmt: skip
    r = Report(title="Weekly <test> \x01", category="weekly", config=cfg, created_by=make_user("analyst").id)
    db.add(r)
    db.commit()
    pipeline.run_report(db, r.id)
    db.expire_all()
    return db.get(Report, r.id), v


def _offline(fn):
    return lambda db, findings, check_links: fn(db, findings, False)


def test_report_is_complete_and_consistent(built, db):
    r, v = built
    assert r.status == "completed", r.error
    findings = r.content["findings"]
    assert {f["title"].split()[0].strip(":") for f in findings} >= {v.cve_id}
    need = {"id", "title", "severity", "confidence", "validation_status"}
    assert all(need <= f.keys() for f in findings), findings[0].keys()
    assert r.validation["checks"] and len(r.stages) == 8
    files = {f.format: f for f in db.scalars(select(ReportFile))}
    assert files["pdf"].data.startswith(b"%PDF") and b"/URI" in files["pdf"].data
    doc = Document(io.BytesIO(files["docx"].data))
    assert v.cve_id in "\n".join(p.text for p in doc.paragraphs) + "".join(
        c.text for t in doc.tables for row in t.rows for c in row.cells)  # fmt: skip
    assert len(json.loads(files["json"].data)["findings"]) == len(findings)


def test_download_and_access(built, sign_in):
    r, _ = built
    c = sign_in("viewer")
    f = c.get(f"/reports/{r.id}/files/pdf")
    assert f.status_code == 200 and f.headers["content-type"] == "application/pdf"
    assert c.delete(f"/reports/{r.id}").status_code == 403


def test_schedule_creates_one_report_and_moves_on(db):
    db.add(ScheduledReport(name="Daily", category="daily", cron="0 7 * * *", window_days=1, next_run_at=now()))
    db.commit()
    tick(db)
    tick(db)
    assert len(db.scalars(select(Report)).all()) == 1
    assert db.scalar(select(ScheduledReport.next_run_at)) > now()


def test_leak_site_claim_never_becomes_high_confidence(db):
    f = {"type": "victim", "claim": "reported", "confidence": "medium", "url": "https://a.example/1", "related_cves": [],
         "title": "Group claims Acme", "facts": {}, "evidence": [
             {"source_key": "ransomware_live", "url": "https://a.example/1", "content_hash": "x"},
             {"source_key": "press", "url": "https://b.example/2", "content_hash": ""}]}  # fmt: skip
    pipeline.validate_evidence(db, [f], False)
    assert (f["confidence"], f["validation_status"]) == ("medium", "reported_claim")


def test_leak_links_are_removed():
    from app.ingest.threats import _ONION

    text = _ONION.sub("[leak link removed]", "Sample: http://pgapyhd5dvytvaxjvfpjmzoroeha6j3h.onion/a.7z now")
    assert text == "Sample: [leak link removed] now"


def test_creation_date_has_no_time_and_is_the_local_day():
    meta = {"language": "id", "start": "2026-12-22T00:00:00+00:00", "end": "2026-12-29T00:00:00+00:00", "generated_by": "SOC"}
    labels = {k: k for k in ("period", "dates", "generated", "by")}
    assert dict(render._cover_rows(meta | {"generated_at": "2026-12-29T07:18:00+00:00"}, labels))["generated"] == "29 Des 2026"
    assert dict(render._cover_rows(meta | {"generated_at": "2026-12-29T22:00:00+00:00"}, labels))["generated"] == "30 Des 2026"
