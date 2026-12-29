"""Reports about one subject: detection, live connector answers, relationships and output files."""

import io
from datetime import timedelta

import httpx
import pytest
from docx import Document
from sqlalchemy import select

from app.db import now
from app.ingest import lookup
from app.intel.relations import BASES, RelationBatch
from app.models import (
    Campaign,
    IntelRelationship,
    Ioc,
    Job,
    KevEntry,
    Malware,
    RansomwareGroup,
    Report,
    ReportFile,
    SourceRecord,
    ThreatActor,
    Vulnerability,
)  # fmt: skip
from app.net import FetchError
from app.reports import investigation as inv
from app.reports import pipeline
from app.reports.lang import tr
from app.security import encrypt
from tests.test_ai import llm, model  # noqa: F401
from tests.test_ingest import NVD
from tests.test_intel import SRC, cve

CVE = "CVE-2026-0001"


def named(db, table, name, **kw):
    kw = {"slug": name.lower().replace(" ", "")} | kw if table is not Campaign else {"external_id": name} | kw
    o = table(**(SRC | {"name": name, "search_text": name} | kw))
    db.add(o)
    db.flush()
    return o


def link(db, a, b, rel="uses", confidence="medium"):
    batch = RelationBatch(db)
    batch.add(a, b, rel, "mitre_stix_relationship", confidence, source="mitre_attack", url="https://attack.mitre.org/x")
    batch.flush()


@pytest.fixture
def net(monkeypatch):
    """Answer connector requests from a table of URL fragments. Unknown URLs give 404."""
    calls = []

    def use(answers):
        def fake(url, **kw):
            calls.append((url, kw))
            for part, body in answers.items():
                if part in url:
                    if isinstance(body, Exception):
                        raise body
                    return httpx.Response(200, json=body)
            raise FetchError("host returned HTTP 404")

        monkeypatch.setattr(lookup, "fetch", fake)
        return calls

    real = pipeline.validate_evidence
    monkeypatch.setattr(pipeline, "validate_evidence", lambda db, findings, check: real(db, findings, False))
    return use


@pytest.fixture
def investigate(db, make_user):
    user = make_user("analyst", "inv")

    def go(*subjects, **cfg):
        r = Report(title="Case", category=inv.INVESTIGATION, created_by=user.id,
                   config={"subjects": list(subjects), "formats": ["pdf", "docx"], "language": "id"} | cfg)  # fmt: skip
        db.add(r)
        db.commit()
        pipeline.run_report(db, r.id)
        db.expire_all()
        return db.get(Report, r.id)

    return go


def test_subjects_are_recognized(db):
    named(db, ThreatActor, "APT29", aliases=["Cozy Bear"])
    named(db, Campaign, "Operation Dream Job")
    db.commit()
    assert inv.parse_subjects(["CVE-2026-0001, hxxp://bad[.]example/a\nAPT29;apt29"]) == [CVE, "http://bad.example/a", "APT29"]
    kinds = {v: inv.resolve(db, v).subject.kind for v in ("cve-2026-0001", "8.8.8.8", "Bad.Example", "a" * 64, "cozy bear", "dream job")}
    assert list(kinds.values()) == ["cve", "ipv4", "domain", "sha256", "actor", "campaign"]
    assert inv.resolve(db, "cozy bear").subject.value == "APT29"
    assert inv.resolve(db, "dream job").match == "partial"
    with pytest.raises(ValueError):
        inv.resolve(db, "APT29", "cve")
    with pytest.raises(ValueError):
        inv.resolve(db, "APT29", "ioc")


def test_unknown_cve_is_fetched_correlated_and_reported(db, net, investigate):
    actor = named(db, ThreatActor, "APT29")
    db.add(KevEntry(cve_id=CVE, vendor="Acme", product="Widget", name="n", description="d", required_action="Patch",
                    date_added=now().date(), known_ransomware=True, notes=""))  # fmt: skip
    db.commit()
    calls = net({"nvd.nist.gov": {"vulnerabilities": [{"cve": NVD}]},
                 "api.first.org": {"data": [{"cve": CVE, "epss": "0.91", "percentile": "0.99", "date": "2026-12-28"}]},
                 "api.github.com": [{"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": CVE, "summary": "Overflow", "severity": "critical",
                                     "published_at": "2026-12-02T00:00:00Z", "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}]})  # fmt: skip
    r = investigate(CVE)
    assert r.status == "completed", r.error
    v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == CVE))
    assert (v.epss_score, v.is_kev, v.severity) == (0.91, True, "critical")
    assert db.scalar(select(SourceRecord).where(SourceRecord.source_key == "nvd", SourceRecord.entity_id == v.id))
    case = r.content["investigation"]
    status = {x["source_key"]: x["status"] for x in case["lookups"]}
    assert status["nvd"] == status["first_epss"] == status["github_advisories"] == "found"
    assert status["osv"] == "not_found" and status["alienvault_otx"] == "skipped"
    assert not any("otx" in url for url, _ in calls)
    assert {f["type"] for f in r.content["findings"]} == {"vulnerability", "advisory"}
    assert case["linked"]["advisory"] == {"linked": 1, "shown": 1}
    assert "GHSA" in str(case["timeline"]) and "91,0%" in r.summary
    assert r.severity == "critical" and actor.name not in str(r.content["findings"])
    files = {f.format: f for f in db.scalars(select(ReportFile))}
    assert set(files) == {"pdf", "docx"} and files["pdf"].data.startswith(b"%PDF")
    doc = Document(io.BytesIO(files["docx"].data))
    assert doc.sections[0].footer.paragraphs[0].text.startswith("CLARUS CIT RADAR")
    body = "\n".join(p.text for p in doc.paragraphs) + "".join(c.text for t in doc.tables for row in t.rows for c in row.cells)
    assert "Jawaban Konektor" not in body and "GHSA-aaaa-bbbb-cccc" in body


def test_graph_goes_two_steps_and_not_through_shared_tools(db, net, investigate):
    net({})
    v = cve(db)
    a, shared, own = named(db, ThreatActor, "APT29"), named(db, Malware, "Mimikatz"), named(db, Malware, "SunSpot")
    camp = named(db, Campaign, "SolarWinds Compromise")
    others = [named(db, ThreatActor, f"Other{i}") for i in range(8)]
    link(db, ("actor", a.id), ("vulnerability", v.id), "exploits")
    link(db, ("actor", a.id), ("malware", own.id))
    link(db, ("actor", a.id), ("malware", shared.id))
    link(db, ("campaign", camp.id), ("malware", own.id))
    for o in others:
        link(db, ("actor", o.id), ("malware", shared.id))
    db.commit()
    by_cve = {f["title"].split(":")[0]: f for f in investigate(v.cve_id, live=False).content["findings"]}
    assert by_cve["APT29"]["link"]["hops"] == 1 and by_cve["SunSpot"]["link"]["hops"] == 2
    assert [p["to"] for p in by_cve["SunSpot"]["link"]["path"]] == ["APT29", "SunSpot"]
    by_actor = {f["title"].split(":")[0]: f for f in investigate("APT29", live=False).content["findings"]}
    assert {"Mimikatz", "SunSpot", "SolarWinds Compromise"} <= by_actor.keys()
    assert not any(k.startswith("Other") for k in by_actor)
    link(db, ("actor", others[0].id), ("vulnerability", v.id), "exploits")
    db.commit()
    assert "Other0" not in str([f["title"] for f in investigate("APT29", live=False).content["findings"]])
    assert all(p["basis"] for f in by_actor.values() for p in f["link"]["path"])


def test_indicator_verdicts_follow_the_connectors(db, net, investigate, source):
    vt = source("virustotal")
    vt.enabled, vt.api_key_enc = True, encrypt("vt-secret-key")
    db.commit()
    net({"virustotal.com": {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}},
         "isc.sans.edu": {"ip": {"count": None, "attacks": None, "threatfeeds": None}}})  # fmt: skip
    clean = investigate("8.8.8.8")
    assert db.scalar(select(Ioc)) is None, "a clean address must not become a malicious indicator"
    assert clean.verification_status == "no_findings" and "bukan bukti" in clean.summary
    net({"virustotal.com": {"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "harmless": 30}}}},
         "isc.sans.edu": FetchError("isc.sans.edu timed out after 25s")})  # fmt: skip
    bad = investigate("8.8.4.4")
    ioc = db.scalar(select(Ioc))
    assert (ioc.value, ioc.reputation, ioc.confidence, ioc.enrichment[0]["source"]) == ("8.8.4.4", "malicious", "high", "virustotal")
    status = {x["source_key"]: x["status"] for x in bad.content["investigation"]["lookups"]}
    assert (status["virustotal"], status["sans_isc"], status["abuseipdb"]) == ("found", "error", "skipped")
    assert "vt-secret-key" not in str(bad.content)


def test_ransomware_group_claims_and_odd_answers(db, net, investigate):
    named(db, RansomwareGroup, "qilin")
    db.commit()
    net({"groupvictims/qilin": [{"victim": "Acme", "group": "qilin", "discovered": now().isoformat(), "country": "US",
                                 "url": "https://www.ransomware.live/id/1", "description": "see http://" + "a" * 56 + ".onion/x"}]})  # fmt: skip
    r = investigate("Qilin")
    claim = next(f for f in r.content["findings"] if f["type"] == "victim")
    assert claim["validation_status"] != "validated" and claim["confidence"] == "low" and ".onion" not in str(r.content)
    assert db.scalar(select(IntelRelationship).where(IntelRelationship.basis == "leak_site_claim"))
    net({"nvd.nist.gov": {"vulnerabilities": [{"nope": 1}]}, "api.first.org": [], "api.github.com": {"message": "x"}})
    odd = investigate("CVE-2026-9999")
    assert odd.status == "completed"
    assert {x["source_key"]: x["status"] for x in odd.content["investigation"]["lookups"]}["nvd"] == "error"


def test_private_address_never_leaves_the_network(db, net, investigate):
    calls = net({})
    r = investigate("192.168.1.10")
    assert not calls and r.content["investigation"]["lookups"] == []


def test_model_analysis_cites_findings_and_connectors(db, net, investigate, model, llm):  # noqa: F811
    cve(db)
    db.commit()
    net({"api.first.org": {"data": [{"cve": CVE, "epss": "0.91", "percentile": "0.99", "date": "2026-12-28"}]}})
    llm["text"] = "Celah ini dipakai oleh APT99999 untuk serangan lewat CVE-2020-1111 [E1]."
    assert investigate(CVE).content["ai"]["used"] is False
    llm["text"] = "## Jawaban langsung\nCelah ini penting [E1].\n## Apa itu CVE ini?\nCelah yang sudah tercatat [E1]. EPSS telah menjawab [E3]."
    ai = investigate(CVE).content["ai"]
    prompt = llm["seen"][-1]["messages"][-1]["content"]
    assert "connector_answer" in prompt and f"Investigate {CVE}" in prompt and "link_to_subject" in prompt
    assert "## Ringkasan Analisis" in prompt and "direct answer" not in llm["seen"][-1]["messages"][0]["content"]
    assert ai["text"].count("## ") == 1 and ai["text"].startswith("## Ringkasan Analisis\n")
    assert ai["used"] and "[F-001]" in ai["text"] and "[FIRST EPSS]" in ai["text"]


def test_api(db, sign_in):
    c = sign_in("analyst")
    cve(db)
    db.commit()
    items = c.post("/reports/subjects", json={"subjects": [f"{CVE}\nNobody Known"]}).json()["items"]
    assert items[0]["match"] == "exact" and "NVD" in items[0]["connectors"]
    assert any(u["reason"] == "An API key is required" for u in items[0]["unavailable"]) and items[1]["match"] == "none"
    r = c.post("/reports/investigations", json={"subjects": [CVE], "formats": ["docx"]})
    assert r.status_code == 202 and r.json()["category_label"] == inv.LABEL
    assert db.scalar(select(Job).where(Job.kind == "report")).payload == {"report_id": r.json()["id"]}
    for bad in ({"subjects": ["  "]}, {"subjects": ["1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6"]}, {"subjects": [CVE], "formats": []},
                {"subjects": ["hello"], "subject_type": "cve"}):  # fmt: skip
        assert c.post("/reports/investigations", json=bad).status_code == 422, bad
    v = sign_in("viewer")
    assert v.post("/reports/investigations", json={"subjects": [CVE]}).status_code == 403
    assert v.post("/reports/subjects", json={"subjects": [CVE]}).status_code == 403
    assert db.scalar(select(Report.created_at)) > now() - timedelta(minutes=1)


def test_indonesian_report_is_detailed_and_indonesian(db, net, investigate):
    net({})
    a = named(db, ThreatActor, "Sidewinder", aliases=["RAZOR TIGER"], attribution="IN", attribution_confidence="low", target_sectors=["Government"], target_countries=["PK", "CN"],
              description="Active since at least 2012.", techniques=[{"id": "T1566.001", "name": "Spearphishing Attachment", "tactic": "initial-access"}, {"id": "T1059.001", "name": "PowerShell", "tactic": "execution"}])  # fmt: skip
    tool = named(db, Malware, "SystemBC", description="SystemBC is malware used by ransomware groups and works as a proxy.")
    c = named(db, Campaign, "Op One")
    ioc = Ioc(**SRC, ioc_type="domain", value="bad.example", search_text="bad.example", first_seen=now(), last_seen=now())
    db.add(ioc)
    db.flush()
    link(db, ("actor", a.id), ("malware", tool.id))
    link(db, ("campaign", c.id), ("actor", a.id), "attributed-to")
    link(db, ("ioc", ioc.id), ("campaign", c.id), "indicates")
    db.commit()
    r = investigate("razor tiger")
    assert r.status == "completed", r.error
    d = r.content["dossiers"][0]
    assert d["name"].lower() in ("razor tiger", "sidewinder")
    doc = Document(io.BytesIO(db.scalar(select(ReportFile.data).where(ReportFile.format == "docx"))))
    body = "\n".join(p.text for p in doc.paragraphs) + "\n".join(c.text for t in doc.tables for row in t.rows for c in row.cells)
    for text in ("Ringkasan Eksekutif", "Penilaian Tingkat Ancaman", "Atribusi & Alias", "Profil Penargetan", "Akses Awal & Eksekusi", "Alias", "Pakistan", "Tiongkok", "2012",
                 "Indikator Kompromi (IOC)", "bad.example", "Rekomendasi Mitigasi", "Referensi dan Bukti", "RAHASIA", "Tunnel atau proxy"):  # fmt: skip
        assert text in body, text
    for text in ("Severity", "Confidence", "Executive Summary", "Relationship published", "Recommendations", "CONFIDENTIAL", "passed", "Ransomware: mengenkripsi"):
        assert text not in body, text


def test_cve_and_indicator_reports_follow_the_links_to_the_attackers(db, net, investigate):
    net({})
    steps = [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"}, {"id": "T1059", "name": "Scripting", "tactic": "execution"}, {"id": "T1486", "name": "Data Encrypted", "tactic": "impact"}]
    a = named(db, ThreatActor, "Sidewinder", techniques=[t | {"tactic": t["tactic"].replace("-", " ")} for t in steps])
    m = named(db, Malware, "Emotet", description="Emotet is a downloader for other malware.")
    v = Vulnerability(**SRC, cve_id="CVE-2026-1111", description="d", severity="critical", cvss_v3_score=9.8, cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                      products=[{"vendor": "Acme", "product": "Widget", "affected": ["1.0"], "fixed": ["1.1"]}], published_at=now(), search_text="x")
    iocs = [Ioc(**SRC, ioc_type=k, value=x, malware=w, search_text=x, first_seen=now(), last_seen=now()) for k, x, w in (("domain", "bad.example", "Emotet"), ("url", "http://bad.example/a", ""), ("ipv4", "8.8.4.4", "Emotet"))]
    db.add_all([v, *iocs])
    db.flush()
    link(db, ("actor", a.id), ("vulnerability", v.id), "exploits")
    link(db, ("actor", a.id), ("malware", m.id))
    link(db, ("ioc", iocs[0].id), ("malware", m.id), "indicates")
    db.commit()

    def chapters(subject):
        r = investigate(subject)
        assert r.status == "completed", r.error
        return {c["title"]: str(c["blocks"]) for c in r.content["dossiers"][0]["chapters"]}

    cve = chapters("CVE-2026-1111")
    assert "T1190" in cve["Teknik Aktor & Malware Terkait"] and "bukan bukti" in cve["Teknik Aktor & Malware Terkait"]
    assert "Dampak" in cve["Rincian Kerentanan"] and "Deteksi & Threat Hunting" in cve
    ioc = chapters("bad.example")
    assert "Sidewinder (memakai Emotet)" in ioc["Teknik Aktor & Malware Terkait"]
    pivot = ioc["Pivot: Indikator Lain yang Perlu Dicek"]
    assert "http://bad.example/a" in pivot and "8.8.4.4" in pivot and "bukan bukti" in pivot
    assert "DNS" in ioc["Panduan Threat Hunting"]


def test_every_evidence_basis_has_an_indonesian_text():
    assert not [v for v in BASES.values() if tr(v, "id") == v]


def test_model_text_in_the_wrong_language_is_not_used(db, net, investigate, model, llm):  # noqa: F811
    net({})
    named(db, ThreatActor, "APT29", description="APT29 is a group that is known for the theft of data from governments.")
    db.commit()
    llm["text"] = ("The group [E1] is a threat and it has the means to attack the network of the target.")
    ai = investigate("APT29").content["ai"]
    assert not ai["used"] and "language" in ai["reason"]
    llm |= {"text": "", "finish": "length"}
    report = investigate("APT29")
    assert not report.content["ai"]["used"] and "maximum output tokens" in report.content["ai"]["reason"]
    # The checks and the state of the AI analysis are for the analyst on the web page, not for readers of the file.
    doc = Document(io.BytesIO(next(f.data for f in report.files if f.format == "docx")))
    text = "\n".join([*(p.text for p in doc.paragraphs), *(c.text for t in doc.tables for c in t._cells)])
    assert report.validation["checks"] and "Validasi Laporan" not in text and "Pemeriksaan" not in text and "Analisis AI" not in text


def test_reports_about_one_subject_agree(db, net, investigate, model, llm):  # noqa: F811
    """The same figures for every name and subject type, the same text for the same evidence, and changes are listed."""
    net({})
    actor = named(db, ThreatActor, "qilin", techniques=[{"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "impact"}])
    group = named(db, RansomwareGroup, "qilin", description="Qilin ransomware was first observed in July of 2022.")
    family = named(db, Malware, "Qilin", aliases=["Agenda"], description="A ransomware family active since at least 2022.")
    link(db, ("ransomware_group", group.id), ("actor", actor.id), "same-as")
    link(db, ("ransomware_group", group.id), ("malware", family.id))
    for i in range(3):
        ip = Ioc(**(SRC | {"ioc_type": "ipv4", "value": f"45.0.0.{i}", "search_text": "", "first_seen": now(), "last_seen": now()}))
        db.add(ip)
        db.flush()
        link(db, ("ioc", ip.id), ("malware", family.id), "indicates")
    db.commit()
    llm["text"] = "## Ringkasan Analisis\nKelompok ini memeras korban dan dikenal di berbagai negara [E1]."
    reports = [investigate(s, subject_type=k) for s, k in (("qilin", "auto"), ("Qilin", "actor"), ("agenda", "actor"), ("Agenda", "auto"))]
    first = reports[0].content
    assert first["dossiers"][0]["figures"] | {"malware": 0} == {"aliases": 1, "since": "2022", "techniques": 1, "malware": 0, "vulnerabilities": 0, "campaigns": 0, "iocs": 3, "claims": 0}
    for r in reports[1:]:
        c = r.content
        assert c["dossiers"] == first["dossiers"] and c["executive_summary"] == first["executive_summary"]
        assert [f["title"] for f in c["findings"]] == [f["title"] for f in first["findings"]]
        assert c["meta"]["cover"] == first["meta"]["cover"] and c["investigation"]["changes"]["rows"] == []
    asked = len(llm["seen"])
    llm["text"] = "## Ringkasan Analisis\nTeks yang berbeda untuk kelompok yang sama [E1]."
    again = investigate("qilin", subject_type="actor")
    assert again.content["ai"]["text"] == first["ai"]["text"] and len(llm["seen"]) == asked
    assert len(investigate("qilin", "agenda").content["dossiers"]) == 1
    extra = Ioc(**(SRC | {"ioc_type": "ipv4", "value": "45.0.0.9", "search_text": "", "first_seen": now(), "last_seen": now()}))
    db.add(extra)
    db.flush()
    link(db, ("ioc", extra.id), ("malware", family.id), "indicates")
    db.commit()
    changed = investigate("qilin")
    assert changed.content["investigation"]["changes"]["rows"] == [{"subject": 0, "figure": "iocs", "before": 3, "now": 4}]
    text = "\n".join(p.text for p in Document(io.BytesIO(next(f.data for f in changed.files if f.format == "docx"))).paragraphs)
    assert "Perubahan sejak Laporan Sebelumnya" in text


def test_claims_do_not_push_out_other_links(db):
    from app.intel.serialize import relations_of

    group, family = named(db, RansomwareGroup, "Akira"), named(db, Malware, "Akira")
    link(db, ("ransomware_group", group.id), ("malware", family.id))
    for i in range(12):
        n = named(db, ThreatActor, f"Actor {i}")
        link(db, ("actor", n.id), ("ransomware_group", group.id))
    assert "malware" not in {r["type"] for r in relations_of(db, "ransomware_group", group.id, 5)}
    rows = relations_of(db, "ransomware_group", group.id, 5, per_type=True)
    assert [r["type"] for r in rows].count("actor") == 5 and "malware" in {r["type"] for r in rows}


def test_alias_shared_with_a_malware_family_changes_nothing(db):
    bear = named(db, ThreatActor, "APT29", aliases=["Cozy Bear"])
    named(db, Malware, "CozyCar", aliases=["Cozy Bear"])
    got = [[(t, o.id) for t, o in inv.resolve(db, n, k).seeds] for n in ("APT29", "cozy bear") for k in ("auto", "actor")]
    assert got == [[("actor", bear.id)]] * 4
