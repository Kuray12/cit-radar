import io
import zipfile
from datetime import datetime, timedelta
from itertools import pairwise

import openpyxl
import pytest
from sqlalchemy import select

from app import demo
from app.db import now
from app.ingest.vulns import normalize_nvd
from app.intel import assets as engine
from app.intel import domains, lookalike, sheet, whois
from app.intel.relations import RelationBatch
from app.intel.versions import compare, end_of_range, evaluate
from app.models import (
    Asset,
    AssetAlert,
    Customer,
    Job,
    NewsArticle,
    Notification,
    RansomwareGroup,
    RansomwareVictim,
    Report,
    ThreatActor,
    User,
)
from app.reports import customer as cust
from app.reports import pipeline
from app.worker.main import job_match_assets
from tests.test_intel import SRC, cve

FORTIOS = {"vendor": "Fortinet", "product": "FortiOS", "affected": ["7.4.0 ≤ 7.4.2", "7.2.0 ≤ 7.2.6", "6.0.0 < 6.2.16"], "fixed": ["7.2.7"]}
CITRIX = ["14.1 < 8.50", "13.1 < 49.15", "13.0 < 92.19"]
LINUX = {"affected": ["2.6.12", "5.10.190 < 5.10.210"], "unaffected": ["5.10.210 ≤ 5.10.*", "0 < 5.9"]}


@pytest.mark.parametrize(("version", "key", "entry", "expected"), [
    ("7.2.5", "fortios", FORTIOS, "affected"), ("7.2.7", "fortios", FORTIOS, None), ("7.2", "fortios", FORTIOS, "general"),
    ("v7.4.2 build2571", "fortios", FORTIOS, "affected"), ("5.6", "fortios", FORTIOS, None), ("5.6.3", "fortios", ["FortiOS 5.6.0 to 5.6.4"], "affected"),
    ("7.2.5", "fortios", ["FortiOS before 7.0.3"], None), ("10.2.9", "panos", ["10.2.0 < 10.2.9-h1"], "affected"), ("10.2.9-h1", "panos", ["10.2.0 < 10.2.9-h1"], None),
    ("14.1-12.35", "netscaleradc", CITRIX, None), ("14.1 build 4.42", "netscaleradc", CITRIX, "affected"), ("13.1-49.15", "netscaleradc", CITRIX, None),
    ("13.1-60.1", "netscaleradc", ["0 < 14.1-73.57"], None), ("14.1-8.50", "netscaleradc", ["0 < 14.1-73.57"], "affected"),
    ("2019", "windowsserver2019", ["10.0.17763.0 < 10.0.17763.9487"], "scheme"), ("10.0.17763.5000", "windowsserver2019", ["10.0.17763.0 < 10.0.17763.9487"], "affected"),
    ("10.0.17763.9487", "windowsserver2019", ["10.0.17763.0 < 10.0.17763.9487"], None), ("2.14.1", "log4j2", ["2.0-beta9 < log4j-core*"], "no_range"),
    ("1.2", "log4j2", ["2.0-beta9 < log4j-core*"], None), ("8.5.0", "x", [">= 8.0, < 8.5.1"], "affected"), ("8.5.1", "x", [">= 8.0, < 8.5.1"], None),
    ("5.10.200", "linux", LINUX, "affected"), ("5.10.300", "linux", LINUX, None), ("6.1.5", "linux", LINUX, "affected"), ("3.2", "linux", LINUX, None),
    ("5.10.50", "linux", ["1da177e4c3f41524 < bf8da18fce0c5a52", "5.11 < 5.12"], None), ("1.0", "x", ["n/a"], "no_range"), ("1.0", "x", [], "no_range"),
    ("9.4", "enterpriselinux9", ["0:5.14.0-1 < *"], "no_range"), ("2.0", "x", ["0 < *"], "affected"),
])  # fmt: skip
def test_a_version_is_affected_only_when_a_range_says_so(version, key, entry, expected):
    v = evaluate(version, key, entry if isinstance(entry, dict) else {"affected": entry})
    assert (v and ("affected" if v.state == "affected" else v.why)) == expected


def test_versions_are_ordered():
    order = ["1.0-rc1", "1.0", "1.0-h1", "1.0.1", "1.0.2", "1.0.10", "1.1"]
    assert all(compare(a, b) < 0 for a, b in pairwise(order)) and compare("7.2", "7.2.0") == 0


@pytest.fixture
def world(db):
    """One flaw in FortiOS that an actor exploits, flaws in other products, and two customers."""
    bug = cve(db, 1, products=[FORTIOS], is_kev=True)
    cve(db, 2, products=[{"vendor": "Fortinet", "product": "FortiOS", "affected": ["7.6.0 < 7.6.3"], "fixed": ["7.6.3"]}])
    cve(db, 3, products=[{"vendor": "Acme", "product": "Server", "affected": ["0 < 99"], "fixed": []}])
    cve(db, 4, products=[{"vendor": "n/a", "product": "Fortinet FortiOS, FortiProxy", "affected": ["7.2.0 ≤ 7.2.5"], "fixed": []}])
    actor = ThreatActor(name="Evil Panda", slug="evil-panda", search_text="Evil Panda", **SRC | {"severity": "high"})
    db.add(actor)
    db.flush()
    batch = RelationBatch(db)
    batch.add(("actor", actor.id), ("vulnerability", bug.id), "exploits", "mitre_stix_relationship", "high", source="mitre", url="https://example.com")
    batch.flush()
    one, two = Customer(name="PT Contoh Abadi Tbk"), Customer(name="Other Bank")
    db.add_all([one, two])
    db.flush()
    db.add_all([Asset(customer_id=one.id, name="Firewall HO", model="FortiGate 100F", version="7.2.5"), Asset(customer_id=two.id, name="FortiGate", version="7.2.8"),
                Asset(customer_id=two.id, name="Server HRIS", version="1.0")])  # fmt: skip
    db.commit()
    return one, two


def alerts(db, **where):
    db.expire_all()
    return {a.title: a for a in db.scalars(select(AssetAlert).filter_by(**where))}


def test_matching_follows_product_version_and_evidence(db, world):
    one, two = world
    engine.match(db)
    mine = alerts(db, customer_id=one.id)
    assert set(mine) == {"CVE-2026-0001", "CVE-2026-0004", "Evil Panda"}
    assert mine["CVE-2026-0001"].state == "affected" and mine["CVE-2026-0001"].is_kev and mine["CVE-2026-0001"].detail["range"] == "7.2.0 ≤ 7.2.6"
    assert mine["Evil Panda"].item_type == "actor" and mine["Evil Panda"].detail["cves"] == ["CVE-2026-0001"]
    assert not alerts(db, customer_id=two.id), "a fixed version and an unnamed product raise nothing"
    notes = db.scalars(select(Notification).where(Notification.category == "asset")).all()
    assert [n.permission for n in notes] == ["assets.read"] and notes[0].title == "3 threats affect Firewall HO of PT Contoh Abadi Tbk"
    db.expire_all()
    assert not any(a.version_note for a in db.scalars(select(Asset)))
    engine.match(db)
    assert len(db.scalars(select(Notification).where(Notification.category == "asset")).all()) == 1


def test_alerts_close_after_an_update_and_keep_decisions(db, world):
    one, _ = world
    engine.match(db)
    asset = db.scalar(select(Asset).where(Asset.customer_id == one.id))
    alerts(db)["CVE-2026-0004"].status = "resolved"  # decided by a person
    asset.version = "7.2.7"
    db.commit()
    engine.match(db)
    after = alerts(db, customer_id=one.id)
    assert after["CVE-2026-0001"].status == "resolved" and after["CVE-2026-0001"].auto_closed and not after["CVE-2026-0004"].auto_closed
    asset.version = "7.2.4"
    db.commit()
    engine.match(db)
    after = alerts(db, customer_id=one.id)
    assert after["CVE-2026-0001"].status == "open" and after["CVE-2026-0004"].status == "resolved"


def test_names_alone_are_never_called_affected(db, world):
    one, _ = world
    group = RansomwareGroup(name="qilin", slug="qilin", search_text="qilin", **SRC)
    db.add(group)
    db.flush()
    for i, name in enumerate(["Contoh Abadi, PT", "Contoh Abadi Sentosa"]):
        db.add(RansomwareVictim(external_id=str(i), victim=name, group_id=group.id, search_text=name, **SRC))
    for i, days in enumerate((2, 200)):
        db.add(NewsArticle(url=f"https://example.com/{i}", title=f"Fortinet FortiGate devices attacked {i}", title_key=str(i), search_text="x",
                           **SRC | {"observed_at": now() - timedelta(days=days)}))  # fmt: skip
    db.commit()
    engine.match(db)
    mine = alerts(db, customer_id=one.id)
    assert mine["Fortinet FortiGate devices attacked 0"].state == "mention" and "Fortinet FortiGate devices attacked 1" not in mine
    claim = mine["Contoh Abadi, PT (qilin)"]
    assert claim.state == "claim" and claim.asset_id is None and claim.severity == "high" and "Contoh Abadi Sentosa (qilin)" not in mine


def test_products_are_recognised_with_care(db, world):
    cat = engine.catalog(db, fresh=True)
    assert [p.product for p in engine.recognise(cat, "Fortigate-60F")] == ["FortiOS"] and engine.recognise(cat, "Web Server") == []
    assert [p.vendor for p in engine.recognise(cat, "Acme Server")] == ["Acme"]
    assert engine.product_key("Cisco", "Cisco IOS XE Software") == engine.product_key("cisco", "ios_xe") == "iosxe"
    assert engine.product_key("Microsoft", "Microsoft SQL Server 2019 for x64-based Systems (CU 32)") == "sqlserver2019"


def test_api_needs_permission_and_queues_the_work(db, sign_in):
    viewer = sign_in("viewer")
    assert {viewer.get(u).status_code for u in ("/customers", "/asset-alerts", "/asset-alerts/summary", "/assets?customer_id=1")} == {403}
    cve(db, 1, products=[FORTIOS])
    db.commit()
    c = sign_in("analyst")
    customer = c.post("/customers", json={"name": " Bank  Uji "}).json()
    assert customer["name"] == "Bank Uji" and c.post("/customers", json={"name": "bank uji"}).status_code == 409
    engine._cache = None
    body = {"customer_id": customer["id"], "name": "FortiGate", "version": "7.2.5"}
    asset = c.post("/assets", json=body).json()
    assert asset["products"][0]["product"] == "FortiOS" and asset["history_pending"] and asset["scanned_at"] is None
    assert {"match_assets", "asset_history"} <= set(db.scalars(select(Job.kind)))
    assert c.post("/assets", json=body | {"customer_id": 999999}).status_code == 404 and c.post("/assets", json=body | {"version": ""}).status_code == 422
    job_match_assets(db, {"asset_id": asset["id"]})
    page = c.get("/asset-alerts", params={"customer": customer["id"], "kind": "vulnerability"}).json()
    assert page["total"] == 1 and page["items"][0]["path"] == "/vulnerabilities/CVE-2026-0001" and c.get("/asset-alerts/summary").json()["open"] == 1
    assert c.post("/asset-alerts/update", json={"ids": [page["items"][0]["id"]], "status": "resolved"}).json() == {"updated": 1}
    assert c.get("/asset-alerts").json()["total"] == 0 and c.get("/asset-alerts", params={"status": "resolved"}).json()["items"][0]["handled_by"] == "analyst"
    assert c.delete(f"/customers/{customer['id']}").status_code == 204 and not db.scalar(select(AssetAlert.id))


def test_history_sends_only_the_product_name(db, world, monkeypatch, source):
    one, _ = world
    engine.match(db)
    asked = []
    old = {"id": "CVE-2023-1111", "published": "2023-05-01T00:00:00.000", "descriptions": [{"lang": "en", "value": "Old flaw"}],
           "affected": [{"affectedData": [{"vendor": "Fortinet", "product": "FortiOS", "versions": [{"version": "7.2.0", "lessThanOrEqual": "7.2.5", "status": "affected"}]}]}]}  # fmt: skip
    other = old | {"id": "CVE-2023-2222", "affected": [{"affectedData": [{"vendor": "Else", "product": "Thing", "versions": [{"version": "1", "status": "affected"}]}]}]}

    class Answer:
        def json(self):
            return {"totalResults": 2, "vulnerabilities": [{"cve": old}, {"cve": other}]}

    monkeypatch.setattr("app.ingest.base.fetch", lambda url, **kw: asked.append((url, kw["params"])) or Answer())
    monkeypatch.setattr(engine.time, "sleep", lambda s: None)
    source("nvd").enabled = True
    db.commit()
    asset = db.scalar(select(Asset).where(Asset.customer_id == one.id))
    assert engine.missing_history(db)
    assert engine.load_history(db, asset.products[0])["created"] == 1
    assert not engine.missing_history(db) and "Contoh" not in str(asked) and "7.2.5" not in str(asked) and asked[0][1]["virtualMatchString"].endswith(":fortios")
    engine.match(db)
    assert "CVE-2023-1111" in alerts(db, customer_id=one.id) and "CVE-2023-2222" not in alerts(db)


def test_long_version_lists_are_kept():
    versions = [{"version": f"17.{i}.1", "status": "affected"} for i in range(60)]
    out = normalize_nvd({"id": "CVE-2026-1", "published": "2026-01-01T00:00:00.000", "affected": [{"affectedData": [{"vendor": "Cisco", "product": "IOS XE", "versions": versions}]}]})
    assert len(out["products"][0]["affected"]) == 60


def test_demo_customers_leave_nothing_behind(db, world):
    engine._cache = None
    assert len(demo.add(db)) == len(demo.CUSTOMERS) and demo.add(db) == []
    engine.match(db)
    firewall = db.scalar(select(Asset).where(Asset.name == "Firewall Data Center"))
    assert alerts(db, asset_id=firewall.id)["CVE-2026-0001"].state == "affected"
    links = lambda: {n.link for n in db.scalars(select(Notification).where(Notification.category == "asset"))}  # noqa: E731
    before = links()
    assert any(f"customer={firewall.customer_id}" in x for x in before)
    assert demo.remove(db) == len(demo.CUSTOMERS) and demo.remove(db) == 0
    assert {c.name for c in db.scalars(select(Customer))} == {"PT Contoh Abadi Tbk", "Other Bank"} and len(links()) == 1


@pytest.mark.parametrize(("version", "spec", "key", "expected"), [
    ("7.2.5", "7.2.0 ≤ 7.2.6", "fortios", ("7.2.6", True)), ("8.5.0", ">= 8.0, < 8.5.1", "x", ("8.5.1", False)), ("14.1-8.50", "14.1 < 25.53", "netscaleradc", ("14.1-25.53", False)),
    ("14.1-8.50", "0 < 14.1-73.64", "netscaleradc", ("14.1-73.64", False)), ("17.9.4", "17.9.4", "x", None), ("2.0", "0 < *", "x", None), ("7.2.7", "7.2.0 ≤ 7.2.6", "fortios", None),
])  # fmt: skip
def test_the_update_target_is_the_stated_end_of_the_range(version, spec, key, expected):
    assert end_of_range(version, spec, [key]) == expected


def _customer_report(db, customer, language="id"):
    r = Report(title="R", category=cust.CUSTOMER, created_by=db.scalar(select(User.id)),
               config={"customer_id": customer.id, "language": language, "detail": "standard", "formats": ["pdf", "docx", "json"], "check_links": False})  # fmt: skip
    db.add(r)
    db.commit()
    pipeline.run_report(db, r.id)
    db.refresh(r)
    assert r.status == "completed", r.error
    return r


def test_customer_report_covers_the_active_alerts(db, world, make_user):
    make_user("analyst")
    one, two = world
    engine.match(db)
    db.commit()
    r = _customer_report(db, one)
    body = r.content["dossiers"][0]
    text = str(body["chapters"])
    assert body["figures"]["cves"] == 2 and body["figures"]["kev"] == 1 and body["figures"]["actors"] == 1
    assert "Evil Panda" in text and "Firewall HO" in text and "Other Bank" not in str(r.content)
    assert r.content["customer"]["assets"][0]["update"] == {"version": "7.2.6", "still_affected": True, "closes": 2}
    checks = {c["name"]: c["passed"] for c in r.validation["checks"]}
    assert checks["calculations"] and checks["correlation"], r.validation
    assert {f.format for f in r.files} == {"pdf", "docx", "json"} and "Rencana Pembaruan per Aset" in text

    again = _customer_report(db, one)
    assert again.content["dossiers"] == r.content["dossiers"] and not again.content["customer"]["changes"]["rows"]
    assert "Update Plan per Asset" in str(_customer_report(db, one, "en").content["dossiers"])

    for a in db.scalars(select(AssetAlert).where(AssetAlert.customer_id == one.id)):
        a.status = "resolved"
    db.commit()
    assert _customer_report(db, one).content["dossiers"][0]["figures"]["cves"] == 0
    assert _customer_report(db, two).severity  # an asset without any finding still gives a report


def test_a_model_never_receives_the_names(db, world, make_user):
    make_user("analyst")
    engine.match(db)
    db.commit()
    sent = str(cust.for_ai(cust.load(db, world[0].id)))
    assert "7.2.5" in sent and "Contoh" not in sent and "Firewall HO" not in sent


def test_customer_reports_need_the_asset_permission(db, world, make_user, sign_in):
    engine.match(db)
    db.commit()
    c = sign_in("analyst")
    assert c.post("/reports/customers", json={"customer_id": 999999}).status_code == 404
    made = c.post("/reports/customers", json={"customer_id": world[0].id, "language": "id"})
    assert made.status_code == 202, made.text
    r = _customer_report(db, world[0])
    assert c.get(f"/reports/{r.id}").status_code == 200 and c.get("/reports").json()["total"] == 2
    v = sign_in("viewer")
    assert v.post("/reports/customers", json={"customer_id": world[0].id}).status_code == 403
    assert v.get(f"/reports/{r.id}").status_code == 404 and v.get(f"/reports/{r.id}/files/pdf").status_code == 404
    assert v.get("/reports").json()["total"] == 0


# ----------------------------------------------------------------------- import and domain monitoring
def workbook(*rows) -> bytes:
    book = openpyxl.Workbook()
    for r in rows:
        book.active.append(r)
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()


def test_sheets_are_read_with_the_mistakes_that_excel_makes():
    rows = sheet.read("a.xlsx", workbook(["Daftar aset"], ["Nama Aset", "Model (opsional)", "Versi"], ["FW", "FortiGate", "7.2.5"], [None, None, None],
                                         ["Web", None, datetime(2007, 2, 10)], ["DB", "x", 7.1], ["X", "", "1"], ["Mail", "", None], ["Core", "IOS", 17]))  # fmt: skip
    assert [(r.row, r.name, r.version, r.problem, r.warning) for r in rows] == [
        (3, "FW", "7.2.5", "", ""), (5, "Web", "2007-02-10 00:00:00", "date", ""), (6, "DB", "7.1", "", "number"), (7, "X", "1", "name", ""), (8, "Mail", "", "version", ""), (9, "Core", "17", "", "number")]  # fmt: skip
    assert [r.version for r in sheet.read("a.csv", "sep=;\nAsset name;Version\nFW é;7.2.5\n".encode("cp1252"))] == ["7.2.5"]
    assert len(sheet.read("t.xlsx", sheet.template())) == 3
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/workbook.xml", b"0" * (sheet.MAX_UNPACKED + 1))
    for name, data, why in (("a.exe", b"MZ", "kind"), ("a.xlsx", b"PKbroken", "broken"), ("a.csv", b"foo,bar\n1,2", "heads"), ("a.csv", b"name,version\n", "empty"), ("a.xlsx", bomb.getvalue(), "large"), ("a.csv", b"PK\3\4", "kind")):
        with pytest.raises(ValueError, match=f"^{why}$"):
            sheet.read(name, data)


def test_assets_are_imported_after_a_preview(db, sign_in):
    c = sign_in("analyst")
    cid = c.post("/customers", json={"name": "PT Impor"}).json()["id"]
    c.post("/assets", json={"customer_id": cid, "name": "FW", "model": "FortiGate", "version": "7.2.4"})
    data = b"name,model,version\nFW,FortiGate,7.2.5\nWeb,Tomcat,9.0.80\nWeb,tomcat,9.0.81\nBad,,\n"
    path = f"/customers/{cid}/assets/import?name=a.csv"
    seen = c.post(path, content=data).json()
    assert [r["action"] for r in seen["rows"]] == ["update", "new", "error", "error"] and seen["rows"][2]["problem"] == "repeated"
    assert len(c.get(f"/assets?customer_id={cid}").json()) == 1, "a preview stores nothing"
    assert c.post(f"{path}&save=true", content=data).json()["counts"] == {"new": 1, "update": 1, "same": 0, "error": 2}
    assert sorted((a["name"], a["version"]) for a in c.get(f"/assets?customer_id={cid}").json()) == [("FW", "7.2.5"), ("Web", "9.0.80")]
    assert c.post(path, content=b"\0\1").status_code == 422 and c.post("/customers/999999/assets/import?name=a.csv", content=data).status_code == 404


def test_look_alike_names_and_their_risk():
    v = lookalike.variants("contohbank.co.id")
    assert {"contohbank.com": "tld", "c0ntohbank.co.id": "homoglyph", "contohbank-login.com": "dictionary", "contobank.co.id": "omission"}.items() <= v.items()
    assert "contohbank.co.id" not in v and len(v) <= lookalike.LIMIT and any(k.startswith("xn--") for k in v)
    assert lookalike.registrable("https://www.portal.Contoh.co.id/x?y") == "contoh.co.id"
    for bad in ("co.id", "localhost", "10.0.0.1", "a b.com", "-x.com", ""):
        with pytest.raises(ValueError):
            lookalike.registrable(bad)
    at = now()
    page = {"web": {"status": 200, "login": True, "brand": ["contohbank"]}}
    for data, days, listed, risk in ((page, 10, False, "critical"), (page, 4000, False, "high"), ({}, 4000, True, "critical"), ({}, 4000, False, "low"), ({"web": {"status": 200}}, 5, False, "high"),
                                     ({"web": {"status": 200, "parked": True}}, 5, False, "medium"), ({"web": {"status": 301, "official": True}}, 4000, False, "low"), ({"dns": {"mx": ["m"]}}, 200, False, "medium")):  # fmt: skip
        assert lookalike.rate(data, "tld", at - timedelta(days=days), listed, at)[0] == risk, (data, days)


def test_registration_data_is_read_from_both_protocols():
    rdap = {"events": [{"eventAction": "registration", "eventDate": "2026-12-01T10:00:00Z"}], "status": ["active"], "nameservers": [{"ldhName": "NS1.X.COM."}], "secureDNS": {"delegationSigned": False},
            "entities": [{"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "9"}], "vcardArray": ["vcard", [["fn", {}, "text", "Reg Inc"]]],
                          "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@reg.example"]]]}]},
                         {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"], ["adr", {"cc": "ID"}, "text", ["", "", "", "Jakarta", "", "", ""]]]]}]}  # fmt: skip
    r = whois.parse_rdap(rdap)
    assert (r["registrar"], r["abuse_email"], r["registrant"], r["created"][:10], r["nameservers"]) == ("Reg Inc", "abuse@reg.example", {"country": "ID", "region": "Jakarta"}, "2026-12-01", ["ns1.x.com"])
    w = whois.parse_whois("Domain Name: X.CO\nRegistrar: Reg\nCreation Date: 2020-01-02T03:04:05Z\nName Server: A.B.C\nDomain Status: ok https://icann.org/epp#ok\nRegistrant Country: SG\n>>> Last update: x")
    assert (w["registrar"], w["created"][:10], w["nameservers"], w["status"], w["registrant"]) == ("Reg", "2020-01-02", ["a.b.c"], ["ok"], {"country": "SG"})
    assert whois.parse_whois("No match for X.CO") is None and whois.when("02-Jan-2020") == whois.when("2020.01.02") == "2020-01-02T00:00:00+00:00" and whois.when("soon") is None


class FakeDoh:
    zone = {"contohbank.com", "contohbank-login.com", "contobank.co.id"}

    def ask(self, name, kind):
        return ("NOERROR", ["ns1.x."]) if name in self.zone and kind == "NS" else ("NXDOMAIN", [])


def test_a_scan_stores_reports_once_and_notices_changes(db, sign_in, monkeypatch):
    c = sign_in("analyst")
    cid = c.post("/customers", json={"name": "Contoh Bank"}).json()["id"]
    did = c.post(f"/customers/{cid}/domains", json={"name": "www.contohbank.co.id"}).json()["id"]
    assert c.post(f"/customers/{cid}/domains", json={"name": "contohbank.co.id"}).status_code == 409 and db.scalar(select(Job).where(Job.kind == "domain_check"))

    def facts(_doh, name, _official, _brands, _known):
        web = {"status": 200, "login": name == "contohbank-login.com", "brand": ["contohbank"] if name == "contohbank-login.com" else [], "title": "=1+1"}
        return {"dns": {"mx": []}, "ip": "93.184.216.34", "hosting": {"country": "US"}, "web": web, "whois": {"created": "2026-12-20T00:00:00+00:00" if "login" in name else "2001-01-01T00:00:00+00:00", "registrar": "Reg"}}

    monkeypatch.setattr(domains, "Doh", FakeDoh)
    monkeypatch.setattr(domains, "inspect", facts)
    assert domains.scan(db, did)["registered"] == 3
    page = c.get(f"/customers/{cid}/lookalikes").json()
    assert page["total"] == 3 and (page["items"][0]["name"], page["items"][0]["risk"], page["items"][0]["country"]) == ("contohbank-login.com", "critical", "US")
    notes = lambda: db.scalars(select(Notification).where(Notification.category == "domain")).all()  # noqa: E731
    assert [(n.permission, n.customer_id, n.severity) for n in notes()] == [("assets.read", cid, "critical")]
    x = page["items"][0]["id"]
    assert c.put(f"/lookalikes/{x}", json={"status": "takedown", "note": "sent"}).status_code == 200 and c.get(f"/lookalikes/{x}").json()["data"]["whois"]["registrar"] == "Reg"
    assert "'=1+1" in c.get(f"/customers/{cid}/lookalikes/export.csv").text
    monkeypatch.setattr(FakeDoh, "zone", {"contohbank-login.com", "contohbank.com"})
    domains.scan(db, did)
    assert len(notes()) == 1 and [i["name"] for i in c.get(f"/customers/{cid}/lookalikes?state=gone").json()["items"]] == ["contobank.co.id"]
    assert next(d for d in c.get("/customers").json() if d["id"] == cid)["lookalikes"] == 1
    writer = cust.Writer(db, cust.load(db, cid), "id", "standard")
    writer.domains()
    assert "contohbank-login.com" in str(writer.chapters) and writer.actions[0][0] == "high"

    monkeypatch.setattr(FakeDoh, "ask", lambda *_: ("FAILED", []))
    assert "error" in domains.scan(db, did) and c.get(f"/customers/{cid}/lookalikes").json()["total"] == 2, "an unreachable resolver removes nothing"
    v = sign_in("viewer")
    for path in (f"customers/{cid}/domains", f"customers/{cid}/lookalikes", f"customers/{cid}/lookalikes/export.csv", f"lookalikes/{x}", "assets/import/template"):
        assert v.get(f"/{path}").status_code == 403, path
    for call in (v.post(f"/customers/{cid}/domains", json={"name": "a.com"}), v.delete(f"/domains/{did}"), v.post(f"/domains/{did}/scan"), v.put(f"/lookalikes/{x}", json={"status": "safe"}),
                 v.post(f"/customers/{cid}/assets/import?name=a.csv", content=b"name,version\nab,1")):  # fmt: skip
        assert call.status_code == 403


def test_a_look_alike_site_cannot_lead_the_server_inside(monkeypatch):
    class Doh:
        def addresses(self, host, _port=0):
            return ["127.0.0.1"]

    assert domains.website(Doh(), "evil.example", "contoh.co.id", []) == {"status": None, "error": "BlockedAddress"}
