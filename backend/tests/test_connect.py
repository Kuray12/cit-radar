"""Sending out notifications and reports, API keys, alert handling and the risk score."""

import json
import socket
import threading
from datetime import timedelta
from email import message_from_bytes, policy
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app import deliver
from app.db import now
from app.intel import assets as engine
from app.intel import score
from app.main import app
from app.models import (
    ApiKey,
    AssetAlert,
    Channel,
    ChannelLog,
    CustomerScore,
    Notification,
    Report,
    ReportFile,
    ScheduledReport,
)
from app.notify import notify
from app.worker.main import job_daily_assets, job_notify, tick
from tests.test_assets import world  # noqa: F401  (fixture)

TOKEN = "123456789:" + "A" * 35


class MailServer:
    """A minimal SMTP server, so the real protocol is spoken."""

    def __init__(self):
        self.mails, self.refuse_sender = [], False
        self.s = socket.create_server(("127.0.0.1", 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            with c, c.makefile("rwb") as f:
                def say(x, f=f):
                    f.write(x.encode() + b"\r\n")
                    f.flush()
                say("220 test")
                to = []
                while line := f.readline():
                    cmd = line.strip().upper()
                    if cmd.startswith(b"RCPT"):
                        to.append(line.decode().split("<")[1].split(">")[0])
                    if cmd.startswith(b"MAIL") and self.refuse_sender:
                        say("553 sender not allowed")
                    elif cmd == b"DATA":
                        say("354 go")
                        raw = b""
                        while (x := f.readline()) != b".\r\n":
                            raw += x[1:] if x.startswith(b"..") else x
                        self.mails.append((to, message_from_bytes(raw, policy=policy.default)))
                        say("250 ok")
                    elif cmd == b"QUIT":
                        say("221 bye")
                        break
                    else:
                        say("250 ok")


@pytest.fixture
def mail(db, monkeypatch):
    server = MailServer()
    monkeypatch.setattr(deliver, "smtp_settings", lambda _db: deliver.SMTP_DEFAULTS | {"host": "127.0.0.1", "port": server.port, "security": "none"})
    yield server
    server.s.close()


def channel(db, **kw):
    c = Channel(**{"name": "SOC", "kind": "email", "config": {"recipients": ["soc@example.com", "lead@example.com"]}, "categories": ["asset", "kev"], "min_severity": "high",
                   "language": "id", "since": now() - timedelta(hours=1)} | kw)  # fmt: skip
    db.add(c)
    db.commit()
    return c


def test_mail_carries_new_alerts_once(db, mail):
    channel(db)
    notify(db, "asset", "critical", "3 threats affect Firewall <b> of Bank A", "CVE-2026-1, CISA KEV", "/assets/alerts?customer=1", "a", "assets.read")
    notify(db, "asset", "low", "CVE-2026-9 affects X of Y", "", "", "b", "assets.read")
    notify(db, "phishing", "critical", "not chosen", "", "", "c")
    db.commit()
    assert deliver.waiting(db) and job_notify(db, {}) == {"sent": 1, "failed": 0}
    (to, m), = mail.mails
    page, text = m.get_body(("html",)).get_content(), m.get_body(("plain",)).get_content()
    assert to == ["soc@example.com", "lead@example.com"] and "no-reply@citradar" in m["From"] and "CIT RADAR" in m["From"]
    assert "3 ancaman berdampak pada Firewall" in text and "[KRITIS]" in text and "CVE-2026-9" not in text and "not chosen" not in text
    assert "<b> milik" not in page and "&lt;b&gt;" in page and "/assets/alerts?customer=1" in page
    assert not deliver.waiting(db) and job_notify(db, {}) == {"sent": 0, "failed": 0} and len(mail.mails) == 1


def test_a_customer_channel_gets_only_its_own_alerts(db, mail, world):  # noqa: F811
    one, two = world
    channel(db, customer_id=one.id, categories=["asset"])
    engine.match(db)
    notify(db, "asset", "critical", "Other Bank is named in a reported attack", "", "", "x", "assets.read", two.id)
    notify(db, "asset", "critical", "Unassigned", "", "", "y", "assets.read")
    db.commit()
    job_notify(db, {})
    text = mail.mails[0][1].get_body(("plain",)).get_content()
    assert "PT Contoh Abadi" in text and "Other Bank" not in text and "Unassigned" not in text and "http" not in text
    assert "perbaikan: 7.2.7" in text


def test_a_failed_channel_waits_and_is_reported(db, mail):
    c = channel(db)
    mail.refuse_sender = True
    notify(db, "kev", "critical", "New CISA KEV entry: CVE-2026-1", "", "", "k")
    db.commit()
    assert job_notify(db, {})["failed"] == 1
    db.refresh(c)
    assert c.status == "error" and "does not accept the sender" in c.last_error and c.retry_at > now() and not deliver.waiting(db)
    assert db.scalar(select(Notification).where(Notification.permission == "integration.manage"))
    mail.refuse_sender = False
    c.retry_at = now()
    db.commit()
    assert job_notify(db, {})["sent"] == 1 and len(mail.mails) == 1
    assert [bool(x.error) for x in db.scalars(select(ChannelLog).order_by(ChannelLog.id))] == [True, False]


@pytest.fixture
def bot(monkeypatch):
    calls = []

    def answer(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        calls.append((method, request.read()))
        if b"999" in calls[-1][1]:
            return httpx.Response(400, json={"ok": False, "description": "Bad Request: chat not found"})
        if method == "getUpdates":
            return httpx.Response(200, json={"ok": True, "result": [{"message": {"chat": {"id": -42, "title": "SOC <Group>", "type": "group"}}}]})
        return httpx.Response(200, json={"ok": True, "result": {}})

    monkeypatch.setattr(deliver, "make_client", lambda **_kw: httpx.Client(transport=httpx.MockTransport(answer)))
    return calls


def test_channels_are_managed_without_showing_secrets(db, sign_in, bot):
    c = sign_in("super_admin")
    assert c.post("/telegram/chats", json={"token": TOKEN}).json() == [{"id": "-42", "name": "SOC <Group>", "type": "group"}]
    assert "@BotFather" in c.post("/telegram/chats", json={"token": "nope"}).json()["detail"]
    body = {"name": "Telegram SOC", "kind": "telegram", "token": TOKEN, "chat_id": "-42", "categories": ["asset"]}
    made = c.post("/channels", json=body)
    assert made.status_code == 201 and TOKEN not in made.text and made.json()["has_token"]
    ident = made.json()["id"]
    assert c.post(f"/channels/{ident}/test").json()["status"] == "connected" and bot[-1][0] == "sendMessage"
    assert c.put(f"/channels/{ident}", json=body | {"token": None, "chat_id": "999"}).status_code == 200
    failed = c.post(f"/channels/{ident}/test")
    assert failed.status_code == 502 and "chat not found" in failed.json()["detail"] and TOKEN not in failed.text + c.get("/channels").text + c.get("/audit").text
    assert c.post("/channels", json={"name": "Mail", "kind": "email", "recipients": ["a@b"]}).status_code == 422
    assert c.post("/channels", json={"name": "Mail", "kind": "email", "recipients": ["a@b.co\nBcc: x@y.co"]}).status_code == 422
    smtp = {"host": "mail.example.com", "port": 587, "security": "starttls", "username": "u", "password": "mail-secret-1"}
    assert c.put("/smtp", json=smtp).json() | {} == c.get("/smtp").json() and "mail-secret-1" not in c.get("/smtp").text + c.get("/audit").text
    assert c.get("/smtp").json()["from_address"] == "no-reply@citradar"
    assert c.put("/smtp", json=smtp | {"password": None, "host": "evil.example.net"}).status_code == 422
    assert c.put("/smtp", json=smtp | {"security": "none"}).status_code == 422
    a = sign_in("analyst")
    assert a.get("/channels").status_code == a.get("/api-keys").status_code == a.get("/smtp").status_code == 403


def _report(db, customer, **config):
    r = Report(title="Bulanan", category="customer", status="completed", severity="high", summary="**Bank** punya\n\n2 aset", config={"customer_id": customer.id} | config)
    r.files = [ReportFile(format="pdf", filename="r.pdf", size=5, sha256="x", data=b"%PDF-")]
    db.add(r)
    db.commit()
    return r


def test_customer_reports_reach_only_the_right_channel(db, mail, world, sign_in):  # noqa: F811
    one, two = world
    r, own, other = _report(db, one), channel(db, customer_id=one.id), channel(db, name="B", customer_id=two.id)
    assert deliver.deliver_report(db, r.id, own.id)["files"] == 1
    (_, m), = mail.mails
    assert next(m.iter_attachments()).get_filename() == "r.pdf" and "Bank punya 2 aset" in m.get_body(("plain",)).get_content()
    with pytest.raises(deliver.DeliveryError):
        deliver.deliver_report(db, r.id, other.id)
    c = sign_in("super_admin")
    assert c.post(f"/reports/{r.id}/send", json={"channel_id": other.id}).status_code == 409
    assert c.post(f"/reports/{r.id}/send", json={"channel_id": own.id}).status_code == 202
    plan = {"name": "Bulanan", "category": "customer", "cron": "0 7 1 * *", "customer_id": one.id, "channels": [own.id], "config": {"language": "id"}}
    assert c.post("/scheduled-reports", json=plan | {"channels": [other.id]}).status_code == 422
    assert c.post("/scheduled-reports", json=plan | {"customer_id": None}).status_code == 422
    s = c.post("/scheduled-reports", json=plan)
    assert s.status_code == 201 and s.json()["customer_id"] == one.id and s.json()["channels"] == [own.id]
    assert sign_in("viewer").get("/scheduled-reports").json() == []
    db.execute(update(ScheduledReport).values(next_run_at=now()))
    db.commit()
    tick(db)
    made = db.scalar(select(Report).order_by(Report.id.desc()))
    assert made.config["customer_id"] == one.id and made.config["channels"] == [own.id]
    gone = own.id
    assert c.delete(f"/customers/{one.id}").status_code == 204
    db.expire_all()
    assert not db.scalars(select(ScheduledReport)).all() and db.get(Channel, gone) is None


def test_api_keys_are_limited_hashed_and_revocable(db, sign_in, make_user):
    c = sign_in("super_admin")
    assert c.post("/api-keys", json={"name": "x", "permissions": ["intel.read"]}).status_code == 422
    assert c.post("/api-keys", json={"name": "Bad", "permissions": ["users.manage"]}).status_code == 422
    made = c.post("/api-keys", json={"name": "Wazuh", "permissions": ["intel.read"], "expires_days": 30}).json()
    key = made["key"]
    row = db.scalar(select(ApiKey))
    assert key.startswith("crk_") and key not in c.get("/api-keys").text and key[4:] not in row.key_hash
    tool = TestClient(app, base_url="http://testserver/api/v1")
    for h in ({"X-API-Key": key}, {"Authorization": f"Bearer {key}"}):
        assert tool.get("/intel/iocs", headers=h).status_code == 200 and tool.get("/version", headers=h).status_code == 200
        assert tool.get("/customers", headers=h).status_code == 403 and tool.get("/api-keys", headers=h).status_code == 403
        assert tool.get("/auth/me", headers=h).status_code == 401 and tool.post("/auth/password", headers=h, json={}).status_code == 401
    assert tool.get("/intel/iocs", headers={"X-API-Key": key + "x"}).status_code == 401
    denied = next(x for x in c.get("/audit").json()["items"] if x["action"] == "access.denied")
    assert denied["detail"]["api_key"] == "Wazuh"
    db.execute(update(ApiKey).values(expires_at=now()))
    db.commit()
    assert tool.get("/intel/iocs", headers={"X-API-Key": key}).status_code == 401
    db.execute(update(ApiKey).values(expires_at=None))
    db.commit()
    assert c.post(f"/api-keys/{made['id']}/revoke").json()["status"] == "revoked" and len(c.get("/api-keys").json()["items"]) == 1
    assert tool.get("/intel/iocs", headers={"X-API-Key": key}).status_code == 401
    again = c.post("/api-keys", json={"name": "Active", "permissions": ["intel.read"]}).json()
    for i in (made["id"], again["id"]):
        assert c.delete(f"/api-keys/{i}").status_code == 204
    assert c.get("/api-keys").json()["items"] == [] and c.delete(f"/api-keys/{made['id']}").status_code == 404
    assert tool.get("/intel/iocs", headers={"X-API-Key": again["key"]}).status_code == 401


def test_only_a_super_admin_reaches_integrations(db, sign_in):
    pages = ("/sources", "/channels", "/smtp", "/api-keys")
    for role in ("administrator", "analyst", "viewer"):
        c = sign_in(role)
        assert [c.get(u).status_code for u in pages] == [403] * 4, role
        assert not {"integration.manage", "sources.read", "sources.manage"} & set(c.get("/auth/me").json()["permissions"])
    top = sign_in("super_admin")
    assert [top.get(u).status_code for u in pages] == [200] * 4


def test_alerts_are_handled_like_tickets(db, world, sign_in, make_user):  # noqa: F811
    engine.match(db)
    a = db.scalar(select(AssetAlert).where(AssetAlert.is_kev, AssetAlert.item_type == "vulnerability"))
    assert timedelta(days=2) < a.due_at - now() <= timedelta(days=3)
    viewer = make_user("viewer")
    c = sign_in("analyst")
    me = c.get("/auth/me").json()["user"]["id"]
    assert [x["id"] for x in c.get("/asset-alerts/assignees").json()] == [me]
    assert c.post("/asset-alerts/update", json={"ids": [a.id]}).status_code == 422
    assert c.post("/asset-alerts/update", json={"ids": [a.id], "assigned_to": viewer.id}).status_code == 422
    due = (now() - timedelta(hours=1)).isoformat()
    assert c.post("/asset-alerts/update", json={"ids": [a.id], "assigned_to": me, "due_at": due, "status": "acknowledged", "note": "Patch malam ini"}).json() == {"updated": 1}
    assert c.get("/asset-alerts?due=overdue&assigned=me").json()["total"] == 1 and c.get("/asset-alerts/summary").json()["overdue"] == 1
    assert c.post(f"/asset-alerts/{a.id}/files?name=bukti.png", content=b"\x89PNG\r\n\x1a\nxx").status_code == 201
    assert c.post(f"/asset-alerts/{a.id}/files?name=bukti.png", content=b"<script>").status_code == 422
    assert c.post(f"/asset-alerts/{a.id}/files?name=page.html", content=b"<script>").status_code == 422
    assert c.post(f"/asset-alerts/{a.id}/files?name=big.pdf", content=b"%PDF-" + b"0" * 2_000_001).status_code == 413
    d = c.get(f"/asset-alerts/{a.id}").json()
    assert [e["kind"] for e in d["events"]] == ["file", "change"] and d["overdue"] and d["assignee"] == "analyst" and d["events"][1]["body"] == "Patch malam ini"
    f = c.get(f"/asset-alerts/{a.id}/files/{d['events'][0]['id']}")
    assert f.content.startswith(b"\x89PNG") and "attachment" in f.headers["content-disposition"] and f.headers["x-content-type-options"] == "nosniff"
    job_daily_assets(db, {})
    assert "passed their deadline" in db.scalar(select(Notification.title).where(Notification.dedupe_key.startswith("overdue:")))


def test_score_falls_with_a_fix_but_not_with_an_accepted_risk(db, world, sign_in):  # noqa: F811
    one, two = world
    engine.match(db)
    start = score.scores(db)[one.id]["score"]
    assert start >= 50 and score.scores(db)[two.id]["score"] < start
    db.add(CustomerScore(customer_id=one.id, day=(now() - timedelta(days=10)).date(), score=90))
    db.commit()
    ids = list(db.scalars(select(AssetAlert.id).where(AssetAlert.customer_id == one.id)))
    c = sign_in("analyst")
    c.post("/asset-alerts/update", json={"ids": ids, "status": "resolved", "resolution": "accepted"})
    db.expire_all()
    assert score.scores(db)[one.id]["score"] == start
    c.post("/asset-alerts/update", json={"ids": ids, "status": "resolved", "resolution": "fixed"})
    risk = c.get(f"/customers/{one.id}/risk").json()
    assert risk["score"] == 0 and [h["score"] for h in risk["history"]] == [90, 0] and risk["work"]["active"] == 0 and risk["work"]["resolved_90d"] >= 3
    assert next(x for x in c.get("/customers").json() if x["id"] == one.id)["risk"]["change"] == -90


def test_every_title_has_an_indonesian_form():
    for title in ("New CISA KEV entry: CVE-1", "2 threats affect A of B", "A of C is named in a reported attack", "4 alerts of B passed their deadline", "Report ready: X"):
        assert deliver.title_in(title, "id") != title and deliver.title_in(title, "en") == title


def test_the_quickstart_examples_work_with_the_named_permission(db, world, sign_in):  # noqa: F811
    """The documentation page reads the same file, so it cannot describe a request that fails."""
    engine.match(db)
    alert = db.scalar(select(AssetAlert.id).limit(1))
    c = sign_in("super_admin")
    tool = TestClient(app, base_url="http://testserver/api/v1")
    root = Path(__file__).resolve().parents[2] / "frontend/src/app/(app)/docs/quickstart/examples.json"
    examples = json.loads(root.read_text(encoding="utf-8"))
    assert len(examples) >= 8
    for e in examples:
        made = c.post("/api-keys", json={"name": e["id"] + " key", "permissions": [e["permission"]]}).json()
        body = e.get("body") and e["body"] | ({"ids": [alert]} if e["id"] == "update" else {})
        r = tool.request(e["method"], e["path"], headers={"X-API-Key": made["key"]}, json=body)
        assert r.status_code < 300, (e["id"], r.status_code, r.text)
        assert e["id"] != "report" or r.json()["id"]
        assert e["id"] != "update" or r.json() == {"updated": 1}
