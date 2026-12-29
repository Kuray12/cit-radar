import re

import pyotp
import pytest
from sqlalchemy import select

from app.db import now
from app.main import app
from app.models import AuditLog, Channel, Permission, Report, ReportFile, Role, User, UserSession
from app.security import decrypt, encrypt, hash_password, verify_password
from tests.conftest import PASSWORD

PUBLIC = {"/api/v1/auth/login", "/api/v1/auth/logout", "/api/health/live", "/api/health/ready", "/api/health"}


def test_passwords_use_argon2id_and_secrets_are_encrypted():
    h = hash_password(PASSWORD)
    assert h.startswith("$argon2id$") and verify_password(h, PASSWORD) and not verify_password(h, "x")
    assert "s3cret" not in encrypt("s3cret") and decrypt(encrypt("s3cret")) == "s3cret"


def test_session_cookie_is_protected_and_only_its_hash_is_stored(client, make_user, db):
    make_user()
    r = client.post("/auth/login", json={"username": "viewer", "password": PASSWORD})
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "samesite=lax" in cookie.lower()
    token = client.cookies["citradar_session"]
    assert token not in str(vars(db.scalar(select(UserSession))))
    assert token not in r.text


def test_remember_me_lasts_longer(client, make_user, db):
    make_user()
    for remember in (False, True):
        client.post("/auth/login", json={"username": "viewer", "password": PASSWORD, "remember": remember})
    a, b = db.scalars(select(UserSession).order_by(UserSession.id)).all()
    assert (b.expires_at - a.expires_at).days >= 28


def test_lockout_gives_the_same_answer_as_a_wrong_password(client, make_user, db):
    make_user()
    answers = {client.post("/auth/login", json={"username": "viewer", "password": "no"}).text for _ in range(6)}
    answers.add(client.post("/auth/login", json={"username": "nobody", "password": "no"}).text)
    locked = client.post("/auth/login", json={"username": "viewer", "password": PASSWORD})
    assert locked.status_code == 401 and answers == {locked.text}
    assert db.scalar(select(User)).locked_until is not None


def test_login_rate_limit(client):
    codes = [client.post("/auth/login", json={"username": "x", "password": "y"}).status_code for _ in range(21)]
    assert 429 in codes  # 21 attempts exceed the limit of 10 even when a new minute starts between them


def test_csrf_token_is_required_for_changes(sign_in):
    c = sign_in()
    good = c.headers.pop("X-CSRF-Token")
    assert c.post("/correlation/run").status_code == 403
    assert c.post("/correlation/run", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert c.post("/correlation/run", headers={"X-CSRF-Token": good}).status_code < 300


def test_logout_and_deactivation_end_sessions(sign_in, db):
    c, admin = sign_in("viewer"), sign_in("super_admin")
    uid = db.scalar(select(User.id).where(User.username == "viewer"))
    assert admin.patch(f"/users/{uid}", json={"is_active": False}).status_code == 200
    assert c.get("/auth/me").status_code == 401
    admin.post("/auth/logout")
    assert admin.get("/auth/me").status_code == 401


def test_mfa_flow_and_code_cannot_be_replayed(sign_in, client, db):
    c = sign_in("viewer")
    secret = c.post("/auth/mfa/setup", json={"password": PASSWORD}).json()["secret"]
    totp = pyotp.TOTP(secret)
    assert c.post("/auth/mfa/enable", json={"code": "000000"}).status_code >= 400
    code = totp.now()
    assert c.post("/auth/mfa/enable", json={"code": code}).status_code < 300
    db.expire_all()
    assert secret not in db.scalar(select(User)).totp_secret_enc
    login = {"username": "viewer", "password": PASSWORD}
    assert client.post("/auth/login", json=login).json()["detail"] == "otp_required"
    assert client.post("/auth/login", json=login | {"otp": code}).json()["detail"] == "otp_invalid"


def _routes():
    return [(m.upper(), path) for path, item in app.openapi()["paths"].items() for m in item if path not in PUBLIC]


def test_every_route_denies_anonymous_requests(client):
    assert len(_routes()) > 80
    for method, path in _routes():
        url = "http://testserver" + path.replace("{module}", "iocs").replace("{etype}", "ioc")
        for part in [p for p in path.split("/") if p.startswith("{")]:
            url = url.replace(part, "1")
        assert client.request(method, url, json={}).status_code == 401, (method, path)


def test_every_change_is_denied_to_viewers_except_personal_ones(sign_in):
    c = sign_in("viewer")
    personal = ("/auth/", "/notifications", "/ai/conversations", "/ai/chat")
    for method, path in _routes():
        if method == "GET" or any(p in path for p in personal):
            continue
        url = "http://testserver" + path.replace("{module}", "iocs").replace("{etype}", "ioc")
        for part in [p for p in path.split("/") if p.startswith("{")]:
            url = url.replace(part, "1")
        assert c.request(method, url, json={}).status_code == 403, (method, path)


@pytest.mark.parametrize(("role", "allowed", "denied"), [
    ("viewer", ["/dashboard", "/intel/iocs", "/reports"], ["/sources", "/users", "/audit", "/ai/settings"]),
    ("analyst", ["/dashboard", "/reports", "/intel/iocs/export.csv"], ["/users", "/audit", "/ai/settings"]),
    ("administrator", ["/users", "/ai/settings", "/system/health"], ["/sources"]),
])  # fmt: skip
def test_roles(sign_in, role, allowed, denied):
    c = sign_in(role)
    assert {p: c.get(p).status_code for p in allowed} == dict.fromkeys(allowed, 200)
    assert {p: c.get(p).status_code for p in denied} == dict.fromkeys(denied, 403)


def test_administrator_cannot_create_a_super_admin(sign_in):
    c = sign_in("administrator")
    roles = {r["name"]: r["id"] for r in c.get("/roles").json()["roles"]}
    body = {"username": "evil", "email": "evil@example.com", "password": PASSWORD, "role_id": roles["super_admin"]}
    assert c.post("/users", json=body).status_code == 403
    weak = body | {"role_id": roles["viewer"], "password": "short"}
    assert c.post("/users", json=weak).status_code in (400, 422)


def test_actions_are_audited_without_secrets(sign_in, db, source):
    c = sign_in()
    r = c.patch(f"/sources/{source('urlhaus').id}", json={"api_key": "very-secret-key-123"})
    assert r.status_code == 200 and "very-secret-key-123" not in r.text
    assert "very-secret-key-123" not in c.get("/sources").text
    rows = db.scalars(select(AuditLog)).all()
    assert any(a.action.startswith("source") for a in rows)
    assert all("very-secret-key-123" not in str(a.detail) for a in rows)


def _limited(db, *codes):
    """A role with chosen permissions. Tests leave out the one for customers."""
    role = Role(name="limited", label="Limited", description="", is_system=False)
    role.permissions = list(db.scalars(select(Permission).where(Permission.code.in_(codes))))
    db.add(role)
    db.commit()


def test_customer_data_stays_away_from_roles_without_asset_access(db, sign_in):
    top = sign_in()
    c = top.post("/customers", json={"name": "Zebra Bank", "note": "Zebra note"}).json()["id"]
    top.post("/assets", json={"customer_id": c, "name": "Zebra core firewall", "version": "1.0", "products": []})
    report = Report(title="Zebra report", category="customer", config={"customer_id": c}, status="completed", summary="Zebra", content={"a": "Zebra"})
    db.add(report)
    db.flush()
    db.add(ReportFile(report_id=report.id, format="pdf", filename="Zebra.pdf", size=5, sha256="0" * 64, data=b"Zebra"))
    db.add(Channel(name="Zebra mail", kind="email", config={"recipients": ["a@zebra.example"]}, enabled=True, customer_id=c, categories=["asset"], since=now()))
    db.commit()
    body = {"name": "Zebra monthly", "category": "customer", "customer_id": c, "cron": "0 1 1 * *"}
    plan = top.post("/scheduled-reports", json=body).json()["id"]
    _limited(db, "intel.read", "reports.read", "reports.generate", "reports.manage", "roles.manage", "users.read", "audit.read", "system.read", "ai.use")
    for role in ("viewer", "limited"):
        u = sign_in(role)
        ids = {"customer_id": c, "asset_id": 1, "report_id": report.id, "schedule_id": plan, "fmt": "pdf", "module": "iocs", "etype": "ioc"}
        for path in [p for p, item in app.openapi()["paths"].items() if "get" in item]:
            url = re.sub(r"{(\w+)}", lambda m, ids=ids: str(ids.get(m[1], 1)), path)
            assert b"Zebra" not in u.get("http://testserver" + url, params={"customer_id": c}).content, (role, path)
    assert u.put(f"/scheduled-reports/{plan}", json=body | {"category": "weekly"}).status_code == 404
    assert u.delete(f"/scheduled-reports/{plan}").status_code == 404
    assert u.delete(f"/reports/{report.id}").status_code == 404
    assert top.get("/scheduled-reports").json()[0]["name"] == "Zebra monthly"


def test_nobody_gives_a_role_more_than_they_have(db, sign_in):
    _limited(db, "roles.manage", "users.read")
    c = sign_in("limited")
    role = db.scalar(select(Role.id).where(Role.name == "limited"))
    assert c.put(f"/roles/{role}/permissions", json={"permissions": ["roles.manage", "users.read", "assets.read"]}).status_code == 403
    assert c.get("/customers").status_code == 403
    assert c.put(f"/roles/{role}/permissions", json={"permissions": ["roles.manage"]}).status_code == 200


def test_the_list_of_endpoints_is_not_published(client, sign_in):
    top = sign_in()
    for path in ("/api/docs", "/api/redoc", "/api/openapi.json", "/docs", "/openapi.json"):
        assert client.get("http://testserver" + path).status_code == top.get("http://testserver" + path).status_code == 404
    assert client.get("http://testserver/api/health/live").json() == {"status": "ok"}


def test_unusable_values_are_refused_without_a_server_error(client, sign_in):
    c = sign_in()
    for path, params in (("/users", {"q": "\0"}), ("/intel/iocs", {"q": "a\0b"}), ("/intel/ransomware", {"group_id": "x"}), ("/assets", {"customer_id": 10**30}), ("/reports/" + "9" * 25, {})):
        assert c.get(path, params=params).status_code in (404, 422), path
    assert client.post("/auth/login", json={"username": "a\0", "password": "x"}).status_code in (401, 422)
