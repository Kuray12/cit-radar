"""Authentication, profile, users, roles, sessions, audit and platform settings."""

import io
from datetime import datetime
from typing import Any

import pyotp
import segno
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import APP_NAME
from app.db import get_db, now
from app.intel.score import sla
from app.models import AppSetting, AuditLog, LoginHistory, Permission, Role, User, UserSession
from app.notify import CATEGORIES
from app.security import (
    PERMISSIONS,
    Principal,
    audit,
    authenticate,
    check_password_policy,
    clear_cookie,
    create_session,
    current,
    encrypt,
    hash_password,
    needs_mfa_setup,
    principal_any,
    rate_limit,
    require,
    revoke_sessions,
    security_settings,
    verify_password,
    verify_totp,
)
from app.worker.main import RETENTION_DEFAULTS

router = APIRouter()


def user_out(u: User) -> dict[str, Any]:
    return {"id": u.id, "username": u.username, "email": u.email, "full_name": u.full_name, "role": u.role.name,
            "role_label": u.role.label, "role_id": u.role_id, "is_active": u.is_active, "mfa_enabled": u.totp_enabled,
            "must_change_password": u.must_change_password, "locked_until": u.locked_until,
            "last_login_at": u.last_login_at, "created_at": u.created_at}  # fmt: skip


def me_out(db: Session, p: Principal) -> dict[str, Any]:
    return {"user": user_out(p.user), "permissions": sorted(p.permissions), "csrf_token": p.session.csrf_token,
            "mfa_setup_required": needs_mfa_setup(db, p.user),
            "notification_prefs": p.user.notification_prefs}  # fmt: skip


# ----------------------------------------------------------------------- login
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    remember: bool = False
    otp: str | None = Field(None, max_length=8)


@router.post("/auth/login", tags=["auth"])
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    # Login has no session and so no CSRF token yet. Browsers mark cross-site posts, and those are refused.
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        raise HTTPException(403, "Cross-site login refused")
    user = authenticate(db, request, body.username, body.password, body.otp)
    session = create_session(db, user, request, response, body.remember)
    db.commit()
    return me_out(db, Principal(user, session, frozenset(p.code for p in user.role.permissions)))


@router.post("/auth/logout", tags=["auth"], status_code=204)
def logout(request: Request, response: Response, p: Principal = Depends(principal_any), db: Session = Depends(get_db)):
    db.delete(p.session)
    audit(db, "auth.logout", user=p.user, request=request)
    db.commit()
    clear_cookie(response)


@router.get("/auth/me", tags=["auth"])
def me(p: Principal = Depends(principal_any), db: Session = Depends(get_db)):
    return me_out(db, p)


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


@router.post("/auth/password", tags=["auth"], status_code=204)
def change_password(body: PasswordIn, request: Request, p: Principal = Depends(principal_any), db: Session = Depends(get_db)):
    rate_limit(f"password:{p.user.id}", 5, 60)
    if not verify_password(p.user.password_hash, body.current_password):
        audit(db, "auth.password_change", user=p.user, request=request, outcome="failure")
        db.commit()
        raise HTTPException(400, "The current password is incorrect")
    if body.new_password == body.current_password:
        raise HTTPException(422, "Choose a password that differs from the current one")
    check_password_policy(db, body.new_password, p.user.username)
    p.user.password_hash, p.user.must_change_password = hash_password(body.new_password), False
    p.user.password_changed_at = now()
    revoke_sessions(db, p.user.id, keep=p.session.id)
    audit(db, "auth.password_change", user=p.user, request=request)
    db.commit()


# ----------------------------------------------------------------------- MFA
class CodeIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class ReauthIn(BaseModel):
    password: str = Field(max_length=256)


@router.post("/auth/mfa/setup", tags=["auth"])
def mfa_setup(body: ReauthIn, p: Principal = Depends(principal_any), db: Session = Depends(get_db)):
    rate_limit(f"mfa:{p.user.id}", 10, 60)
    if p.user.totp_enabled:
        raise HTTPException(409, "MFA is already active")
    if not verify_password(p.user.password_hash, body.password):
        raise HTTPException(400, "The password is incorrect")
    secret = pyotp.random_base32()
    p.user.totp_secret_enc = encrypt(secret)
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(p.user.email, issuer_name=APP_NAME)
    buf = io.BytesIO()
    segno.make(uri).save(buf, kind="svg", scale=5, dark="#04101f", light="#ffffff", xmldecl=False)
    return {"secret": secret, "qr_svg": buf.getvalue().decode()}


@router.post("/auth/mfa/enable", tags=["auth"], status_code=204)
def mfa_enable(body: CodeIn, request: Request, p: Principal = Depends(principal_any), db: Session = Depends(get_db)):
    rate_limit(f"mfa:{p.user.id}", 10, 60)
    if p.user.totp_enabled or not p.user.totp_secret_enc:
        raise HTTPException(409, "Start the MFA setup first")
    if not verify_totp(p.user, body.code):
        raise HTTPException(400, "The code is incorrect")
    p.user.totp_enabled = True
    audit(db, "auth.mfa_enabled", user=p.user, request=request)
    db.commit()


@router.post("/auth/mfa/disable", tags=["auth"], status_code=204)
def mfa_disable(body: ReauthIn, request: Request, p: Principal = Depends(current), db: Session = Depends(get_db)):
    rate_limit(f"mfa:{p.user.id}", 10, 60)
    if not verify_password(p.user.password_hash, body.password):
        raise HTTPException(400, "The password is incorrect")
    p.user.totp_enabled, p.user.totp_secret_enc, p.user.totp_last_step = False, None, None
    audit(db, "auth.mfa_disabled", user=p.user, request=request)
    db.commit()


# ----------------------------------------------------------------------- own profile
class ProfileIn(BaseModel):
    full_name: str | None = Field(None, max_length=120)
    notification_prefs: dict[str, bool] | None = None


@router.patch("/auth/me", tags=["auth"])
def update_me(body: ProfileIn, p: Principal = Depends(current), db: Session = Depends(get_db)):
    if body.full_name is not None:
        p.user.full_name = body.full_name.strip()
    if body.notification_prefs is not None:
        p.user.notification_prefs = {k: v for k, v in body.notification_prefs.items() if k in CATEGORIES}
    db.commit()
    return me_out(db, p)


@router.get("/auth/sessions", tags=["auth"])
def my_sessions(p: Principal = Depends(current), db: Session = Depends(get_db)):
    rows = db.scalars(select(UserSession).where(UserSession.user_id == p.user.id, UserSession.expires_at > now())
                      .order_by(UserSession.last_seen_at.desc()))  # fmt: skip
    return [{"id": s.id, "ip": str(s.ip) if s.ip else None, "user_agent": s.user_agent, "created_at": s.created_at,
             "last_seen_at": s.last_seen_at, "expires_at": s.expires_at, "persistent": s.persistent,
             "current": s.id == p.session.id} for s in rows]  # fmt: skip


@router.delete("/auth/sessions/{session_id}", tags=["auth"], status_code=204)
def revoke_session(session_id: int, request: Request, p: Principal = Depends(current), db: Session = Depends(get_db)):
    row = db.get(UserSession, session_id)
    if row is None or row.user_id != p.user.id:
        raise HTTPException(404, "Session not found")
    db.delete(row)
    audit(db, "auth.session_revoked", user=p.user, request=request, target=str(session_id))
    db.commit()


# ----------------------------------------------------------------------- users
class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-zA-Z0-9._-]{3,64}$")
    email: EmailStr
    full_name: str = Field("", max_length=120)
    role_id: int
    password: str = Field(max_length=256)


class UserPatch(BaseModel):
    email: EmailStr | None = None
    full_name: str | None = Field(None, max_length=120)
    role_id: int | None = None
    is_active: bool | None = None
    password: str | None = Field(None, max_length=256)
    unlock: bool = False
    reset_mfa: bool = False


def _guard_role(db: Session, p: Principal, role_id: int) -> Role:
    """Nobody may hand out permissions they do not hold themselves."""
    role = db.get(Role, role_id)
    if role is None:
        raise HTTPException(422, "Role not found")
    if not {x.code for x in role.permissions} <= p.permissions:
        raise HTTPException(403, "You cannot assign a role with more permissions than your own")
    return role


@router.get("/users", tags=["users"])
def list_users(q: str = "", p: Principal = Depends(require("users.read")), db: Session = Depends(get_db)):
    stmt = select(User).order_by(User.username)
    if q:
        stmt = stmt.where(or_(User.username.icontains(q, autoescape=True), User.email.icontains(q, autoescape=True),
                              User.full_name.icontains(q, autoescape=True)))  # fmt: skip
    return [user_out(u) for u in db.scalars(stmt)]


@router.post("/users", tags=["users"], status_code=201)
def create_user(body: UserIn, request: Request, p: Principal = Depends(require("users.manage")), db: Session = Depends(get_db)):
    role = _guard_role(db, p, body.role_id)
    check_password_policy(db, body.password, body.username)
    user = User(username=body.username.lower(), email=body.email.lower(), full_name=body.full_name.strip(), role=role,
                password_hash=hash_password(body.password), must_change_password=True)  # fmt: skip
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "The username or email is already in use") from exc
    audit(db, "user.create", user=p.user, request=request, target=user.username, role=role.name)
    db.commit()
    return user_out(user)


@router.patch("/users/{user_id}", tags=["users"])
def update_user(user_id: int, body: UserPatch, request: Request, p: Principal = Depends(require("users.manage")),
                db: Session = Depends(get_db)):  # fmt: skip
    # The lock on super admins serializes changes that could remove the last one.
    db.scalars(select(User.id).join(Role).where(Role.name == "super_admin").with_for_update(of=User)).all()
    user = db.get(User, user_id, populate_existing=True)
    if user is None:
        raise HTTPException(404, "User not found")
    if not {x.code for x in user.role.permissions} <= p.permissions:
        raise HTTPException(403, "You cannot change a user with more permissions than your own")
    if user.id == p.user.id and (body.is_active is False or body.role_id not in (None, user.role_id)):
        raise HTTPException(409, "You cannot deactivate yourself or change your own role")
    removing = body.is_active is False or (body.role_id is not None and body.role_id != user.role_id)
    if user.role.name == "super_admin" and user.is_active and removing:
        others = db.scalar(select(func.count()).select_from(User).join(Role).where(
            Role.name == "super_admin", User.is_active, User.id != user.id))  # fmt: skip
        if not others:
            raise HTTPException(409, "The last active Super Admin cannot be removed")
    changed = []
    if body.role_id is not None and body.role_id != user.role_id:
        user.role = _guard_role(db, p, body.role_id)
        changed.append("role")
    if body.email is not None:
        user.email = body.email.lower()
        changed.append("email")
    if body.full_name is not None:
        user.full_name = body.full_name.strip()
        changed.append("full_name")
    if body.is_active is not None and body.is_active != user.is_active:
        user.is_active = body.is_active
        changed.append("is_active")
    if body.password:
        check_password_policy(db, body.password, user.username)
        user.password_hash, user.must_change_password = hash_password(body.password), user.id != p.user.id
        changed.append("password")
    if body.unlock:
        user.locked_until, user.failed_logins = None, 0
        changed.append("unlock")
    if body.reset_mfa:
        user.totp_enabled, user.totp_secret_enc, user.totp_last_step = False, None, None
        changed.append("mfa_reset")
    if {"role", "is_active", "password", "mfa_reset"} & set(changed):
        revoke_sessions(db, user.id, keep=p.session.id if user.id == p.user.id else None)
    audit(db, "user.update", user=p.user, request=request, target=user.username, changed=changed)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "The email is already in use") from exc
    return user_out(user)


@router.get("/roles", tags=["users"])
def list_roles(p: Principal = Depends(require("users.read")), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(User.role_id, func.count()).group_by(User.role_id)).tuples().all())
    return {
        "roles": [{"id": r.id, "name": r.name, "label": r.label, "description": r.description, "is_system": r.is_system,
                   "permissions": sorted(x.code for x in r.permissions), "users": counts.get(r.id, 0)}
                  for r in db.scalars(select(Role).order_by(Role.id))],
        "permissions": [{"code": k, "description": v} for k, v in PERMISSIONS.items()],
    }  # fmt: skip


class RoleIn(BaseModel):
    permissions: list[str]


@router.put("/roles/{role_id}/permissions", tags=["users"])
def set_role_permissions(role_id: int, body: RoleIn, request: Request, p: Principal = Depends(require("roles.manage")),
                         db: Session = Depends(get_db)):  # fmt: skip
    role = db.get(Role, role_id)
    if role is None:
        raise HTTPException(404, "Role not found")
    if role.name == "super_admin":
        raise HTTPException(409, "Super Admin always holds every permission")
    unknown = set(body.permissions) - set(PERMISSIONS)
    if unknown:
        raise HTTPException(422, f"Unknown permissions: {', '.join(sorted(unknown))}")
    before = {x.code for x in role.permissions}
    if set(body.permissions) - before - p.permissions:
        raise HTTPException(403, "You cannot give a role permissions that you do not have")
    role.permissions = list(db.scalars(select(Permission).where(Permission.code.in_(body.permissions))))
    audit(db, "role.permissions", user=p.user, request=request, target=role.name,
          added=sorted(set(body.permissions) - before), removed=sorted(before - set(body.permissions)))  # fmt: skip
    db.commit()
    return {"id": role.id, "permissions": sorted(body.permissions)}


# ----------------------------------------------------------------------- audit
@router.get("/audit", tags=["audit"])
def audit_logs(
    page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200), action: str = "", username: str = "",
    outcome: str = "", since: datetime | None = None,
    p: Principal = Depends(require("audit.read")), db: Session = Depends(get_db),
):  # fmt: skip
    where = []
    if not p.can("assets.read"):  # these entries can name a customer
        where += [AuditLog.action.not_like(f"{x}%") for x in ("customer.", "asset", "report.", "schedule.", "channel.")]
    if action:
        where.append(AuditLog.action.icontains(action, autoescape=True))
    if username:
        where.append(AuditLog.username.icontains(username, autoescape=True))
    if outcome:
        where.append(AuditLog.outcome == outcome)
    if since:
        where.append(AuditLog.created_at >= since)
    total = db.scalar(select(func.count()).select_from(AuditLog).where(*where))
    rows = db.scalars(select(AuditLog).where(*where).order_by(AuditLog.id.desc()).offset((page - 1) * size).limit(size))
    return {"total": total, "page": page, "size": size, "items": [
        {"id": a.id, "created_at": a.created_at, "username": a.username, "action": a.action, "target": a.target,
         "outcome": a.outcome, "detail": a.detail, "ip": str(a.ip) if a.ip else None} for a in rows]}  # fmt: skip


@router.get("/login-history", tags=["audit"])
def login_history(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
                  p: Principal = Depends(require("audit.read")), db: Session = Depends(get_db)):  # fmt: skip
    total = db.scalar(select(func.count()).select_from(LoginHistory))
    rows = db.scalars(select(LoginHistory).order_by(LoginHistory.id.desc()).offset((page - 1) * size).limit(size))
    return {"total": total, "page": page, "size": size, "items": [
        {"id": r.id, "created_at": r.created_at, "identifier": r.identifier, "outcome": r.outcome,
         "ip": str(r.ip) if r.ip else None, "user_agent": r.user_agent} for r in rows]}  # fmt: skip


# ----------------------------------------------------------------------- settings
class SecuritySettings(BaseModel):
    password_min_length: int = Field(ge=8, le=64)
    password_require_mixed: bool
    lockout_threshold: int = Field(ge=3, le=20)
    lockout_minutes: int = Field(ge=1, le=1440)
    require_mfa_for_admins: bool


class RetentionSettings(BaseModel):
    raw_records_days: int = Field(ge=7, le=3650)
    phishing_days: int = Field(ge=7, le=3650)
    ioc_days: int = Field(ge=7, le=3650)
    news_days: int = Field(ge=7, le=3650)
    epss_history_days: int = Field(ge=7, le=3650)
    logs_days: int = Field(ge=7, le=3650)
    audit_days: int = Field(ge=90, le=3650)
    ai_logs_days: int = Field(ge=31, le=3650)


def _setting(db: Session, key: str, defaults: dict) -> dict:
    row = db.get(AppSetting, key)
    return defaults | (row.value if row else {})


@router.get("/settings/{section}", tags=["settings"])
def get_settings_section(section: str, p: Principal = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    if section == "security":
        return security_settings(db)
    if section == "retention":
        return _setting(db, "retention", RETENTION_DEFAULTS)
    if section == "sla":
        return sla(db)
    raise HTTPException(404, "Unknown settings section")


def _save(db: Session, key: str, body: BaseModel, p: Principal, request: Request) -> dict:
    db.merge(AppSetting(key=key, value=body.model_dump()))
    audit(db, "settings.update", user=p.user, request=request, target=key, values=body.model_dump())
    db.commit()
    return body.model_dump()


@router.put("/settings/security", tags=["settings"])
def put_security(body: SecuritySettings, request: Request, p: Principal = Depends(require("settings.manage")),
                 db: Session = Depends(get_db)):  # fmt: skip
    if body.require_mfa_for_admins and p.user.role.name in ("super_admin", "administrator") and not p.user.totp_enabled:
        raise HTTPException(409, "Turn on MFA for your own account first")
    return _save(db, "security", body, p, request)


class SlaSettings(BaseModel):
    critical: int = Field(ge=1, le=365)
    high: int = Field(ge=1, le=365)
    medium: int = Field(ge=1, le=365)
    low: int = Field(ge=1, le=365)


@router.put("/settings/sla", tags=["settings"])
def put_sla(body: SlaSettings, request: Request, p: Principal = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    """Days to handle a new asset alert. Alerts that already have a deadline keep it."""
    return _save(db, "sla", body, p, request)


@router.put("/settings/retention", tags=["settings"])
def put_retention(body: RetentionSettings, request: Request, p: Principal = Depends(require("settings.manage")),
                  db: Session = Depends(get_db)):  # fmt: skip
    return _save(db, "retention", body, p, request)
