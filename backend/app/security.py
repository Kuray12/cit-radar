"""Authentication, sessions, RBAC, CSRF, rate limiting, secret encryption and audit logging."""

import base64
import hashlib
import hmac
import logging
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from functools import lru_cache

import pyotp
import redis
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db, now, redis_client
from app.models import ApiKey, AppSetting, AuditLog, LoginHistory, Permission, Role, User, UserSession

log = logging.getLogger("citradar.security")
_hasher = PasswordHasher()  # Argon2id
SESSION_COOKIE = "citradar_session"
CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
KEY_PREFIX = "crk_"
# What a key for another tool may do at most. Users, roles, settings, secrets and keys themselves stay out of reach.
KEY_PERMISSIONS = ("intel.read", "intel.export", "assets.read", "assets.manage", "reports.read", "reports.generate",
                   "correlation.run", "sources.read", "system.read")  # fmt: skip

PERMISSIONS: dict[str, str] = {
    "intel.read": "View dashboards and intelligence records",
    "intel.export": "Export intelligence records",
    "correlation.run": "Run correlation jobs and AI assessments",
    "reports.read": "View and download reports",
    "reports.generate": "Generate reports",
    "reports.manage": "Manage templates, schedules and delete reports",
    "ai.use": "Use the AI Assistant",
    "ai.settings.read": "View AI settings, token usage and performance",
    "ai.settings.manage": "Manage AI providers, models, pricing and limits",
    "ai.audit.read": "View the AI audit log",
    "integration.manage": "Manage integrations: AI, notification channels and API keys",
    "sources.read": "View intelligence source status",
    "sources.manage": "Configure and synchronize intelligence sources",
    "assets.read": "View customers, their assets and asset alerts",
    "assets.manage": "Manage customers and assets; handle asset alerts",
    "users.read": "View users and roles",
    "users.manage": "Create, change and deactivate users; assign roles",
    "roles.manage": "Change role permissions",
    "settings.manage": "Change platform and security settings",
    "audit.read": "View audit logs and login history",
    "system.read": "View system health",
}
_viewer = {"intel.read", "reports.read"}
_analyst = _viewer | {"intel.export", "correlation.run", "reports.generate", "ai.use", "system.read",
                      "assets.read", "assets.manage"}  # fmt: skip
SYSTEM_ROLES: dict[str, tuple[str, str, set[str]]] = {
    "super_admin": ("Super Admin", "Full platform access", set(PERMISSIONS)),
    "administrator": (
        "Administrator",
        "Manages users and settings",
        set(PERMISSIONS) - {"roles.manage", "integration.manage", "sources.read", "sources.manage"},
    ),
    "analyst": ("Security Analyst", "Investigates threats and generates reports", _analyst),
    "viewer": ("Viewer", "Read-only access to intelligence and reports", _viewer),
}

SECURITY_DEFAULTS = {
    "password_min_length": 12,
    "password_require_mixed": True,
    "lockout_threshold": 5,
    "lockout_minutes": 15,
    "require_mfa_for_admins": False,
}


# ----------------------------------------------------------------------- secrets
@lru_cache
def _fernet() -> Fernet:
    digest = hashlib.sha256(b"citradar-secrets:" + get_settings().secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return _fernet().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Stored secret cannot be decrypted; was CITRADAR_SECRET_KEY changed?") from exc


def mask(value: str | None) -> str | None:
    """Masked hint of a secret. Short secrets reveal nothing."""
    if not value:
        return None
    return "••••••••" + (value[-4:] if len(value) >= 16 else "")


# ----------------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(hashed: str, password: str) -> bool:
    try:
        return _hasher.verify(hashed, password)
    except (Argon2Error, InvalidHashError):
        return False


@lru_cache
def _dummy_hash() -> str:
    return hash_password(secrets.token_urlsafe(16))


def security_settings(db: Session) -> dict:
    row = db.get(AppSetting, "security")
    return SECURITY_DEFAULTS | (row.value if row else {})


def check_password_policy(db: Session, password: str, username: str = "") -> None:
    policy = security_settings(db)
    problems = []
    if len(password) < policy["password_min_length"]:
        problems.append(f"at least {policy['password_min_length']} characters")
    if policy["password_require_mixed"] and not (
        any(c.islower() for c in password)
        and any(c.isupper() for c in password)
        and any(c.isdigit() for c in password)
    ):
        problems.append("upper case, lower case and a digit")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if problems:
        raise HTTPException(422, "Password policy: " + "; ".join(problems))


# ----------------------------------------------------------------------- request context
def client_ip(request: Request) -> str | None:
    # Uvicorn applies X-Forwarded-For only from trusted proxies (--forwarded-allow-ips).
    return request.client.host if request.client and request.client.host != "testclient" else None


def audit(
    db: Session,
    action: str,
    *,
    user: User | None = None,
    request: Request | None = None,
    target: str = "",
    outcome: str = "success",
    **detail,
) -> None:
    db.add(
        AuditLog(
            user_id=user.id if user else None,
            username=user.username if user else "system",
            action=action,
            target=str(target)[:300],
            outcome=outcome,
            detail=detail | ({"api_key": key} if (key := getattr(request.state, "api_key", None) if request else None) else {}),
            ip=client_ip(request) if request else None,
        )
    )


def rate_limit(key: str, limit: int, window: int) -> None:
    """Fixed-window limiter. If Redis is down requests pass; account lockout lives in PostgreSQL."""
    bucket = f"rl:{key}:{int(time.time()) // window}"
    try:
        pipe = redis_client().pipeline()
        pipe.incr(bucket)
        pipe.expire(bucket, window)
        count = pipe.execute()[0]
    except redis.RedisError:
        log.warning("rate limiter unavailable", extra={"limiter": key.split(":")[0]})
        return
    if count > limit:
        raise HTTPException(429, "Too many requests. Try again shortly.", headers={"Retry-After": str(window)})


# ----------------------------------------------------------------------- sessions
def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User, request: Request, response: Response, remember: bool) -> UserSession:
    s = get_settings()
    token = secrets.token_urlsafe(32)
    lifetime = timedelta(days=s.remember_days) if remember else timedelta(hours=s.session_hours)
    row = UserSession(
        user_id=user.id,
        token_hash=token_hash(token),
        csrf_token=secrets.token_urlsafe(24),
        persistent=remember,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:300],
        expires_at=now() + lifetime,
        last_seen_at=now(),
    )
    db.add(row)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(lifetime.total_seconds()) if remember else None,
        httponly=True,
        secure=s.cookie_secure,
        samesite="lax",
        path="/",
    )
    return row


def clear_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=get_settings().cookie_secure)


def revoke_sessions(db: Session, user_id: int, keep: int | None = None) -> None:
    stmt = delete(UserSession).where(UserSession.user_id == user_id)
    if keep:
        stmt = stmt.where(UserSession.id != keep)
    db.execute(stmt)


@dataclass
class Principal:
    user: User
    session: UserSession | None  # None for an API key
    permissions: frozenset[str]

    def can(self, permission: str) -> bool:
        return permission in self.permissions


def principal_any(request: Request, db: Session = Depends(get_db)) -> Principal:
    """Authenticated principal, including one that still has to change its password."""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(401, "Not authenticated")
    row = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash(token)))
    t = now()
    idle = timedelta(minutes=get_settings().session_idle_minutes)
    if (
        row is None
        or row.expires_at <= t
        or not row.user.is_active
        or (not row.persistent and row.last_seen_at + idle <= t)
    ):
        raise HTTPException(401, "Session expired")
    if request.method not in SAFE_METHODS and not hmac.compare_digest(
        request.headers.get(CSRF_HEADER, "").encode(), row.csrf_token.encode()
    ):
        raise HTTPException(403, "CSRF token missing or invalid")
    if (t - row.last_seen_at).total_seconds() > 60:
        row.last_seen_at = t
        db.commit()
    return Principal(row.user, row, frozenset(p.code for p in row.user.role.permissions))


def needs_mfa_setup(db: Session, user: User) -> bool:
    return (
        user.role.name in {"super_admin", "administrator"}
        and not user.totp_enabled
        and bool(security_settings(db)["require_mfa_for_admins"])
    )


def current(p: Principal = Depends(principal_any), db: Session = Depends(get_db)) -> Principal:
    if p.user.must_change_password:
        raise HTTPException(403, "password_change_required")
    if needs_mfa_setup(db, p.user):
        raise HTTPException(403, "mfa_setup_required")
    return p


def _api_key(request: Request) -> str | None:
    value = request.headers.get("x-api-key") or request.headers.get("authorization", "").removeprefix("Bearer ")
    return value.strip() if value.strip().startswith(KEY_PREFIX) else None


def _key_principal(request: Request, db: Session, token: str) -> Principal:
    """A key works as the user who made it, limited to its own permissions. Losing the role or the account ends the key."""
    k = db.scalar(select(ApiKey).where(ApiKey.key_hash == token_hash(token)))
    t = now()
    user = db.get(User, k.created_by) if k else None
    if k is None or user is None or k.revoked_at or (k.expires_at and k.expires_at <= t) or not user.is_active:
        rate_limit(f"bad-key:{client_ip(request)}", 30, 60)
        raise HTTPException(401, "The API key is invalid, expired or revoked")
    rate_limit(f"key:{k.id}", 120, 60)
    if k.last_used_at is None or (t - k.last_used_at).total_seconds() > 60:
        k.last_used_at, k.last_used_ip = t, client_ip(request)
        db.commit()
    request.state.api_key = k.name
    own = {p.code for p in user.role.permissions}
    return Principal(user, None, frozenset(own & set(k.permissions) & set(KEY_PERMISSIONS)))


def caller(request: Request, db: Session = Depends(get_db)) -> Principal:
    """A signed-in user, or another tool with an API key. Browsers never add the key by themselves, so it needs no CSRF token."""
    if token := _api_key(request):
        return _key_principal(request, db, token)
    return current(principal_any(request, db), db)


def require(permission: str) -> Callable[..., Principal]:
    if permission not in PERMISSIONS:
        raise ValueError(permission)

    def dependency(request: Request, p: Principal = Depends(caller), db: Session = Depends(get_db)) -> Principal:
        if not p.can(permission):
            audit(db, "access.denied", user=p.user, request=request, target=request.url.path,
                  outcome="denied", permission=permission)  # fmt: skip
            db.commit()
            raise HTTPException(403, f"Permission required: {permission}")
        return p

    dependency.permission = permission  # inspected by the default-deny test
    return dependency


# ----------------------------------------------------------------------- login
def verify_totp(user: User, code: str) -> bool:
    """Accept each time step once, so an observed code cannot be replayed."""
    secret = decrypt(user.totp_secret_enc)
    if not secret or not code.isdigit():
        return False
    totp, step = pyotp.TOTP(secret), int(time.time()) // 30
    for candidate in (step - 1, step, step + 1):
        if hmac.compare_digest(totp.generate_otp(candidate), code):
            if user.totp_last_step is not None and candidate <= user.totp_last_step:
                return False
            user.totp_last_step = candidate
            return True
    return False


def authenticate(db: Session, request: Request, identifier: str, password: str, otp: str | None) -> User:
    identifier = identifier.strip().lower()
    ip = client_ip(request) or "local"
    rate_limit(f"login:{ip}", 20, 60)
    rate_limit(f"login-id:{hashlib.sha256(identifier.encode()).hexdigest()[:24]}", 10, 60)
    policy = security_settings(db)
    user = db.scalar(
        select(User)
        .where((User.username == identifier) | (User.email == identifier))
        .with_for_update(of=User)
    )

    def finish(outcome: str) -> None:
        db.add(
            LoginHistory(
                user_id=user.id if user else None,
                identifier=identifier[:120],
                outcome=outcome,
                ip=client_ip(request),
                user_agent=request.headers.get("user-agent", "")[:300],
            )
        )
        audit(db, "auth.login", user=user, request=request, target=identifier[:120],
              outcome="success" if outcome == "success" else "failure", reason=outcome)  # fmt: skip
        db.commit()

    def failed(outcome: str) -> None:
        if user:
            user.failed_logins += 1
            if user.failed_logins >= policy["lockout_threshold"]:
                user.locked_until = now() + timedelta(minutes=policy["lockout_minutes"])
                user.failed_logins = 0
                outcome = "locked"
        finish(outcome)

    generic = HTTPException(401, "Invalid username or password.")
    # Always spend one hash verification, so timing does not reveal which accounts exist.
    valid = verify_password(user.password_hash if user else _dummy_hash(), password)
    if user and user.locked_until and user.locked_until > now():
        finish("locked")
        raise generic
    if not user or not valid:
        failed("bad_credentials")
        raise generic
    if not user.is_active:
        finish("inactive")
        raise generic
    if user.totp_enabled:
        if not otp:
            db.rollback()
            raise HTTPException(401, "otp_required")
        if not verify_totp(user, otp.strip()):
            failed("bad_otp")
            raise HTTPException(401, "otp_invalid")
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now()
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    finish("success")
    return user


def seed_rbac(db: Session) -> None:
    """Create permissions and system roles. Existing role permissions are left as administrators set them."""
    known = {p.code: p for p in db.scalars(select(Permission))}
    added = set()
    for code, desc in PERMISSIONS.items():
        if code not in known:
            known[code] = Permission(code=code, description=desc)
            db.add(known[code])
            added.add(code)
    db.flush()
    for name, (label, desc, perms) in SYSTEM_ROLES.items():
        role = db.scalar(select(Role).where(Role.name == name))
        if role is None:
            role = Role(name=name, label=label, description=desc, is_system=True)
            role.permissions = [known[c] for c in sorted(perms)]
            db.add(role)
        else:
            role.permissions.extend(known[c] for c in sorted(perms & added) if known[c] not in role.permissions)
    db.flush()
