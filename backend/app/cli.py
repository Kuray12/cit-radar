"""Administration commands: init, create-admin, reset-password, demo-assets."""

import argparse
import getpass
import secrets
import string
import sys

from sqlalchemy import func, select

from app import demo
from app.api.ops import seed_templates
from app.db import session_scope
from app.ingest.registry import seed_sources
from app.models import Role, User
from app.security import audit, hash_password, revoke_sessions, seed_rbac


def one_time_password() -> str:
    chars = string.ascii_letters + string.digits
    while True:
        p = "".join(secrets.choice(chars) for _ in range(20))
        if any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p):
            return p


def init() -> None:
    with session_scope() as db:
        seed_rbac(db)
        seed_sources(db)
        seed_templates(db)
    print("Roles, sources and report templates are ready.")


def create_admin(username: str, email: str, prompt: bool) -> None:
    """Bootstrap the first Super Admin. Refused when one exists, so it cannot become a back door."""
    with session_scope() as db:
        role = db.scalar(select(Role).where(Role.name == "super_admin"))
        if role is None:
            sys.exit("Run 'init' first.")
        if db.scalar(select(func.count()).select_from(User).where(User.role_id == role.id)):
            sys.exit("A Super Admin already exists. Use the web application, or reset-password.")
        password = getpass.getpass("Password: ") if prompt else one_time_password()
        user = User(username=username.lower(), email=email.lower(), full_name="Administrator", role=role,
                    password_hash=hash_password(password), must_change_password=True)  # fmt: skip
        db.add(user)
        db.flush()
        audit(db, "user.bootstrap", target=user.username)
    print(f"Super Admin '{username}' created.")
    if not prompt:
        print(f"One-time password: {password}\nIt is shown only once and must be changed at first sign-in.")


def reset_password(username: str) -> None:
    with session_scope() as db:
        user = db.scalar(select(User).where(User.username == username.lower()))
        if user is None:
            sys.exit("User not found.")
        password = one_time_password()
        user.password_hash, user.must_change_password = hash_password(password), True
        user.locked_until, user.failed_logins = None, 0
        revoke_sessions(db, user.id)
        audit(db, "user.cli_password_reset", target=user.username)
    print(f"One-time password for {username}: {password}")


def demo_assets(remove: bool) -> None:
    with session_scope() as db:
        if remove:
            print(f"{demo.remove(db)} demo customers removed.")
            return
        names = [c.name for c in demo.add(db)]
    print("Added: " + ", ".join(names) if names else "The demo customers already exist.")
    if names:
        print("Alerts appear within a minute. Older CVEs are loaded from NVD, one product at a time.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    c = sub.add_parser("create-admin")
    c.add_argument("--username", default="admin")
    c.add_argument("--email", required=True)
    c.add_argument("--prompt", action="store_true", help="ask for the password instead of generating one")
    sub.add_parser("reset-password").add_argument("username")
    sub.add_parser("demo-assets", help="fictional customers and assets for a presentation").add_argument("--remove", action="store_true")
    a = parser.parse_args()
    if a.command == "init":
        init()
    elif a.command == "create-admin":
        create_admin(a.username, a.email, a.prompt)
    elif a.command == "demo-assets":
        demo_assets(a.remove)
    else:
        reset_password(a.username)


if __name__ == "__main__":
    main()
