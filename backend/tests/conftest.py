"""Tests use a real PostgreSQL database whose name must end in "_test", because it is emptied."""

import os

import pytest

os.environ.setdefault("CITRADAR_DATABASE_URL", "postgresql+psycopg://citradar:citradar@127.0.0.1:25440/citradar_test")
os.environ.setdefault("CITRADAR_REDIS_URL", "redis://127.0.0.1:26379/9")
os.environ["CITRADAR_SECRET_KEY"] = "unit-test-key-0123456789-abcdefghijklmnop"
os.environ["CITRADAR_COOKIE_SECURE"] = "false"
os.environ["CITRADAR_PRIVATE_SOURCE_HOSTS"] = "allowed.internal"

from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from alembic import command
from app.api.ops import seed_templates
from app.db import engine, redis_client, session_factory
from app.ingest.registry import seed_sources
from app.main import app
from app.models import Base, IntelligenceSource, Role, User
from app.security import hash_password, seed_rbac

PASSWORD = "Correct-Horse-2026x"


@pytest.fixture(scope="session")
def schema():
    assert engine().url.database.endswith("_test"), "refusing to run against a database that is not a test database"
    with engine().begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    command.upgrade(Config("alembic.ini"), "head")


@pytest.fixture(autouse=True)
def clean(request):
    if getattr(request.module, "NO_DATABASE", False):
        return
    request.getfixturevalue("schema")
    # DELETE is much faster than TRUNCATE for tables that hold a few rows.
    wipe = "; ".join(f'DELETE FROM "{t.name}"' for t in Base.metadata.sorted_tables)
    with engine().begin() as c:
        c.execute(text(f"SET LOCAL session_replication_role = replica; SET LOCAL synchronous_commit = off; {wipe}"))
    redis_client().flushdb()
    with session_factory()() as s:
        seed_rbac(s)
        seed_sources(s)
        seed_templates(s)
        s.commit()


@pytest.fixture
def db():
    with session_factory()() as s:
        yield s


@pytest.fixture
def make_user(db):
    def make(role: str = "viewer", name: str | None = None, **kw) -> User:
        name = name or role.replace("_", "")
        user = User(
            username=name,
            email=f"{name}@example.com",
            full_name=name,
            password_hash=hash_password(PASSWORD),
            role=db.scalar(select(Role).where(Role.name == role)),
            **({"must_change_password": False} | kw),
        )
        db.add(user)
        db.commit()
        return user

    return make


@pytest.fixture
def client():
    with TestClient(app, base_url="http://testserver/api/v1") as c:
        yield c


@pytest.fixture
def sign_in(make_user):
    def go(role: str = "super_admin", **kw) -> TestClient:
        user = make_user(role, **kw)
        c = TestClient(app, base_url="http://testserver/api/v1")
        r = c.post("/auth/login", json={"username": user.username, "password": PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        return c

    return go


@pytest.fixture
def source(db):
    return lambda key: db.scalar(select(IntelligenceSource).where(IntelligenceSource.key == key))
