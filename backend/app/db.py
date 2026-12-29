"""Database engine, session factory and Redis client."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache

import redis
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings


@lru_cache
def engine():
    return create_engine(
        get_settings().database_url,
        pool_size=10,
        max_overflow=10,
        pool_pre_ping=True,
        connect_args={"options": "-c timezone=UTC -c statement_timeout=120000"},
    )


@lru_cache
def session_factory():
    return sessionmaker(engine(), expire_on_commit=False)


@contextmanager
def session_scope() -> Iterator[Session]:
    db = session_factory()()
    try:
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def get_db() -> Iterator[Session]:
    """Request session. Handlers commit explicitly, so a response never precedes its commit."""
    db = session_factory()()
    try:
        yield db
    finally:
        db.close()


@lru_cache
def redis_client() -> redis.Redis:
    return redis.Redis.from_url(
        get_settings().redis_url, decode_responses=True, socket_timeout=3, socket_connect_timeout=2
    )


def now() -> datetime:
    return datetime.now(UTC)
