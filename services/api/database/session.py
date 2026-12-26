"""SQLAlchemy engine and session helpers."""
from __future__ import annotations

import os

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

DEFAULT_DATABASE_URL = "sqlite:///./bug-bounty-platform.sqlite"


def resolve_database_url(url: str | None = None) -> str:
    return url or os.environ.get("BB_DATABASE_URL") or DEFAULT_DATABASE_URL


def build_engine(url: str | None = None) -> Engine:
    resolved = resolve_database_url(url)
    kwargs: dict = {"future": True, "pool_pre_ping": True}
    if resolved.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    return create_engine(resolved, **kwargs)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
