"""SQLite engine, session management, and schema initialization."""

from __future__ import annotations

import logging
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """Base class for SQLAlchemy ORM models."""


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine configured safely for SQLite or standard URLs."""
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    if (
        database_url.startswith("sqlite:///")
        and ":memory:" not in database_url
        and "mode=memory" not in database_url
    ):
        raw_path = database_url[len("sqlite:///") :].split("?", 1)[0]
        if raw_path:
            Path(raw_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
    return create_engine(database_url, connect_args=connect_args, future=True)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a configured SQLAlchemy session factory."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _migrate_sqlite_scan_history(engine: Engine) -> None:
    """Safely add Day 2 columns to an existing Day 1 scan_history SQLite table."""
    if engine.dialect.name != "sqlite":
        return
    with engine.begin() as conn:
        cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(scan_history)")).fetchall()
        }
        if "decision_source" not in cols:
            conn.execute(
                text(
                    "ALTER TABLE scan_history ADD COLUMN decision_source VARCHAR(32) NOT NULL DEFAULT 'ml_model'"
                )
            )
        if "cached" not in cols:
            conn.execute(
                text(
                    "ALTER TABLE scan_history ADD COLUMN cached BOOLEAN NOT NULL DEFAULT 0"
                )
            )


def init_db(engine: Engine) -> None:
    """Create all database tables if they do not already exist."""
    from backend.app.database import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _migrate_sqlite_scan_history(engine)
    logger.info("Initialized database schema.")


def check_db_health(engine: Engine) -> bool:
    """Execute a lightweight connectivity check against the database."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        logger.exception("Database health check failed.")
        return False


def get_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Yield a transactional SQLAlchemy session and close it afterwards."""
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
