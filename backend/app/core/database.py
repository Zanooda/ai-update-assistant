"""Async SQLAlchemy database engine and session management."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from pathlib import Path
import random
from typing import TypeVar

from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings

T = TypeVar("T")


def is_sqlite_lock_error(exc: BaseException) -> bool:
    """Return True if an exception represents a transient SQLite lock/busy snapshot error."""
    if not isinstance(exc, OperationalError):
        return False
    msg = str(exc).lower()
    return "database is locked" in msg or "database table is locked" in msg or "sqlite_busy" in msg


async def run_with_sqlite_retry(
    db: AsyncSession,
    operation: Callable[[], Awaitable[T]],
    *,
    max_attempts: int = 6,
    base_delay: float = 0.1,
) -> T:
    """Execute a DB write operation with automatic rollback + backoff retry on transient SQLite lock errors.

    In SQLite WAL mode, a DEFERRED read transaction that later upgrades to a write after another
    session committed fails immediately with SQLITE_BUSY_SNAPSHOT ("database is locked") without
    waiting for busy_timeout. Ending any idle read-only transaction via commit() before writing
    releases stale snapshots without expiring ORM instances (expire_on_commit=False), and retrying
    after rollback handles any remaining write contention cleanly.
    """
    last_exc: OperationalError | None = None
    did_rollback = False
    for attempt in range(max_attempts):
        if not db.is_active:
            await db.rollback()
            did_rollback = True
        elif db.in_transaction() and not db.new and not db.dirty and not db.deleted:
            # Release any stale DEFERRED read snapshot without expiring attached ORM instances
            await db.commit()
        try:
            result = await operation()
            if did_rollback:
                # Re-hydrate any attached ORM instances expired by rollback() so callers never hit MissingGreenlet
                for inst in list(db.identity_map.values()):
                    try:
                        await db.refresh(inst)
                    except Exception:
                        pass
            return result
        except OperationalError as exc:
            if not is_sqlite_lock_error(exc) or attempt == max_attempts - 1:
                raise
            last_exc = exc
            await db.rollback()
            did_rollback = True
            delay = base_delay * (2**attempt) + random.uniform(0.0, 0.05)
            await asyncio.sleep(delay)
    assert last_exc is not None
    raise last_exc


class Base(DeclarativeBase):
    pass


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def init_engine(database_url: str | None = None) -> AsyncEngine:
    global _engine, _session_factory
    url = database_url or get_settings().database_url
    connect_args: dict = {}
    is_sqlite = url.startswith("sqlite")
    is_file_sqlite = False
    if is_sqlite:
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30
        parsed = make_url(url)
        if parsed.database and parsed.database != ":memory:":
            Path(parsed.database).parent.mkdir(parents=True, exist_ok=True)
            is_file_sqlite = True

    _engine = create_async_engine(url, echo=False, future=True, connect_args=connect_args)

    if is_sqlite:
        @event.listens_for(_engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA busy_timeout=30000")
                cursor.execute("PRAGMA foreign_keys=ON")
                if is_file_sqlite:
                    cursor.execute("PRAGMA journal_mode=WAL")
                    cursor.execute("PRAGMA synchronous=NORMAL")
            finally:
                cursor.close()

    _session_factory = async_sessionmaker(
        bind=_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    if _session_factory is None:
        init_engine()
    assert _session_factory is not None
    return _session_factory


async def create_tables() -> None:
    if _engine is None:
        init_engine()
    assert _engine is not None
    # Import models so metadata is populated
    import app.models.models  # noqa: F401

    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await _apply_sqlite_column_migrations(conn)


async def _apply_sqlite_column_migrations(conn) -> None:
    """Safely add newly introduced columns on existing SQLite databases without data loss."""
    if not str(conn.engine.url).startswith("sqlite"):
        return

    desired_columns: list[tuple[str, str, str]] = [
        ("targets", "health_probes_json", "JSON NOT NULL DEFAULT '[]'"),
        ("targets", "auto_remediate_policy_json", "JSON NOT NULL DEFAULT '{}'"),
        ("targets", "allow_auto_reboot", "BOOLEAN NOT NULL DEFAULT 0"),
        ("vulnerability_findings", "is_kev", "BOOLEAN NOT NULL DEFAULT 0"),
        ("vulnerability_findings", "epss_score", "FLOAT"),
        ("upgrade_jobs", "diff_summary_json", "JSON NOT NULL DEFAULT '{}'"),
        ("upgrade_jobs", "wave_id", "VARCHAR(36)"),
        ("upgrade_jobs", "selected_finding_ids_json", "JSON NOT NULL DEFAULT '[]'"),
    ]
    for table, col, ddl in desired_columns:
        res = await conn.execute(text(f"PRAGMA table_info({table})"))
        existing_cols = {row[1] for row in res.fetchall()}
        if existing_cols and col not in existing_cols:
            await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}"))


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    factory = get_session_factory()
    async with factory() as session:
        yield session
