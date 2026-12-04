"""Database maintenance, retention pruning, and SQLite space reclamation."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
import sqlite3
from typing import Any

from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import get_session_factory
from app.models.models import ScanRun, UpgradeJob, VulnCache, VulnerabilityFinding

logger = logging.getLogger(__name__)

# Legacy uncompacted OSV advisories can be 100 KB - 5 MB each; drop anything over 32 KB on prune
_MAX_COMPACT_CACHE_BYTES = 32_768


def _sqlite_db_path(settings: Settings) -> Path | None:
    url = settings.database_url
    if not url.startswith("sqlite"):
        return None
    parsed = make_url(url)
    if not parsed.database or parsed.database == ":memory:":
        return None
    return Path(parsed.database)


def _sqlite_size_bytes(db_path: Path | None) -> int:
    if not db_path:
        return 0
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        try:
            if p.exists():
                total += p.stat().st_size
        except OSError:
            pass
    return total


def _vacuum_sqlite_file(db_path: Path) -> None:
    """Checkpoint WAL and VACUUM SQLite file in a worker thread to reclaim disk space safely."""
    conn = sqlite3.connect(str(db_path), timeout=30.0, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()


async def get_db_stats(db: AsyncSession, settings: Settings | None = None) -> dict[str, Any]:
    cfg = settings or get_settings()
    db_path = _sqlite_db_path(cfg)
    size_bytes = _sqlite_size_bytes(db_path)

    status_rows = (
        await db.execute(
            select(VulnerabilityFinding.status, func.count()).group_by(VulnerabilityFinding.status)
        )
    ).all()
    by_status = {str(st): int(cnt) for st, cnt in status_rows}

    cache_rows = int((await db.execute(select(func.count()).select_from(VulnCache))).scalar_one() or 0)
    scan_runs = int((await db.execute(select(func.count()).select_from(ScanRun))).scalar_one() or 0)
    finished_jobs = int(
        (
            await db.execute(
                select(func.count())
                .select_from(UpgradeJob)
                .where(UpgradeJob.status.in_(("completed", "failed", "cancelled", "rolled_back")))
            )
        ).scalar_one()
        or 0
    )

    return {
        "db_size_bytes": size_bytes,
        "db_size_mb": round(size_bytes / (1024 * 1024), 2),
        "open_findings": by_status.get("open", 0),
        "resolved_findings": by_status.get("resolved", 0),
        "ignored_findings": by_status.get("ignored", 0),
        "vuln_cache_rows": cache_rows,
        "scan_runs": scan_runs,
        "finished_jobs": finished_jobs,
    }


async def prune_database(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    settings: Settings | None = None,
    *,
    resolved_retention_days: int = 14,
    cache_ttl_hours: int = 24,
    scan_retention_days: int = 95,
    clear_all_cache: bool = False,
    vacuum: bool = True,
) -> dict[str, Any]:
    """Prune expired/resolved historical data and optionally VACUUM SQLite to reclaim disk space."""
    cfg = settings or get_settings()
    sf = session_factory or get_session_factory()
    db_path = _sqlite_db_path(cfg)
    size_before = _sqlite_size_bytes(db_path)
    now = datetime.now(timezone.utc)

    deleted_resolved = 0
    deleted_cache = 0
    deleted_scans = 0

    async with sf() as db:
        # 1. Prune resolved VulnerabilityFindings older than resolved_retention_days (0 = delete all resolved)
        if resolved_retention_days <= 0:
            res = await db.execute(delete(VulnerabilityFinding).where(VulnerabilityFinding.status == "resolved"))
        else:
            cutoff_resolved = now - timedelta(days=resolved_retention_days)
            res = await db.execute(
                delete(VulnerabilityFinding).where(
                    VulnerabilityFinding.status == "resolved",
                    or_(
                        VulnerabilityFinding.resolved_at.is_(None),
                        VulnerabilityFinding.resolved_at < cutoff_resolved,
                    ),
                )
            )
        deleted_resolved = int(res.rowcount or 0)

        # 2. Prune expired or legacy-bloated VulnCache rows (compacted advisories are < 32 KB)
        if clear_all_cache:
            res_c = await db.execute(delete(VulnCache))
        else:
            cutoff_cache = now - timedelta(hours=max(1, cache_ttl_hours))
            is_sqlite = cfg.database_url.startswith("sqlite")
            if is_sqlite:
                res_c = await db.execute(
                    delete(VulnCache).where(
                        or_(
                            VulnCache.fetched_at < cutoff_cache,
                            text(f"LENGTH(payload_json) > {_MAX_COMPACT_CACHE_BYTES}"),
                        )
                    )
                )
            else:
                res_c = await db.execute(delete(VulnCache).where(VulnCache.fetched_at < cutoff_cache))
        deleted_cache = int(res_c.rowcount or 0)

        # 3. Prune old ScanRuns beyond the 90-day trend window while always keeping each target's latest scan
        if scan_retention_days > 0:
            cutoff_scans = now - timedelta(days=scan_retention_days)
            latest_per_target = (
                await db.execute(
                    select(ScanRun.target_id, func.max(ScanRun.started_at)).group_by(ScanRun.target_id)
                )
            ).all()
            keep_ids: set[str] = set()
            for tid, max_ts in latest_per_target:
                if max_ts is None:
                    continue
                row_id = (
                    await db.execute(
                        select(ScanRun.id)
                        .where(ScanRun.target_id == tid, ScanRun.started_at == max_ts)
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if row_id:
                    keep_ids.add(row_id)

            del_stmt = delete(ScanRun).where(ScanRun.started_at < cutoff_scans)
            if keep_ids:
                del_stmt = del_stmt.where(ScanRun.id.notin_(keep_ids))
            res_s = await db.execute(del_stmt)
            deleted_scans = int(res_s.rowcount or 0)

        await db.commit()

    vacuumed = False
    if vacuum and db_path and db_path.exists():
        try:
            await asyncio.to_thread(_vacuum_sqlite_file, db_path)
            vacuumed = True
        except Exception as exc:
            logger.warning("SQLite VACUUM skipped/failed: %s", exc)

    size_after = _sqlite_size_bytes(db_path)
    reclaimed_bytes = max(0, size_before - size_after)
    logger.info(
        "Database prune complete: resolved=%d cache=%d scans=%d vacuumed=%s size=%.2fMB->%.2fMB",
        deleted_resolved,
        deleted_cache,
        deleted_scans,
        vacuumed,
        size_before / (1024 * 1024),
        size_after / (1024 * 1024),
    )
    return {
        "ok": True,
        "deleted_resolved_findings": deleted_resolved,
        "deleted_cache_rows": deleted_cache,
        "deleted_scan_runs": deleted_scans,
        "vacuumed": vacuumed,
        "size_before_mb": round(size_before / (1024 * 1024), 2),
        "size_after_mb": round(size_after / (1024 * 1024), 2),
        "reclaimed_mb": round(reclaimed_bytes / (1024 * 1024), 2),
    }
