"""Shared CVE scanner data models, severity helpers, and atomic cache upsert."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import VulnCache


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def score_to_severity(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "UNKNOWN"


def normalize_severity(raw: str | None, cvss_score: float | None = None) -> str:
    if raw:
        upper = raw.strip().upper()
        if upper in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            return upper
        if upper == "MODERATE":
            return "MEDIUM"
    return score_to_severity(cvss_score)


@dataclass
class NormalizedVulnerability:
    cve_id: str
    package_name: str
    installed_version: str
    ecosystem: str
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    fixed_version: str | None = None
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    source_engine: str = "osv"
    software_item_id: str | None = None


async def upsert_vuln_cache(
    db: AsyncSession,
    entries: dict[str, dict[str, Any]],
    fetched_at: datetime,
    *,
    chunk_size: int = 100,
) -> None:
    """Atomically upsert VulnCache rows so concurrent scans never hit UNIQUE constraint errors."""
    if not entries:
        return

    items = [
        {"cache_key": ck, "payload_json": payload, "fetched_at": fetched_at}
        for ck, payload in entries.items()
    ]
    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""

    if dialect_name == "sqlite":
        for i in range(0, len(items), chunk_size):
            batch = items[i : i + chunk_size]
            stmt = sqlite_insert(VulnCache).values(batch)
            stmt = stmt.on_conflict_do_update(
                index_elements=[VulnCache.cache_key],
                set_={
                    "payload_json": stmt.excluded.payload_json,
                    "fetched_at": stmt.excluded.fetched_at,
                },
            )
            await db.execute(stmt)
    elif dialect_name == "postgresql":
        for i in range(0, len(items), chunk_size):
            batch = items[i : i + chunk_size]
            stmt = pg_insert(VulnCache).values(batch)
            stmt = stmt.on_conflict_do_update(
                index_elements=[VulnCache.cache_key],
                set_={
                    "payload_json": stmt.excluded.payload_json,
                    "fetched_at": stmt.excluded.fetched_at,
                },
            )
            await db.execute(stmt)
    else:
        for row in items:
            await db.merge(VulnCache(**row))
