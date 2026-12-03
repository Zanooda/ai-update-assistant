"""CISA Known Exploited Vulnerabilities (KEV) & FIRST.org EPSS enrichment with DB caching."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import VulnCache
from app.scanners.base import upsert_vuln_cache

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
KEV_CACHE_KEY = "feed:cisa_kev"
KEV_TTL = timedelta(hours=24)
EPSS_TTL = timedelta(hours=24)


async def load_kev_cve_set(
    db: AsyncSession,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> set[str]:
    """Fetch (or return 24h-cached) set of actively exploited CVE IDs from CISA KEV."""
    now = datetime.now(timezone.utc)
    row = (await db.execute(select(VulnCache).where(VulnCache.cache_key == KEV_CACHE_KEY))).scalar_one_or_none()
    if row:
        fetched = row.fetched_at
        if fetched.tzinfo is None:
            fetched = fetched.replace(tzinfo=timezone.utc)
        if fetched >= now - KEV_TTL and isinstance(row.payload_json, dict):
            return set(row.payload_json.get("cves") or [])

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    try:
        resp = await client.get(CISA_KEV_URL)
        resp.raise_for_status()
        data = resp.json()
        cves = sorted({str(v.get("cveID")) for v in (data.get("vulnerabilities") or []) if v.get("cveID")})
        payload = {"cves": cves, "count": len(cves)}
        await upsert_vuln_cache(db, {KEV_CACHE_KEY: payload}, now)
        await db.commit()
        return set(cves)
    except Exception as exc:
        logger.warning("CISA KEV fetch failed (using cached/empty): %s", exc)
        if row and isinstance(row.payload_json, dict):
            return set(row.payload_json.get("cves") or [])
        return set()
    finally:
        if owns:
            await client.aclose()


async def fetch_epss_scores(
    cve_ids: set[str],
    db: AsyncSession,
    *,
    http_client: httpx.AsyncClient | None = None,
    max_fetch: int = 300,
) -> dict[str, float]:
    """Fetch (or return 24h-cached) EPSS exploit-probability scores (0.0-1.0) for CVE-* IDs."""
    valid_cves = sorted({c for c in cve_ids if c.startswith("CVE-")})
    if not valid_cves:
        return {}

    now = datetime.now(timezone.utc)
    cutoff = now - EPSS_TTL
    scores: dict[str, float] = {}
    missing: list[str] = []

    cached_rows: dict[str, VulnCache] = {}
    keys = [f"epss:{c}" for c in valid_cves]
    for i in range(0, len(keys), 400):
        chunk = keys[i : i + 400]
        res = await db.execute(select(VulnCache).where(VulnCache.cache_key.in_(chunk)))
        for r in res.scalars().all():
            cached_rows[r.cache_key] = r

    for cve in valid_cves:
        ck = f"epss:{cve}"
        row = cached_rows.get(ck)
        if row:
            fetched = row.fetched_at
            if fetched.tzinfo is None:
                fetched = fetched.replace(tzinfo=timezone.utc)
            if fetched >= cutoff and isinstance(row.payload_json, dict):
                val = row.payload_json.get("epss")
                if isinstance(val, (int, float)):
                    scores[cve] = float(val)
                continue
        missing.append(cve)

    if not missing:
        return scores

    to_fetch = missing[:max_fetch]
    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    to_cache: dict[str, dict[str, Any]] = {}
    try:
        # FIRST.org EPSS API accepts up to ~100 comma-separated CVEs per GET
        for i in range(0, len(to_fetch), 80):
            batch = to_fetch[i : i + 80]
            try:
                resp = await client.get(EPSS_API_URL, params={"cve": ",".join(batch)})
                if resp.status_code != 200:
                    continue
                returned_map: dict[str, float] = {}
                for entry in resp.json().get("data") or []:
                    cid = entry.get("cve")
                    raw_score = entry.get("epss")
                    if cid and raw_score is not None:
                        try:
                            returned_map[str(cid)] = round(float(raw_score), 5)
                        except ValueError:
                            pass
                for cid in batch:
                    sc = returned_map.get(cid)
                    if sc is not None:
                        scores[cid] = sc
                    to_cache[f"epss:{cid}"] = {"epss": sc}
            except Exception as exc:
                logger.warning("EPSS batch lookup warning: %s", exc)
        if to_cache:
            await upsert_vuln_cache(db, to_cache, now)
            await db.commit()
    finally:
        if owns:
            await client.aclose()

    return scores
