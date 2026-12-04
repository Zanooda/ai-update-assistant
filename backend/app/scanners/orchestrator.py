"""Hybrid CVE scan orchestrator combining OSV.dev and optional Trivy."""

from __future__ import annotations

import asyncio
from typing import Any
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.models import ScanRun, SoftwareItem, Target, VulnerabilityFinding
from app.scanners.base import SEVERITY_ORDER, NormalizedVulnerability
from app.scanners.enrichment import fetch_epss_scores, load_kev_cve_set
from app.scanners.osv import OSVScanner
from app.scanners.trivy import TrivyScanner

# Serialize concurrent scans of the *same* target so VulnerabilityFinding updates never race,
# while allowing distinct targets to scan in parallel (sharing atomic VulnCache upserts).
_target_scan_locks: dict[str, asyncio.Lock] = {}


def _get_target_lock(target_id: str) -> asyncio.Lock:
    lock = _target_scan_locks.get(target_id)
    if lock is None:
        lock = asyncio.Lock()
        _target_scan_locks[target_id] = lock
    return lock


def deduplicate_findings(findings: list[NormalizedVulnerability]) -> list[NormalizedVulnerability]:
    """Deduplicate by (cve_id, package_name), keeping the higher-severity / richer entry."""
    best: dict[tuple[str, str], NormalizedVulnerability] = {}
    for f in findings:
        key = (f.cve_id, f.package_name)
        existing = best.get(key)
        if not existing:
            best[key] = f
            continue
        if SEVERITY_ORDER.get(f.severity, 0) > SEVERITY_ORDER.get(existing.severity, 0):
            best[key] = f
        elif not existing.fixed_version and f.fixed_version:
            existing.fixed_version = f.fixed_version
        elif not existing.summary and f.summary:
            existing.summary = f.summary
    return list(best.values())



async def replace_target_inventory(db: AsyncSession, target: Target, snapshot: Any) -> datetime:
    """Swap a target's SoftwareItems for a fresh inventory snapshot.

    Holds the same per-target lock as CVE scans: a scan that runs while the inventory is being
    replaced would otherwise link findings to SoftwareItems that no longer exist (FOREIGN KEY error).
    """
    async with _get_target_lock(target.id):
        old_items = (await db.execute(select(SoftwareItem).where(SoftwareItem.target_id == target.id))).scalars().all()
        for old in old_items:
            await db.delete(old)
        await db.flush()
        now = datetime.now(timezone.utc)
        for item in snapshot.items:
            db.add(
                SoftwareItem(
                    target_id=target.id,
                    name=item.name,
                    version=item.version,
                    available_version=item.available_version,
                    ecosystem=item.ecosystem,
                    source_type=item.source_type,
                    metadata_json=item.metadata,
                    discovered_at=now,
                )
            )
        target.os_info_json = snapshot.os_info
        target.status = "online"
        target.last_error = None
        target.last_seen_at = now
        await db.commit()
        return now

class HybridScanOrchestrator:
    def __init__(
        self,
        settings: Settings,
        *,
        osv_enabled: bool = True,
        trivy_enabled: bool = True,
        trivy_server_url: str | None = None,
    ) -> None:
        self.settings = settings
        self.osv_enabled = osv_enabled
        self.trivy_enabled = trivy_enabled
        self.trivy_server_url = trivy_server_url if trivy_server_url is not None else settings.trivy_server_url

    async def scan_target(
        self,
        target: Target,
        db: AsyncSession,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> ScanRun:
        target_id = target.id
        async with _get_target_lock(target_id):
            return await self._scan_target_unlocked(target_id, db, http_client=http_client)

    async def _scan_target_unlocked(
        self,
        target_id: str,
        db: AsyncSession,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> ScanRun:
        scan_run = ScanRun(
            target_id=target_id,
            scanner_engines_json=[],
            status="running",
            started_at=datetime.now(timezone.utc),
        )
        db.add(scan_run)
        # Commit immediately so no SQLite write lock is held while querying external CVE APIs
        await db.commit()
        scan_run_id = scan_run.id

        try:
            target_meta = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
            running_kernel = (target_meta.os_info_json or {}).get("kernel") if target_meta else None
            pro_info = ((target_meta.os_info_json or {}).get("ubuntu_pro") or {}) if target_meta else {}
            ubuntu_pro = bool(pro_info.get("attached")) and any(
                s in (pro_info.get("enabled_services") or []) for s in ("esm-apps", "esm-infra")
            )
            res = await db.execute(select(SoftwareItem).where(SoftwareItem.target_id == target_id))
            items = list(res.scalars().all())

            engines_used: list[str] = []
            raw_findings: list[NormalizedVulnerability] = []

            if self.osv_enabled:
                osv = OSVScanner(
                    api_url=self.settings.osv_api_url,
                    cache_ttl_hours=self.settings.vuln_cache_ttl_hours,
                )
                engines_used.append("osv")
                raw_findings.extend(
                    await osv.scan(
                        items, db, http_client=http_client, running_kernel=running_kernel, ubuntu_pro=ubuntu_pro
                    )
                )

            if self.trivy_enabled:
                trivy = TrivyScanner(
                    trivy_bin=self.settings.trivy_bin,
                    server_url=self.trivy_server_url,
                )
                if await trivy.is_available():
                    engines_used.append("trivy")
                    raw_findings.extend(await trivy.scan_images(items, db=db))

            findings = deduplicate_findings(raw_findings)

            # Enrich findings with CISA KEV and FIRST.org EPSS scores (best-effort, 24h cached)
            kev_set = await load_kev_cve_set(db, http_client=http_client)
            all_cve_ids = {f.cve_id for f in findings if f.cve_id.startswith("CVE-")}
            for f in findings:
                for a in f.aliases:
                    if a.startswith("CVE-"):
                        all_cve_ids.add(a)
            # Prioritize EPSS lookups for fixable / critical / high / KEV CVEs
            epss_candidates = {
                f.cve_id
                for f in findings
                if f.cve_id.startswith("CVE-")
                and (f.fixed_version is not None or f.severity in ("CRITICAL", "HIGH") or f.cve_id in kev_set)
            }
            epss_map = await fetch_epss_scores(epss_candidates or all_cve_ids, db, http_client=http_client)

            # Re-fetch scan_run and target cleanly in case intermediate commits expired them
            scan_run = (await db.execute(select(ScanRun).where(ScanRun.id == scan_run_id))).scalar_one()
            target_row = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one()

            # Load existing findings & current valid SoftwareItem IDs (in case an inventory
            # refresh replaced software_items while external CVE APIs were being queried)
            valid_sw_ids = set(
                (
                    await db.execute(select(SoftwareItem.id).where(SoftwareItem.target_id == target_id))
                ).scalars().all()
            )
            existing_res = await db.execute(
                select(VulnerabilityFinding).where(VulnerabilityFinding.target_id == target_id)
            )
            existing_by_key = {
                (row.cve_id, row.package_name): row for row in existing_res.scalars().all()
            }

            now = datetime.now(timezone.utc)
            seen_keys: set[tuple[str, str]] = set()
            counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}

            for f in findings:
                key = (f.cve_id, f.package_name)
                seen_keys.add(key)
                safe_sw_id = f.software_item_id if f.software_item_id in valid_sw_ids else None
                is_kev = f.cve_id in kev_set or any(a in kev_set for a in f.aliases)
                epss_score = epss_map.get(f.cve_id)
                if epss_score is None:
                    for a in f.aliases:
                        if a in epss_map:
                            epss_score = epss_map[a]
                            break
                row = existing_by_key.get(key)
                if row:
                    row.software_item_id = safe_sw_id
                    row.scan_run_id = scan_run.id
                    row.installed_version = f.installed_version
                    row.fixed_version = f.fixed_version
                    row.severity = f.severity
                    row.cvss_score = f.cvss_score
                    row.is_kev = is_kev
                    row.epss_score = epss_score
                    row.summary = f.summary
                    row.aliases_json = f.aliases
                    row.references_json = f.references
                    row.source_engine = f.source_engine
                    if row.status == "resolved":
                        row.status = "open"
                        row.resolved_at = None
                    if row.status == "open":
                        counts[f.severity] = counts.get(f.severity, 0) + 1
                else:
                    new_row = VulnerabilityFinding(
                        target_id=target_id,
                        software_item_id=safe_sw_id,
                        scan_run_id=scan_run.id,
                        cve_id=f.cve_id,
                        aliases_json=f.aliases,
                        package_name=f.package_name,
                        installed_version=f.installed_version,
                        fixed_version=f.fixed_version,
                        ecosystem=f.ecosystem,
                        severity=f.severity,
                        cvss_score=f.cvss_score,
                        is_kev=is_kev,
                        epss_score=epss_score,
                        summary=f.summary,
                        references_json=f.references,
                        source_engine=f.source_engine,
                        status="open",
                        first_seen_at=now,
                    )
                    db.add(new_row)
                    counts[f.severity] = counts.get(f.severity, 0) + 1

            # Mark previously open findings that disappeared as resolved
            for key, row in existing_by_key.items():
                if key not in seen_keys and row.status == "open":
                    row.status = "resolved"
                    row.resolved_at = now

            scan_run.scanner_engines_json = engines_used
            scan_run.status = "completed"
            scan_run.critical_count = counts["CRITICAL"]
            scan_run.high_count = counts["HIGH"]
            scan_run.medium_count = counts["MEDIUM"]
            scan_run.low_count = counts["LOW"]
            scan_run.unknown_count = counts["UNKNOWN"]
            scan_run.finished_at = now
            target_row.last_scan_at = now
            await db.commit()
            await db.refresh(scan_run)
            return scan_run
        except Exception as exc:
            await db.rollback()
            failed_run = (await db.execute(select(ScanRun).where(ScanRun.id == scan_run_id))).scalar_one_or_none()
            if failed_run:
                failed_run.status = "failed"
                failed_run.error_message = str(exc)
                failed_run.finished_at = datetime.now(timezone.utc)
                await db.commit()
            raise
