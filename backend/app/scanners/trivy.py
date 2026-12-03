"""Optional Trivy scanner integration (local binary or Trivy server sidecar)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
import os
import shutil
import tempfile
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import SoftwareItem, VulnCache
from app.scanners.base import NormalizedVulnerability, normalize_severity, upsert_vuln_cache

logger = logging.getLogger(__name__)
TRIVY_CACHE_TTL = timedelta(hours=12)
TRIVY_SKIP_CACHE_TTL = timedelta(hours=1)


async def detect_trivy(trivy_bin: str = "trivy") -> tuple[bool, str | None]:
    """Check whether the trivy binary is installed and return its version."""
    resolved = shutil.which(trivy_bin)
    if not resolved:
        return False, None
    try:
        proc = await asyncio.create_subprocess_exec(
            resolved,
            "--version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        first_line = out.decode("utf-8", errors="replace").splitlines()[0] if out else "trivy"
        return proc.returncode == 0, first_line.strip()
    except Exception:
        return False, None


def parse_trivy_json(
    raw_json: str,
    *,
    software_item_id: str | None = None,
    image_ref: str = "",
) -> list[NormalizedVulnerability]:
    """Parse Trivy `--format json` output into NormalizedVulnerability entries."""
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []

    findings: list[NormalizedVulnerability] = []
    for result in data.get("Results") or []:
        target_type = result.get("Type") or "DockerImage"
        for vuln in result.get("Vulnerabilities") or []:
            cve_id = str(vuln.get("VulnerabilityID") or "")
            if not cve_id:
                continue
            cvss_score: float | None = None
            cvss_map: dict[str, Any] = vuln.get("CVSS") or {}
            for vendor_data in cvss_map.values():
                if isinstance(vendor_data, dict):
                    v3 = vendor_data.get("V3Score") or vendor_data.get("V2Score")
                    if isinstance(v3, (int, float)):
                        cvss_score = float(v3)
                        break

            severity = normalize_severity(vuln.get("Severity"), cvss_score)
            pkg_name = str(vuln.get("PkgName") or image_ref or "unknown")
            installed = str(vuln.get("InstalledVersion") or "")
            fixed = vuln.get("FixedVersion") or None
            refs = [str(r) for r in (vuln.get("References") or [])][:6]
            title = str(vuln.get("Title") or vuln.get("Description") or "")[:600]
            if image_ref and image_ref not in pkg_name:
                display_pkg = f"{image_ref} ({pkg_name})"
            else:
                display_pkg = pkg_name

            findings.append(
                NormalizedVulnerability(
                    cve_id=cve_id,
                    package_name=display_pkg,
                    installed_version=installed,
                    ecosystem=str(target_type),
                    severity=severity,
                    cvss_score=cvss_score,
                    fixed_version=str(fixed) if fixed else None,
                    summary=title,
                    aliases=[],
                    references=refs,
                    source_engine="trivy",
                    software_item_id=software_item_id,
                )
            )
    return findings


class TrivyScanner:
    """Runs Trivy against container images discovered in Docker or Kubernetes targets."""

    engine_name = "trivy"

    def __init__(self, trivy_bin: str = "trivy", server_url: str = "") -> None:
        self.trivy_bin = trivy_bin
        self.server_url = server_url.strip()

    async def is_available(self) -> bool:
        ok, _ = await detect_trivy(self.trivy_bin)
        return ok

    async def scan_images(
        self,
        items: list[SoftwareItem],
        *,
        db: AsyncSession | None = None,
        max_images: int = 80,
        cache_ttl: timedelta = TRIVY_CACHE_TTL,
    ) -> list[NormalizedVulnerability]:
        if not await self.is_available():
            logger.warning("Trivy binary '%s' not found; skipping container image CVE scan", self.trivy_bin)
            return []

        image_items: dict[str, SoftwareItem] = {}
        for it in items:
            if it.ecosystem == "DockerImage" or it.source_type in ("docker_container", "k8s_workload"):
                image_ref = (it.metadata_json or {}).get("image") or f"{it.name}:{it.version}"
                if image_ref and image_ref not in image_items:
                    image_items[image_ref] = it

        if not image_items:
            return []

        selected = list(image_items.items())[:max_images]
        now = datetime.now(timezone.utc)
        cutoff = now - cache_ttl
        skip_cutoff = now - TRIVY_SKIP_CACHE_TTL

        # Check VulnCache for previously scanned (or recently auth-skipped) container images
        cached_raw: dict[str, str] = {}
        cached_skipped: set[str] = set()
        if db is not None:
            keys = [f"trivy:image:{ref}" for ref, _ in selected]
            for i in range(0, len(keys), 400):
                chunk = keys[i : i + 400]
                res = await db.execute(select(VulnCache).where(VulnCache.cache_key.in_(chunk)))
                for row in res.scalars().all():
                    fetched = row.fetched_at
                    if fetched.tzinfo is None:
                        fetched = fetched.replace(tzinfo=timezone.utc)
                    payload = row.payload_json if isinstance(row.payload_json, dict) else {}
                    if payload.get("skipped") and fetched >= skip_cutoff:
                        cached_skipped.add(row.cache_key)
                    elif fetched >= cutoff and "raw_json" in payload:
                        cached_raw[row.cache_key] = str(payload["raw_json"])

        to_scan: list[tuple[str, SoftwareItem]] = []
        all_findings: list[NormalizedVulnerability] = []
        cached_hits = 0

        for ref, item in selected:
            ck = f"trivy:image:{ref}"
            if ck in cached_raw:
                cached_hits += 1
                all_findings.extend(
                    parse_trivy_json(cached_raw[ck], software_item_id=item.id, image_ref=ref)
                )
            elif ck in cached_skipped:
                cached_hits += 1
            else:
                to_scan.append((ref, item))

        sem = asyncio.Semaphore(12)
        db_lock = asyncio.Lock()
        failed_count = 0
        pending_cache: dict[str, dict[str, Any]] = {}

        async def _flush_cache(force: bool = False) -> None:
            if db is None:
                return
            async with db_lock:
                if not pending_cache or (not force and len(pending_cache) < 6):
                    return
                batch = dict(pending_cache)
                pending_cache.clear()
                await upsert_vuln_cache(db, batch, datetime.now(timezone.utc))
                await db.commit()

        async def _run_trivy_cmd(image_ref: str, use_server: bool) -> tuple[int, str, str]:
            cmd = [
                self.trivy_bin,
                "image",
                "--image-src",
                "remote",
                "--parallel",
                "4",
                "--scanners",
                "vuln",
                "--format",
                "json",
                "--quiet",
                "--no-progress",
                "--timeout",
                "60s",
            ]
            if use_server and self.server_url:
                cmd.extend(["--server", self.server_url])
            cmd.append(image_ref)
            # Isolated per-process TMPDIR so killed/timed-out trivy processes never leak /tmp dirs
            with tempfile.TemporaryDirectory(prefix="ua-trivy-") as tmpdir:
                env = os.environ.copy()
                env["TMPDIR"] = tmpdir
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                )
                try:
                    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=70)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.communicate()
                    return -1, "", "timed out"
                return (
                    proc.returncode or 0,
                    stdout.decode("utf-8", errors="replace"),
                    stderr.decode("utf-8", errors="replace"),
                )

        async def _scan_one(image_ref: str, item: SoftwareItem) -> list[NormalizedVulnerability]:
            nonlocal failed_count
            async with sem:
                try:
                    rc, out, err = await _run_trivy_cmd(image_ref, use_server=bool(self.server_url))
                    # If configured Trivy server is unreachable, retry standalone once
                    if rc != 0 and self.server_url and ("connection refused" in err.lower() or "no such host" in err.lower()):
                        rc, out, err = await _run_trivy_cmd(image_ref, use_server=False)
                    if rc == 0 and out.strip():
                        # Cache compact filtered JSON payload (Results only) to keep SQLite lean
                        try:
                            parsed = json.loads(out)
                            compact = json.dumps({"Results": parsed.get("Results") or []})
                        except Exception:
                            compact = out
                        async with db_lock:
                            pending_cache[f"trivy:image:{image_ref}"] = {"raw_json": compact}
                        await _flush_cache(force=False)
                        return parse_trivy_json(out, software_item_id=item.id, image_ref=image_ref)
                    failed_count += 1
                    err_low = err.lower()
                    err_short = (err.strip().splitlines()[-1] if err.strip() else f"exit={rc}")[:180]
                    # Briefly cache private/missing image failures (1h) so repeat scans stay fast
                    if any(tok in err_low for tok in ("unauthorized", "denied", "401", "403", "manifest_unknown", "not found")):
                        async with db_lock:
                            pending_cache[f"trivy:image:{image_ref}"] = {"skipped": True, "reason": err_short}
                        await _flush_cache(force=False)
                    logger.info("Trivy skipped image %s: %s", image_ref, err_short)
                except Exception as exc:
                    failed_count += 1
                    logger.warning("Trivy error scanning %s: %s", image_ref, exc)
                return []

        if to_scan:
            batches = await asyncio.gather(*(_scan_one(ref, item) for ref, item in to_scan))
            for b in batches:
                all_findings.extend(b)
            await _flush_cache(force=True)

        logger.info(
            "Trivy scan finished: %d/%d images (%d cached, %d live, %d skipped/unreachable) -> %d findings",
            len(selected) - failed_count,
            len(selected),
            cached_hits,
            len(to_scan) - failed_count,
            failed_count,
            len(all_findings),
        )
        return all_findings
