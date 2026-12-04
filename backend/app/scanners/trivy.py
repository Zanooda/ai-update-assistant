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

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.registry_updates import fetch_tags_for_image, find_newer_semver_tag, parse_semver_tag
from app.models.models import SoftwareItem, VulnCache
from app.scanners.base import NormalizedVulnerability, normalize_severity, upsert_vuln_cache

logger = logging.getLogger(__name__)
TRIVY_CACHE_TTL = timedelta(hours=12)
TRIVY_SKIP_CACHE_TTL = timedelta(hours=1)
REGISTRY_TAG_CACHE_TTL = timedelta(hours=6)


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
    installed_image_tag: str | None = None,
    available_image_tag: str | None = None,
) -> list[NormalizedVulnerability]:
    """Parse Trivy `--format json` output into NormalizedVulnerability entries.

    When `installed_image_tag` is provided (container image scans), `fixed_version` reflects
    whether a newer upstream container image tag (or Helm chart version) is actually available
    to upgrade to — NOT whether the container's inner base OS package has an apt/apk patch.
    """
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
            inner_installed = str(vuln.get("InstalledVersion") or "")
            inner_fixed = str(vuln.get("FixedVersion")) if vuln.get("FixedVersion") else None
            refs = [str(r) for r in (vuln.get("References") or [])][:6]
            title = str(vuln.get("Title") or vuln.get("Description") or "")[:500]
            if image_ref and image_ref not in pkg_name:
                display_pkg = f"{image_ref} ({pkg_name})"
            else:
                display_pkg = pkg_name

            if installed_image_tag is not None:
                # Image-level fixability: only mark fixable if an upstream image/chart upgrade exists
                # AND the vulnerability actually has an upstream fix.
                installed_out = installed_image_tag
                if available_image_tag and inner_fixed:
                    fixed_out: str | None = available_image_tag
                    detail_prefix = f"[{pkg_name} {inner_installed} → {inner_fixed}; image update {installed_image_tag} → {available_image_tag}] "
                else:
                    fixed_out = None
                    if inner_fixed:
                        detail_prefix = f"[{pkg_name} {inner_installed} (fixed in base pkg {inner_fixed}, no newer image tag available)] "
                    else:
                        detail_prefix = f"[{pkg_name} {inner_installed} (no upstream fix)] "
                summary_out = (detail_prefix + title)[:600]
            else:
                installed_out = inner_installed
                fixed_out = inner_fixed
                summary_out = title

            findings.append(
                NormalizedVulnerability(
                    cve_id=cve_id,
                    package_name=display_pkg,
                    installed_version=installed_out,
                    ecosystem=str(target_type),
                    severity=severity,
                    cvss_score=cvss_score,
                    fixed_version=fixed_out,
                    summary=summary_out,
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

        # Resolve upstream image/chart upgrade targets so container CVEs are only marked "fixable"
        # when a newer container image version (or Helm chart update) is actually available!
        upgrade_targets = await self._resolve_image_upgrade_targets(items, selected, db=db)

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
                    parse_trivy_json(
                        cached_raw[ck],
                        software_item_id=item.id,
                        image_ref=ref,
                        installed_image_tag=item.version or "latest",
                        available_image_tag=upgrade_targets.get(ref),
                    )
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
                        return parse_trivy_json(
                            out,
                            software_item_id=item.id,
                            image_ref=image_ref,
                            installed_image_tag=item.version or "latest",
                            available_image_tag=upgrade_targets.get(image_ref),
                        )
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

    async def _resolve_image_upgrade_targets(
        self,
        all_items: list[SoftwareItem],
        selected: list[tuple[str, SoftwareItem]],
        *,
        db: AsyncSession | None = None,
    ) -> dict[str, str]:
        """Return `{image_ref: available_tag_or_chart}` for images that actually have a newer upstream release.

        For Helm-managed workloads, prefers the managing Helm chart's available version/appVersion
        over raw container registry tags (since Helm chart releases sometimes lag behind Docker Hub).
        """
        # Map Helm releases with available chart updates (by (namespace, release) and release name)
        helm_updates: dict[tuple[str, str], str] = {}
        helm_updates_by_name: dict[str, str] = {}
        for it in all_items:
            if it.ecosystem == "HelmChart" and it.available_version:
                meta = it.metadata_json or {}
                ns = str(meta.get("namespace") or "")
                rel = str(meta.get("release_name") or "")
                app_ver = str(meta.get("available_app_version") or "").strip()
                label = f"chart {it.available_version} (app {app_ver})" if app_ver else f"chart {it.available_version}"
                if rel:
                    helm_updates[(ns, rel)] = label
                    helm_updates_by_name[rel] = label

        resolved: dict[str, str] = {}
        needs_lookup: list[tuple[str, SoftwareItem]] = []
        for ref, item in selected:
            meta = item.metadata_json or {}
            # 1. For Helm-managed workloads, prefer the managing Helm chart's published update first!
            if meta.get("managed_by") == "helm":
                rel = str(meta.get("helm_release") or "")
                ns = str(meta.get("namespace") or "")
                chart_label = helm_updates.get((ns, rel)) or helm_updates_by_name.get(rel)
                if chart_label:
                    resolved[ref] = chart_label
                    continue

            # 2. Otherwise use container registry tag update (manual workloads or Helm releases without local repo)
            if item.available_version:
                resolved[ref] = item.available_version
            elif item.version and parse_semver_tag(item.version) is not None:
                needs_lookup.append((ref, item))

        # Look up registry tags (6h-cached in VulnCache) for any semver images missing available_version
        if needs_lookup:
            now = datetime.now(timezone.utc)
            tag_cutoff = now - REGISTRY_TAG_CACHE_TTL
            unique_repos = list(dict.fromkeys(it.name for _, it in needs_lookup))
            tags_by_repo: dict[str, list[str]] = {}
            missing_repos: list[str] = []

            if db is not None:
                keys = [f"registry:tags:{repo}" for repo in unique_repos]
                cached_map: dict[str, VulnCache] = {}
                for i in range(0, len(keys), 400):
                    res = await db.execute(select(VulnCache).where(VulnCache.cache_key.in_(keys[i : i + 400])))
                    for row in res.scalars().all():
                        cached_map[row.cache_key] = row
                for repo in unique_repos:
                    row = cached_map.get(f"registry:tags:{repo}")
                    if row:
                        fetched = row.fetched_at
                        if fetched.tzinfo is None:
                            fetched = fetched.replace(tzinfo=timezone.utc)
                        if fetched >= tag_cutoff and isinstance(row.payload_json, dict):
                            tags_by_repo[repo] = list(row.payload_json.get("tags") or [])
                            continue
                    missing_repos.append(repo)
            else:
                missing_repos = unique_repos

            if missing_repos:
                sem = asyncio.Semaphore(10)
                to_cache: dict[str, dict[str, Any]] = {}
                async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:

                    async def _fetch_repo(repo_name: str) -> tuple[str, list[str]]:
                        async with sem:
                            return repo_name, await fetch_tags_for_image(client, repo_name)

                    fetched_pairs = await asyncio.gather(*(_fetch_repo(r) for r in missing_repos))
                for repo_name, tags in fetched_pairs:
                    tags_by_repo[repo_name] = tags
                    to_cache[f"registry:tags:{repo_name}"] = {"tags": tags[:200]}
                if db is not None and to_cache:
                    await upsert_vuln_cache(db, to_cache, now)
                    await db.commit()

            updated_items = False
            for ref, item in needs_lookup:
                tags = tags_by_repo.get(item.name) or []
                newer = find_newer_semver_tag(item.version, tags) if tags else None
                if newer:
                    resolved[ref] = newer
                    if not item.available_version:
                        item.available_version = newer
                        updated_items = True
            if db is not None and updated_items:
                await db.commit()

        # Fallback to managing Helm chart update for non-explicitly-tagged Helm workloads
        for ref, item in selected:
            if ref in resolved:
                continue
            meta = item.metadata_json or {}
            rel = str(meta.get("helm_release") or "")
            ns = str(meta.get("namespace") or "")
            chart_label = helm_updates.get((ns, rel)) or helm_updates_by_name.get(rel)
            if chart_label:
                resolved[ref] = chart_label

        return resolved
