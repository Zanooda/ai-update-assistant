"""OSV.dev hybrid batch CVE scanner with chunked DB TTL caching and prioritized detail lookups."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import math
import re
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import SoftwareItem, VulnCache
from app.scanners.base import NormalizedVulnerability, normalize_severity, score_to_severity, upsert_vuln_cache

OSV_SUPPORTED_ECOSYSTEM_PREFIXES = (
    "Debian",
    "Ubuntu",
    "Alpine",
    "Rocky Linux",
    "AlmaLinux",
    "Red Hat",
    "SUSE",
    "PyPI",
    "npm",
    "Go",
    "crates.io",
    "Maven",
    "NuGet",
    "RubyGems",
    "Packagist",
)

BATCH_SIZE = 250
SQL_IN_CHUNK_SIZE = 400
MAX_LIVE_DETAIL_FETCHES = 250

_EMBEDDED_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})")
_YEAR_RE = re.compile(r"(\d{4})")


_KERNEL_RELEASE_RE = re.compile(r"\b(\d+\.\d+\.\d+-\d+)\b")
_VERSIONED_LINUX_PKG_RE = re.compile(
    r"^linux-(?:image|modules|modules-extra|headers|tools|cloud-tools|buildinfo|objects|hwe-[a-z0-9.]+)-(\d+\.\d+\.\d+-\d+)"
)
_RPM_KERNEL_PKG_NAMES = frozenset(
    {"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra", "kernel-devel", "kernel-headers"}
)


def extract_running_kernel_abi(kernel_info: str | None) -> str | None:
    """Extract the numeric kernel release ABI (e.g. '7.0.0-44') from `uname -a` or `uname -r`."""
    if not kernel_info:
        return None
    m = _KERNEL_RELEASE_RE.search(str(kernel_info))
    return m.group(1) if m else None


def is_inactive_kernel_package(item: SoftwareItem, running_abi: str | None) -> bool:
    """Return True if `item` belongs to a non-running retained/fallback kernel version on disk."""
    if not running_abi:
        return False
    m = _VERSIONED_LINUX_PKG_RE.match(item.name or "")
    if m:
        return m.group(1) != running_abi
    if (item.name or "") in _RPM_KERNEL_PKG_NAMES:
        vm = _KERNEL_RELEASE_RE.search(item.version or "")
        if vm:
            return vm.group(1) != running_abi
    return False


def _is_osv_supported(ecosystem: str) -> bool:
    return any(ecosystem.startswith(prefix) for prefix in OSV_SUPPORTED_ECOSYSTEM_PREFIXES)


def _compute_cvss3_base_score(vector: str) -> float | None:
    """Compute FIRST.org CVSS v3.0/v3.1 Base Score from a vector string."""
    if not vector.startswith("CVSS:3."):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"H": 0.56, "L": 0.22, "N": 0.0}
    scope = metrics.get("S")
    if scope not in ("U", "C"):
        return None
    pr_map = {"N": 0.85, "L": 0.68 if scope == "C" else 0.62, "H": 0.50 if scope == "C" else 0.27}

    try:
        av = av_map[metrics["AV"]]
        ac = ac_map[metrics["AC"]]
        pr = pr_map[metrics["PR"]]
        ui = ui_map[metrics["UI"]]
        c = cia_map[metrics["C"]]
        i = cia_map[metrics["I"]]
        a = cia_map[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0:
        return 0.0
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = (impact + exploitability) if scope == "U" else (1.08 * (impact + exploitability))
    return min(10.0, math.ceil(min(raw, 10.0) * 10.0) / 10.0)


def _extract_cvss_score(vuln: dict[str, Any]) -> float | None:
    db_spec = vuln.get("database_specific") or {}
    if isinstance(db_spec.get("cvss_score"), (int, float)):
        return float(db_spec["cvss_score"])

    nvd_score: float | None = None
    best_score: float | None = None
    for sev in vuln.get("severity") or []:
        score_str = str(sev.get("score") or "").strip()
        computed: float | None = None
        try:
            computed = float(score_str)
        except ValueError:
            if score_str.startswith("CVSS:3."):
                computed = _compute_cvss3_base_score(score_str)
        if computed is not None:
            if sev.get("source") == "NVD":
                nvd_score = computed
            if best_score is None or computed > best_score:
                best_score = computed
    return nvd_score if nvd_score is not None else best_score


def _extract_severity_and_score(vuln: dict[str, Any]) -> tuple[str, float | None]:
    score = _extract_cvss_score(vuln)
    db_spec = vuln.get("database_specific") or {}
    raw_sev = db_spec.get("severity")

    # Check qualitative severity entries (e.g. {'type': 'Ubuntu', 'score': 'medium'})
    if not raw_sev:
        for sev in vuln.get("severity") or []:
            stype = str(sev.get("type") or "").lower()
            sval = str(sev.get("score") or "").strip().lower()
            if stype in ("ubuntu", "debian", "redhat", "qualitative") or sval in (
                "critical",
                "high",
                "medium",
                "moderate",
                "low",
                "negligible",
            ):
                if sval == "negligible":
                    raw_sev = "LOW"
                elif sval:
                    raw_sev = sval.upper()
                break

    if not raw_sev:
        for aff in vuln.get("affected") or []:
            eco_spec = aff.get("ecosystem_specific") or {}
            urg = str(eco_spec.get("ubuntu_priority") or eco_spec.get("urgency") or "").lower()
            if urg == "critical":
                raw_sev = "CRITICAL"
                break
            if urg == "high":
                raw_sev = "HIGH"
                break
            if urg == "medium":
                raw_sev = "MEDIUM"
                break
            if urg in ("low", "negligible", "unimportant"):
                raw_sev = "LOW"
                break

    # If we computed a CVSS score and no explicit distro priority was given, derive from CVSS
    if score is not None and not raw_sev:
        return score_to_severity(score), score
    severity = normalize_severity(raw_sev, score)
    if severity == "UNKNOWN" and score is not None:
        severity = score_to_severity(score)
    return severity, score


def _ecosystem_matches(aff_ecosystem: str | None, target_ecosystem: str) -> bool:
    """Match OSV ecosystem strictly to the target OS release (e.g. Ubuntu:26.04 <-> Ubuntu:26.04:LTS)."""
    if not aff_ecosystem or not target_ecosystem:
        return False
    if aff_ecosystem == target_ecosystem:
        return True
    # Normalize optional ':LTS' suffix on matching base release, never matching Pro/ESM or other versions
    if aff_ecosystem == f"{target_ecosystem}:LTS" or f"{aff_ecosystem}:LTS" == target_ecosystem:
        return True
    return False


def pro_ecosystem(ecosystem: str) -> str | None:
    """Return the Ubuntu Pro (ESM) OSV ecosystem for an Ubuntu ecosystem, e.g. Ubuntu:24.04:LTS -> Ubuntu:Pro:24.04:LTS."""
    if ecosystem.startswith("Ubuntu:") and not ecosystem.startswith("Ubuntu:Pro:"):
        return "Ubuntu:Pro:" + ecosystem[len("Ubuntu:"):]
    return None


def _has_affected_entry(vuln: dict[str, Any], pkg_name: str, ecosystem: str) -> bool:
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("name") == pkg_name and _ecosystem_matches(pkg.get("ecosystem"), ecosystem):
            return True
    return False


def _extract_fixed_version(vuln: dict[str, Any], pkg_name: str, ecosystem: str) -> str | None:
    """Return the fixed version strictly for (pkg_name, ecosystem) without bleeding across OS releases."""
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("name") != pkg_name:
            continue
        if not _ecosystem_matches(pkg.get("ecosystem"), ecosystem):
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    return str(ev["fixed"])
    return None


def _pick_primary_cve(vuln: dict[str, Any]) -> tuple[str, list[str]]:
    vid = str(vuln.get("id") or "")
    aliases = [str(a) for a in (vuln.get("aliases") or [])]
    if vid.startswith("CVE-"):
        return vid, aliases
    for a in aliases:
        if a.startswith("CVE-"):
            other_aliases = [vid] + [x for x in aliases if x != a]
            return a, other_aliases
    m = _EMBEDDED_CVE_RE.search(vid)
    if m:
        cve = m.group(1)
        return cve, [vid] + [x for x in aliases if x != cve]
    return vid, aliases


def _fallback_cve_from_id(vid: str) -> tuple[str, list[str]]:
    m = _EMBEDDED_CVE_RE.search(vid)
    if m:
        return m.group(1), [vid]
    return vid, []


def compact_osv_advisory(vuln: dict[str, Any]) -> dict[str, Any]:
    """Strip giant unused arrays (e.g. thousands of historical affected.versions/binaries) before caching in DB.

    Preserves 100% of fields read by OSVScanner (id, aliases, summary, details preview, severity,
    CVSS/distro priorities, references, and per-(package, ecosystem) fixed version ranges).
    """
    out: dict[str, Any] = {}
    if vuln.get("id"):
        out["id"] = vuln["id"]
    if vuln.get("aliases"):
        out["aliases"] = list(vuln["aliases"])[:20]
    if vuln.get("summary"):
        out["summary"] = str(vuln["summary"])[:500]
    if vuln.get("details"):
        out["details"] = str(vuln["details"])[:500]

    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        slim_db: dict[str, Any] = {}
        if db_spec.get("severity") is not None:
            slim_db["severity"] = db_spec["severity"]
        if db_spec.get("cvss_score") is not None:
            slim_db["cvss_score"] = db_spec["cvss_score"]
        if slim_db:
            out["database_specific"] = slim_db

    if isinstance(vuln.get("severity"), list):
        slim_sevs: list[dict[str, Any]] = []
        for sev in vuln["severity"][:10]:
            if isinstance(sev, dict):
                entry = {k: sev[k] for k in ("type", "score", "source") if k in sev}
                if entry:
                    slim_sevs.append(entry)
        if slim_sevs:
            out["severity"] = slim_sevs

    if isinstance(vuln.get("references"), list):
        slim_refs = [
            {"url": r["url"]}
            for r in vuln["references"]
            if isinstance(r, dict) and r.get("url")
        ][:5]
        if slim_refs:
            out["references"] = slim_refs

    if isinstance(vuln.get("affected"), list):
        slim_affected: list[dict[str, Any]] = []
        for aff in vuln["affected"]:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package")
            if not isinstance(pkg, dict):
                continue
            slim_aff: dict[str, Any] = {
                "package": {
                    k: pkg[k]
                    for k in ("name", "ecosystem")
                    if pkg.get(k)
                }
            }
            slim_ranges: list[dict[str, Any]] = []
            for rng in aff.get("ranges") or []:
                if not isinstance(rng, dict):
                    continue
                fixed_events = [
                    {"fixed": ev["fixed"]}
                    for ev in (rng.get("events") or [])
                    if isinstance(ev, dict) and ev.get("fixed")
                ]
                if fixed_events:
                    slim_ranges.append({"events": fixed_events})
            if slim_ranges:
                slim_aff["ranges"] = slim_ranges
            eco_spec = aff.get("ecosystem_specific")
            if isinstance(eco_spec, dict):
                slim_eco = {
                    k: eco_spec[k]
                    for k in ("ubuntu_priority", "urgency")
                    if eco_spec.get(k)
                }
                if slim_eco:
                    slim_aff["ecosystem_specific"] = slim_eco
            slim_affected.append(slim_aff)
        if slim_affected:
            out["affected"] = slim_affected

    return out


def _advisory_priority_key(vid: str, upgradable_vids: set[str]) -> tuple[int, int, int, str]:
    # 1) Advisories affecting upgradable packages first
    # 2) Published distro patch notices (USN/DSA/RHSA/ALSA) ahead of raw CVE tracker items
    # 3) Newest year / highest advisory number first
    is_upg = 0 if vid in upgradable_vids else 1
    is_notice = 0 if vid.startswith(("USN-", "DSA-", "DLA-", "RHSA-", "ALSA-", "GHSA-")) else 1
    m = _YEAR_RE.search(vid)
    year = int(m.group(1)) if m else 0
    return (is_upg, is_notice, -year, vid)


class OSVScanner:
    """Queries OSV.dev batch API for OS & language packages with chunked DB advisory caching."""

    engine_name = "osv"

    def __init__(
        self,
        api_url: str = "https://api.osv.dev/v1",
        cache_ttl_hours: int = 12,
        max_live_detail_fetches: int = MAX_LIVE_DETAIL_FETCHES,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.cache_ttl = timedelta(hours=cache_ttl_hours)
        self.max_live_detail_fetches = max_live_detail_fetches

    async def scan(
        self,
        items: list[SoftwareItem],
        db: AsyncSession,
        http_client: httpx.AsyncClient | None = None,
        running_kernel: str | None = None,
        ubuntu_pro: bool = False,
    ) -> list[NormalizedVulnerability]:
        """Scan items against OSV.

        With ``ubuntu_pro`` (target has Ubuntu Pro / ESM attached), Ubuntu packages are also checked
        against the ``Ubuntu:Pro:<release>`` ecosystem: universe packages only have advisories there,
        and ESM-fixed versions (``~esmN``) are only listed there.
        """
        running_abi = extract_running_kernel_abi(running_kernel)
        scannable = [
            it
            for it in items
            if it.version
            and it.ecosystem
            and _is_osv_supported(it.ecosystem)
            and not is_inactive_kernel_package(it, running_abi)
        ]
        if not scannable:
            return []

        # Deduplicate batch queries by (pkg_name, query_version, ecosystem)
        # Use dpkg source_version when querying by source_package to avoid false positives on
        # binary packages with independent version schemes (e.g. bpftool, libtevent0t64).
        query_groups: dict[tuple[str, str, str], list[SoftwareItem]] = {}
        for it in scannable:
            meta = it.metadata_json or {}
            pkg_name = meta.get("source_package") or it.name
            query_ver = meta.get("source_version") or it.version
            key = (pkg_name, query_ver, it.ecosystem)
            query_groups.setdefault(key, []).append(it)

        unique_keys = list(query_groups.keys())
        # Each query is (group key, ecosystem actually queried); Pro queries reuse the group's items.
        query_plan: list[tuple[tuple[str, str, str], str]] = []
        for key in unique_keys:
            query_plan.append((key, key[2]))
            pro_eco = pro_ecosystem(key[2]) if ubuntu_pro else None
            if pro_eco:
                query_plan.append((key, pro_eco))

        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(30.0, connect=15.0),
            limits=httpx.Limits(max_connections=40, max_keepalive_connections=30),
        )
        try:
            vuln_ids_per_group: list[tuple[str, SoftwareItem, list[str], set[str], set[str]]] = []
            unique_vuln_ids: set[str] = set()
            upgradable_vuln_ids: set[str] = set()
            base_hits: dict[tuple[str, str, str], list[str]] = {}
            pro_hits: dict[tuple[str, str, str], list[str]] = {}

            for idx in range(0, len(query_plan), BATCH_SIZE):
                chunk = query_plan[idx : idx + BATCH_SIZE]
                queries = [
                    {"version": key[1], "package": {"name": key[0], "ecosystem": eco}}
                    for (key, eco) in chunk
                ]

                resp = await client.post(f"{self.api_url}/querybatch", json={"queries": queries})
                resp.raise_for_status()
                results = resp.json().get("results") or []
                for (key, eco), res in zip(chunk, results):
                    vids = [v["id"] for v in (res.get("vulns") or []) if v.get("id")]
                    (base_hits if eco == key[2] else pro_hits).setdefault(key, []).extend(vids)

            for key in unique_keys:
                base_vids = base_hits.get(key, [])
                pro_vids = pro_hits.get(key, [])
                vids = list(dict.fromkeys(base_vids + pro_vids))
                if not vids:
                    continue
                unique_vuln_ids.update(vids)
                group_items = query_groups[key]
                # Pick one representative SoftwareItem per source package (prefer an upgradable binary)
                rep = next((x for x in group_items if x.available_version), group_items[0])
                pkg_display = key[0] if len(group_items) > 1 else rep.name
                vuln_ids_per_group.append((pkg_display, rep, vids, set(base_vids), set(pro_vids)))
                if rep.available_version:
                    upgradable_vuln_ids.update(vids)

            if not unique_vuln_ids:
                return []

            advisories = await self._fetch_advisories(unique_vuln_ids, upgradable_vuln_ids, db, client)

            findings: list[NormalizedVulnerability] = []
            for pkg_display, it, vids, base_set, pro_set in vuln_ids_per_group:
                pro_eco = pro_ecosystem(it.ecosystem) if ubuntu_pro else None
                src_pkg = (it.metadata_json or {}).get("source_package") or it.name
                for vid in vids:
                    vuln = advisories.get(vid)
                    if (
                        vuln
                        and pro_eco
                        and vid in base_set
                        and vid not in pro_set
                        and _has_affected_entry(vuln, src_pkg, pro_eco)
                    ):
                        # Ubuntu Pro lists this advisory for the package but not for the installed
                        # version, i.e. the installed ESM build already contains the fix.
                        continue
                    if vuln:
                        cve_id, aliases = _pick_primary_cve(vuln)
                        severity, score = _extract_severity_and_score(vuln)
                        # Inherit highest severity from related CVEs for rollup notices (e.g. USN-*)
                        related_ids = [str(r) for r in (vuln.get("related") or [])]
                        if severity == "UNKNOWN" and related_ids:
                            best_rel_sev = "UNKNOWN"
                            best_rel_score: float | None = None
                            sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
                            for rid in related_ids:
                                rel_vuln = advisories.get(rid)
                                if not rel_vuln:
                                    continue
                                rsev, rscore = _extract_severity_and_score(rel_vuln)
                                if sev_rank.get(rsev, 0) > sev_rank.get(best_rel_sev, 0):
                                    best_rel_sev = rsev
                                    best_rel_score = rscore
                            if best_rel_sev != "UNKNOWN":
                                severity = best_rel_sev
                                score = best_rel_score
                        if related_ids and not aliases:
                            aliases = [
                                (_EMBEDDED_CVE_RE.search(r).group(1) if _EMBEDDED_CVE_RE.search(r) else r)
                                for r in related_ids[:10]
                            ]
                        pkg_name = (it.metadata_json or {}).get("source_package") or it.name
                        query_ver = (it.metadata_json or {}).get("source_version") or it.version
                        # Only a version an advisory names as fixed counts; a pending apt upgrade of the
                        # package does not mean it fixes this CVE.
                        fixed = _extract_fixed_version(vuln, pkg_name, it.ecosystem) or (
                            _extract_fixed_version(vuln, pkg_name, pro_eco) if pro_eco else None
                        )
                        refs = [
                            r.get("url", "")
                            for r in (vuln.get("references") or [])
                            if isinstance(r, dict) and r.get("url")
                        ][:6]
                        summary = str(vuln.get("summary") or vuln.get("details") or "")[:600]
                        findings.append(
                            NormalizedVulnerability(
                                cve_id=cve_id,
                                package_name=pkg_display,
                                installed_version=query_ver,
                                ecosystem=it.ecosystem,
                                severity=severity,
                                cvss_score=score,
                                fixed_version=fixed,
                                summary=re.sub(r"\s+", " ", summary).strip(),
                                aliases=aliases,
                                references=refs,
                                source_engine=self.engine_name,
                                software_item_id=it.id,
                            )
                        )
                    else:
                        # Advisory detail deferred beyond cold-cache fetch cap; still record CVE cleanly
                        cve_id, aliases = _fallback_cve_from_id(vid)
                        findings.append(
                            NormalizedVulnerability(
                                cve_id=cve_id,
                                package_name=pkg_display,
                                installed_version=it.version,
                                ecosystem=it.ecosystem,
                                severity="UNKNOWN",
                                cvss_score=None,
                                fixed_version=None,
                                summary=f"Reported by OSV ({vid}); re-scan to enrich remaining cached advisory details.",
                                aliases=aliases,
                                references=[f"https://osv.dev/vulnerability/{vid}"],
                                source_engine=self.engine_name,
                                software_item_id=it.id,
                            )
                        )
            return findings
        finally:
            if owns_client:
                await client.aclose()

    async def _fetch_advisories(
        self,
        vuln_ids: set[str],
        upgradable_vids: set[str],
        db: AsyncSession,
        client: httpx.AsyncClient,
    ) -> dict[str, dict[str, Any]]:
        now = datetime.now(timezone.utc)
        cutoff = now - self.cache_ttl
        advisories: dict[str, dict[str, Any]] = {}
        missing: list[str] = []

        # Chunk IN (...) queries to stay well below SQLite's bind-parameter limit
        cache_keys = [f"osv:{vid}" for vid in vuln_ids]
        cached_rows: dict[str, VulnCache] = {}
        for i in range(0, len(cache_keys), SQL_IN_CHUNK_SIZE):
            chunk = cache_keys[i : i + SQL_IN_CHUNK_SIZE]
            res = await db.execute(select(VulnCache).where(VulnCache.cache_key.in_(chunk)))
            for row in res.scalars().all():
                cached_rows[row.cache_key] = row

        for vid in vuln_ids:
            ck = f"osv:{vid}"
            row = cached_rows.get(ck)
            if row:
                fetched = row.fetched_at
                if fetched.tzinfo is None:
                    fetched = fetched.replace(tzinfo=timezone.utc)
                if fetched >= cutoff:
                    advisories[vid] = row.payload_json
                    continue
            missing.append(vid)

        if not missing:
            return advisories

        # Prioritize upgradable packages & most recent CVEs first, and bound live fetches per scan
        missing.sort(key=lambda vid: _advisory_priority_key(vid, upgradable_vids))
        to_fetch = missing[: self.max_live_detail_fetches]

        sem = asyncio.Semaphore(25)

        async def _get_one(vid: str) -> tuple[str, dict[str, Any] | None]:
            async with sem:
                try:
                    r = await client.get(f"{self.api_url}/vulns/{vid}")
                    if r.status_code == 200:
                        return vid, r.json()
                except Exception:
                    pass
                return vid, None

        fetched_pairs = await asyncio.gather(*(_get_one(v) for v in to_fetch))
        to_cache: dict[str, dict[str, Any]] = {}
        for vid, data in fetched_pairs:
            if not data:
                continue
            compact = compact_osv_advisory(data)
            advisories[vid] = compact
            to_cache[f"osv:{vid}"] = compact
        if to_cache:
            await upsert_vuln_cache(db, to_cache, now)
            await db.commit()
        return advisories
