"""Fleet-wide CVE vulnerability explorer endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user
from app.core.database import get_db
from app.models.models import SoftwareItem, Target, User, VulnerabilityFinding
from app.schemas.schemas import VulnerabilityResponse, VulnerabilityStatusUpdate

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

_RANK_TO_SEVERITY = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "UNKNOWN"}


async def summarize_unique_vulns(
    db: AsyncSession,
    *,
    target_id: str | None = None,
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """Aggregate open vulnerabilities by unique CVE ID (highest severity per CVE, fixable if any row has a fix).

    Returns `(unique_open_by_sev, unique_fixable_by_sev, finding_counts)` where `finding_counts`
    exposes raw finding row totals & affected package/image counts for UI hover tooltips.
    """
    sev_rank = case(
        (VulnerabilityFinding.severity == "CRITICAL", 1),
        (VulnerabilityFinding.severity == "HIGH", 2),
        (VulnerabilityFinding.severity == "MEDIUM", 3),
        (VulnerabilityFinding.severity == "LOW", 4),
        else_=5,
    )
    fix_flag = case((VulnerabilityFinding.fixed_version.is_not(None), 1), else_=0)
    fixable_sev_rank = case((VulnerabilityFinding.fixed_version.is_not(None), sev_rank), else_=None)

    q = select(
        VulnerabilityFinding.cve_id,
        func.min(sev_rank),
        func.min(fixable_sev_rank),
        func.count(),
        func.sum(fix_flag),
    ).where(VulnerabilityFinding.status == "open")
    if target_id:
        q = q.where(VulnerabilityFinding.target_id == target_id)
    rows = (await db.execute(q.group_by(VulnerabilityFinding.cve_id))).all()

    open_by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    fixable_by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    open_findings = 0
    fixable_findings = 0
    for _cve_id, best_rank, best_fix_rank, f_cnt, fix_cnt in rows:
        sev = _RANK_TO_SEVERITY.get(int(best_rank or 5), "UNKNOWN")
        open_by_sev[sev] += 1
        if best_fix_rank is not None:
            fix_sev = _RANK_TO_SEVERITY.get(int(best_fix_rank), "UNKNOWN")
            fixable_by_sev[fix_sev] += 1
        open_findings += int(f_cnt or 0)
        fixable_findings += int(fix_cnt or 0)

    aff_q = select(
        func.count(func.distinct(func.coalesce(VulnerabilityFinding.software_item_id, VulnerabilityFinding.package_name)))
    ).where(VulnerabilityFinding.status == "open")
    aff_fix_q = aff_q.where(VulnerabilityFinding.fixed_version.is_not(None))
    if target_id:
        aff_q = aff_q.where(VulnerabilityFinding.target_id == target_id)
        aff_fix_q = aff_fix_q.where(VulnerabilityFinding.target_id == target_id)
    affected_items = int((await db.execute(aff_q)).scalar_one() or 0)
    affected_fixable_items = int((await db.execute(aff_fix_q)).scalar_one() or 0)

    finding_counts = {
        "open_findings": open_findings,
        "fixable_findings": fixable_findings,
        "unfixed_findings": max(0, open_findings - fixable_findings),
        "affected_items": affected_items,
        "affected_fixable_items": affected_fixable_items,
    }
    return open_by_sev, fixable_by_sev, finding_counts


def _extract_image_ref_from_package(package_name: str) -> str | None:
    """Extract container image ref from Trivy display names like 'repo/img:tag (pkg)'."""
    if not package_name:
        return None
    if " (" in package_name and package_name.endswith(")"):
        return package_name.split(" (", 1)[0].strip()
    return None


async def build_k8s_search_clauses(db: AsyncSession, like: str, *, target_id: str | None = None) -> list:
    """Return extra SQLAlchemy WHERE clauses matching K8s namespace/workload/pod names for `search`."""
    q = select(SoftwareItem).where(
        SoftwareItem.source_type == "k8s_workload",
        cast(SoftwareItem.metadata_json, String).ilike(like),
    )
    if target_id:
        q = q.where(SoftwareItem.target_id == target_id)
    matched = (await db.execute(q)).scalars().all()
    if not matched:
        return []
    clauses: list = []
    sw_ids = [s.id for s in matched]
    clauses.append(VulnerabilityFinding.software_item_id.in_(sw_ids))
    # Also match findings sharing the same container image on the same target
    seen_imgs: set[tuple[str, str]] = set()
    for s in matched:
        img = str((s.metadata_json or {}).get("image") or f"{s.name}:{s.version}").strip()
        if img and (s.target_id, img) not in seen_imgs:
            seen_imgs.add((s.target_id, img))
            clauses.append(
                (VulnerabilityFinding.target_id == s.target_id)
                & (
                    (VulnerabilityFinding.package_name == img)
                    | (VulnerabilityFinding.package_name.like(f"{img} (%"))
                )
            )
    return clauses


async def enrich_vulnerabilities_with_k8s(
    db: AsyncSession,
    vulns: list[VulnerabilityFinding],
    *,
    target_names: dict[str, str] | None = None,
) -> list[VulnerabilityResponse]:
    """Serialize VulnerabilityFinding rows and attach Kubernetes namespace & pod context."""
    if not vulns:
        return []

    target_ids = list({v.target_id for v in vulns})
    k8s_items = (
        await db.execute(
            select(SoftwareItem).where(
                SoftwareItem.target_id.in_(target_ids),
                SoftwareItem.source_type == "k8s_workload",
            )
        )
    ).scalars().all()

    by_id: dict[str, SoftwareItem] = {}
    by_target_image: dict[tuple[str, str], list[SoftwareItem]] = {}
    for sw in k8s_items:
        by_id[sw.id] = sw
        img = str((sw.metadata_json or {}).get("image") or f"{sw.name}:{sw.version}").strip()
        if img:
            by_target_image.setdefault((sw.target_id, img), []).append(sw)

    results: list[VulnerabilityResponse] = []
    for vuln in vulns:
        item = VulnerabilityResponse.model_validate(vuln)
        if target_names is not None:
            item.target_name = target_names.get(vuln.target_id)

        matched_sw: list[SoftwareItem] = []
        seen_sw_ids: set[str] = set()
        direct = by_id.get(vuln.software_item_id or "")
        image_ref: str | None = None
        if direct is not None:
            matched_sw.append(direct)
            seen_sw_ids.add(direct.id)
            image_ref = str((direct.metadata_json or {}).get("image") or f"{direct.name}:{direct.version}").strip()
        if not image_ref:
            image_ref = _extract_image_ref_from_package(vuln.package_name)
        if image_ref:
            for sw in by_target_image.get((vuln.target_id, image_ref), []):
                if sw.id not in seen_sw_ids:
                    matched_sw.append(sw)
                    seen_sw_ids.add(sw.id)

        if matched_sw:
            workloads_out: list[dict[str, str]] = []
            seen_ns_pod: set[tuple[str, str]] = set()
            for sw in matched_sw:
                meta = sw.metadata_json or {}
                ns = str(meta.get("namespace") or "").strip()
                kind = str(meta.get("kind") or "").strip()
                wname = str(meta.get("workload_name") or "").strip()
                workload_label = f"{kind}/{wname}" if kind and wname else wname
                pod_names = [str(p).strip() for p in (meta.get("pod_names") or []) if str(p).strip()]
                if pod_names:
                    for pod in pod_names:
                        key = (ns, pod)
                        if key not in seen_ns_pod:
                            seen_ns_pod.add(key)
                            workloads_out.append(
                                {"namespace": ns, "pod": pod, "workload": workload_label, "kind": kind}
                            )
                elif ns or wname:
                    key = (ns, wname)
                    if key not in seen_ns_pod:
                        seen_ns_pod.add(key)
                        workloads_out.append(
                            {"namespace": ns, "pod": wname, "workload": workload_label, "kind": kind}
                        )
            if workloads_out:
                item.k8s_namespace = workloads_out[0]["namespace"] or None
                item.k8s_pod = workloads_out[0]["pod"] or None
                item.k8s_workload = workloads_out[0]["workload"] or None
                item.k8s_workloads = workloads_out

        results.append(item)
    return results


@router.get("", response_model=list[VulnerabilityResponse])
async def list_fleet_vulnerabilities(
    response: Response,
    status_filter: str = "open",
    severity: str | None = None,
    search: str | None = None,
    target_id: str | None = None,
    fixable_only: bool = False,
    kev_only: bool = False,
    limit: int = Query(default=500, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[VulnerabilityResponse]:
    filters: list = []
    if status_filter != "all":
        filters.append(VulnerabilityFinding.status == status_filter)
    if severity:
        filters.append(VulnerabilityFinding.severity == severity.upper())
    if target_id:
        filters.append(VulnerabilityFinding.target_id == target_id)
    if fixable_only:
        filters.append(VulnerabilityFinding.fixed_version.is_not(None))
    if kev_only:
        filters.append(VulnerabilityFinding.is_kev.is_(True))
    if search:
        like = f"%{search}%"
        search_clauses = [
            VulnerabilityFinding.cve_id.ilike(like),
            VulnerabilityFinding.package_name.ilike(like),
            VulnerabilityFinding.summary.ilike(like),
        ]
        search_clauses.extend(await build_k8s_search_clauses(db, like, target_id=target_id))
        filters.append(or_(*search_clauses))

    sev_rank = case(
        (VulnerabilityFinding.severity == "CRITICAL", 1),
        (VulnerabilityFinding.severity == "HIGH", 2),
        (VulnerabilityFinding.severity == "MEDIUM", 3),
        (VulnerabilityFinding.severity == "LOW", 4),
        else_=5,
    )

    # Exact fleet-wide totals & unique CVE severity breakdown before pagination
    agg_q = (
        select(
            VulnerabilityFinding.cve_id,
            func.min(sev_rank),
            func.count(),
        )
        .select_from(VulnerabilityFinding)
        .join(Target, Target.id == VulnerabilityFinding.target_id)
    )
    for clause in filters:
        agg_q = agg_q.where(clause)
    agg_rows = (await db.execute(agg_q.group_by(VulnerabilityFinding.cve_id))).all()
    total_rows = 0
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for _cid, best_rank, cnt in agg_rows:
        total_rows += int(cnt or 0)
        sev_counts[_RANK_TO_SEVERITY.get(int(best_rank or 5), "UNKNOWN")] += 1
    response.headers["X-Total-Count"] = str(total_rows)
    response.headers["X-Unique-Cves"] = str(len(agg_rows))
    response.headers["X-Severity-Counts"] = json.dumps(sev_counts)

    q = select(VulnerabilityFinding, Target.name).join(Target, Target.id == VulnerabilityFinding.target_id)
    for clause in filters:
        q = q.where(clause)

    has_fix = case((VulnerabilityFinding.fixed_version.is_not(None), 0), else_=1)
    rows = (
        await db.execute(
            q.order_by(
                VulnerabilityFinding.is_kev.desc(),
                has_fix,
                sev_rank,
                VulnerabilityFinding.epss_score.desc().nulls_last(),
                VulnerabilityFinding.cve_id.desc(),
            )
            .offset(offset)
            .limit(limit)
        )
    ).all()
    vulns = [vuln for vuln, _ in rows]
    target_names = {vuln.target_id: tname for vuln, tname in rows}
    return await enrich_vulnerabilities_with_k8s(db, vulns, target_names=target_names)


@router.patch("/{vuln_id}", response_model=VulnerabilityResponse)
async def update_vulnerability_status(
    vuln_id: str,
    body: VulnerabilityStatusUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> VulnerabilityResponse:
    vuln = (
        await db.execute(select(VulnerabilityFinding).where(VulnerabilityFinding.id == vuln_id))
    ).scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability finding not found")
    vuln.status = body.status
    vuln.resolved_at = datetime.now(timezone.utc) if body.status == "resolved" else None
    await db.commit()
    await db.refresh(vuln)
    return VulnerabilityResponse.model_validate(vuln)
