"""Fleet-wide CVE vulnerability explorer endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import case, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user
from app.core.database import get_db
from app.models.models import Target, User, VulnerabilityFinding
from app.schemas.schemas import VulnerabilityResponse, VulnerabilityStatusUpdate

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])


@router.get("", response_model=list[VulnerabilityResponse])
async def list_fleet_vulnerabilities(
    status_filter: str = "open",
    severity: str | None = None,
    search: str | None = None,
    target_id: str | None = None,
    fixable_only: bool = False,
    kev_only: bool = False,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[VulnerabilityResponse]:
    q = select(VulnerabilityFinding, Target.name).join(Target, Target.id == VulnerabilityFinding.target_id)
    if status_filter != "all":
        q = q.where(VulnerabilityFinding.status == status_filter)
    if severity:
        q = q.where(VulnerabilityFinding.severity == severity.upper())
    if target_id:
        q = q.where(VulnerabilityFinding.target_id == target_id)
    if fixable_only:
        q = q.where(VulnerabilityFinding.fixed_version.is_not(None))
    if kev_only:
        q = q.where(VulnerabilityFinding.is_kev.is_(True))
    if search:
        like = f"%{search}%"
        q = q.where(
            (VulnerabilityFinding.cve_id.ilike(like))
            | (VulnerabilityFinding.package_name.ilike(like))
            | (VulnerabilityFinding.summary.ilike(like))
        )

    sev_rank = case(
        (VulnerabilityFinding.severity == "CRITICAL", 1),
        (VulnerabilityFinding.severity == "HIGH", 2),
        (VulnerabilityFinding.severity == "MEDIUM", 3),
        (VulnerabilityFinding.severity == "LOW", 4),
        else_=5,
    )
    has_fix = case((VulnerabilityFinding.fixed_version.is_not(None), 0), else_=1)
    rows = (
        await db.execute(
            q.order_by(
                VulnerabilityFinding.is_kev.desc(),
                has_fix,
                sev_rank,
                VulnerabilityFinding.epss_score.desc().nulls_last(),
                VulnerabilityFinding.cve_id.desc(),
            ).limit(500)
        )
    ).all()
    results: list[VulnerabilityResponse] = []
    for vuln, tname in rows:
        item = VulnerabilityResponse.model_validate(vuln)
        item.target_name = tname
        results.append(item)
    return results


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
