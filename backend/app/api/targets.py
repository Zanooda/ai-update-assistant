"""Targets CRUD, connection testing, software inventory collection, and CVE scanning."""

from __future__ import annotations

from datetime import datetime, timezone
import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import case, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

from app.api.deps import get_vault
from app.connectors.base import ConnectorRegistry
from app.connectors.importers import parse_ansible_inventory, parse_ssh_config
from app.core.auth import get_current_user
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.vault import CredentialVault
from app.models.models import (
    AppSetting,
    BackupRecord,
    Credential,
    ScanRun,
    SoftwareItem,
    Target,
    UpgradeEvent,
    UpgradeJob,
    User,
    VulnerabilityFinding,
)
from app.scanners.auto_remediate import maybe_trigger_auto_remediation
from app.scanners.orchestrator import HybridScanOrchestrator
from app.schemas.schemas import (
    ConnectionTestResponse,
    HopDiagnostic,
    ImportTargetsRequest,
    ScanRunResponse,
    SoftwareItemResponse,
    TargetCreate,
    TargetResponse,
    TargetUpdate,
    VulnerabilityResponse,
)
from app.transports.ssh import describe_jumphost_chain, validate_no_jumphost_cycle

router = APIRouter(prefix="/api/targets", tags=["targets"])


async def _serialize_target(db: AsyncSession, target: Target) -> TargetResponse:
    sw_count = (
        await db.execute(select(func.count()).select_from(SoftwareItem).where(SoftwareItem.target_id == target.id))
    ).scalar_one()

    is_fixable_col = VulnerabilityFinding.fixed_version.is_not(None)
    vrows = (
        await db.execute(
            select(VulnerabilityFinding.severity, is_fixable_col, func.count())
            .where(VulnerabilityFinding.target_id == target.id, VulnerabilityFinding.status == "open")
            .group_by(VulnerabilityFinding.severity, is_fixable_col)
        )
    ).all()
    vuln_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    fixable_vuln_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for sev, is_fixable, cnt in vrows:
        c = int(cnt)
        vuln_counts[sev] = vuln_counts.get(sev, 0) + c
        if is_fixable:
            fixable_vuln_counts[sev] = fixable_vuln_counts.get(sev, 0) + c

    # Determine effective jumphost chain (target override or credential's jumphost)
    start_jump_id = target.jumphost_credential_id
    if not start_jump_id and target.credential_id:
        cred = (await db.execute(select(Credential).where(Credential.id == target.credential_id))).scalar_one_or_none()
        if cred:
            start_jump_id = cred.jumphost_credential_id
    chain = await describe_jumphost_chain(db, start_jump_id)

    return TargetResponse(
        id=target.id,
        name=target.name,
        target_type=target.target_type,
        description=target.description,
        credential_id=target.credential_id,
        jumphost_credential_id=target.jumphost_credential_id,
        connection_config_json=target.connection_config_json or {},
        hypervisor_credential_id=target.hypervisor_credential_id,
        hypervisor_config_json=target.hypervisor_config_json or {},
        autonomy_mode=target.autonomy_mode,
        auto_remediate_policy_json=target.auto_remediate_policy_json or {},
        tags_json=target.tags_json or [],
        health_probes_json=target.health_probes_json or [],
        status=target.status,
        last_error=target.last_error,
        os_info_json=target.os_info_json or {},
        last_seen_at=target.last_seen_at,
        last_scan_at=target.last_scan_at,
        created_at=target.created_at,
        updated_at=target.updated_at,
        software_count=int(sw_count),
        vuln_counts=vuln_counts,
        fixable_vuln_counts=fixable_vuln_counts,
        jumphost_chain=chain,
    )


@router.get("", response_model=list[TargetResponse])
async def list_targets(
    target_type: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[TargetResponse]:
    q = select(Target).order_by(Target.created_at.desc())
    if target_type:
        q = q.where(Target.target_type == target_type)
    rows = (await db.execute(q)).scalars().all()
    return [await _serialize_target(db, t) for t in rows]


@router.post("", response_model=TargetResponse, status_code=status.HTTP_201_CREATED)
async def create_target(
    body: TargetCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> TargetResponse:
    existing = (await db.execute(select(Target).where(Target.name == body.name))).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Target '{body.name}' already exists")

    if body.jumphost_credential_id:
        try:
            await validate_no_jumphost_cycle(db, None, body.jumphost_credential_id)
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    target = Target(
        name=body.name.strip(),
        target_type=body.target_type,
        description=body.description,
        credential_id=body.credential_id,
        jumphost_credential_id=body.jumphost_credential_id,
        connection_config_json=body.connection_config,
        hypervisor_credential_id=body.hypervisor_credential_id,
        hypervisor_config_json=body.hypervisor_config,
        autonomy_mode=body.autonomy_mode,
        auto_remediate_policy_json=(body.auto_remediate_policy.model_dump() if body.auto_remediate_policy else {}),
        tags_json=body.tags,
        health_probes_json=body.health_probes,
    )
    db.add(target)
    await db.commit()
    await db.refresh(target)
    return await _serialize_target(db, target)


@router.post("/import")
async def import_targets(
    body: ImportTargetsRequest,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict:
    parsed = (
        parse_ssh_config(body.content)
        if body.format == "ssh_config"
        else parse_ansible_inventory(body.content)
    )
    if not parsed:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No hosts found in imported configuration")

    existing_names = {r[0] for r in (await db.execute(select(Target.name))).all()}
    ssh_creds = (await db.execute(select(Credential).where(Credential.kind == "ssh"))).scalars().all()
    cred_by_name = {c.name.lower(): c.id for c in ssh_creds}
    cred_by_host = {str((c.metadata_json or {}).get("host") or "").lower(): c.id for c in ssh_creds if (c.metadata_json or {}).get("host")}

    created: list[str] = []
    skipped: list[str] = []

    for h in parsed:
        if h.name in existing_names:
            skipped.append(h.name)
            continue

        jump_id: str | None = None
        if h.proxy_jump:
            # Match first hop name or host against existing SSH credentials in the vault
            first_jump = h.proxy_jump.split(",")[0].strip().split("@")[-1].split(":")[0].lower()
            jump_id = cred_by_name.get(first_jump) or cred_by_host.get(first_jump)

        conn_cfg: dict = {"host": h.host, "port": h.port}
        if h.username:
            conn_cfg["username"] = h.username

        t = Target(
            name=h.name,
            target_type=body.target_type,
            description=f"Imported from {body.format}" + (f" (ProxyJump: {h.proxy_jump})" if h.proxy_jump else ""),
            credential_id=body.default_credential_id,
            jumphost_credential_id=jump_id,
            connection_config_json=conn_cfg,
            autonomy_mode=body.autonomy_mode,
            tags_json=h.tags,
        )
        db.add(t)
        existing_names.add(h.name)
        created.append(h.name)

    await db.commit()
    return {"created": created, "skipped": skipped, "created_count": len(created), "skipped_count": len(skipped)}


@router.get("/{target_id}", response_model=TargetResponse)
async def get_target(
    target_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> TargetResponse:
    target = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    return await _serialize_target(db, target)


@router.patch("/{target_id}", response_model=TargetResponse)
async def update_target(
    target_id: str,
    body: TargetUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> TargetResponse:
    target = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    if body.name is not None:
        target.name = body.name.strip()
    if body.description is not None:
        target.description = body.description
    if body.credential_id is not None:
        target.credential_id = body.credential_id
    if body.clear_jumphost:
        target.jumphost_credential_id = None
    elif body.jumphost_credential_id is not None:
        await validate_no_jumphost_cycle(db, None, body.jumphost_credential_id)
        target.jumphost_credential_id = body.jumphost_credential_id
    if body.connection_config is not None:
        target.connection_config_json = body.connection_config
    if body.clear_hypervisor:
        target.hypervisor_credential_id = None
        target.hypervisor_config_json = {}
    else:
        if body.hypervisor_credential_id is not None:
            target.hypervisor_credential_id = body.hypervisor_credential_id
        if body.hypervisor_config is not None:
            target.hypervisor_config_json = body.hypervisor_config
    if body.autonomy_mode is not None:
        target.autonomy_mode = body.autonomy_mode
    if body.auto_remediate_policy is not None:
        target.auto_remediate_policy_json = body.auto_remediate_policy.model_dump()
    if body.tags is not None:
        target.tags_json = body.tags
    if body.health_probes is not None:
        target.health_probes_json = body.health_probes

    await db.commit()
    await db.refresh(target)
    return await _serialize_target(db, target)


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_target(
    target_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> None:
    exists = (await db.execute(select(Target.id).where(Target.id == target_id))).scalar_one_or_none()
    if not exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    # Bulk SQL deletes avoid loading tens of thousands of child ORM rows into memory
    job_ids = select(UpgradeJob.id).where(UpgradeJob.target_id == target_id)
    await db.execute(delete(UpgradeEvent).where(UpgradeEvent.job_id.in_(job_ids)))
    await db.execute(delete(BackupRecord).where(BackupRecord.target_id == target_id))
    await db.execute(delete(UpgradeJob).where(UpgradeJob.target_id == target_id))
    await db.execute(delete(VulnerabilityFinding).where(VulnerabilityFinding.target_id == target_id))
    await db.execute(delete(ScanRun).where(ScanRun.target_id == target_id))
    await db.execute(delete(SoftwareItem).where(SoftwareItem.target_id == target_id))
    await db.execute(delete(Target).where(Target.id == target_id))
    await db.commit()


@router.post("/{target_id}/test", response_model=ConnectionTestResponse)
async def test_target_connection(
    target_id: str,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> ConnectionTestResponse:
    target = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    connector = ConnectorRegistry.create(target, db, vault)
    res = await connector.test_connection()
    target.status = "online" if res.ok else "offline"
    target.last_error = None if res.ok else res.message
    if res.ok:
        target.last_seen_at = datetime.now(timezone.utc)
    await db.commit()

    return ConnectionTestResponse(
        ok=res.ok,
        message=res.message,
        latency_ms=res.latency_ms,
        hops=[HopDiagnostic(**h.__dict__) for h in res.hops],
        details=res.details,
    )


@router.post("/{target_id}/inventory", response_model=TargetResponse)
async def collect_target_inventory(
    target_id: str,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> TargetResponse:
    target = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    connector = ConnectorRegistry.create(target, db, vault)
    try:
        snapshot = await connector.collect_inventory()
    except Exception as exc:
        target.status = "offline"
        target.last_error = str(exc)
        await db.commit()
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Inventory collection failed: {exc}") from exc

    # Replace target's software inventory cleanly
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
    await db.refresh(target)
    return await _serialize_target(db, target)


@router.post("/{target_id}/scan", response_model=ScanRunResponse)
async def scan_target_cves(
    target_id: str,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> ScanRunResponse:
    target = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    scanner_cfg_row = (
        await db.execute(select(AppSetting).where(AppSetting.key == "scanner_config"))
    ).scalar_one_or_none()
    scfg = scanner_cfg_row.value_json if scanner_cfg_row else {}
    orchestrator = HybridScanOrchestrator(
        settings,
        osv_enabled=scfg.get("osv_enabled", True),
        trivy_enabled=scfg.get("trivy_enabled", True),
        trivy_server_url=scfg.get("trivy_server_url", settings.trivy_server_url),
    )
    try:
        scan_run = await orchestrator.scan_target(target, db)
    except Exception as exc:
        logger.exception("CVE scan failed for target %s", target_id)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"CVE scan failed: {exc}") from exc

    # Re-fetch target cleanly and evaluate its per-target auto-remediation policy
    try:
        refreshed = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
        if refreshed:
            await maybe_trigger_auto_remediation(db, refreshed, vault=vault, settings=settings)
    except Exception:
        logger.warning("Auto-remediation evaluation failed after scan for target %s", target_id, exc_info=True)

    return ScanRunResponse.model_validate(scan_run)


@router.get("/{target_id}/software", response_model=list[SoftwareItemResponse])
async def list_target_software(
    target_id: str,
    search: str | None = None,
    source_type: str | None = None,
    obsolete_only: bool = False,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[SoftwareItemResponse]:
    q = select(SoftwareItem).where(SoftwareItem.target_id == target_id).order_by(SoftwareItem.name.asc())
    if source_type:
        q = q.where(SoftwareItem.source_type == source_type)
    if search:
        q = q.where(SoftwareItem.name.ilike(f"%{search}%"))
    rows = (await db.execute(q)).scalars().all()
    if obsolete_only:
        rows = [r for r in rows if (r.metadata_json or {}).get("obsolete")]
    return [SoftwareItemResponse.model_validate(r) for r in rows]


@router.get("/{target_id}/vulnerabilities", response_model=list[VulnerabilityResponse])
async def list_target_vulnerabilities(
    target_id: str,
    status_filter: str = "open",
    severity: str | None = None,
    fixable_only: bool = False,
    kev_only: bool = False,
    search: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[VulnerabilityResponse]:
    q = select(VulnerabilityFinding).where(VulnerabilityFinding.target_id == target_id)
    if status_filter != "all":
        q = q.where(VulnerabilityFinding.status == status_filter)
    if severity:
        q = q.where(VulnerabilityFinding.severity == severity.upper())
    if fixable_only:
        q = q.where(VulnerabilityFinding.fixed_version.is_not(None))
    if kev_only:
        q = q.where(VulnerabilityFinding.is_kev.is_(True))
    if search:
        from sqlalchemy import or_

        from app.api.vulnerabilities import build_k8s_search_clauses

        like = f"%{search}%"
        search_clauses = [
            VulnerabilityFinding.cve_id.ilike(like),
            VulnerabilityFinding.package_name.ilike(like),
            VulnerabilityFinding.summary.ilike(like),
        ]
        search_clauses.extend(await build_k8s_search_clauses(db, like, target_id=target_id))
        q = q.where(or_(*search_clauses))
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
    ).scalars().all()
    from app.api.vulnerabilities import enrich_vulnerabilities_with_k8s

    return await enrich_vulnerabilities_with_k8s(db, list(rows))
