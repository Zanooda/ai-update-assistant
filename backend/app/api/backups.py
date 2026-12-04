"""Pre-upgrade backup and snapshot trigger, listing, and restore endpoints."""

from __future__ import annotations

import asyncio
import logging

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_vault
from app.backups.base import BackupRegistry, execute_backups
from app.core.auth import get_current_user
from app.core.database import get_db, get_session_factory
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target, User
from app.schemas.schemas import BackupRecordResponse, BackupTriggerRequest

router = APIRouter(prefix="/api", tags=["backups"])
logger = logging.getLogger(__name__)
_running_manual_backups: set[str] = set()
_background_tasks: set[asyncio.Task] = set()


@router.get("/backups/providers", response_model=list[str])
async def list_backup_providers(_: User = Depends(get_current_user)) -> list[str]:
    return BackupRegistry.all_names()


@router.get("/backups", response_model=list[BackupRecordResponse])
async def list_fleet_backups(
    target_id: str | None = None,
    provider: str | None = None,
    status_filter: str | None = None,
    search: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[BackupRecordResponse]:
    q = (
        select(BackupRecord, Target.name)
        .outerjoin(Target, Target.id == BackupRecord.target_id)
        .order_by(BackupRecord.created_at.desc())
    )
    if target_id:
        q = q.where(BackupRecord.target_id == target_id)
    if provider:
        q = q.where(BackupRecord.provider == provider)
    if status_filter and status_filter != "all":
        q = q.where(BackupRecord.status == status_filter)
    if search:
        like = f"%{search.strip()}%"
        q = q.where(
            or_(
                BackupRecord.snapshot_ref.ilike(like),
                BackupRecord.provider.ilike(like),
                BackupRecord.artifact_path.ilike(like),
                BackupRecord.rollback_instructions.ilike(like),
                Target.name.ilike(like),
            )
        )
    rows = (await db.execute(q.limit(500))).all()
    results: list[BackupRecordResponse] = []
    for rec, tname in rows:
        item = BackupRecordResponse.model_validate(rec)
        item.target_name = tname
        results.append(item)
    return results


@router.get("/targets/{target_id}/backups", response_model=list[BackupRecordResponse])
async def list_target_backups(
    target_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[BackupRecordResponse]:
    rows = (
        await db.execute(
            select(BackupRecord)
            .where(BackupRecord.target_id == target_id)
            .order_by(BackupRecord.created_at.desc())
        )
    ).scalars().all()
    return [BackupRecordResponse.model_validate(r) for r in rows]


@router.post("/targets/{target_id}/backups", response_model=list[BackupRecordResponse], status_code=status.HTTP_201_CREATED)
async def trigger_target_backup(
    target_id: str,
    body: BackupTriggerRequest,
    background: bool = False,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> list[BackupRecordResponse]:
    target = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    if background:
        # VM snapshots / large host backups can take longer than the reverse proxy timeout:
        # run them detached and let the UI poll the backup list.
        if target_id in _running_manual_backups:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A snapshot for this target is already running")
        _running_manual_backups.add(target_id)

        async def _run() -> None:
            try:
                async with get_session_factory()() as bg_db:
                    bg_target = (await bg_db.execute(select(Target).where(Target.id == target_id))).scalar_one()
                    await execute_backups(
                        bg_target, bg_db, vault,
                        requested_providers=body.providers or None,
                        note=body.note or "Manual snapshot via UI",
                    )
            except Exception:  # noqa: BLE001 - failures are recorded per provider; never crash the loop
                logger.exception("Background snapshot for target %s failed", target_id)
            finally:
                _running_manual_backups.discard(target_id)

        task = asyncio.create_task(_run(), name=f"manual-backup-{target_id}")
        _background_tasks.add(task)
        task.add_done_callback(_background_tasks.discard)
        return []

    records = await execute_backups(
        target,
        db,
        vault,
        requested_providers=body.providers or None,
        note=body.note or "Manual snapshot via UI",
    )
    return [BackupRecordResponse.model_validate(r) for r in records]


@router.get("/targets/{target_id}/backups/running")
async def target_backup_running(target_id: str, _: User = Depends(get_current_user)) -> dict:
    return {"running": target_id in _running_manual_backups}


@router.post("/backups/{backup_id}/restore")
async def restore_backup(
    backup_id: str,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> dict:
    rec = (await db.execute(select(BackupRecord).where(BackupRecord.id == backup_id))).scalar_one_or_none()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup record not found")
    target = (await db.execute(select(Target).where(Target.id == rec.target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    provider = BackupRegistry.get(rec.provider)
    outcome = await provider.restore_backup(target, rec, db, vault)
    if outcome.ok:
        rec.status = "restored"
        rec.restored_at = datetime.now(timezone.utc)
        await db.commit()
    return {"ok": outcome.ok, "message": outcome.message, "details": outcome.details}


@router.delete("/backups/{backup_id}")
async def delete_backup(
    backup_id: str,
    force: bool = False,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> dict:
    rec = (await db.execute(select(BackupRecord).where(BackupRecord.id == backup_id))).scalar_one_or_none()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup record not found")

    target = (await db.execute(select(Target).where(Target.id == rec.target_id))).scalar_one_or_none()
    msg = "Backup record removed."
    remote_deleted = False

    if target and rec.status != "failed":
        try:
            provider = BackupRegistry.get(rec.provider)
            outcome = await provider.delete_backup(target, rec, db, vault)
            if not outcome.ok and not force:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=outcome.message or "Failed to delete remote backup/snapshot",
                )
            remote_deleted = outcome.ok
            msg = outcome.message if outcome.ok else f"Removed record locally (remote cleanup warning: {outcome.message})"
        except HTTPException:
            raise
        except Exception as exc:
            if not force:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Remote backup deletion failed: {exc}",
                ) from exc
            msg = f"Removed record locally (remote cleanup warning: {exc})"

    await db.delete(rec)
    await db.commit()
    return {"ok": True, "remote_deleted": remote_deleted, "message": msg}
