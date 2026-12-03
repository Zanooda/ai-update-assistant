"""AI Upgrade Jobs REST API and live WebSocket streaming endpoint."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.engine import ApprovalDecision, ai_upgrade_manager
from app.agent.events import job_event_hub
from app.api.deps import get_vault
from app.core.auth import decode_access_token, get_current_user
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target, UpgradeEvent, UpgradeJob, User, VulnerabilityFinding
from app.schemas.schemas import (
    ApprovalDecisionRequest,
    BackupRecordResponse,
    JobChatMessageRequest,
    JobControlRequest,
    JobResumeRequest,
    RollingWaveCreate,
    UpgradeEventResponse,
    UpgradeJobCreate,
    UpgradeJobResponse,
)

router = APIRouter(tags=["jobs"])


@router.get("/api/jobs", response_model=list[UpgradeJobResponse])
async def list_jobs(
    target_id: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[UpgradeJobResponse]:
    q = select(UpgradeJob, Target.name).join(Target, Target.id == UpgradeJob.target_id)
    if target_id:
        q = q.where(UpgradeJob.target_id == target_id)
    rows = (await db.execute(q.order_by(UpgradeJob.started_at.desc()).limit(100))).all()
    out: list[UpgradeJobResponse] = []
    for job, tname in rows:
        item = UpgradeJobResponse.model_validate(job)
        item.target_name = tname
        out.append(item)
    return out


@router.post("/api/jobs", response_model=UpgradeJobResponse, status_code=status.HTTP_201_CREATED)
async def create_and_start_job(
    body: UpgradeJobCreate,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> UpgradeJobResponse:
    target = (await db.execute(select(Target).where(Target.id == body.target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    job = UpgradeJob(
        target_id=target.id,
        autonomy_mode=body.autonomy_mode or target.autonomy_mode,
        status="queued",
        selected_cves_json=body.cve_ids,
        user_instructions=body.user_instructions,
        require_backup=body.require_backup,
        backup_providers_json=body.backup_providers,
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    ai_upgrade_manager.start_job(job.id, vault=vault, settings=settings)

    resp = UpgradeJobResponse.model_validate(job)
    resp.target_name = target.name
    return resp


@router.get("/api/jobs/{job_id}", response_model=UpgradeJobResponse)
async def get_job(
    job_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> UpgradeJobResponse:
    row = (
        await db.execute(
            select(UpgradeJob, Target.name)
            .join(Target, Target.id == UpgradeJob.target_id)
            .where(UpgradeJob.id == job_id)
        )
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upgrade job not found")
    job, tname = row
    resp = UpgradeJobResponse.model_validate(job)
    resp.target_name = tname
    return resp


@router.get("/api/jobs/{job_id}/events", response_model=list[UpgradeEventResponse])
async def get_job_events(
    job_id: str,
    after_seq: int = 0,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[UpgradeEventResponse]:
    rows = (
        await db.execute(
            select(UpgradeEvent)
            .where(UpgradeEvent.job_id == job_id, UpgradeEvent.seq > after_seq)
            .order_by(UpgradeEvent.seq.asc())
        )
    ).scalars().all()
    return [UpgradeEventResponse.model_validate(r) for r in rows]


@router.get("/api/jobs/{job_id}/backups", response_model=list[BackupRecordResponse])
async def get_job_backups(
    job_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[BackupRecordResponse]:
    rows = (
        await db.execute(
            select(BackupRecord)
            .where(BackupRecord.upgrade_job_id == job_id)
            .order_by(BackupRecord.created_at.desc())
        )
    ).scalars().all()
    return [BackupRecordResponse.model_validate(r) for r in rows]


@router.post("/api/jobs/{job_id}/approve")
async def submit_approval(
    job_id: str,
    body: ApprovalDecisionRequest,
    _: User = Depends(get_current_user),
) -> dict:
    ok = ai_upgrade_manager.submit_approval(
        job_id,
        ApprovalDecision(
            approved=body.approved,
            edited_command=body.edited_command,
            feedback=body.feedback,
        ),
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Job is not actively running")
    return {"ok": True}


@router.post("/api/jobs/{job_id}/message")
async def send_chat_message(
    job_id: str,
    body: JobChatMessageRequest,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict:
    active = await ai_upgrade_manager.submit_chat_message(db, job_id, body.message)
    return {"ok": True, "delivered_live": active}


@router.post("/api/jobs/rolling", response_model=list[UpgradeJobResponse], status_code=status.HTTP_201_CREATED)
async def create_rolling_wave(
    body: RollingWaveCreate,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> list[UpgradeJobResponse]:
    target_ids = list(dict.fromkeys(body.target_ids))
    if not target_ids and body.cve_ids:
        found_targets: set[str] = set()
        deduped_cves = list(dict.fromkeys(body.cve_ids))
        for i in range(0, len(deduped_cves), 400):
            chunk = deduped_cves[i : i + 400]
            rows = (
                await db.execute(
                    select(VulnerabilityFinding.target_id)
                    .where(
                        VulnerabilityFinding.cve_id.in_(chunk),
                        VulnerabilityFinding.status == "open",
                    )
                    .distinct()
                )
            ).all()
            found_targets.update(r[0] for r in rows)
        target_ids = sorted(found_targets)

    if not target_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No matching targets found for this rolling upgrade wave",
        )

    targets = (await db.execute(select(Target).where(Target.id.in_(target_ids)))).scalars().all()
    if not targets:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Targets not found")

    wave_id = str(uuid.uuid4())
    created_jobs: list[tuple[UpgradeJob, str]] = []
    for t in targets:
        job = UpgradeJob(
            target_id=t.id,
            autonomy_mode=body.autonomy_mode,
            status="queued",
            selected_cves_json=body.cve_ids,
            user_instructions=body.user_instructions,
            require_backup=body.require_backup,
            wave_id=wave_id,
        )
        db.add(job)
        created_jobs.append((job, t.name))

    await db.commit()
    for job, _ in created_jobs:
        await db.refresh(job)

    ai_upgrade_manager.start_rolling_wave(
        [j.id for j, _ in created_jobs],
        vault=vault,
        settings=settings,
    )

    out: list[UpgradeJobResponse] = []
    for job, tname in created_jobs:
        resp = UpgradeJobResponse.model_validate(job)
        resp.target_name = tname
        out.append(resp)
    return out


@router.post("/api/jobs/{job_id}/resume", response_model=UpgradeJobResponse)
async def resume_job(
    job_id: str,
    body: JobResumeRequest,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> UpgradeJobResponse:
    row = (
        await db.execute(
            select(UpgradeJob, Target.name)
            .join(Target, Target.id == UpgradeJob.target_id)
            .where(UpgradeJob.id == job_id)
        )
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upgrade job not found")
    job, tname = row

    job.status = "upgrading"
    job.error_message = None
    job.finished_at = None
    await db.commit()
    await db.refresh(job)

    ai_upgrade_manager.resume_job(
        job.id,
        vault=vault,
        instructions=body.instructions,
        settings=settings,
    )

    resp = UpgradeJobResponse.model_validate(job)
    resp.target_name = tname
    return resp


@router.post("/api/jobs/{job_id}/control")
async def control_job(
    job_id: str,
    body: JobControlRequest,
    _: User = Depends(get_current_user),
) -> dict:
    ok = ai_upgrade_manager.control_job(job_id, body.action, backup_id=body.backup_id)
    if not ok:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Job is not actively running")
    return {"ok": True, "action": body.action}


@router.websocket("/ws/jobs/{job_id}")
async def job_websocket(
    websocket: WebSocket,
    job_id: str,
    token: str = "",
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> None:
    try:
        decode_access_token(token, settings)
    except HTTPException:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    await job_event_hub.subscribe(job_id, websocket)
    try:
        # Send historical replay on connect
        events = (
            await db.execute(
                select(UpgradeEvent)
                .where(UpgradeEvent.job_id == job_id)
                .order_by(UpgradeEvent.seq.asc())
            )
        ).scalars().all()
        await websocket.send_json(
            {
                "kind": "replay",
                "events": [
                    {
                        "id": ev.id,
                        "job_id": ev.job_id,
                        "seq": ev.seq,
                        "event_type": ev.event_type,
                        "payload_json": ev.payload_json,
                        "created_at": ev.created_at.isoformat(),
                    }
                    for ev in events
                ],
            }
        )

        # Keep connection alive and handle client pings
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"kind": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        job_event_hub.unsubscribe(job_id, websocket)
