"""Global Settings (OpenAI-compatible AI endpoint, Trivy config) & Fleet Dashboard summary."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, status
from openai import AsyncOpenAI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.engine import format_exception_detail, resolve_ai_config
from app.api.deps import get_vault
from app.core.app_backup import export_encrypted_backup, restore_encrypted_backup
from app.core.auth import get_current_user
from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory
from app.core.maintenance import get_db_stats, prune_database
from app.core.mattermost import load_mattermost_config, mattermost_notifier
from app.core.scheduler import load_schedule_config, periodic_scheduler
from app.core.telegram_bot import load_telegram_config, telegram_bot
from app.core.vault import CredentialVault, mask_secret
from app.models.models import (
    AppSetting,
    BackupRecord,
    ScanRun,
    SoftwareItem,
    Target,
    UpgradeJob,
    User,
    VulnerabilityFinding,
)
from app.scanners.trivy import detect_trivy
from app.schemas.schemas import (
    AppBackupExportRequest,
    AppBackupRestoreRequest,
    AppSettingsResponse,
    AppSettingsUpdate,
    DashboardSummaryResponse,
    ScanRunResponse,
    UpgradeJobResponse,
)

router = APIRouter(prefix="/api", tags=["settings-dashboard"])


@router.get("/dashboard", response_model=DashboardSummaryResponse)
async def get_dashboard(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DashboardSummaryResponse:
    targets_total = (await db.execute(select(func.count()).select_from(Target))).scalar_one()
    targets_online = (
        await db.execute(select(func.count()).select_from(Target).where(Target.status == "online"))
    ).scalar_one()
    targets_offline = (
        await db.execute(select(func.count()).select_from(Target).where(Target.status == "offline"))
    ).scalar_one()
    software_total = (await db.execute(select(func.count()).select_from(SoftwareItem))).scalar_one()
    backups_total = (await db.execute(select(func.count()).select_from(BackupRecord))).scalar_one()

    active_statuses = [
        "queued",
        "planning",
        "awaiting_plan_approval",
        "backing_up",
        "upgrading",
        "awaiting_approval",
        "troubleshooting",
        "verifying",
        "rolling_back",
    ]
    active_jobs = (
        await db.execute(
            select(func.count()).select_from(UpgradeJob).where(UpgradeJob.status.in_(active_statuses))
        )
    ).scalar_one()

    from app.api.vulnerabilities import summarize_unique_vulns

    vulns_open, vulns_fixable, vuln_finding_counts = await summarize_unique_vulns(db)

    recent_job_rows = (
        await db.execute(
            select(UpgradeJob, Target.name)
            .join(Target, Target.id == UpgradeJob.target_id)
            .order_by(UpgradeJob.started_at.desc())
            .limit(8)
        )
    ).all()
    recent_jobs: list[UpgradeJobResponse] = []
    for j, tname in recent_job_rows:
        item = UpgradeJobResponse.model_validate(j)
        item.target_name = tname
        recent_jobs.append(item)

    # Latest scan per target (newest first), so every system appears once.
    recent_scans: list[ScanRunResponse] = []
    seen_targets: set[str] = set()
    for s in (
        await db.execute(select(ScanRun).order_by(ScanRun.started_at.desc()).limit(500))
    ).scalars().all():
        if s.target_id in seen_targets:
            continue
        seen_targets.add(s.target_id)
        recent_scans.append(ScanRunResponse.model_validate(s))
        if len(recent_scans) == 8:
            break

    return DashboardSummaryResponse(
        targets_total=int(targets_total),
        targets_online=int(targets_online),
        targets_offline=int(targets_offline),
        software_total=int(software_total),
        vulns_open=vulns_open,
        vulns_fixable=vulns_fixable,
        vuln_finding_counts=vuln_finding_counts,
        active_jobs=int(active_jobs),
        backups_total=int(backups_total),
        recent_jobs=recent_jobs,
        recent_scans=recent_scans,
    )


@router.get("/dashboard/trend")
async def get_dashboard_trend(
    days: int = 30,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[dict]:
    """Daily open findings by severity across the fleet.

    For each day the latest completed scan of every target up to the end of that day is used
    (carried forward on days without a scan), and the counts are summed over all targets.
    """
    from datetime import datetime, timedelta, timezone

    days = max(2, min(int(days), 180))
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)
    runs = (
        await db.execute(
            select(ScanRun).where(ScanRun.status == "completed").order_by(ScanRun.started_at.asc())
        )
    ).scalars().all()

    def _day(r: ScanRun):
        ts = r.finished_at or r.started_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts.date()

    latest: dict[str, ScanRun] = {}
    idx = 0
    out: list[dict] = []
    for n in range(days):
        day = start + timedelta(days=n)
        while idx < len(runs) and _day(runs[idx]) <= day:
            latest[runs[idx].target_id] = runs[idx]
            idx += 1
        out.append(
            {
                "date": day.isoformat(),
                "critical": sum(r.critical_count for r in latest.values()),
                "high": sum(r.high_count for r in latest.values()),
                "medium": sum(r.medium_count for r in latest.values()),
                "low": sum(r.low_count for r in latest.values()),
                "targets": len(latest),
            }
        )
    return out


@router.get("/settings", response_model=AppSettingsResponse)
async def get_app_settings(
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> AppSettingsResponse:
    ai_cfg = await resolve_ai_config(db, vault, settings)
    ai_display = {
        "base_url": ai_cfg["base_url"],
        "model": ai_cfg["model"],
        "temperature": ai_cfg["temperature"],
        "max_iterations": ai_cfg["max_iterations"],
        "api_key_masked": mask_secret(None if ai_cfg["api_key"] == "not-required-local" else ai_cfg["api_key"]),
    }

    scanner_row = (await db.execute(select(AppSetting).where(AppSetting.key == "scanner_config"))).scalar_one_or_none()
    scanner_cfg = (
        scanner_row.value_json
        if scanner_row
        else {"osv_enabled": True, "trivy_enabled": True, "trivy_server_url": settings.trivy_server_url}
    )

    auto_row = (await db.execute(select(AppSetting).where(AppSetting.key == "default_autonomy_mode"))).scalar_one_or_none()
    default_auto = (auto_row.value_json or {}).get("mode", "plan_approval") if auto_row else "plan_approval"

    schedule_cfg = await load_schedule_config(db)
    tg_cfg = await load_telegram_config(db, vault, include_secret=False)
    tg_cfg["status"] = telegram_bot.status_dict()
    mm_cfg = await load_mattermost_config(db, vault, include_secret=False)
    trivy_ok, trivy_ver = await detect_trivy(settings.trivy_bin)

    return AppSettingsResponse(
        ai=ai_display,
        scanner=scanner_cfg,
        schedule=schedule_cfg,
        schedule_status=periodic_scheduler.status_dict(),
        telegram=tg_cfg,
        mattermost=mm_cfg,
        default_autonomy_mode=default_auto,
        trivy_detected=trivy_ok,
        trivy_version=trivy_ver,
    )


@router.put("/settings", response_model=AppSettingsResponse)
async def update_app_settings(
    body: AppSettingsUpdate,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> AppSettingsResponse:
    if body.ai is not None:
        existing = (await db.execute(select(AppSetting).where(AppSetting.key == "ai_config"))).scalar_one_or_none()
        prev = dict(existing.value_json) if existing else {}
        new_val = {
            "base_url": body.ai.base_url.strip(),
            "model": body.ai.model.strip(),
            "temperature": body.ai.temperature,
            "max_iterations": body.ai.max_iterations,
            "credential_id": body.ai.credential_id,
            "encrypted_api_key": prev.get("encrypted_api_key"),
        }
        if body.ai.api_key:
            new_val["encrypted_api_key"] = vault.encrypt_dict(
                {"api_key": body.ai.api_key.strip()}, associated_data="app_setting:ai_config"
            )
        if existing:
            existing.value_json = new_val
        else:
            db.add(AppSetting(key="ai_config", value_json=new_val))

    if body.scanner is not None:
        existing = (await db.execute(select(AppSetting).where(AppSetting.key == "scanner_config"))).scalar_one_or_none()
        val = body.scanner.model_dump()
        if existing:
            existing.value_json = val
        else:
            db.add(AppSetting(key="scanner_config", value_json=val))

    if body.schedule is not None:
        existing = (await db.execute(select(AppSetting).where(AppSetting.key == "schedule_config"))).scalar_one_or_none()
        val = body.schedule.model_dump()
        if existing:
            existing.value_json = val
        else:
            db.add(AppSetting(key="schedule_config", value_json=val))

    if body.telegram is not None:
        existing = (await db.execute(select(AppSetting).where(AppSetting.key == "telegram_config"))).scalar_one_or_none()
        prev = dict(existing.value_json) if existing else {}
        new_tg = {
            "enabled": body.telegram.enabled,
            "allowed_chat_ids": [str(c).strip() for c in body.telegram.allowed_chat_ids if str(c).strip()],
            "notify_new_cves": body.telegram.notify_new_cves,
            "notify_job_events": body.telegram.notify_job_events,
            "encrypted_bot_token": prev.get("encrypted_bot_token"),
        }
        if body.telegram.bot_token:
            new_tg["encrypted_bot_token"] = vault.encrypt_dict(
                {"bot_token": body.telegram.bot_token.strip()},
                associated_data="app_setting:telegram_config",
            )
        if existing:
            existing.value_json = new_tg
        else:
            db.add(AppSetting(key="telegram_config", value_json=new_tg))

    if body.mattermost is not None:
        existing = (await db.execute(select(AppSetting).where(AppSetting.key == "mattermost_config"))).scalar_one_or_none()
        prev = dict(existing.value_json) if existing else {}
        new_mm = {
            "enabled": body.mattermost.enabled,
            "mode": body.mattermost.mode,
            "server_url": body.mattermost.server_url.strip().rstrip("/"),
            "channel_id": body.mattermost.channel_id.strip(),
            "notify_new_cves": body.mattermost.notify_new_cves,
            "notify_job_events": body.mattermost.notify_job_events,
            "encrypted_webhook_url": prev.get("encrypted_webhook_url"),
            "encrypted_bot_token": prev.get("encrypted_bot_token"),
        }
        if body.mattermost.webhook_url and body.mattermost.webhook_url.strip():
            new_mm["encrypted_webhook_url"] = vault.encrypt_dict(
                {"webhook_url": body.mattermost.webhook_url.strip()},
                associated_data="app_setting:mattermost_config",
            )
        if body.mattermost.bot_token and body.mattermost.bot_token.strip():
            new_mm["encrypted_bot_token"] = vault.encrypt_dict(
                {"bot_token": body.mattermost.bot_token.strip()},
                associated_data="app_setting:mattermost_config",
            )
        if existing:
            existing.value_json = new_mm
        else:
            db.add(AppSetting(key="mattermost_config", value_json=new_mm))

    if body.default_autonomy_mode is not None:
        existing = (
            await db.execute(select(AppSetting).where(AppSetting.key == "default_autonomy_mode"))
        ).scalar_one_or_none()
        if existing:
            existing.value_json = {"mode": body.default_autonomy_mode}
        else:
            db.add(AppSetting(key="default_autonomy_mode", value_json={"mode": body.default_autonomy_mode}))

    await db.commit()
    return await get_app_settings(db=db, vault=vault, settings=settings)


_SWEEP_MODES: dict[str, tuple[bool | None, bool | None, str]] = {
    # mode -> (collect_inventory, scan_cves, label); None = use the schedule config
    "schedule": (None, None, "Fleet inventory & CVE sweep"),
    "all": (True, True, "Inventory & CVE scan of all targets"),
    "inventory": (True, False, "Inventory of all targets"),
    "scan": (False, True, "CVE scan of all targets"),
}
_sweep_tasks: set[asyncio.Task] = set()


@router.post("/settings/run-sweep")
async def trigger_fleet_sweep(
    mode: str = "schedule",
    settings: Settings = Depends(get_settings),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> dict:
    if mode not in _SWEEP_MODES:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Unknown sweep mode: {mode}")
    if periodic_scheduler.is_running:
        return {"ok": True, "started": False, "message": "A fleet inventory & CVE sweep is already running."}
    collect_inventory, scan_cves, label = _SWEEP_MODES[mode]
    task = asyncio.create_task(
        periodic_scheduler.run_sweep(
            settings=settings,
            vault=vault,
            collect_inventory=collect_inventory,
            scan_cves=scan_cves,
            trigger=f"manual:{mode}",
        ),
        name=f"manual-sweep-{mode}",
    )
    _sweep_tasks.add(task)
    task.add_done_callback(_sweep_tasks.discard)
    # Let the task take the sweep lock and publish its progress before we answer,
    # so the UI's first status poll already sees the running sweep.
    await asyncio.sleep(0)
    return {"ok": True, "started": True, "message": f"{label} started in background."}


@router.get("/settings/sweep-status")
async def get_sweep_status(_: User = Depends(get_current_user)) -> dict:
    """Lightweight status for the UI progress bar (polled while a sweep runs)."""
    return periodic_scheduler.status_dict()


@router.post("/settings/test-telegram")
async def test_telegram_bot(
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> dict:
    return await telegram_bot.test_connection(db, vault)


@router.post("/settings/test-mattermost")
async def test_mattermost(
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> dict:
    return await mattermost_notifier.test_connection(db, vault)


@router.post("/settings/test-ai")
async def test_ai_connection(
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> dict:
    cfg = await resolve_ai_config(db, vault, settings)
    async with AsyncOpenAI(
        base_url=cfg["base_url"],
        api_key=cfg["api_key"],
        timeout=30.0,
        max_retries=1,
    ) as client:
        try:
            resp = await client.chat.completions.create(
                model=cfg["model"],
                messages=[{"role": "user", "content": "Reply with OK"}],
                max_tokens=10,
            )
            reply = resp.choices[0].message.content or "OK"
            return {
                "ok": True,
                "message": f"Connected to {cfg['base_url']} (model: {cfg['model']})",
                "reply": reply.strip(),
            }
        except Exception as exc:
            return {
                "ok": False,
                "message": f"AI connection failed: {format_exception_detail(exc)}",
            }


@router.post("/settings/backup/export")
async def export_app_backup(
    body: AppBackupExportRequest,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> dict:
    try:
        return await export_encrypted_backup(db, vault, passphrase=body.passphrase)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/settings/backup/restore")
async def restore_app_backup(
    body: AppBackupRestoreRequest,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> dict:
    try:
        return await restore_encrypted_backup(
            db,
            vault,
            envelope=body.backup,
            passphrase=body.passphrase,
            mode=body.mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/settings/db-stats")
async def get_database_stats(
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> dict:
    return await get_db_stats(db, settings)


@router.post("/settings/prune-db")
async def trigger_database_prune(
    body: dict | None = None,
    settings: Settings = Depends(get_settings),
    _: User = Depends(get_current_user),
) -> dict:
    payload = body or {}
    resolved_days = max(0, int(payload.get("resolved_retention_days", 0)))
    scan_days = max(7, int(payload.get("scan_retention_days", 95)))
    clear_cache = bool(payload.get("clear_all_cache", False))
    vacuum = bool(payload.get("vacuum", True))
    return await prune_database(
        session_factory=get_session_factory(),
        settings=settings,
        resolved_retention_days=resolved_days,
        scan_retention_days=scan_days,
        clear_all_cache=clear_cache,
        vacuum=vacuum,
    )
