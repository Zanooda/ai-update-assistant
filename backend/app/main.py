"""FastAPI application entrypoint for Update Assistant."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select

# Import connectors and backups so plugin registries self-register at startup
import app.backups  # noqa: F401
import app.connectors  # noqa: F401
from app.api import auth, backups, credentials, jobs, settings as settings_api, targets, vulnerabilities
from app.agent.engine import ai_upgrade_manager
from app.core.auth import hash_password
from app.core.config import get_settings
from app.core.database import create_tables, get_session_factory, init_engine
from app.core.mattermost import mattermost_notifier
from app.core.scheduler import periodic_scheduler
from app.core.telegram_bot import telegram_bot
from app.models.models import ScanRun, UpgradeEvent, UpgradeJob, User

logger = logging.getLogger(__name__)
_TERMINAL_JOB_STATUSES = ("completed", "failed", "cancelled", "rolled_back")


async def notify_job_event(event_kind: str, payload: dict) -> None:
    results = await asyncio.gather(
        telegram_bot.handle_job_event(event_kind, payload),
        mattermost_notifier.handle_job_event(event_kind, payload),
        return_exceptions=True,
    )
    for channel, result in zip(("telegram", "mattermost"), results):
        if isinstance(result, Exception):
            logger.warning("%s job notification failed (%s): %s", channel, event_kind, result)


async def notify_sweep_findings(summary: dict, urgent_cves: list[dict]) -> None:
    results = await asyncio.gather(
        telegram_bot.notify_sweep_findings(summary, urgent_cves),
        mattermost_notifier.notify_sweep_findings(summary, urgent_cves),
        return_exceptions=True,
    )
    for channel, result in zip(("telegram", "mattermost"), results):
        if isinstance(result, Exception):
            logger.warning("%s sweep notification failed: %s", channel, result)


async def reconcile_orphaned_jobs(session_factory) -> int:
    """Mark any non-terminal UpgradeJobs left behind by a prior process restart as failed so they can be resumed."""
    now = datetime.now(timezone.utc)
    msg = "Interrupted by server restart — click Resume to continue."
    async with session_factory() as db:
        orphans = (
            await db.execute(
                select(UpgradeJob).where(UpgradeJob.status.notin_(_TERMINAL_JOB_STATUSES))
            )
        ).scalars().all()
        if not orphans:
            return 0
        for job in orphans:
            job.status = "failed"
            job.error_message = msg
            job.pending_action_json = None
            job.finished_at = now
            max_seq = (
                await db.execute(
                    select(func.coalesce(func.max(UpgradeEvent.seq), 0)).where(UpgradeEvent.job_id == job.id)
                )
            ).scalar_one()
            db.add(
                UpgradeEvent(
                    job_id=job.id,
                    seq=int(max_seq) + 1,
                    event_type="status_change",
                    payload_json={"status": "failed", "message": msg},
                    created_at=now,
                )
            )
        await db.commit()
        logger.warning("Reconciled %d orphaned upgrade job(s) after server restart", len(orphans))
        return len(orphans)


async def reconcile_orphaned_scans(session_factory) -> int:
    """Mark ScanRuns still "running" from a prior process as failed.

    Scans run in-process, so nothing can still be working on them after a restart; without this they
    would show as running forever.
    """
    now = datetime.now(timezone.utc)
    async with session_factory() as db:
        orphans = (await db.execute(select(ScanRun).where(ScanRun.status == "running"))).scalars().all()
        for run in orphans:
            run.status = "failed"
            run.error_message = "Interrupted by server restart."
            run.finished_at = now
        if orphans:
            await db.commit()
            logger.warning("Reconciled %d orphaned scan run(s) after server restart", len(orphans))
        return len(orphans)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = get_settings()
    init_engine(cfg.database_url)
    await create_tables()
    sf = get_session_factory()
    await reconcile_orphaned_jobs(sf)
    await reconcile_orphaned_scans(sf)

    # Optional env-based admin bootstrap if configured and no users exist yet
    if cfg.bootstrap_admin_username and cfg.bootstrap_admin_password:
        async with sf() as db:
            count = (await db.execute(select(func.count()).select_from(User))).scalar_one()
            if count == 0:
                db.add(
                    User(
                        username=cfg.bootstrap_admin_username.strip(),
                        password_hash=hash_password(cfg.bootstrap_admin_password),
                        role="admin",
                    )
                )
                await db.commit()

    ai_upgrade_manager.set_notifier(notify_job_event)
    periodic_scheduler.set_sweep_notifier(notify_sweep_findings)
    periodic_scheduler.start(cfg)
    telegram_bot.start(cfg)
    try:
        yield
    finally:
        await telegram_bot.stop()
        await periodic_scheduler.stop()


def create_app() -> FastAPI:
    cfg = get_settings()
    application = FastAPI(
        title=cfg.app_name,
        version="0.1.0",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Total-Count", "X-Unique-Cves", "X-Severity-Counts"],
    )

    application.include_router(auth.router)
    application.include_router(credentials.router)
    application.include_router(targets.router)
    application.include_router(vulnerabilities.router)
    application.include_router(backups.router)
    application.include_router(jobs.router)
    application.include_router(settings_api.router)

    @application.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "app": cfg.app_name}

    return application


app = create_app()
