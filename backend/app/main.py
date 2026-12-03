"""FastAPI application entrypoint for Update Assistant."""

from __future__ import annotations

from contextlib import asynccontextmanager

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
from app.core.scheduler import periodic_scheduler
from app.core.telegram_bot import telegram_bot
from app.models.models import User


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = get_settings()
    init_engine(cfg.database_url)
    await create_tables()

    # Optional env-based admin bootstrap if configured and no users exist yet
    if cfg.bootstrap_admin_username and cfg.bootstrap_admin_password:
        sf = get_session_factory()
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

    ai_upgrade_manager.set_notifier(telegram_bot.handle_job_event)
    periodic_scheduler.set_sweep_notifier(telegram_bot.notify_sweep_findings)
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
