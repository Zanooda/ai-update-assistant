"""Manual snapshots can run detached so slow VM snapshots don't hit the proxy timeout."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.api import backups as backups_api
from app.api.deps import get_vault
from app.core.config import get_settings
from app.core.database import get_db
from app.main import create_app


@pytest.mark.asyncio
async def test_background_snapshot_returns_immediately(db_session_factory, test_settings, test_vault, monkeypatch):
    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    release = asyncio.Event()
    calls: list[str] = []

    async def slow_backups(target, db, vault, **kw):
        calls.append(target.id)
        await release.wait()
        return []

    monkeypatch.setattr(backups_api, "execute_backups", slow_backups)
    monkeypatch.setattr(backups_api, "get_session_factory", lambda: db_session_factory)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        h = {"Authorization": f"Bearer {r.json()['access_token']}"}
        r = await client.post("/api/targets", json={"name": "bg", "target_type": "linux_ssh"}, headers=h)
        tid = r.json()["id"]

        r = await client.post(f"/api/targets/{tid}/backups?background=true", json={"providers": [], "note": ""}, headers=h)
        assert r.status_code == 201 and r.json() == []
        await asyncio.sleep(0.05)
        assert calls == [tid]
        assert (await client.get(f"/api/targets/{tid}/backups/running", headers=h)).json() == {"running": True}
        r = await client.post(f"/api/targets/{tid}/backups?background=true", json={"providers": [], "note": ""}, headers=h)
        assert r.status_code == 409

        release.set()
        await asyncio.sleep(0.05)
        assert (await client.get(f"/api/targets/{tid}/backups/running", headers=h)).json() == {"running": False}
