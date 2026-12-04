"""Inventory replacement must wait for a running CVE scan of the same target."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from app.models.models import Target
from app.scanners import orchestrator as orch


@pytest.mark.asyncio
async def test_inventory_replacement_waits_for_scan_lock(db_session) -> None:
    target = Target(name="lock-t", target_type="linux_ssh")
    db_session.add(target)
    await db_session.commit()

    snapshot = SimpleNamespace(os_info={"kernel": "x"}, items=[])
    lock = orch._get_target_lock(target.id)
    await lock.acquire()  # simulates a running scan
    task = asyncio.create_task(orch.replace_target_inventory(db_session, target, snapshot))
    await asyncio.sleep(0.05)
    assert not task.done()
    lock.release()
    await asyncio.wait_for(task, 2)
    assert target.os_info_json == {"kernel": "x"}
