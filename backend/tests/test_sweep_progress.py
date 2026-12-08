"""Fleet sweep: per-run mode overrides and live progress for the UI progress bar."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from app.connectors.base import InventorySnapshot
from app.core.scheduler import PeriodicScanScheduler
from app.models.models import Target


class _Connector:
    def __init__(self, target, db, vault):
        self.target = target

    async def collect_inventory(self):
        if self.target.name == "broken":
            raise RuntimeError("ssh: connection refused")
        return InventorySnapshot(os_info={"pretty_name": "Debian 12"}, items=[])


async def _add_targets(factory, *names: str) -> None:
    async with factory() as db:
        for n in names:
            db.add(Target(name=n, target_type="linux_ssh"))
        await db.commit()


@pytest.mark.asyncio
async def test_inventory_only_sweep_reports_progress_and_skips_scan(db_session_factory, test_vault, test_settings):
    await _add_targets(db_session_factory, "alpha", "broken", "gamma")
    sched = PeriodicScanScheduler()
    scan = AsyncMock()
    with (
        patch("app.core.scheduler.ConnectorRegistry.create", side_effect=_Connector),
        patch("app.core.scheduler.HybridScanOrchestrator.scan_target", scan),
    ):
        summary = await sched.run_sweep(
            settings=test_settings,
            session_factory=db_session_factory,
            vault=test_vault,
            collect_inventory=True,
            scan_cves=False,
            trigger="manual:inventory",
        )

    scan.assert_not_called()
    assert summary["succeeded"] == 2 and summary["failed"] == 1
    status = sched.status_dict()
    assert status["is_running"] is False
    prog = status["progress"]
    assert prog["trigger"] == "manual:inventory"
    assert prog["targets_total"] == 3 and prog["targets_done"] == 3
    assert prog["steps_total"] == 3 and prog["steps_done"] == 3
    assert prog["current_phase"] == "done" and prog["finished_at"]
    assert prog["errors"][0]["target_name"] == "broken"
    # A partial manual run must not push back the next periodic full sweep.
    assert sched.last_run_at is None


@pytest.mark.asyncio
async def test_full_sweep_counts_two_steps_per_target(db_session_factory, test_vault, test_settings):
    await _add_targets(db_session_factory, "alpha", "broken")
    sched = PeriodicScanScheduler()
    seen: list[tuple[str, str]] = []

    async def fake_scan(self, target, db):
        seen.append((sched.progress["current_target_name"], sched.progress["current_phase"]))

    with (
        patch("app.core.scheduler.ConnectorRegistry.create", side_effect=_Connector),
        patch("app.core.scheduler.HybridScanOrchestrator.scan_target", fake_scan),
        patch("app.core.scheduler.maybe_trigger_auto_remediation", AsyncMock(return_value=None)),
    ):
        await sched.run_sweep(
            settings=test_settings,
            session_factory=db_session_factory,
            vault=test_vault,
            collect_inventory=True,
            scan_cves=True,
            trigger="manual:all",
        )

    assert seen == [("alpha", "scan")]  # broken fails in inventory, never reaches the scan
    prog = sched.progress
    assert prog["steps_total"] == 4 and prog["steps_done"] == 4
    assert prog["succeeded"] == 1 and prog["failed"] == 1
    assert sched.last_run_at is not None
