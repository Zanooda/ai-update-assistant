"""Fleet severity trend carries each target's latest scan forward day by day."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.settings import get_dashboard_trend
from app.models.models import ScanRun, Target


@pytest.mark.asyncio
async def test_trend_sums_latest_scan_per_target(db_session) -> None:
    now = datetime.now(timezone.utc)
    a, b = Target(name="a", target_type="linux_ssh"), Target(name="b", target_type="linux_ssh")
    db_session.add_all([a, b])
    await db_session.flush()
    db_session.add_all([
        ScanRun(target_id=a.id, status="completed", critical_count=2, high_count=5,
                started_at=now - timedelta(days=3), finished_at=now - timedelta(days=3)),
        ScanRun(target_id=a.id, status="completed", critical_count=1, high_count=1,
                started_at=now - timedelta(days=1), finished_at=now - timedelta(days=1)),
        ScanRun(target_id=b.id, status="completed", high_count=4,
                started_at=now - timedelta(days=2), finished_at=now - timedelta(days=2)),
        ScanRun(target_id=b.id, status="failed", critical_count=99,
                started_at=now, finished_at=now),
    ])
    await db_session.commit()

    out = await get_dashboard_trend(days=5, db=db_session, _=None)
    assert [d["critical"] for d in out] == [0, 2, 2, 1, 1]
    assert [d["high"] for d in out] == [0, 5, 9, 5, 5]
    assert out[-1]["targets"] == 2
