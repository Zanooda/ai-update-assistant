"""Resuming a job must not bypass the plan approval gate."""

from __future__ import annotations

import pytest

from app.agent.engine import _plan_was_approved
from app.models.models import Target, UpgradeEvent, UpgradeJob


async def _job(db_session, events: list[tuple[str, dict]]) -> str:
    t = Target(name=f"t-{len(events)}-{id(events)}", target_type="linux_ssh")
    db_session.add(t)
    await db_session.flush()
    j = UpgradeJob(target_id=t.id, autonomy_mode="plan_approval", status="upgrading", selected_cves_json=[])
    db_session.add(j)
    await db_session.flush()
    for i, (etype, payload) in enumerate(events, start=1):
        db_session.add(UpgradeEvent(job_id=j.id, seq=i, event_type=etype, payload_json=payload))
    await db_session.commit()
    return j.id


@pytest.mark.asyncio
async def test_no_plan_means_not_approved(db_session) -> None:
    jid = await _job(db_session, [("status_change", {"status": "planning"})])
    assert not await _plan_was_approved(db_session, jid)


@pytest.mark.asyncio
async def test_approved_agent_question_is_not_plan_approval(db_session) -> None:
    jid = await _job(db_session, [
        ("approval_request", {"kind": "agent_question"}),
        ("approval_response", {"approved": True}),
    ])
    assert not await _plan_was_approved(db_session, jid)


@pytest.mark.asyncio
async def test_rejected_then_approved_plan(db_session) -> None:
    jid = await _job(db_session, [
        ("approval_request", {"kind": "plan_approval"}),
        ("approval_response", {"approved": False}),
    ])
    assert not await _plan_was_approved(db_session, jid)
    jid2 = await _job(db_session, [
        ("plan", {"plan_markdown": "x"}),
        ("approval_request", {"kind": "plan_approval"}),
        ("approval_response", {"approved": True}),
    ])
    assert await _plan_was_approved(db_session, jid2)


@pytest.mark.asyncio
async def test_plan_with_started_execution_counts_as_approved(db_session) -> None:
    jid = await _job(db_session, [("tool_call", {"command": "apt-get update"})])
    assert not await _plan_was_approved(db_session, jid)            # no plan -> was still planning
    assert await _plan_was_approved(db_session, jid, "## Plan\nx")  # plan + execution started
