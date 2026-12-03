"""Tests for AI safety guardrails and end-to-end interactive & autonomous AI upgrade flows."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from sqlalchemy import select

from app.agent.engine import AIUpgradeManager, ApprovalDecision
from app.agent.safety import classify_command, requires_human_approval
from app.backups.base import BackupOutcome
from app.connectors.base import BaseConnector, ConnectionCheckResult, HealthCheckResult, InventorySnapshot
from app.models.models import Target, UpgradeEvent, UpgradeJob, VulnerabilityFinding
from app.transports.ssh import CommandResult


def test_command_safety_classifier_and_policy_matrix():
    assert classify_command("journalctl -xeu nginx | tail -n 50").risk == "SAFE"
    assert classify_command("kubectl get pods -A").risk == "SAFE"
    assert classify_command("apt-get update && apt-get install -y openssl").risk == "SAFE"
    assert classify_command("helm upgrade ingress ingress-nginx/ingress-nginx").risk == "SAFE"
    assert classify_command("ls -la /var/run/reboot-required* 2>/dev/null || echo none").risk == "SAFE"
    assert classify_command("reboot").risk == "SAFE"
    assert classify_command("helm uninstall prod-db").risk == "SAFE"
    assert classify_command("rm -rf /").risk == "BLOCKED"
    assert classify_command("dd if=/dev/zero of=/dev/sda").risk == "BLOCKED"

    # plan_approval (default): approve plan once, never pause for per-command approval
    assert not requires_human_approval("SAFE", "plan_approval")
    assert requires_human_approval("BLOCKED", "plan_approval")

    # interactive (opt-in step-by-step): pauses on every command
    assert requires_human_approval("SAFE", "interactive")

    # autonomous: runs everything except BLOCKED
    assert not requires_human_approval("SAFE", "autonomous")
    assert requires_human_approval("BLOCKED", "autonomous")


class _FakeConnector(BaseConnector):
    target_type = "linux_ssh"

    def __init__(self, target, db, vault):
        super().__init__(target, db, vault)
        self.commands_run: list[str] = []
        self.apt_attempts = 0

    async def test_connection(self):
        return ConnectionCheckResult(ok=True, message="ok")

    async def collect_inventory(self):
        return InventorySnapshot(os_info={"pretty_name": "Debian 12"}, items=[])

    async def execute_command(self, command, *, timeout=120, sudo=False, stream_callback=None):
        self.commands_run.append(command)
        # Simulate first upgrade attempt failing due to broken dpkg state -> triggers AI troubleshooting!
        if "apt-get install" in command and self.apt_attempts == 0:
            self.apt_attempts += 1
            return CommandResult(command=command, exit_code=100, stdout="", stderr="E: dpkg was interrupted, run dpkg --configure -a", duration_ms=10)
        return CommandResult(command=command, exit_code=0, stdout="OK: upgraded openssl to 3.0.15", stderr="", duration_ms=12)

    async def check_health(self, services=None):
        return HealthCheckResult(healthy=True, summary="All services active", checks=[{"name": "systemd", "ok": True}])

    def build_agent_context(self):
        return "Fake Debian 12 target"


def _make_completion(content: str = "", tool_calls: list[dict] | None = None):
    tc_objs = None
    if tool_calls:
        tc_objs = [
            SimpleNamespace(
                id=tc["id"],
                function=SimpleNamespace(name=tc["name"], arguments=json.dumps(tc["arguments"])),
            )
            for tc in tool_calls
        ]
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content, tool_calls=tc_objs))]
    )


class _ScriptedOpenAIClient:
    def __init__(self, responses: list):
        self._responses = list(responses)
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    async def _create(self, **kwargs):
        return self._responses.pop(0)


@pytest.mark.asyncio
async def test_autonomous_upgrade_with_backup_troubleshooting_and_verification(
    db_session_factory, test_vault, test_settings
):
    async with db_session_factory() as db:
        target = Target(name="prod-web-01", target_type="linux_ssh", autonomy_mode="autonomous")
        db.add(target)
        await db.flush()
        db.add(
            VulnerabilityFinding(
                target_id=target.id,
                cve_id="CVE-2024-0727",
                package_name="openssl",
                installed_version="3.0.11",
                fixed_version="3.0.15",
                ecosystem="Debian:12",
                severity="HIGH",
            )
        )
        job = UpgradeJob(
            target_id=target.id,
            autonomy_mode="autonomous",
            selected_cves_json=["CVE-2024-0727"],
            require_backup=True,
        )
        db.add(job)
        await db.commit()
        job_id = job.id

    scripted_llm = _ScriptedOpenAIClient(
        [
            # 1. Plan generation
            _make_completion("## Plan\n1. Snapshot host\n2. Upgrade openssl\n3. Verify health"),
            # 2. First attempt: apt-get install (will fail with dpkg interrupted!)
            _make_completion(
                "Upgrading openssl now.",
                [{"id": "c1", "name": "run_command", "arguments": {"command": "apt-get install -y openssl", "reason": "Fix CVE-2024-0727"}}],
            ),
            # 3. Troubleshooting step: AI sees dpkg interrupted, runs dpkg --configure -a
            _make_completion(
                "Detected interrupted dpkg state; fixing before retrying upgrade.",
                [{"id": "c2", "name": "run_command", "arguments": {"command": "dpkg --configure -a", "reason": "Repair dpkg state"}}],
            ),
            # 4. Retry upgrade (succeeds)
            _make_completion(
                "Retrying openssl upgrade.",
                [{"id": "c3", "name": "run_command", "arguments": {"command": "apt-get install -y openssl", "reason": "Retry openssl upgrade"}}],
            ),
            # 5. Health check
            _make_completion(
                "Verifying service health.",
                [{"id": "c4", "name": "check_service_health", "arguments": {}}],
            ),
            # 6. Finish
            _make_completion(
                "All done.",
                [{"id": "c5", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "Fixed dpkg state and upgraded openssl"}}],
            ),
        ]
    )

    fake_connector_holder: list[_FakeConnector] = []

    def _fake_create(target, db, vault):
        fc = _FakeConnector(target, db, vault)
        fake_connector_holder.append(fc)
        return fc

    async def _fake_host_backup(self, target, db, vault, *, tag, note=""):
        return BackupOutcome(ok=True, provider="host_snapshot", snapshot_ref=f"zfs:rpool@{tag}")

    mgr = AIUpgradeManager()
    with (
        patch("app.agent.engine.ConnectorRegistry.create", side_effect=_fake_create),
        patch("app.backups.host_snapshot.HostSnapshotProvider.create_backup", new=_fake_host_backup),
    ):
        handle = mgr.start_job(
            job_id,
            vault=test_vault,
            settings=test_settings,
            session_factory=db_session_factory,
            openai_client=scripted_llm,  # type: ignore[arg-type]
        )
        assert handle.task is not None
        await asyncio.wait_for(handle.task, timeout=15)

    async with db_session_factory() as db:
        job = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        events = (
            await db.execute(select(UpgradeEvent).where(UpgradeEvent.job_id == job_id).order_by(UpgradeEvent.seq))
        ).scalars().all()
        assert job.status == "completed", f"Job failed with error: {job.error_message}"
        assert "Fixed dpkg state" in job.summary
        event_types = [e.event_type for e in events]
        assert "plan" in event_types
        assert "backup" in event_types
        assert any(e.event_type == "status_change" and e.payload_json.get("status") == "troubleshooting" for e in events)


@pytest.mark.asyncio
async def test_interactive_mode_pauses_for_plan_and_command_approval(
    db_session_factory, test_vault, test_settings
):
    async with db_session_factory() as db:
        target = Target(name="db-01", target_type="linux_ssh", autonomy_mode="interactive")
        db.add(target)
        await db.flush()
        job = UpgradeJob(target_id=target.id, autonomy_mode="interactive", require_backup=False)
        db.add(job)
        await db.commit()
        job_id = job.id

    scripted_llm = _ScriptedOpenAIClient(
        [
            _make_completion("## Interactive Plan\nUpgrade curl."),
            _make_completion(
                "Ready to upgrade curl.",
                [{"id": "c1", "name": "run_command", "arguments": {"command": "apt-get install -y curl", "reason": "Upgrade curl"}}],
            ),
            _make_completion(
                "Done.",
                [{"id": "c2", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "Upgraded curl interactively"}}],
            ),
        ]
    )

    mgr = AIUpgradeManager()
    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        handle = mgr.start_job(
            job_id,
            vault=test_vault,
            settings=test_settings,
            session_factory=db_session_factory,
            openai_client=scripted_llm,  # type: ignore[arg-type]
        )

        # Wait until awaiting_plan_approval
        for _ in range(50):
            async with db_session_factory() as db:
                j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
                if j.status == "awaiting_plan_approval":
                    break
            await asyncio.sleep(0.05)
        else:
            pytest.fail("Job did not pause for plan approval")

        mgr.submit_approval(job_id, ApprovalDecision(approved=True))

        # Wait until awaiting_approval for mutating apt-get command
        for _ in range(50):
            async with db_session_factory() as db:
                j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
                if j.status == "awaiting_approval":
                    assert j.pending_action_json["command"] == "apt-get install -y curl"
                    break
            await asyncio.sleep(0.05)
        else:
            pytest.fail("Job did not pause for command approval")

        mgr.submit_approval(job_id, ApprovalDecision(approved=True))
        assert handle.task is not None
        await asyncio.wait_for(handle.task, timeout=15)

    async with db_session_factory() as db:
        j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        assert j.status == "completed"


@pytest.mark.asyncio
async def test_plan_approval_mode_auto_executes_commands_and_allows_ask_user(
    db_session_factory, test_vault, test_settings
):
    async with db_session_factory() as db:
        target = Target(name="app-02", target_type="linux_ssh", autonomy_mode="plan_approval")
        db.add(target)
        await db.flush()
        job = UpgradeJob(target_id=target.id, autonomy_mode="plan_approval", require_backup=False)
        db.add(job)
        await db.commit()
        job_id = job.id

    scripted_llm = _ScriptedOpenAIClient(
        [
            _make_completion("## Plan\nUpgrade openssl non-destructively."),
            _make_completion(
                "Running upgrade.",
                [{"id": "c1", "name": "run_command", "arguments": {"command": "apt-get install -y openssl", "reason": "Upgrade openssl"}}],
            ),
            _make_completion(
                "Service needs config choice.",
                [{"id": "c2", "name": "ask_user", "arguments": {"question": "Keep existing nginx.conf?", "suggested_options": ["Keep existing", "Use new"]}}],
            ),
            _make_completion(
                "All done.",
                [{"id": "c3", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "Upgraded and preserved config"}}],
            ),
        ]
    )

    mgr = AIUpgradeManager()
    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        handle = mgr.start_job(
            job_id,
            vault=test_vault,
            settings=test_settings,
            session_factory=db_session_factory,
            openai_client=scripted_llm,  # type: ignore[arg-type]
        )

        # 1. Must pause for plan approval ONCE
        for _ in range(50):
            async with db_session_factory() as db:
                j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
                if j.status == "awaiting_plan_approval":
                    break
            await asyncio.sleep(0.05)
        else:
            pytest.fail("plan_approval did not pause for plan approval")

        mgr.submit_approval(job_id, ApprovalDecision(approved=True))

        # 2. Must AUTO-EXECUTE apt-get install without pausing, then pause ONLY for ask_user!
        for _ in range(50):
            async with db_session_factory() as db:
                j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
                if j.status == "awaiting_approval":
                    assert j.pending_action_json["kind"] == "agent_question"
                    assert "Keep existing" in j.pending_action_json["options"]
                    break
            await asyncio.sleep(0.05)
        else:
            pytest.fail("plan_approval did not pause for ask_user question")

        mgr.submit_approval(job_id, ApprovalDecision(approved=True, feedback="Keep existing"))
        assert handle.task is not None
        await asyncio.wait_for(handle.task, timeout=15)

    async with db_session_factory() as db:
        j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        assert j.status == "completed"


@pytest.mark.asyncio
async def test_periodic_scheduler_sweep_runs_inventory_and_scan(
    db_session_factory, test_vault, test_settings
):
    from app.core.scheduler import PeriodicScanScheduler

    async with db_session_factory() as db:
        db.add(Target(name="sched-node", target_type="linux_ssh"))
        await db.commit()

    sched = PeriodicScanScheduler()
    with patch("app.core.scheduler.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        summary = await sched.run_sweep(
            settings=test_settings,
            session_factory=db_session_factory,
            vault=test_vault,
        )
        assert summary["scanned"] == 1
        assert summary["succeeded"] == 1
        assert summary["failed"] == 0
