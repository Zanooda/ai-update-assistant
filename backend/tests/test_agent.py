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


def _make_api_connection_error(cause_exc: Exception) -> Exception:
    import httpx
    from openai import APIConnectionError

    req = httpx.Request("POST", "https://llm.example/v1/chat/completions")
    err = APIConnectionError(request=req)
    err.__cause__ = cause_exc
    return err


@pytest.mark.asyncio
async def test_llm_transient_connection_errors_retry_and_recover(
    db_session_factory, test_vault, test_settings
):
    """Transient APIConnectionError during planning & execution retries transparently and completes."""
    import httpx
    from app.agent.engine import AIUpgradeRunner, ActiveJobHandle

    async with db_session_factory() as db:
        target = Target(name="retry-host-01", target_type="linux_ssh", autonomy_mode="autonomous")
        db.add(target)
        await db.flush()
        job = UpgradeJob(target_id=target.id, autonomy_mode="autonomous", require_backup=False)
        db.add(job)
        await db.commit()
        job_id = job.id

    sequence: list[object] = [
        _make_api_connection_error(httpx.ConnectError("All connection attempts failed")),
        _make_completion("## Plan\nUpgrade curl."),
        _make_api_connection_error(httpx.RemoteProtocolError("Server disconnected without sending a response.")),
        _make_api_connection_error(httpx.ConnectError("All connection attempts failed")),
        _make_completion(
            "All done.",
            [{"id": "c1", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "Recovered cleanly"}}],
        ),
    ]
    calls = 0

    async def _flaky_create(**kwargs):
        nonlocal calls
        calls += 1
        nxt = sequence.pop(0)
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt

    flaky_client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_flaky_create)))
    runner = AIUpgradeRunner(
        job_id,
        ActiveJobHandle(job_id=job_id),
        session_factory=db_session_factory,
        vault=test_vault,
        settings=test_settings,
        openai_client=flaky_client,  # type: ignore[arg-type]
        llm_retry_base_delay=0.005,
        llm_retry_max_delay=0.01,
    )

    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        await runner.run()

    assert calls == 5
    async with db_session_factory() as db:
        j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        events = (
            await db.execute(select(UpgradeEvent).where(UpgradeEvent.job_id == job_id).order_by(UpgradeEvent.seq))
        ).scalars().all()
        assert j.status == "completed", f"Unexpected failure: {j.error_message}"
        assert "Recovered cleanly" in (j.summary or "")
        retry_notices = [
            e.payload_json.get("message", "")
            for e in events
            if e.event_type == "status_change" and "retrying" in str(e.payload_json.get("message", "")).lower()
        ]
        assert len(retry_notices) == 3
        assert any("ConnectError: All connection attempts failed" in m for m in retry_notices)
        assert any("RemoteProtocolError" in m for m in retry_notices)


@pytest.mark.asyncio
async def test_llm_exhausted_connection_error_includes_underlying_cause_and_non_transient_fails_fast(
    db_session_factory, test_vault, test_settings
):
    """Exhausted transient errors include the underlying transport cause; 400 BadRequestError does not retry."""
    import httpx
    from openai import BadRequestError
    from app.agent.engine import AIUpgradeRunner, ActiveJobHandle

    async with db_session_factory() as db:
        t1 = Target(name="fail-conn-host", target_type="linux_ssh", autonomy_mode="autonomous")
        t2 = Target(name="fail-400-host", target_type="linux_ssh", autonomy_mode="autonomous")
        db.add_all([t1, t2])
        await db.flush()
        j1 = UpgradeJob(target_id=t1.id, autonomy_mode="autonomous", require_backup=False)
        j2 = UpgradeJob(target_id=t2.id, autonomy_mode="autonomous", require_backup=False)
        db.add_all([j1, j2])
        await db.commit()
        j1_id, j2_id = j1.id, j2.id

    conn_attempts = 0

    async def _always_conn_error(**kwargs):
        nonlocal conn_attempts
        conn_attempts += 1
        raise _make_api_connection_error(httpx.ConnectError("All connection attempts failed"))

    bad_req_attempts = 0

    async def _always_400(**kwargs):
        nonlocal bad_req_attempts
        bad_req_attempts += 1
        req = httpx.Request("POST", "https://llm.example/v1/chat/completions")
        resp = httpx.Response(400, request=req)
        raise BadRequestError("invalid model", response=resp, body={"error": {"message": "invalid model"}})

    fast_settings = test_settings.model_copy(update={"ai_max_retries": 2})

    r1 = AIUpgradeRunner(
        j1_id,
        ActiveJobHandle(job_id=j1_id),
        session_factory=db_session_factory,
        vault=test_vault,
        settings=fast_settings,
        openai_client=SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_always_conn_error))),  # type: ignore[arg-type]
        llm_retry_base_delay=0.005,
        llm_retry_max_delay=0.01,
    )
    r2 = AIUpgradeRunner(
        j2_id,
        ActiveJobHandle(job_id=j2_id),
        session_factory=db_session_factory,
        vault=test_vault,
        settings=fast_settings,
        openai_client=SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_always_400))),  # type: ignore[arg-type]
        llm_retry_base_delay=0.005,
        llm_retry_max_delay=0.01,
    )

    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        await r1.run()
        await r2.run()

    assert conn_attempts == 3  # 1 initial + 2 retries
    assert bad_req_attempts == 1  # non-transient: zero retries
    async with db_session_factory() as db:
        saved1 = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == j1_id))).scalar_one()
        saved2 = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == j2_id))).scalar_one()
        assert saved1.status == "failed"
        assert "ConnectError: All connection attempts failed" in (saved1.error_message or "")
        assert saved2.status == "failed"


@pytest.mark.asyncio
async def test_concurrent_jobs_respect_llm_concurrency_semaphore(
    db_session_factory, test_vault, test_settings
):
    """Multiple concurrent host jobs must never exceed ai_max_concurrent_requests in-flight LLM calls."""
    async with db_session_factory() as db:
        job_ids: list[str] = []
        for idx in range(5):
            t = Target(name=f"conc-host-{idx}", target_type="linux_ssh", autonomy_mode="autonomous")
            db.add(t)
            await db.flush()
            j = UpgradeJob(target_id=t.id, autonomy_mode="autonomous", require_backup=False)
            db.add(j)
            await db.flush()
            job_ids.append(j.id)
        await db.commit()

    in_flight = 0
    max_observed = 0

    def _make_client():
        step = 0

        async def _create(**kwargs):
            nonlocal in_flight, max_observed, step
            in_flight += 1
            max_observed = max(max_observed, in_flight)
            try:
                await asyncio.sleep(0.04)
                step += 1
                if step == 1:
                    return _make_completion("## Plan\nUpgrade.")
                return _make_completion(
                    "Done.",
                    [{"id": f"c{step}", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "OK"}}],
                )
            finally:
                in_flight -= 1

        return SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_create)))

    limited_settings = test_settings.model_copy(update={"ai_max_concurrent_requests": 2})
    mgr = AIUpgradeManager()

    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        handles = [
            mgr.start_job(
                jid,
                vault=test_vault,
                settings=limited_settings,
                session_factory=db_session_factory,
                openai_client=_make_client(),  # type: ignore[arg-type]
            )
            for jid in job_ids
        ]
        await asyncio.wait_for(asyncio.gather(*(h.task for h in handles if h.task)), timeout=15)

    assert max_observed == 2
    async with db_session_factory() as db:
        for jid in job_ids:
            j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == jid))).scalar_one()
            assert j.status == "completed", f"Job {jid} failed: {j.error_message}"


@pytest.mark.asyncio
async def test_abort_during_llm_retry_backoff_cancels_immediately(
    db_session_factory, test_vault, test_settings
):
    """Triggering Abort while waiting between LLM retry attempts must cancel without waiting out backoff."""
    import httpx
    from app.agent.engine import AIUpgradeRunner, ActiveJobHandle

    async with db_session_factory() as db:
        t = Target(name="abort-backoff-host", target_type="linux_ssh", autonomy_mode="autonomous")
        db.add(t)
        await db.flush()
        j = UpgradeJob(target_id=t.id, autonomy_mode="autonomous", require_backup=False)
        db.add(j)
        await db.commit()
        job_id = j.id

    first_failed = asyncio.Event()

    async def _fail_once(**kwargs):
        first_failed.set()
        raise _make_api_connection_error(httpx.ConnectError("All connection attempts failed"))

    handle = ActiveJobHandle(job_id=job_id)
    runner = AIUpgradeRunner(
        job_id,
        handle,
        session_factory=db_session_factory,
        vault=test_vault,
        settings=test_settings,
        openai_client=SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_fail_once))),  # type: ignore[arg-type]
        llm_retry_base_delay=30.0,
        llm_retry_max_delay=30.0,
    )

    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        task = asyncio.create_task(runner.run())
        await asyncio.wait_for(first_failed.wait(), timeout=5)
        await asyncio.sleep(0.05)
        handle.aborted = True
        handle.abort_event.set()
        await asyncio.wait_for(task, timeout=2.0)

    async with db_session_factory() as db:
        saved = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        assert saved.status == "cancelled"


@pytest.mark.asyncio
async def test_create_openai_client_builds_and_closes_cleanly():
    """Real AsyncOpenAI client construction with custom httpx limits/timeouts must initialize and close cleanly."""
    from app.agent.engine import _create_openai_client

    client = _create_openai_client({"base_url": "https://llm.example/v1", "api_key": "test-key"})
    try:
        assert client.max_retries == 0
        assert not client.is_closed()
    finally:
        await client.close()
    assert client.is_closed()
