"""Tests for CISA KEV/EPSS, registry & lockfile discovery, SSH/Ansible import, Telegram bot, and Job Resume."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
import respx
from sqlalchemy import select

from app.agent.engine import AIUpgradeManager
from app.connectors.importers import parse_ansible_inventory, parse_ssh_config
from app.connectors.registry_updates import (
    find_newer_semver_tag,
    parse_go_mod,
    parse_package_lock_json,
    parse_requirements_txt,
)
from app.core.telegram_bot import TelegramBotService
from app.models.models import Target, UpgradeEvent, UpgradeJob, VulnerabilityFinding
from app.scanners.enrichment import CISA_KEV_URL, EPSS_API_URL, fetch_epss_scores, load_kev_cve_set
from tests.test_agent import _FakeConnector, _ScriptedOpenAIClient, _make_completion


@pytest.mark.asyncio
async def test_kev_and_epss_enrichment_with_cache(db_session):
    with respx.mock() as mock:
        kev_route = mock.get(CISA_KEV_URL).mock(
            return_value=httpx.Response(
                200,
                json={"vulnerabilities": [{"cveID": "CVE-2024-3094"}, {"cveID": "CVE-2025-12345"}]},
            )
        )
        epss_route = mock.get(url__startswith=EPSS_API_URL).mock(
            return_value=httpx.Response(
                200,
                json={"data": [{"cve": "CVE-2024-3094", "epss": "0.94123"}]},
            )
        )

        async with httpx.AsyncClient() as client:
            kevs1 = await load_kev_cve_set(db_session, http_client=client)
            kevs2 = await load_kev_cve_set(db_session, http_client=client)
            assert "CVE-2024-3094" in kevs1
            assert kevs1 == kevs2
            assert kev_route.call_count == 1  # Cached

            epss1 = await fetch_epss_scores({"CVE-2024-3094"}, db_session, http_client=client)
            epss2 = await fetch_epss_scores({"CVE-2024-3094"}, db_session, http_client=client)
            assert epss1["CVE-2024-3094"] == pytest.approx(0.94123)
            assert epss2 == epss1
            assert epss_route.call_count == 1  # Cached


def test_registry_semver_and_lockfile_parsers():
    assert find_newer_semver_tag("1.25.3-alpine", ["1.25.2-alpine", "1.27.4-alpine", "1.28.0-rc1-alpine", "1.27.5-bookworm"]) == "1.27.4-alpine"
    assert find_newer_semver_tag("latest", ["1.0.0", "2.0.0"]) is None

    reqs = parse_requirements_txt("fastapi==0.115.0\n# comment\nuvicorn==0.32.1\n", "/opt/app/requirements.txt")
    assert len(reqs) == 2 and reqs[0].ecosystem == "PyPI"

    npm = parse_package_lock_json(
        json.dumps({"packages": {"": {"version": "1.0.0"}, "node_modules/lodash": {"version": "4.17.20"}}}),
        "/srv/web/package-lock.json",
    )
    assert len(npm) == 1 and npm[0].name == "lodash" and npm[0].ecosystem == "npm"

    gomod = parse_go_mod("module x\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n", "/opt/svc/go.mod")
    assert len(gomod) == 1 and gomod[0].version == "1.9.1" and gomod[0].ecosystem == "Go"


def test_ssh_config_and_ansible_importers():
    ssh_cfg = """
    Host *
      ServerAliveInterval 60

    Host eu-bastion
      HostName bastion.example.com
      User jump
      Port 2222

    Host internal-db
      HostName 10.0.5.10
      User ubuntu
      ProxyJump eu-bastion
    """
    hosts = parse_ssh_config(ssh_cfg)
    assert [h.name for h in hosts] == ["eu-bastion", "internal-db"]
    assert hosts[1].proxy_jump == "eu-bastion"
    assert hosts[0].port == 2222

    ansible_yaml = """
    all:
      children:
        webservers:
          vars:
            ansible_user: ops
          hosts:
            web-01:
              ansible_host: 10.1.0.11
              ansible_ssh_common_args: "-J eu-bastion"
    """
    ahosts = parse_ansible_inventory(ansible_yaml)
    assert len(ahosts) == 1
    assert ahosts[0].name == "web-01"
    assert ahosts[0].host == "10.1.0.11"
    assert ahosts[0].username == "ops"
    assert ahosts[0].proxy_jump == "eu-bastion"
    assert "webservers" in ahosts[0].tags

    ansible_ini = "[db]\ndb-01 ansible_host=10.2.0.5 ansible_port=2200 ansible_user=postgres\n"
    ihosts = parse_ansible_inventory(ansible_ini)
    assert len(ihosts) == 1 and ihosts[0].port == 2200 and ihosts[0].tags == ["db"]


@pytest.mark.asyncio
async def test_telegram_bot_commands_and_status(db_session_factory, test_settings, test_vault):
    async with db_session_factory() as db:
        t = Target(name="web-prod-01", target_type="linux_ssh", status="online", os_info_json={"reboot_required": True})
        db.add(t)
        await db.flush()
        db.add(
            VulnerabilityFinding(
                target_id=t.id,
                cve_id="CVE-2025-99999",
                package_name="openssl",
                installed_version="3.0.1",
                fixed_version="3.0.2",
                severity="CRITICAL",
                is_kev=True,
                status="open",
            )
        )
        await db.commit()

    bot = TelegramBotService()
    with patch("app.core.telegram_bot.get_session_factory", return_value=db_session_factory):
        st_html, st_kb = await bot._dispatch_command("/status", test_settings, test_vault)
        assert "1/1 online" in st_html
        assert "CISA KEV:</b> 1" in st_html
        assert "web-prod-01" in st_html
        assert st_kb and "inline_keyboard" in st_kb

        cves_html, _ = await bot._dispatch_command("/cves", test_settings, test_vault)
        assert "CVE-2025-99999" in cves_html
        assert "KEV" in cves_html


@pytest.mark.asyncio
async def test_resume_failed_job_continues_to_completion(db_session_factory, test_vault, test_settings):
    async with db_session_factory() as db:
        t = Target(name="resume-host", target_type="linux_ssh", autonomy_mode="plan_approval")
        db.add(t)
        await db.flush()
        j = UpgradeJob(
            target_id=t.id,
            autonomy_mode="plan_approval",
            status="failed",
            plan_markdown="## Plan\nUpgrade openssl",
            error_message="Interrupted mid-upgrade",
            require_backup=False,
        )
        db.add(j)
        await db.flush()
        db.add(UpgradeEvent(job_id=j.id, seq=1, event_type="tool_call", payload_json={"command": "apt-get update"}))
        await db.commit()
        job_id = j.id

    scripted_llm = _ScriptedOpenAIClient(
        [
            _make_completion(
                "Resuming and completing upgrade.",
                [{"id": "r1", "name": "run_command", "arguments": {"command": "apt-get install -y openssl", "reason": "Finish upgrade"}}],
            ),
            _make_completion(
                "Done.",
                [{"id": "r2", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "Resumed and finished cleanly"}}],
            ),
        ]
    )

    mgr = AIUpgradeManager()
    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _FakeConnector(t, d, v)):
        handle = mgr.resume_job(
            job_id,
            vault=test_vault,
            instructions="Finish remaining packages",
            settings=test_settings,
            session_factory=db_session_factory,
            openai_client=scripted_llm,  # type: ignore[arg-type]
        )
        assert handle.task is not None
        await asyncio.wait_for(handle.task, timeout=15)

    async with db_session_factory() as db:
        j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        assert j.status == "completed"
        assert "Resumed" in j.summary


@pytest.mark.asyncio
async def test_upsert_vuln_cache_handles_concurrent_duplicates(db_session_factory):
    from datetime import datetime, timezone
    from app.models.models import VulnCache
    from app.scanners.base import upsert_vuln_cache

    now = datetime.now(timezone.utc)
    # First batch of 150 keys (exceeds chunk_size=100)
    batch1 = {f"osv:USN-{i}-1": {"id": f"USN-{i}-1", "v": 1} for i in range(150)}
    async with db_session_factory() as db:
        await upsert_vuln_cache(db, batch1, now)
        await db.commit()

    # Second concurrent overlapping batch updating existing keys + adding new ones
    later = datetime.now(timezone.utc)
    batch2 = {f"osv:USN-{i}-1": {"id": f"USN-{i}-1", "v": 2} for i in range(100, 180)}
    async with db_session_factory() as db:
        await upsert_vuln_cache(db, batch2, later)
        await db.commit()

    async with db_session_factory() as db:
        rows = (await db.execute(select(VulnCache))).scalars().all()
        by_key = {r.cache_key: r for r in rows}
        assert len(by_key) == 180
        assert by_key["osv:USN-10-1"].payload_json["v"] == 1
        assert by_key["osv:USN-120-1"].payload_json["v"] == 2
        assert by_key["osv:USN-179-1"].payload_json["v"] == 2


def test_telegram_md_to_html_formatting():
    from app.core.telegram_bot import md_to_tg_html

    md = (
        "## Upgrade Plan\n"
        "- Upgrade **openssl** (`3.0.1` -> `3.0.2`) & check `<status>`\n"
        "```bash\n"
        "apt-get upgrade -y && echo '<ok>'\n"
        "```"
    )
    rendered = md_to_tg_html(md)
    assert "<b>Upgrade Plan</b>" in rendered
    assert "<b>openssl</b>" in rendered
    assert "<code>3.0.1</code>" in rendered
    assert "&amp; check <code>&lt;status&gt;</code>" in rendered
    assert "<pre>apt-get upgrade -y &amp;&amp; echo '&lt;ok&gt;'</pre>" in rendered


@pytest.mark.asyncio
async def test_auto_remediate_policy_trigger_and_guards(db_session_factory, test_vault, test_settings):
    from app.scanners.auto_remediate import maybe_trigger_auto_remediation

    async with db_session_factory() as db:
        t = Target(
            name="auto-host",
            target_type="linux_ssh",
            autonomy_mode="plan_approval",
            auto_remediate_policy_json={
                "enabled": True,
                "autonomy_mode": "autonomous",
                "min_severity": "HIGH",
                "kev_only": False,
                "require_backup": False,
                "user_instructions": "Do not reboot automatically.",
            },
        )
        db.add(t)
        await db.flush()
        # Unfixed CRITICAL -> must be ignored (not fixable)
        db.add(
            VulnerabilityFinding(
                target_id=t.id,
                cve_id="CVE-2026-0001",
                package_name="kernel",
                installed_version="6.1",
                fixed_version=None,
                severity="CRITICAL",
                status="open",
            )
        )
        # Fixable LOW -> below min_severity=HIGH -> must be ignored
        db.add(
            VulnerabilityFinding(
                target_id=t.id,
                cve_id="CVE-2026-0002",
                package_name="zip",
                installed_version="3.0-1",
                fixed_version="3.0-2",
                severity="LOW",
                status="open",
            )
        )
        # Fixable HIGH -> should trigger!
        db.add(
            VulnerabilityFinding(
                target_id=t.id,
                cve_id="CVE-2026-0003",
                package_name="openssl",
                installed_version="3.0.1",
                fixed_version="3.0.2",
                severity="HIGH",
                status="open",
            )
        )
        await db.commit()

        job = await maybe_trigger_auto_remediation(db, t, vault=test_vault, settings=test_settings, start_runner=False)
        assert job is not None
        assert job.autonomy_mode == "autonomous"
        assert job.selected_cves_json == ["CVE-2026-0003"]
        assert job.require_backup is False
        assert "Do not reboot automatically." in job.user_instructions

        # While that job is still queued/active, a second trigger must be skipped
        dup = await maybe_trigger_auto_remediation(db, t, vault=test_vault, settings=test_settings, start_runner=False)
        assert dup is None

        # Even if that job fails, cooldown guard prevents re-launching on the exact same CVE set
        job.status = "failed"
        await db.commit()
        cooled = await maybe_trigger_auto_remediation(db, t, vault=test_vault, settings=test_settings, start_runner=False)
        assert cooled is None


@pytest.mark.asyncio
async def test_telegram_cve_alert_actionable_buttons_and_mute(db_session_factory, test_vault, test_settings):
    from app.models.models import AppSetting

    async with db_session_factory() as db:
        t = Target(name="web-01", target_type="linux_ssh", status="online", autonomy_mode="plan_approval")
        db.add(t)
        await db.flush()
        db.add(
            VulnerabilityFinding(
                target_id=t.id,
                cve_id="CVE-2026-55555",
                package_name="nginx",
                installed_version="1.24.0",
                fixed_version="1.24.1",
                severity="CRITICAL",
                is_kev=True,
                status="open",
            )
        )
        await db.commit()
        tid = t.id

    bot = TelegramBotService()
    captured: list[dict] = []

    async def _fake_broadcast(text, *, reply_markup=None, **kwargs):
        captured.append({"text": text, "reply_markup": reply_markup})

    with patch.object(bot, "broadcast", side_effect=_fake_broadcast):
        await bot.notify_sweep_findings(
            {"scanned": 1},
            [
                {
                    "target_id": tid,
                    "target_name": "web-01",
                    "cve_id": "CVE-2026-55555",
                    "severity": "CRITICAL",
                    "is_kev": True,
                    "package_name": "nginx",
                    "installed_version": "1.24.0",
                    "fixed_version": "1.24.1",
                }
            ],
        )

    assert len(captured) == 1
    kb_buttons = [btn for row in captured[0]["reply_markup"]["inline_keyboard"] for btn in row]
    cb_datas = [b["callback_data"] for b in kb_buttons]
    fix_cb = next(c for c in cb_datas if c.startswith("fixt:"))
    assert "mute_cves" in cb_datas
    assert "ack_cves" in cb_datas

    with (
        patch("app.core.telegram_bot.get_session_factory", return_value=db_session_factory),
        patch("app.core.telegram_bot.ai_upgrade_manager.start_job") as mock_start,
    ):
        toast, html_msg, _ = await bot._handle_callback(fix_cb, test_settings, test_vault)
        assert "web-01" in toast
        assert "AI Remediation Started" in (html_msg or "")
        mock_start.assert_called_once()

        toast2, html_msg2, _ = await bot._handle_callback("mute_cves", test_settings, test_vault)
        assert "muted" in toast2.lower()
        assert "Muted" in (html_msg2 or "")

    async with db_session_factory() as db:
        row = (await db.execute(select(AppSetting).where(AppSetting.key == "telegram_config"))).scalar_one()
        assert row.value_json["notify_new_cves"] is False


def test_telegram_long_markdown_chunking_without_truncation():
    from app.core.telegram_bot import md_to_tg_html, split_markdown_chunks

    sections = [
        f"## Step {i}: Upgrade package-{i}\n"
        f"- Check current state of `package-{i}` and verify dependencies\n"
        f"```bash\napt-get install -y package-{i}\nsystemctl status service-{i}\n```\n"
        for i in range(1, 35)
    ]
    full_plan = "\n".join(sections)
    assert len(full_plan) > 4500

    chunks = split_markdown_chunks(full_plan, max_chars=2000)
    assert len(chunks) >= 3
    # Every single step from 1 through 34 must appear intact with zero truncation!
    joined_html = "\n".join(md_to_tg_html(c) for c in chunks)
    assert "Step 1: Upgrade package-1" in joined_html
    assert "Step 34: Upgrade package-34" in joined_html
    for c in chunks:
        assert len(md_to_tg_html(c)) < 4000


@pytest.mark.asyncio
async def test_web_ui_reply_syncs_back_to_telegram():
    bot = TelegramBotService()
    job_id = "11112222-3333-4444-5555-666677778888"
    bot._pending_approval_msgs[job_id] = [("123456", 99, "agent_question")]

    synced: list[tuple] = []

    async def _fake_sync(pending, text, *, job_id):
        synced.append((pending, text, job_id))

    with patch.object(bot, "_sync_reply_to_telegram", side_effect=_fake_sync):
        await bot.handle_job_event(
            "approval_resolved",
            {
                "job_id": job_id,
                "target_name": "app-01",
                "kind": "agent_question",
                "approved": True,
                "feedback": "Yes, go ahead and reboot now",
                "source": "web",
            },
        )

    assert len(synced) == 1
    assert synced[0][0] == [("123456", 99, "agent_question")]
    assert "Answered in Web UI" in synced[0][1]
    assert "Yes, go ahead and reboot now" in synced[0][1]
    assert job_id not in bot._pending_approval_msgs


@pytest.mark.asyncio
async def test_reboot_disconnect_waits_for_reconnect_and_completes(db_session_factory, test_vault, test_settings):
    from app.agent.engine import is_reboot_command
    from app.connectors.base import ConnectionCheckResult

    assert is_reboot_command("sudo reboot") is True
    assert is_reboot_command("systemctl reboot") is True
    assert is_reboot_command("shutdown -r now") is True
    assert is_reboot_command("ls -la /var/run/reboot-required* 2>/dev/null || echo none") is False

    class _RebootingConnector(_FakeConnector):
        def __init__(self, target, db, vault):
            super().__init__(target, db, vault)
            self.test_calls = 0

        async def execute_command(self, command, timeout=180, sudo=False, stream_callback=None):
            if "reboot" in command:
                raise ConnectionRefusedError("Connection refused (rebooting)")
            return await super().execute_command(command, timeout=timeout, sudo=sudo, stream_callback=stream_callback)

        async def test_connection(self):
            self.test_calls += 1
            if self.test_calls < 2:
                return ConnectionCheckResult(ok=False, message="Connection refused")
            return ConnectionCheckResult(ok=True, message="Back online")

    async with db_session_factory() as db:
        t = Target(name="reboot-host", target_type="linux_ssh", autonomy_mode="autonomous", allow_auto_reboot=True)
        db.add(t)
        await db.flush()
        j = UpgradeJob(target_id=t.id, autonomy_mode="autonomous", status="queued", require_backup=False)
        db.add(j)
        await db.commit()
        job_id = j.id

    scripted_llm = _ScriptedOpenAIClient(
        [
            _make_completion("## Plan\nReboot host and verify."),
            _make_completion(
                "Rebooting now.",
                [{"id": "rb1", "name": "run_command", "arguments": {"command": "sudo reboot", "reason": "Apply new kernel"}}],
            ),
            _make_completion(
                "Host came back online! Finishing.",
                [{"id": "rb2", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "Rebooted and verified cleanly"}}],
            ),
        ]
    )

    mgr = AIUpgradeManager()
    # Speed up sleep in _wait_for_reconnect during test
    real_sleep = asyncio.sleep

    async def _fast_sleep(_sec: float) -> None:
        await real_sleep(0.01)

    with (
        patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda t, d, v: _RebootingConnector(t, d, v)),
        patch("app.agent.engine.asyncio.sleep", side_effect=_fast_sleep),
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
        j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        assert j.status == "completed"
        assert "Rebooted and verified cleanly" in j.summary


@pytest.mark.asyncio
async def test_telegram_multi_select_question_toggle_and_submit(test_settings, test_vault):
    bot = TelegramBotService()
    job_id = "aaaa1111-2222-3333-4444-555566667777"
    captured: list[dict] = []

    async def _fake_chunked(**kwargs):
        captured.append(kwargs)
        return []

    with patch.object(bot, "broadcast_chunked", side_effect=_fake_chunked):
        await bot.handle_job_event(
            "approval_needed",
            {
                "job_id": job_id,
                "target_name": "k8s-prod",
                "action": {
                    "kind": "agent_question",
                    "description": "Which workloads should I upgrade?",
                    "question_type": "multi_select",
                    "options": ["Upgrade Harbor chart", "Upgrade Vaultwarden", "Upgrade Cert-Manager"],
                },
            },
        )

    assert len(captured) == 1
    kb = captured[0]["reply_markup"]["inline_keyboard"]
    # 3 toggle rows + 1 submit row
    assert len(kb) == 4
    cb0 = kb[0][0]["callback_data"]
    cb2 = kb[2][0]["callback_data"]
    cb_submit = kb[3][0]["callback_data"]
    assert cb0.startswith("mst:") and cb_submit.startswith("mss:")

    # Toggle options 0 and 2
    toast1, txt1, kb1 = await bot._handle_callback(cb0, test_settings, test_vault)
    assert toast1 == "1 selected" and txt1 is None and kb1 is not None
    assert kb1["inline_keyboard"][0][0]["text"].startswith("☑️")

    toast2, txt2, kb2 = await bot._handle_callback(cb2, test_settings, test_vault)
    assert toast2 == "2 selected" and txt2 is None and kb2 is not None
    assert "Submit Selection (2)" in kb2["inline_keyboard"][3][0]["text"]

    # Submit selection
    submitted: list = []

    def _fake_submit(jid, decision):
        submitted.append((jid, decision))
        return True

    with patch("app.core.telegram_bot.ai_upgrade_manager.submit_approval", side_effect=_fake_submit):
        toast3, txt3, kb3 = await bot._handle_callback(cb_submit, test_settings, test_vault)
        assert "2 option" in toast3
        assert "Replied to Job" in (txt3 or "")
        assert kb3 == {"inline_keyboard": []}

    assert len(submitted) == 1
    assert submitted[0][0] == job_id
    assert "Upgrade Harbor chart" in submitted[0][1].feedback
    assert "Upgrade Cert-Manager" in submitted[0][1].feedback
    assert "Upgrade Vaultwarden" not in submitted[0][1].feedback


@pytest.mark.asyncio
async def test_encrypted_app_backup_and_cross_vault_restore(db_session_factory):
    from app.core.app_backup import export_encrypted_backup, restore_encrypted_backup
    from app.core.vault import CredentialVault
    from app.models.models import AppSetting, Credential

    vault_src = CredentialVault("source-server-master-key-1111111111")
    vault_dst = CredentialVault("destination-server-master-key-2222222222")

    async with db_session_factory() as db:
        bastion = Credential(
            id="cred-jump-1",
            name="eu-bastion",
            kind="ssh",
            metadata_json={"host": "bastion.example.com", "port": 22},
            encrypted_payload=vault_src.encrypt_dict(
                {"username": "ops", "private_key": "KEY-BASTION"}, associated_data="credential:cred-jump-1"
            ),
        )
        host_cred = Credential(
            id="cred-host-2",
            name="app-key",
            kind="ssh",
            metadata_json={"host": "10.0.1.50", "port": 22},
            jumphost_credential_id="cred-jump-1",
            encrypted_payload=vault_src.encrypt_dict(
                {"username": "ubuntu", "private_key": "KEY-HOST"}, associated_data="credential:cred-host-2"
            ),
        )
        db.add_all([bastion, host_cred])
        await db.flush()

        target = Target(
            id="target-app-1",
            name="app-01",
            target_type="linux_ssh",
            credential_id="cred-host-2",
            jumphost_credential_id="cred-jump-1",
            autonomy_mode="plan_approval",
            auto_remediate_policy_json={"enabled": True, "autonomy_mode": "autonomous", "min_severity": "CRITICAL"},
            health_probes_json=[{"name": "HTTP", "type": "http", "url": "http://127.0.0.1/health", "expected_status": 200}],
            tags_json=["prod"],
        )
        db.add(target)
        db.add(
            AppSetting(
                key="ai_config",
                value_json={
                    "base_url": "https://llm.example.com/v1",
                    "model": "gpt-4o",
                    "encrypted_api_key": vault_src.encrypt_dict(
                        {"api_key": "sk-secret-ai-token"}, associated_data="app_setting:ai_config"
                    ),
                },
            )
        )
        db.add(
            AppSetting(
                key="telegram_config",
                value_json={
                    "enabled": True,
                    "allowed_chat_ids": ["999888"],
                    "encrypted_bot_token": vault_src.encrypt_dict(
                        {"bot_token": "12345:SECRET_TG_TOKEN"}, associated_data="app_setting:telegram_config"
                    ),
                },
            )
        )
        await db.commit()

        envelope = await export_encrypted_backup(db, vault_src, passphrase="super-strong-backup-pass")
        assert envelope["format"] == "update-assistant-backup"
        assert envelope["counts"] == {"credentials": 2, "targets": 1, "settings": 2}
        # Raw secrets must NOT appear in ciphertext JSON
        raw_str = json.dumps(envelope)
        assert "KEY-BASTION" not in raw_str
        assert "sk-secret-ai-token" not in raw_str
        assert "SECRET_TG_TOKEN" not in raw_str

        # Wrong passphrase must fail cleanly without touching DB
        with pytest.raises(ValueError, match="Invalid backup passphrase"):
            await restore_encrypted_backup(db, vault_dst, envelope=envelope, passphrase="wrong-passphrase", mode="replace")

        # Restore into a brand-new vault_dst (different VAULT_MASTER_KEY) using replace mode!
        res = await restore_encrypted_backup(
            db, vault_dst, envelope=envelope, passphrase="super-strong-backup-pass", mode="replace"
        )
        assert res["ok"] is True
        assert res["restored"] == {"credentials": 2, "targets": 1, "settings": 2}

        # Verify credentials decrypt cleanly under destination vault & jumphost FK preserved
        c2 = (await db.execute(select(Credential).where(Credential.id == "cred-host-2"))).scalar_one()
        assert c2.jumphost_credential_id == "cred-jump-1"
        assert vault_dst.decrypt_dict(c2.encrypted_payload, associated_data="credential:cred-host-2")["private_key"] == "KEY-HOST"

        # Verify target policy & health probes restored
        t1 = (await db.execute(select(Target).where(Target.id == "target-app-1"))).scalar_one()
        assert t1.auto_remediate_policy_json["enabled"] is True
        assert len(t1.health_probes_json) == 1

        # Verify AI key & Telegram token decrypt cleanly under destination vault
        ai_s = (await db.execute(select(AppSetting).where(AppSetting.key == "ai_config"))).scalar_one()
        assert (
            vault_dst.decrypt_dict(ai_s.value_json["encrypted_api_key"], associated_data="app_setting:ai_config")["api_key"]
            == "sk-secret-ai-token"
        )
        tg_s = (await db.execute(select(AppSetting).where(AppSetting.key == "telegram_config"))).scalar_one()
        assert (
            vault_dst.decrypt_dict(tg_s.value_json["encrypted_bot_token"], associated_data="app_setting:telegram_config")[
                "bot_token"
            ]
            == "12345:SECRET_TG_TOKEN"
        )


@pytest.mark.asyncio
async def test_vendor_docs_ssrf_guard_and_parsing(monkeypatch):
    """Verify SSRF protection blocks private/local/metadata URLs and HTML/GitHub/DDG parsing works."""
    import httpx

    from app.agent import web_docs

    for blocked in (
        "http://127.0.0.1:8000/api/settings",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://localhost/admin",
        "http://service.internal/secret",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            await web_docs.validate_public_url(blocked)

    # HTML readability stripper
    raw_html = (
        "<html><head><style>body{color:red}</style><script>alert(1)</script></head>"
        "<body><nav>Home | Docs</nav><h1>Upgrade Guide v2.12</h1>"
        "<p>Run <code>db migrate</code> before upgrading.</p>"
        "<ul><li>Backup DB</li><li>Upgrade sequentially</li></ul>"
        "<footer>Copyright</footer></body></html>"
    )
    cleaned = web_docs.html_to_readable_text(raw_html)
    assert "alert(1)" not in cleaned
    assert "color:red" not in cleaned
    assert "Home | Docs" not in cleaned
    assert "## Upgrade Guide v2.12" in cleaned
    assert "`db migrate`" in cleaned
    assert "- Backup DB" in cleaned

    # Mock DNS resolution to a public IP for fetch_vendor_docs test
    async def _fake_validate(url: str) -> str:
        return url

    monkeypatch.setattr(web_docs, "validate_public_url", _fake_validate)

    def _handler(request: httpx.Request) -> httpx.Response:
        if "api.github.com" in str(request.url):
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json=[
                    {"tag_name": "v2.12.0", "published_at": "2026-01-10T00:00:00Z", "body": "Breaking DB migration required."},
                    {"tag_name": "v2.11.1", "published_at": "2025-12-01T00:00:00Z", "body": "Bugfix release."},
                ],
            )
        if "duckduckgo.com" in str(request.url):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=(
                    '<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fgoharbor.io%2Fdocs%2Fupgrade%2F">'
                    'Harbor Upgrade Guide</a>'
                    '<a class="result__snippet">Upgrade one minor version at a time.</a>'
                ),
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as mock_client:
        rel_res = await web_docs.fetch_vendor_docs(
            "https://api.github.com/repos/goharbor/harbor/releases", http_client=mock_client
        )
        assert rel_res["ok"] is True
        assert "### v2.12.0 (2026-01-10)" in rel_res["content"]
        assert "Breaking DB migration required." in rel_res["content"]

        search_res = await web_docs.search_vendor_docs("harbor upgrade migration guide", http_client=mock_client)
        assert search_res["ok"] is True
        assert len(search_res["results"]) == 1
        assert search_res["results"][0]["url"] == "https://goharbor.io/docs/upgrade/"
        assert "one minor version" in search_res["results"][0]["snippet"]


@pytest.mark.asyncio
async def test_k8s_cve_enrichment_and_namespace_pod_search(db_session_factory, test_settings, test_vault):
    """Kubernetes CVEs should expose namespace & pod names (across shared images) and support searching by them."""
    import httpx

    from app.api.deps import get_vault
    from app.core.config import get_settings
    from app.core.database import get_db
    from app.main import create_app
    from app.models.models import SoftwareItem, Target, VulnerabilityFinding

    async with db_session_factory() as db:
        t = Target(id="k8s-cluster-1", name="prod-k8s", target_type="kubernetes", status="online")
        db.add(t)
        sw1 = SoftwareItem(
            id="sw-k8s-1",
            target_id=t.id,
            name="docker.io/postgres",
            version="17-alpine",
            ecosystem="DockerImage",
            source_type="k8s_workload",
            metadata_json={
                "kind": "Deployment",
                "namespace": "billing",
                "workload_name": "billing-db",
                "pod_names": ["billing-db-6b7c8-x1y2z"],
                "image": "docker.io/postgres:17-alpine",
            },
        )
        # Second workload sharing the exact same container image in a different namespace (without pod_names yet -> falls back to workload_name)
        sw2 = SoftwareItem(
            id="sw-k8s-2",
            target_id=t.id,
            name="docker.io/postgres",
            version="17-alpine",
            ecosystem="DockerImage",
            source_type="k8s_workload",
            metadata_json={
                "kind": "StatefulSet",
                "namespace": "analytics",
                "workload_name": "analytics-db",
                "image": "docker.io/postgres:17-alpine",
            },
        )
        db.add_all([sw1, sw2])
        db.add(
            VulnerabilityFinding(
                id="vuln-k8s-1",
                target_id=t.id,
                software_item_id=sw1.id,
                cve_id="CVE-2026-99999",
                package_name="docker.io/postgres:17-alpine (openssl)",
                installed_version="17-alpine",
                fixed_version="17.2-alpine",
                ecosystem="alpine",
                severity="CRITICAL",
                summary="Test K8s CVE",
                source_engine="trivy",
                status="open",
            )
        )
        await db.commit()

    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_setup = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        headers = {"Authorization": f"Bearer {r_setup.json()['access_token']}"}

        # Target-level CVE endpoint includes namespace, pod name, and all matching workloads for shared images
        r_target = await client.get("/api/targets/k8s-cluster-1/vulnerabilities", headers=headers)
        assert r_target.status_code == 200
        data = r_target.json()
        assert len(data) == 1
        assert data[0]["k8s_namespace"] == "billing"
        assert data[0]["k8s_pod"] == "billing-db-6b7c8-x1y2z"
        assert data[0]["k8s_workload"] == "Deployment/billing-db"
        assert len(data[0]["k8s_workloads"]) == 2
        assert {w["namespace"] for w in data[0]["k8s_workloads"]} == {"billing", "analytics"}
        assert {w["pod"] for w in data[0]["k8s_workloads"]} == {"billing-db-6b7c8-x1y2z", "analytics-db"}

        # Searching by namespace (even the secondary shared namespace!) and by pod name works on both endpoints
        r_ns = await client.get("/api/vulnerabilities", params={"search": "analytics"}, headers=headers)
        assert r_ns.status_code == 200
        assert len(r_ns.json()) == 1
        assert r_ns.json()[0]["k8s_namespace"] == "billing"

        r_pod = await client.get(
            "/api/targets/k8s-cluster-1/vulnerabilities", params={"search": "billing-db-6b7c8"}, headers=headers
        )
        assert r_pod.status_code == 200
        assert len(r_pod.json()) == 1

        r_miss = await client.get("/api/vulnerabilities", params={"search": "nonexistent-ns"}, headers=headers)
        assert r_miss.status_code == 200
        assert r_miss.json() == []


@pytest.mark.asyncio
async def test_obsolete_cleanup_job_excludes_unrelated_cves(db_session_factory, test_settings, test_vault, monkeypatch):
    """Obsolete cleanup jobs must use an obsolete-only prompt and NOT inject open CVEs."""
    from types import SimpleNamespace

    from app.agent.engine import AIUpgradeRunner, ActiveJobHandle, OBSOLETE_CLEANUP_SENTINEL
    from app.connectors.base import ConnectorRegistry, HealthCheckResult, InventorySnapshot
    from app.models.models import SoftwareItem, Target, UpgradeJob, VulnerabilityFinding

    captured_prompts: list[list[dict]] = []

    class FakeCompletions:
        async def create(self, **kwargs):
            captured_prompts.append(kwargs["messages"])
            if len(captured_prompts) == 1:
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content="# Obsolete Cleanup Plan", tool_calls=None))]
                )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="Cleanup complete",
                            tool_calls=[
                                SimpleNamespace(
                                    id="tc-1",
                                    function=SimpleNamespace(
                                        name="finish_upgrade",
                                        arguments=json.dumps({"status": "completed", "summary": "Removed obsolete pkgs"}),
                                    ),
                                )
                            ],
                        )
                    )
                ]
            )

    fake_openai = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))

    class DummyConn:
        def build_agent_context(self) -> str:
            return "Target 'app-01' (Ubuntu 24.04)"

        async def collect_inventory(self) -> InventorySnapshot:
            return InventorySnapshot(os_info={"pretty_name": "Ubuntu 24.04"}, items=[])

        async def check_health(self, services=None) -> HealthCheckResult:
            return HealthCheckResult(healthy=True, summary="ok", checks=[])

    monkeypatch.setattr(ConnectorRegistry, "create", lambda *a, **kw: DummyConn())

    async with db_session_factory() as db:
        t = Target(id="obs-target-1", name="app-01", target_type="linux_ssh", status="online")
        db.add(t)
        db.add_all(
            [
                SoftwareItem(
                    id="sw-obs-1",
                    target_id=t.id,
                    name="libssl1.1",
                    version="1.1.1f-1ubuntu2.22",
                    ecosystem="Debian",
                    source_type="deb",
                    metadata_json={"obsolete": True, "obsolete_reason": "local/obsolete package"},
                ),
                SoftwareItem(
                    id="sw-norm-1",
                    target_id=t.id,
                    name="openssl",
                    version="3.0.2",
                    ecosystem="Debian",
                    source_type="deb",
                    metadata_json={},
                ),
                VulnerabilityFinding(
                    id="vuln-unrelated-1",
                    target_id=t.id,
                    software_item_id="sw-norm-1",
                    cve_id="CVE-2026-UNRELATED-999",
                    package_name="openssl",
                    installed_version="3.0.2",
                    fixed_version="3.0.13",
                    ecosystem="Debian",
                    severity="CRITICAL",
                    summary="Unrelated OpenSSL CVE",
                    source_engine="osv",
                    status="open",
                ),
            ]
        )
        job = UpgradeJob(
            id="job-obs-1",
            target_id=t.id,
            autonomy_mode="autonomous",
            require_backup=False,
            selected_cves_json=[OBSOLETE_CLEANUP_SENTINEL],
            user_instructions="Remove confirmed obsolete packages safely.",
            status="queued",
        )
        db.add(job)
        await db.commit()

    runner = AIUpgradeRunner(
        "job-obs-1",
        ActiveJobHandle(job_id="job-obs-1"),
        session_factory=db_session_factory,
        vault=test_vault,
        settings=test_settings,
        openai_client=fake_openai,
    )
    await runner.run()

    assert len(captured_prompts) == 2
    for msgs in captured_prompts:
        joined = "\n".join(str(m.get("content", "")) for m in msgs)
        assert "libssl1.1" in joined
        assert "CVE-2026-UNRELATED-999" not in joined
        assert "obsolete" in joined.lower()


@pytest.mark.asyncio
async def test_reconcile_orphaned_jobs_on_startup(db_session_factory):
    """Any non-terminal UpgradeJob left behind by a restart is marked failed on startup with a status_change event."""
    from app.main import reconcile_orphaned_jobs
    from app.models.models import Target, UpgradeEvent, UpgradeJob

    async with db_session_factory() as db:
        t = Target(id="orphan-target-1", name="node-01", target_type="linux_ssh", status="online")
        db.add(t)
        db.add_all(
            [
                UpgradeJob(id="job-orphan-1", target_id=t.id, status="planning", autonomy_mode="plan_approval"),
                UpgradeJob(id="job-done-1", target_id=t.id, status="completed", autonomy_mode="plan_approval"),
            ]
        )
        await db.commit()

    count = await reconcile_orphaned_jobs(db_session_factory)
    assert count == 1

    async with db_session_factory() as db:
        j1 = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == "job-orphan-1"))).scalar_one()
        j2 = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == "job-done-1"))).scalar_one()
        assert j1.status == "failed"
        assert "server restart" in (j1.error_message or "").lower()
        assert j1.finished_at is not None
        assert j2.status == "completed"
        evs = (await db.execute(select(UpgradeEvent).where(UpgradeEvent.job_id == "job-orphan-1"))).scalars().all()
        assert len(evs) == 1
        assert evs[0].event_type == "status_change"


@pytest.mark.asyncio
async def test_summarize_unique_vulns_deduplicates_across_images_and_subpackages(db_session_factory):
    """Unique CVE aggregation counts each CVE ID once at its highest severity while preserving raw finding totals."""
    from app.api.vulnerabilities import summarize_unique_vulns
    from app.models.models import SoftwareItem, Target, VulnerabilityFinding

    async with db_session_factory() as db:
        t = Target(id="dedup-t1", name="k8s-prod", target_type="kubernetes", status="online")
        db.add(t)
        db.add_all(
            [
                SoftwareItem(id="img-1", target_id=t.id, name="repo/app-a", version="1.0", ecosystem="DockerImage", source_type="k8s_workload"),
                SoftwareItem(id="img-2", target_id=t.id, name="repo/app-b", version="1.0", ecosystem="DockerImage", source_type="k8s_workload"),
            ]
        )
        db.add_all(
            [
                # CVE-1 appears 3 times across 2 images with mixed severity (CRITICAL & HIGH) and mixed fixability -> 1 unique CRITICAL fixable
                VulnerabilityFinding(id="f1", target_id=t.id, software_item_id="img-1", cve_id="CVE-2026-0001", package_name="repo/app-a:1.0 (openssl)", installed_version="1.0", fixed_version="1.1", ecosystem="alpine", severity="CRITICAL", summary="", source_engine="trivy", status="open"),
                VulnerabilityFinding(id="f2", target_id=t.id, software_item_id="img-1", cve_id="CVE-2026-0001", package_name="repo/app-a:1.0 (libcrypto)", installed_version="1.0", fixed_version="1.1", ecosystem="alpine", severity="HIGH", summary="", source_engine="trivy", status="open"),
                VulnerabilityFinding(id="f3", target_id=t.id, software_item_id="img-2", cve_id="CVE-2026-0001", package_name="repo/app-b:1.0 (openssl)", installed_version="1.0", fixed_version=None, ecosystem="debian", severity="HIGH", summary="", source_engine="trivy", status="open"),
                # CVE-2 appears 2 times, both unfixed MEDIUM -> 1 unique MEDIUM unfixed
                VulnerabilityFinding(id="f4", target_id=t.id, software_item_id="img-1", cve_id="CVE-2026-0002", package_name="repo/app-a:1.0 (zlib)", installed_version="1.0", fixed_version=None, ecosystem="alpine", severity="MEDIUM", summary="", source_engine="trivy", status="open"),
                VulnerabilityFinding(id="f5", target_id=t.id, software_item_id="img-2", cve_id="CVE-2026-0002", package_name="repo/app-b:1.0 (zlib)", installed_version="1.0", fixed_version=None, ecosystem="debian", severity="MEDIUM", summary="", source_engine="trivy", status="open"),
            ]
        )
        await db.commit()

        open_by_sev, fixable_by_sev, finding_counts = await summarize_unique_vulns(db, target_id=t.id)
        assert open_by_sev == {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0}
        assert fixable_by_sev == {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        assert finding_counts["open_findings"] == 5
        assert finding_counts["fixable_findings"] == 2
        assert finding_counts["unfixed_findings"] == 3
        assert finding_counts["affected_items"] == 2
        assert finding_counts["affected_fixable_items"] == 1


def test_docker_deployment_discovery_prompt_and_context():
    """System prompt and Docker context must instruct the AI to inspect compose/.env/external deployment provenance."""
    from app.agent.engine import AIUpgradeRunner, _build_system_prompt
    from app.models.models import SoftwareItem

    prompt = _build_system_prompt("Target 'media-docker'", "plan_approval", False)
    assert "com.docker.compose.project.config_files" in prompt
    assert ".env" in prompt
    assert "Portainer" in prompt
    assert "autoremove --purge" in prompt
    assert "fallback kernel" in prompt
    assert "docker image rm" in prompt

    items = [
        SoftwareItem(
            id="s1",
            target_id="t1",
            name="media-stack",
            version="running(2)",
            ecosystem="DockerCompose",
            source_type="docker_compose",
            metadata_json={"config_files": "/opt/stacks/media/docker-compose.yml", "status": "running(2)"},
        ),
        SoftwareItem(
            id="s2",
            target_id="t1",
            name="lscr.io/linuxserver/sonarr",
            version="4.0.0",
            ecosystem="DockerImage",
            source_type="docker_container",
            metadata_json={
                "container_name": "sonarr",
                "image": "lscr.io/linuxserver/sonarr:4.0.0",
                "compose_project": "media-stack",
                "compose_config_files": "/opt/stacks/media/docker-compose.yml",
            },
        ),
        SoftwareItem(
            id="s3",
            target_id="t1",
            name="nginx",
            version="1.25",
            ecosystem="DockerImage",
            source_type="docker_container",
            metadata_json={"container_name": "standalone-web", "image": "nginx:1.25"},
        ),
    ]
    ctx = AIUpgradeRunner._format_docker_deployment_context(items)
    assert "/opt/stacks/media/docker-compose.yml" in ctx
    assert "compose_project=media-stack" in ctx
    assert "standalone/unknown" in ctx


@pytest.mark.asyncio
async def test_emit_event_retries_on_sqlite_database_locked(db_session_factory):
    """JobEventHub.emit_event should roll back and retry transient SQLite 'database is locked' errors."""
    from sqlalchemy.exc import OperationalError

    from app.agent.events import JobEventHub
    from app.models.models import Target, UpgradeEvent, UpgradeJob

    async with db_session_factory() as db:
        t = Target(id="lock-t1", name="node-lock", target_type="linux_ssh", status="online")
        j = UpgradeJob(id="lock-j1", target_id=t.id, status="upgrading", autonomy_mode="autonomous")
        db.add_all([t, j])
        await db.commit()

        hub = JobEventHub()
        real_commit = db.commit
        attempts = {"count": 0}

        async def flaky_commit():
            attempts["count"] += 1
            if attempts["count"] <= 2:
                raise OperationalError("INSERT INTO upgrade_events", {}, Exception("database is locked"))
            return await real_commit()

        db.commit = flaky_commit  # type: ignore[method-assign]
        ev = await hub.emit_event(db, j.id, "tool_output", {"ok": True, "summary": "recovered"})
        assert ev.seq == 1
        assert attempts["count"] == 3

        rows = (await db.execute(select(UpgradeEvent).where(UpgradeEvent.job_id == j.id))).scalars().all()
        assert len(rows) == 1
        assert rows[0].payload_json["summary"] == "recovered"


@pytest.mark.asyncio
async def test_fail_job_recovers_from_aborted_session(db_session_factory, test_settings, test_vault):
    """AIUpgradeRunner._fail_job must never raise PendingRollbackError when the main session is aborted."""
    from sqlalchemy.exc import IntegrityError

    from app.agent.engine import AIUpgradeRunner, ActiveJobHandle
    from app.models.models import Target, UpgradeEvent, UpgradeJob

    async with db_session_factory() as db:
        t = Target(id="abort-t1", name="node-abort", target_type="linux_ssh", status="online")
        j = UpgradeJob(id="abort-j1", target_id=t.id, status="upgrading", autonomy_mode="autonomous")
        db.add_all([t, j])
        await db.commit()
        job_id = j.id
        target_name = t.name

        # Deliberately poison `db` into a PendingRollbackError state (duplicate PK insert)
        db.add(Target(id="abort-t1", name="dup", target_type="linux_ssh", status="online"))
        with pytest.raises(IntegrityError):
            await db.commit()
        assert not db.is_active

        runner = AIUpgradeRunner(
            job_id,
            ActiveJobHandle(job_id=job_id),
            session_factory=db_session_factory,
            vault=test_vault,
            settings=test_settings,
        )
        await runner._fail_job(db, j, "Upgrade engine error: database is locked", target_name=target_name)

    async with db_session_factory() as check_db:
        saved = (await check_db.execute(select(UpgradeJob).where(UpgradeJob.id == "abort-j1"))).scalar_one()
        assert saved.status == "failed"
        assert "database is locked" in (saved.error_message or "")
        assert saved.finished_at is not None
        evs = (await check_db.execute(select(UpgradeEvent).where(UpgradeEvent.job_id == "abort-j1"))).scalars().all()
        assert [e.event_type for e in evs] == ["error", "status_change"]


@pytest.mark.asyncio
async def test_jobs_pagination_and_delete_endpoints(db_session_factory, test_settings, test_vault):
    """GET /api/jobs supports limit/offset/status/search + X-Total-Count, and DELETE removes finished runs while preserving backups."""
    from datetime import datetime, timedelta, timezone
    import httpx

    from app.api.deps import get_vault
    from app.core.config import get_settings
    from app.core.database import get_db
    from app.main import create_app
    from app.models.models import BackupRecord, Target, UpgradeEvent, UpgradeJob

    base_ts = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    async with db_session_factory() as db:
        t1 = Target(id="pg-t1", name="alpha-host", target_type="linux_ssh", status="online")
        t2 = Target(id="pg-t2", name="beta-host", target_type="docker_host", status="online")
        db.add_all([t1, t2])
        db.add_all(
            [
                UpgradeJob(id="pg-j1", target_id=t1.id, status="completed", summary="Done 1", started_at=base_ts + timedelta(minutes=1)),
                UpgradeJob(id="pg-j2", target_id=t1.id, status="completed", summary="Done 2", started_at=base_ts + timedelta(minutes=2)),
                UpgradeJob(id="pg-j3", target_id=t2.id, status="failed", error_message="Disk full", started_at=base_ts + timedelta(minutes=3)),
                UpgradeJob(id="pg-j4", target_id=t2.id, status="upgrading", started_at=base_ts + timedelta(minutes=4)),
                UpgradeJob(id="pg-j5", target_id=t1.id, status="completed", summary="Done 5", started_at=base_ts + timedelta(minutes=5)),
            ]
        )
        db.add(UpgradeEvent(id="pg-ev1", job_id="pg-j1", seq=1, event_type="status_change", payload_json={"status": "completed"}))
        db.add(
            BackupRecord(
                id="pg-bak1",
                target_id=t1.id,
                upgrade_job_id="pg-j1",
                provider="host_snapshot",
                status="created",
                snapshot_ref="snap-preserve-me",
            )
        )
        await db.commit()

    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_setup = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        headers = {"Authorization": f"Bearer {r_setup.json()['access_token']}"}

        # Page 1 (limit=2, offset=0) ordered newest first -> pg-j5, pg-j4
        r1 = await client.get("/api/jobs", params={"limit": 2, "offset": 0}, headers=headers)
        assert r1.status_code == 200
        assert r1.headers.get("X-Total-Count") == "5"
        assert [j["id"] for j in r1.json()] == ["pg-j5", "pg-j4"]

        # Page 2 (limit=2, offset=2) -> pg-j3, pg-j2
        r2 = await client.get("/api/jobs", params={"limit": 2, "offset": 2}, headers=headers)
        assert r2.status_code == 200
        assert r2.headers.get("X-Total-Count") == "5"
        assert [j["id"] for j in r2.json()] == ["pg-j3", "pg-j2"]

        # Filter by status=completed & search=beta
        r_comp = await client.get("/api/jobs", params={"status_filter": "completed"}, headers=headers)
        assert r_comp.headers.get("X-Total-Count") == "3"
        r_search = await client.get("/api/jobs", params={"search": "disk full"}, headers=headers)
        assert r_search.headers.get("X-Total-Count") == "1"
        assert r_search.json()[0]["id"] == "pg-j3"

        # Active job cannot be deleted
        r_active_del = await client.delete("/api/jobs/pg-j4", headers=headers)
        assert r_active_del.status_code == 409

        # Deleting a single completed job cascades events but preserves backup record
        r_del1 = await client.delete("/api/jobs/pg-j1", headers=headers)
        assert r_del1.status_code == 200
        assert r_del1.json()["deleted"] == 1

        async with db_session_factory() as check_db:
            assert (await check_db.execute(select(UpgradeJob).where(UpgradeJob.id == "pg-j1"))).scalar_one_or_none() is None
            assert (await check_db.execute(select(UpgradeEvent).where(UpgradeEvent.job_id == "pg-j1"))).scalars().all() == []
            bak = (await check_db.execute(select(BackupRecord).where(BackupRecord.id == "pg-bak1"))).scalar_one()
            assert bak.upgrade_job_id is None

        # Bulk delete remaining completed jobs (pg-j2, pg-j5) while keeping failed (pg-j3) and upgrading (pg-j4)
        r_bulk = await client.delete("/api/jobs", params={"status_filter": "completed"}, headers=headers)
        assert r_bulk.status_code == 200
        assert r_bulk.json()["deleted"] == 2

        r_after = await client.get("/api/jobs", headers=headers)
        assert r_after.headers.get("X-Total-Count") == "2"
        assert {j["id"] for j in r_after.json()} == {"pg-j3", "pg-j4"}


@pytest.mark.asyncio
async def test_finding_id_scope_excludes_unrelated_workloads_sharing_same_cve(
    db_session_factory, test_settings, test_vault, monkeypatch
):
    """Scoping a job by finding_ids must exclude other K8s workloads even when they share the exact same CVE ID."""
    from types import SimpleNamespace

    from app.agent.engine import AIUpgradeRunner, ActiveJobHandle
    from app.connectors.base import ConnectorRegistry, HealthCheckResult, InventorySnapshot
    from app.models.models import SoftwareItem, Target, UpgradeJob, VulnerabilityFinding

    captured_prompts: list[list[dict]] = []

    class FakeCompletions:
        async def create(self, **kwargs):
            captured_prompts.append(kwargs["messages"])
            if len(captured_prompts) == 1:
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content="# Keycloak Plan", tool_calls=None))]
                )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="Done",
                            tool_calls=[
                                SimpleNamespace(
                                    id="tc-kc-1",
                                    function=SimpleNamespace(
                                        name="finish_upgrade",
                                        arguments=json.dumps({"status": "completed", "summary": "Patched keycloak"}),
                                    ),
                                )
                            ],
                        )
                    )
                ]
            )

    fake_openai = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))

    class DummyConn:
        def build_agent_context(self) -> str:
            return "Target 'prod-k8s' (Kubernetes)"

        async def collect_inventory(self) -> InventorySnapshot:
            return InventorySnapshot(os_info={"pretty_name": "Kubernetes"}, items=[])

        async def check_health(self, services=None) -> HealthCheckResult:
            return HealthCheckResult(healthy=True, summary="ok", checks=[])

    monkeypatch.setattr(ConnectorRegistry, "create", lambda *a, **kw: DummyConn())

    async with db_session_factory() as db:
        t = Target(id="scope-k8s-1", name="prod-k8s", target_type="kubernetes", status="online")
        db.add(t)
        sw_kc = SoftwareItem(
            id="sw-kc-1",
            target_id=t.id,
            name="quay.io/keycloak/keycloak",
            version="24.0.1",
            ecosystem="DockerImage",
            source_type="k8s_workload",
            metadata_json={"kind": "Deployment", "namespace": "auth", "workload_name": "keycloak", "helm_release": "keycloak"},
        )
        sw_pay = SoftwareItem(
            id="sw-pay-1",
            target_id=t.id,
            name="registry.example/payments-api",
            version="1.2.0",
            ecosystem="DockerImage",
            source_type="k8s_workload",
            metadata_json={"kind": "Deployment", "namespace": "billing", "workload_name": "payments-api"},
        )
        db.add_all([sw_kc, sw_pay])
        db.add_all(
            [
                VulnerabilityFinding(
                    id="finding-kc-1",
                    target_id=t.id,
                    software_item_id=sw_kc.id,
                    cve_id="CVE-2026-SHARED-1",
                    package_name="quay.io/keycloak/keycloak:24.0.1 (openssl)",
                    installed_version="24.0.1",
                    fixed_version="26.0.0",
                    ecosystem="Red Hat",
                    severity="HIGH",
                    summary="Shared OpenSSL issue",
                    source_engine="trivy",
                    status="open",
                ),
                VulnerabilityFinding(
                    id="finding-pay-1",
                    target_id=t.id,
                    software_item_id=sw_pay.id,
                    cve_id="CVE-2026-SHARED-1",
                    package_name="registry.example/payments-api:1.2.0 (openssl)",
                    installed_version="1.2.0",
                    fixed_version="1.3.0",
                    ecosystem="Debian",
                    severity="HIGH",
                    summary="Shared OpenSSL issue",
                    source_engine="trivy",
                    status="open",
                ),
            ]
        )
        job = UpgradeJob(
            id="job-scope-kc",
            target_id=t.id,
            autonomy_mode="autonomous",
            require_backup=False,
            selected_cves_json=["CVE-2026-SHARED-1"],
            selected_finding_ids_json=["finding-kc-1"],
            status="queued",
        )
        db.add(job)
        await db.commit()

    runner = AIUpgradeRunner(
        "job-scope-kc",
        ActiveJobHandle(job_id="job-scope-kc"),
        session_factory=db_session_factory,
        vault=test_vault,
        settings=test_settings,
        openai_client=fake_openai,
    )
    await runner.run()

    assert len(captured_prompts) == 2
    for msgs in captured_prompts:
        joined = "\n".join(str(m.get("content", "")) for m in msgs)
        assert "STRICT WORKLOAD / PACKAGE SCOPE" in joined
        assert "Deployment/auth/keycloak (helm=keycloak)" in joined
        assert "payments-api" not in joined
        assert "billing" not in joined


@pytest.mark.asyncio
async def test_reboot_requires_approval_when_auto_reboot_disabled(db_session_factory, test_vault, test_settings):
    """When allow_auto_reboot is False, attempting a reboot command must pause for operator reboot permission."""
    from app.agent.engine import ApprovalDecision, _build_system_prompt

    prompt_disabled = _build_system_prompt("Target 'prod-01'", "plan_approval", False, allow_auto_reboot=False)
    prompt_enabled = _build_system_prompt("Target 'prod-01'", "plan_approval", False, allow_auto_reboot=True)
    assert "Pre-approved reboots: DISABLED" in prompt_disabled
    assert "Pre-approved reboots: ENABLED" in prompt_enabled

    async with db_session_factory() as db:
        t = Target(name="no-auto-reboot-host", target_type="linux_ssh", autonomy_mode="autonomous", allow_auto_reboot=False)
        db.add(t)
        await db.flush()
        j = UpgradeJob(target_id=t.id, autonomy_mode="autonomous", status="queued", require_backup=False)
        db.add(j)
        await db.commit()
        job_id = j.id

    executed_commands: list[str] = []

    class _TrackingConnector(_FakeConnector):
        async def execute_command(self, command, timeout=180, sudo=False, stream_callback=None):
            executed_commands.append(command)
            return await super().execute_command(command, timeout=timeout, sudo=sudo, stream_callback=stream_callback)

    scripted_llm = _ScriptedOpenAIClient(
        [
            _make_completion("## Plan\nUpgrade kernel."),
            _make_completion(
                "Attempting reboot.",
                [{"id": "rb-ask-1", "name": "run_command", "arguments": {"command": "sudo reboot", "reason": "Activate new kernel"}}],
            ),
            _make_completion(
                "Reboot declined by operator; finishing without reboot.",
                [{"id": "rb-ask-2", "name": "finish_upgrade", "arguments": {"status": "completed", "summary": "Upgraded kernel; reboot deferred per operator"}}],
            ),
        ]
    )

    mgr = AIUpgradeManager()
    with patch("app.agent.engine.ConnectorRegistry.create", side_effect=lambda target, db, vault: _TrackingConnector(target, db, vault)):
        handle = mgr.start_job(
            job_id,
            vault=test_vault,
            settings=test_settings,
            session_factory=db_session_factory,
            openai_client=scripted_llm,  # type: ignore[arg-type]
        )
        # Wait until the reboot guardrail pauses the job for approval
        for _ in range(100):
            if handle.awaiting_approval:
                break
            await asyncio.sleep(0.02)
        assert handle.awaiting_approval is True

        async with db_session_factory() as check_db:
            paused_job = (await check_db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
            assert paused_job.status == "awaiting_approval"
            assert (paused_job.pending_action_json or {}).get("title") == "Reboot Permission Required"

        # Operator declines reboot
        assert mgr.submit_approval(job_id, ApprovalDecision(approved=False, feedback="Defer reboot to maintenance window"))
        assert handle.task is not None
        await asyncio.wait_for(handle.task, timeout=10)

    # Reboot command must NOT have been executed
    assert not any("reboot" in c for c in executed_commands)
    async with db_session_factory() as check_db:
        done_job = (await check_db.execute(select(UpgradeJob).where(UpgradeJob.id == job_id))).scalar_one()
        assert done_job.status == "completed"


@pytest.mark.asyncio
async def test_vuln_explorer_pagination_and_consistent_fixable_severity(db_session_factory, test_settings, test_vault):
    """CVE Explorer headers (X-Total-Count, X-Unique-Cves, X-Severity-Counts) must match Overview's fixable counts."""
    import httpx

    from app.api.deps import get_vault
    from app.api.vulnerabilities import summarize_unique_vulns
    from app.core.config import get_settings
    from app.core.database import get_db
    from app.main import create_app
    from app.models.models import Target, VulnerabilityFinding

    async with db_session_factory() as db:
        t1 = Target(id="vp-t1", name="host-a", target_type="linux_ssh", status="online")
        t2 = Target(id="vp-t2", name="host-b", target_type="docker_host", status="online")
        db.add_all([t1, t2])
        db.add_all(
            [
                # CVE-1: fixable MEDIUM on t1, unfixed HIGH on t2 -> open HIGH, fixable MEDIUM!
                VulnerabilityFinding(id="vf1", target_id=t1.id, cve_id="CVE-2026-1", package_name="pkg-a", installed_version="1.0", fixed_version="1.1", ecosystem="Debian", severity="MEDIUM", summary="", source_engine="osv", status="open"),
                VulnerabilityFinding(id="vf2", target_id=t2.id, cve_id="CVE-2026-1", package_name="img-b", installed_version="1.0", fixed_version=None, ecosystem="alpine", severity="HIGH", summary="", source_engine="trivy", status="open"),
                # CVE-2: 2 fixable CRITICAL rows across t1 & t2 -> 1 unique fixable CRITICAL
                VulnerabilityFinding(id="vf3", target_id=t1.id, cve_id="CVE-2026-2", package_name="openssl", installed_version="3.0", fixed_version="3.1", ecosystem="Debian", severity="CRITICAL", summary="", source_engine="osv", status="open"),
                VulnerabilityFinding(id="vf4", target_id=t2.id, cve_id="CVE-2026-2", package_name="openssl", installed_version="3.0", fixed_version="3.1", ecosystem="alpine", severity="CRITICAL", summary="", source_engine="trivy", status="open"),
                # CVE-3: fixable HIGH
                VulnerabilityFinding(id="vf5", target_id=t1.id, cve_id="CVE-2026-3", package_name="curl", installed_version="8.0", fixed_version="8.1", ecosystem="Debian", severity="HIGH", summary="", source_engine="osv", status="open"),
            ]
        )
        await db.commit()

        open_by_sev, fixable_by_sev, _ = await summarize_unique_vulns(db)
        assert open_by_sev == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        assert fixable_by_sev == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0}

    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_setup = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        headers = {"Authorization": f"Bearer {r_setup.json()['access_token']}"}

        # Page 1 with limit=2 over 4 fixable rows -> headers still report all 4 rows, 3 unique CVEs, exact severity breakdown
        r = await client.get("/api/vulnerabilities", params={"fixable_only": "true", "limit": 2, "offset": 0}, headers=headers)
        assert r.status_code == 200
        assert len(r.json()) == 2
        assert r.headers.get("X-Total-Count") == "4"
        assert r.headers.get("X-Unique-Cves") == "3"
        assert json.loads(r.headers["X-Severity-Counts"]) == fixable_by_sev

        # Page 2 returns remaining 2 rows
        r2 = await client.get("/api/vulnerabilities", params={"fixable_only": "true", "limit": 2, "offset": 2}, headers=headers)
        assert r2.status_code == 200
        assert len(r2.json()) == 2


def test_compact_osv_advisory_strips_bloat_and_preserves_scanner_fields():
    """compact_osv_advisory must drop giant unused arrays while preserving 100% of fields used by OSVScanner."""
    from app.scanners.osv import (
        _extract_fixed_version,
        _extract_severity_and_score,
        _has_affected_entry,
        _pick_primary_cve,
        compact_osv_advisory,
    )

    bloated = {
        "id": "UBUNTU-CVE-2026-42424",
        "aliases": ["CVE-2026-42424", "GHSA-xxxx-yyyy-zzzz"],
        "summary": "Linux kernel privilege escalation",
        "details": "A" * 2000,
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
        "database_specific": {"severity": "HIGH", "unrelated_blob": "Z" * 5000},
        "references": [{"type": "ADVISORY", "url": f"https://example.org/ref/{i}"} for i in range(25)],
        "affected": [
            {
                "package": {"name": "linux", "ecosystem": "Ubuntu:24.04:LTS", "purl": "pkg:deb/ubuntu/linux"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "6.8.0-55.57"}],
                    }
                ],
                "versions": [f"6.8.0-{i}.1" for i in range(5000)],
                "ecosystem_specific": {
                    "ubuntu_priority": "high",
                    "binaries": [{f"linux-image-{i}": f"6.8.0-{i}"} for i in range(2000)],
                },
            }
        ],
    }

    raw_size = len(json.dumps(bloated))
    compacted = compact_osv_advisory(bloated)
    compact_size = len(json.dumps(compacted))

    assert raw_size > 100_000
    assert compact_size < 2_000
    assert "versions" not in compacted["affected"][0]
    assert "binaries" not in (compacted["affected"][0].get("ecosystem_specific") or {})

    # Scanner helper functions must produce identical outputs before & after compaction
    assert _pick_primary_cve(compacted) == _pick_primary_cve(bloated)
    assert _extract_severity_and_score(compacted) == _extract_severity_and_score(bloated)
    assert _extract_fixed_version(compacted, "linux", "Ubuntu:24.04") == _extract_fixed_version(bloated, "linux", "Ubuntu:24.04")
    assert _extract_fixed_version(compacted, "linux", "Ubuntu:24.04") == "6.8.0-55.57"
    assert _has_affected_entry(compacted, "linux", "Ubuntu:24.04") is True


@pytest.mark.asyncio
async def test_database_pruning_stats_vacuum_and_api(tmp_path, test_vault, monkeypatch):
    """DB pruning removes old resolved findings, expired/bloated cache rows, and old scans while running VACUUM."""
    from datetime import datetime, timedelta, timezone
    import httpx
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.api import settings as settings_api
    from app.api.deps import get_vault
    from app.core.config import Settings, get_settings
    from app.core.database import Base, get_db
    from app.main import create_app
    from app.models.models import ScanRun, Target, VulnCache, VulnerabilityFinding

    db_file = tmp_path / "prune_test.db"
    file_settings = Settings(
        data_dir=tmp_path,
        database_url=f"sqlite+aiosqlite:///{db_file}",
        vault_master_key="test-master-key-for-unit-tests-0123456789",
        jwt_secret="test-jwt-secret-for-unit-tests-0123456789",
        ai_base_url="http://mock-llm.local/v1",
        ai_api_key="test-key",
        ai_model="mock-model",
    )
    engine = create_async_engine(file_settings.database_url, future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    file_sf = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    now = datetime.now(timezone.utc)
    try:
        async with file_sf() as db:
            t1 = Target(id="pr-t1", name="srv-1", target_type="linux_ssh", status="online")
            t2 = Target(id="pr-t2", name="srv-2", target_type="linux_ssh", status="online")
            db.add_all([t1, t2])
            db.add_all(
                [
                    VulnerabilityFinding(id="f-open", target_id=t1.id, cve_id="CVE-2026-1", package_name="openssl", installed_version="3.0", ecosystem="Debian", severity="HIGH", summary="", source_engine="osv", status="open"),
                    VulnerabilityFinding(id="f-ign", target_id=t1.id, cve_id="CVE-2026-2", package_name="curl", installed_version="8.0", ecosystem="Debian", severity="LOW", summary="", source_engine="osv", status="ignored"),
                    VulnerabilityFinding(id="f-res-new", target_id=t1.id, cve_id="CVE-2026-3", package_name="zlib", installed_version="1.0", ecosystem="Debian", severity="MEDIUM", summary="", source_engine="osv", status="resolved", resolved_at=now - timedelta(days=2)),
                    VulnerabilityFinding(id="f-res-old", target_id=t1.id, cve_id="CVE-2026-4", package_name="zlib", installed_version="1.0", ecosystem="Debian", severity="MEDIUM", summary="", source_engine="osv", status="resolved", resolved_at=now - timedelta(days=30)),
                    VulnerabilityFinding(id="f-res-none", target_id=t1.id, cve_id="CVE-2026-5", package_name="zlib", installed_version="1.0", ecosystem="Debian", severity="MEDIUM", summary="", source_engine="osv", status="resolved", resolved_at=None),
                ]
            )
            db.add_all(
                [
                    VulnCache(cache_key="osv:compact-fresh", payload_json={"id": "compact"}, fetched_at=now),
                    VulnCache(cache_key="osv:expired", payload_json={"id": "expired"}, fetched_at=now - timedelta(hours=72)),
                    VulnCache(cache_key="osv:bloated-fresh", payload_json={"id": "bloated", "pad": "X" * 100_000}, fetched_at=now),
                ]
            )
            db.add_all(
                [
                    ScanRun(id="sr-t1-old", target_id=t1.id, status="completed", started_at=now - timedelta(days=120)),
                    ScanRun(id="sr-t1-new", target_id=t1.id, status="completed", started_at=now - timedelta(days=10)),
                    # Target 2's ONLY scan is >95 days old — must be preserved as latest scan for t2!
                    ScanRun(id="sr-t2-only", target_id=t2.id, status="completed", started_at=now - timedelta(days=120)),
                ]
            )
            await db.commit()

        app = create_app()

        async def _override_db():
            async with file_sf() as session:
                yield session

        app.dependency_overrides[get_db] = _override_db
        app.dependency_overrides[get_settings] = lambda: file_settings
        app.dependency_overrides[get_vault] = lambda: test_vault
        monkeypatch.setattr(settings_api, "get_session_factory", lambda: file_sf)

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r_setup = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
            headers = {"Authorization": f"Bearer {r_setup.json()['access_token']}"}

            r_stats = await client.get("/api/settings/db-stats", headers=headers)
            assert r_stats.status_code == 200
            st = r_stats.json()
            assert st["db_size_bytes"] > 0
            assert st["open_findings"] == 1
            assert st["resolved_findings"] == 3
            assert st["ignored_findings"] == 1
            assert st["vuln_cache_rows"] == 3
            assert st["scan_runs"] == 3

            # Prune with 14-day retention: drops f-res-old & f-res-none, expired & bloated cache, sr-t1-old, and runs VACUUM
            r_prune = await client.post(
                "/api/settings/prune-db",
                json={"resolved_retention_days": 14, "scan_retention_days": 95, "clear_all_cache": False, "vacuum": True},
                headers=headers,
            )
            assert r_prune.status_code == 200
            pr = r_prune.json()
            assert pr["ok"] is True
            assert pr["deleted_resolved_findings"] == 2
            assert pr["deleted_cache_rows"] == 2
            assert pr["deleted_scan_runs"] == 1
            assert pr["vacuumed"] is True

            # Verify exact survivors
            async with file_sf() as check_db:
                remaining_f = set((await check_db.execute(select(VulnerabilityFinding.id))).scalars().all())
                remaining_c = set((await check_db.execute(select(VulnCache.cache_key))).scalars().all())
                remaining_s = set((await check_db.execute(select(ScanRun.id))).scalars().all())
                assert remaining_f == {"f-open", "f-ign", "f-res-new"}
                assert remaining_c == {"osv:compact-fresh"}
                assert remaining_s == {"sr-t1-new", "sr-t2-only"}

            # Second prune with resolved_retention_days=0 and clear_all_cache=True wipes remaining resolved + cache, preserving open/ignored
            r_prune2 = await client.post(
                "/api/settings/prune-db",
                json={"resolved_retention_days": 0, "clear_all_cache": True, "vacuum": True},
                headers=headers,
            )
            assert r_prune2.status_code == 200
            pr2 = r_prune2.json()
            assert pr2["deleted_resolved_findings"] == 1
            assert pr2["deleted_cache_rows"] == 1

            r_stats2 = await client.get("/api/settings/db-stats", headers=headers)
            st2 = r_stats2.json()
            assert st2["open_findings"] == 1
            assert st2["ignored_findings"] == 1
            assert st2["resolved_findings"] == 0
            assert st2["vuln_cache_rows"] == 0
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_reopen_completed_job_with_note_api_and_runner(db_session_factory, test_settings, test_vault, monkeypatch):
    """Completed upgrades can be reopened with a required note; AI skips re-planning, gets prior summary/transcript, and merges diffs."""
    from datetime import datetime, timezone
    from types import SimpleNamespace
    import httpx

    from app.agent.engine import AIUpgradeRunner, ActiveJobHandle
    from app.api import jobs as jobs_api
    from app.api.deps import get_vault
    from app.connectors.base import ConnectorRegistry, HealthCheckResult, InventorySnapshot
    from app.core.config import get_settings
    from app.core.database import get_db
    from app.main import create_app
    from app.models.models import SoftwareItem, Target, UpgradeEvent, UpgradeJob

    async with db_session_factory() as db:
        t = Target(id="reopen-t1", name="web-01", target_type="linux_ssh", status="online", autonomy_mode="plan_approval")
        db.add(t)
        db.add(
            SoftwareItem(
                id="reopen-sw1",
                target_id=t.id,
                name="nginx",
                version="1.24.0-1",
                ecosystem="Debian",
                source_type="deb",
            )
        )
        job = UpgradeJob(
            id="reopen-j1",
            target_id=t.id,
            autonomy_mode="plan_approval",
            require_backup=False,
            status="completed",
            plan_markdown="# Original Plan\nUpgrade openssl and reload nginx.",
            summary="Upgraded openssl to 3.0.15 and assumed nginx reloaded automatically.",
            diff_summary_json={
                "upgraded_packages": [{"name": "openssl", "from": "3.0.13", "to": "3.0.15"}],
                "removed_packages": [],
                "added_packages": [],
                "resolved_cves": ["CVE-2026-0001"],
                "file_diffs": [],
            },
            finished_at=datetime.now(timezone.utc),
        )
        db.add(job)
        db.add(
            UpgradeEvent(
                id="reopen-ev1",
                job_id=job.id,
                seq=1,
                event_type="assistant_message",
                payload_json={"content": "Finished upgrading openssl."},
            )
        )
        await db.commit()

    # 1. Verify API validation & event recording on POST /api/jobs/{id}/resume
    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    resume_calls: list[dict] = []

    def _fake_resume_job(job_id: str, **kwargs):
        resume_calls.append({"job_id": job_id, **kwargs})
        return ActiveJobHandle(job_id=job_id)

    monkeypatch.setattr(jobs_api.ai_upgrade_manager, "resume_job", _fake_resume_job)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_setup = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        headers = {"Authorization": f"Bearer {r_setup.json()['access_token']}"}

        # Blank note must be rejected with 400 for a completed job
        r_blank = await client.post("/api/jobs/reopen-j1/resume", json={"instructions": "   "}, headers=headers)
        assert r_blank.status_code == 400
        assert "note" in r_blank.json()["detail"].lower()

        # Reopening with a clear note succeeds, records user_message(reopen=True), and passes reopen_completed=True
        note = "You assumed nginx reloaded, but it still holds old libssl in memory — please restart nginx and verify."
        r_ok = await client.post("/api/jobs/reopen-j1/resume", json={"instructions": note}, headers=headers)
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["status"] == "upgrading"
        assert body["finished_at"] is None
        assert len(resume_calls) == 1
        assert resume_calls[0]["reopen_completed"] is True
        assert "assumed nginx reloaded" in resume_calls[0]["previous_summary"]
        assert resume_calls[0]["instructions"] == note

        async with db_session_factory() as check_db:
            evs = (
                await check_db.execute(
                    select(UpgradeEvent).where(UpgradeEvent.job_id == "reopen-j1").order_by(UpgradeEvent.seq.asc())
                )
            ).scalars().all()
            user_evs = [e for e in evs if e.event_type == "user_message"]
            assert len(user_evs) == 1
            assert user_evs[0].payload_json["content"] == note
            assert user_evs[0].payload_json["reopen"] is True

        # Active running task cannot be resumed concurrently (409)
        fake_running = ActiveJobHandle(job_id="reopen-j1")
        fake_running.task = asyncio.create_task(asyncio.sleep(30))
        monkeypatch.setattr(jobs_api.ai_upgrade_manager, "get_handle", lambda _jid: fake_running)
        try:
            r_conflict = await client.post("/api/jobs/reopen-j1/resume", json={"instructions": "again"}, headers=headers)
            assert r_conflict.status_code == 409
        finally:
            fake_running.task.cancel()
            await asyncio.gather(fake_running.task, return_exceptions=True)

    # 2. Verify AIUpgradeRunner execution in reopen_completed mode skips re-planning, passes context, and preserves prior diffs
    captured_prompts: list[list[dict]] = []

    class FakeCompletions:
        async def create(self, **kwargs):
            captured_prompts.append(kwargs["messages"])
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="Restarted nginx and verified no deleted libssl handles remain.",
                            tool_calls=[
                                SimpleNamespace(
                                    id="tc-reopen-1",
                                    function=SimpleNamespace(
                                        name="finish_upgrade",
                                        arguments=json.dumps(
                                            {
                                                "status": "completed",
                                                "summary": "Restarted nginx and verified healthy with updated libssl.",
                                            }
                                        ),
                                    ),
                                )
                            ],
                        )
                    )
                ]
            )

    fake_openai = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))

    class DummyConn:
        def build_agent_context(self) -> str:
            return "Target 'web-01' (Debian 12)"

        async def collect_inventory(self) -> InventorySnapshot:
            from app.connectors.base import DiscoveredSoftware

            return InventorySnapshot(
                os_info={"pretty_name": "Debian 12"},
                items=[DiscoveredSoftware(name="nginx", version="1.24.0-2", ecosystem="Debian", source_type="deb")],
            )

        async def check_health(self, services=None) -> HealthCheckResult:
            return HealthCheckResult(healthy=True, summary="nginx active", checks=[])

    monkeypatch.setattr(ConnectorRegistry, "create", lambda *a, **kw: DummyConn())

    runner = AIUpgradeRunner(
        "reopen-j1",
        ActiveJobHandle(job_id="reopen-j1"),
        session_factory=db_session_factory,
        vault=test_vault,
        settings=test_settings,
        openai_client=fake_openai,
        resume_mode=True,
        resume_instructions=resume_calls[0]["instructions"],
        reopen_completed=True,
        previous_summary=resume_calls[0]["previous_summary"],
    )
    await runner.run()

    # Only 1 LLM call (straight to execution; skipped re-planning/approval gate!)
    assert len(captured_prompts) == 1
    prompt_text = "\n".join(str(m.get("content", "")) for m in captured_prompts[0])
    assert "REOPEN the previously completed upgrade" in prompt_text
    assert "OPERATOR REOPEN NOTE (PRIMARY OBJECTIVE FOR THIS FOLLOW-UP)" in prompt_text
    assert "still holds old libssl in memory" in prompt_text
    assert "Previous Completion Summary" in prompt_text
    assert "assumed nginx reloaded automatically" in prompt_text
    assert "Finished upgrading openssl." in prompt_text

    async with db_session_factory() as check_db:
        done = (await check_db.execute(select(UpgradeJob).where(UpgradeJob.id == "reopen-j1"))).scalar_one()
        assert done.status == "completed"
        assert "Restarted nginx" in done.summary
        # Prior upgraded_packages & resolved_cves were preserved and merged with the follow-up nginx upgrade!
        upgraded_names = {u["name"]: u for u in (done.diff_summary_json or {}).get("upgraded_packages", [])}
        assert "openssl" in upgraded_names
        assert "nginx" in upgraded_names
        assert upgraded_names["nginx"]["to"] == "1.24.0-2"
        assert "CVE-2026-0001" in (done.diff_summary_json or {}).get("resolved_cves", [])


@pytest.mark.asyncio
async def test_reconcile_orphaned_scans_on_startup(db_session_factory):
    """ScanRuns left "running" by a restart are marked failed; finished runs are untouched."""
    from app.main import reconcile_orphaned_scans
    from app.models.models import ScanRun, Target

    async with db_session_factory() as db:
        t = Target(id="orphan-scan-target", name="node-02", target_type="linux_ssh", status="online")
        db.add(t)
        db.add_all(
            [
                ScanRun(id="scan-orphan-1", target_id=t.id, status="running"),
                ScanRun(id="scan-done-1", target_id=t.id, status="completed"),
            ]
        )
        await db.commit()

    assert await reconcile_orphaned_scans(db_session_factory) == 1

    async with db_session_factory() as db:
        s1 = (await db.execute(select(ScanRun).where(ScanRun.id == "scan-orphan-1"))).scalar_one()
        s2 = (await db.execute(select(ScanRun).where(ScanRun.id == "scan-done-1"))).scalar_one()
        assert s1.status == "failed"
        assert "server restart" in (s1.error_message or "").lower()
        assert s1.finished_at is not None
        assert s2.status == "completed"

    assert await reconcile_orphaned_scans(db_session_factory) == 0
