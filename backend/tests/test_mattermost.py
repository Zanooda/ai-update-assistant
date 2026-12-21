"""Tests for Mattermost webhook/bot notifications, config, settings API, and backup."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
import respx
from sqlalchemy import select

from app.api.deps import get_vault
from app.core.config import get_settings
from app.core.database import get_db
from app.agent.engine import AIUpgradeManager
from app.core.mattermost import MattermostNotifier, load_mattermost_config
from app.core.telegram_bot import split_markdown_chunks
from app.models.models import AppSetting, Target, UpgradeJob
from app.core.vault import CredentialVault


async def _store_mm(db, vault: CredentialVault, *, webhook_url: str | None = None, bot_token: str | None = None, **extra) -> None:
    val = {
        "enabled": True,
        "mode": "webhook",
        "server_url": "",
        "channel_id": "",
        "notify_new_cves": True,
        "notify_job_events": True,
        **extra,
    }
    if webhook_url:
        val["encrypted_webhook_url"] = vault.encrypt_dict(
            {"webhook_url": webhook_url}, associated_data="app_setting:mattermost_config"
        )
    if bot_token:
        val["encrypted_bot_token"] = vault.encrypt_dict(
            {"bot_token": bot_token}, associated_data="app_setting:mattermost_config"
        )
    row = (await db.execute(select(AppSetting).where(AppSetting.key == "mattermost_config"))).scalar_one_or_none()
    if row:
        row.value_json = val
    else:
        db.add(AppSetting(key="mattermost_config", value_json=val))
    await db.commit()


@pytest.mark.asyncio
async def test_load_config_masks_and_round_trips_secrets(db_session, test_vault):
    webhook = "https://mm.example.com/hooks/abcdef123456"
    token = "mm-bot-token-987654"
    await _store_mm(db_session, test_vault, webhook_url=webhook, bot_token=token, mode="bot", server_url="https://mm.example.com/", channel_id="chan1")

    public = await load_mattermost_config(db_session, test_vault, include_secret=False)
    assert public["enabled"] is True
    assert public["mode"] == "bot"
    assert public["server_url"] == "https://mm.example.com"
    assert public["channel_id"] == "chan1"
    assert public["has_webhook_url"] is True
    assert public["has_token"] is True
    assert public["webhook_url_masked"].endswith("3456")
    assert "abcdef" not in str(public["webhook_url_masked"])
    assert public["bot_token_masked"].endswith("7654")
    assert "webhook_url" not in public and "bot_token" not in public

    secret = await load_mattermost_config(db_session, test_vault, include_secret=True)
    assert secret["webhook_url"] == webhook
    assert secret["bot_token"] == token

    # Corrupt ciphertext is tolerated as empty string
    row = (await db_session.execute(select(AppSetting).where(AppSetting.key == "mattermost_config"))).scalar_one()
    row.value_json = {**row.value_json, "encrypted_webhook_url": "not-valid", "encrypted_bot_token": "garbage"}
    await db_session.commit()
    tolerant = await load_mattermost_config(db_session, test_vault, include_secret=True)
    assert tolerant["webhook_url"] == ""
    assert tolerant["bot_token"] == ""
    assert tolerant["has_webhook_url"] is False
    assert tolerant["has_token"] is False


@pytest.mark.asyncio
async def test_webhook_send_payload(db_session_factory, test_settings, test_vault):
    async with db_session_factory() as db:
        await _store_mm(db, test_vault, webhook_url="https://mm.example.com/hooks/tok")

    notifier = MattermostNotifier()
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock() as mock,
    ):
        route = mock.post("https://mm.example.com/hooks/tok").mock(return_value=httpx.Response(200, text="ok"))
        await notifier.handle_job_event(
            "wave_halted", {"failed_job_id": "abcdef1234567890", "cancelled_count": 3}
        )

    assert route.call_count == 1
    body = json.loads(route.calls[0].request.content)
    assert set(body.keys()) == {"text"}
    assert "Rolling Patch Wave Halted" in body["text"]
    assert "`abcdef12`" in body["text"]
    assert "3 remaining target(s)" in body["text"]


@pytest.mark.asyncio
async def test_bot_account_send_url_headers_json(db_session_factory, test_settings, test_vault):
    async with db_session_factory() as db:
        await _store_mm(
            db,
            test_vault,
            mode="bot",
            server_url="https://mm.example.com/",
            channel_id="channel-42",
            bot_token="secret-bot-token",
        )

    notifier = MattermostNotifier()
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock() as mock,
    ):
        route = mock.post("https://mm.example.com/api/v4/posts").mock(return_value=httpx.Response(201, json={"id": "p1"}))
        await notifier.handle_job_event(
            "job_finished",
            {
                "job_id": "12345678abcd",
                "target_name": "web-01",
                "status": "completed",
                "summary": "Upgraded openssl successfully.",
                "diff_summary": {"upgraded_packages": ["a", "b"], "resolved_cves": ["CVE-1"]},
            },
        )

    assert route.call_count == 1
    req = route.calls[0].request
    assert req.headers["Authorization"] == "Bearer secret-bot-token"
    payload = json.loads(req.content)
    assert payload["channel_id"] == "channel-42"
    msg = payload["message"]
    assert "Upgrade Completed" in msg
    assert "`web-01`" in msg
    assert "2 package(s) upgraded · 1 CVE(s) resolved" in msg
    assert "Upgraded openssl successfully." in msg


@pytest.mark.asyncio
async def test_test_connection_webhook_and_bot(db_session, test_vault):
    notifier = MattermostNotifier()

    # No config at all -> disabled
    cfg = await load_mattermost_config(db_session, test_vault)
    assert cfg["enabled"] is False
    res = await notifier.test_connection(db_session, test_vault)
    assert res["ok"] is False

    # Enabled webhook but missing URL
    await _store_mm(db_session, test_vault, enabled=True, mode="webhook")
    res = await notifier.test_connection(db_session, test_vault)
    assert res["ok"] is False
    assert "webhook URL" in res["message"]

    # Enabled webhook success
    await _store_mm(db_session, test_vault, enabled=True, mode="webhook", webhook_url="https://mm.example.com/hooks/a")
    with respx.mock() as mock:
        route = mock.post("https://mm.example.com/hooks/a").mock(return_value=httpx.Response(200, text="ok"))
        res = await notifier.test_connection(db_session, test_vault)
        assert res["ok"] is True
        assert "test notification" in json.loads(route.calls[0].request.content)["text"].lower()

    # Enabled webhook failure returns detail without raising
    await _store_mm(db_session, test_vault, enabled=True, mode="webhook", webhook_url="https://mm.example.com/hooks/b")
    with respx.mock() as mock:
        mock.post("https://mm.example.com/hooks/b").mock(return_value=httpx.Response(500, text="boom"))
        res = await notifier.test_connection(db_session, test_vault)
        assert res["ok"] is False
        assert "500" in res["message"]

    # Bot missing fields
    await _store_mm(db_session, test_vault, enabled=True, mode="bot", server_url="https://mm.example.com", bot_token="tok")
    res = await notifier.test_connection(db_session, test_vault)
    assert res["ok"] is False
    assert "channel ID" in res["message"]

    # Bot success sends Bearer header + channel_id
    await _store_mm(
        db_session,
        test_vault,
        enabled=True,
        mode="bot",
        server_url="https://mm.example.com/",
        channel_id="chan-9",
        bot_token="tok-9",
    )
    with respx.mock() as mock:
        route = mock.post("https://mm.example.com/api/v4/posts").mock(return_value=httpx.Response(201, json={}))
        res = await notifier.test_connection(db_session, test_vault)
        assert res["ok"] is True
        req = route.calls[0].request
        assert req.headers["Authorization"] == "Bearer tok-9"
        assert json.loads(req.content)["channel_id"] == "chan-9"

    # Disabled config -> ok False
    await _store_mm(db_session, test_vault, enabled=False, mode="webhook", webhook_url="https://mm.example.com/hooks/c")
    res = await notifier.test_connection(db_session, test_vault)
    assert res["ok"] is False
    assert "disabled" in res["message"].lower()


@pytest.mark.asyncio
async def test_job_event_formatting_and_flags(db_session_factory, test_settings, test_vault):
    async with db_session_factory() as db:
        await _store_mm(db, test_vault, webhook_url="https://mm.example.com/hooks/fmt")

    notifier = MattermostNotifier()
    sent: list[str] = []

    def capture(request):
        sent.append(json.loads(request.content)["text"])
        return httpx.Response(200, text="ok")

    base = "https://mm.example.com/hooks/fmt"
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock() as mock,
    ):
        mock.post(base).mock(side_effect=capture)

        await notifier.handle_job_event(
            "approval_needed",
            {
                "job_id": "aaaa1111bbbb",
                "target_name": "db-01",
                "action": {"kind": "plan_approval", "plan_preview": "## Plan\nUpgrade postgres"},
            },
        )
        await notifier.handle_job_event(
            "approval_needed",
            {
                "job_id": "aaaa1111bbbb",
                "target_name": "db-01",
                "action": {
                    "kind": "agent_question",
                    "description": "Which branch?",
                    "options": ["main", "staging"],
                },
            },
        )
        await notifier.handle_job_event(
            "approval_needed",
            {
                "job_id": "aaaa1111bbbb",
                "target_name": "db-01",
                "action": {"kind": "action", "command": "apt-get upgrade", "reason": "needs approval", "risk": "LOW"},
            },
        )
        await notifier.handle_job_event(
            "approval_resolved",
            {
                "job_id": "aaaa1111bbbb",
                "target_name": "db-01",
                "source": "web",
                "kind": "plan_approval",
                "approved": False,
                "feedback": "not now",
            },
        )
        await notifier.handle_job_event(
            "operator_chat",
            {"job_id": "aaaa1111bbbb", "target_name": "db-01", "source": "web", "message": "Please continue"},
        )
        await notifier.handle_job_event(
            "operator_chat",
            {"job_id": "aaaa1111bbbb", "target_name": "db-01", "source": "telegram", "message": "Proceed from TG"},
        )
        await notifier.handle_job_event(
            "approval_resolved",
            {
                "job_id": "aaaa1111bbbb",
                "target_name": "db-01",
                "source": "telegram",
                "kind": "plan_approval",
                "approved": True,
            },
        )

    assert len(sent) == 7
    assert "Upgrade Plan Ready" in sent[0] and "`db-01`" in sent[0] and "Upgrade postgres" in sent[0]
    assert "Input Needed" in sent[1] and "Which branch?" in sent[1] and "`staging`" in sent[1]
    assert "Action Approval Required" in sent[2] and "apt-get upgrade" in sent[2] and "needs approval" in sent[2]
    assert "`web`" in sent[3] and "`plan_approval`" in sent[3] and "**Approved:** false" in sent[3] and "not now" in sent[3]
    assert "Operator Reply (Web UI)" in sent[4] and "Please continue" in sent[4]
    assert "Operator Reply (Telegram)" in sent[5] and "Proceed from TG" in sent[5]
    assert "`telegram`" in sent[6]

    # notify_job_events off -> no send
    async with db_session_factory() as db:
        await _store_mm(db, test_vault, webhook_url=base, notify_job_events=False)
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock(assert_all_called=False) as mock,
    ):
        route = mock.post(base).mock(return_value=httpx.Response(200, text="ok"))
        await notifier.handle_job_event("wave_halted", {"failed_job_id": "x", "cancelled_count": 1})
        assert route.call_count == 0

    # disabled -> no send
    async with db_session_factory() as db:
        await _store_mm(db, test_vault, webhook_url=base, enabled=False)
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock(assert_all_called=False) as mock,
    ):
        route = mock.post(base).mock(return_value=httpx.Response(200, text="ok"))
        await notifier.handle_job_event("wave_halted", {"failed_job_id": "x", "cancelled_count": 1})
        assert route.call_count == 0


@pytest.mark.asyncio
async def test_sweep_findings_formatting_and_limit(db_session_factory, test_settings, test_vault):
    async with db_session_factory() as db:
        await _store_mm(db, test_vault, webhook_url="https://mm.example.com/hooks/sweep")

    urgent = [
        {
            "target_id": "t1",
            "target_name": "web-01",
            "cve_id": "CVE-2025-0001",
            "package_name": "openssl",
            "installed_version": "3.0.1",
            "fixed_version": "3.0.2",
            "severity": "CRITICAL",
            "is_kev": True,
        },
        {
            "target_id": "t2",
            "target_name": "db-01",
            "cve_id": "CVE-2025-0002",
            "package_name": "curl",
            "installed_version": "7.88.1",
            "fixed_version": "7.88.2",
            "severity": "CRITICAL",
            "is_kev": False,
        },
    ]
    notifier = MattermostNotifier()
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock() as mock,
    ):
        route = mock.post("https://mm.example.com/hooks/sweep").mock(return_value=httpx.Response(200, text="ok"))
        await notifier.notify_sweep_findings({"succeeded": 2}, urgent)

    assert route.call_count == 1
    text = json.loads(route.calls[0].request.content)["text"]
    assert "2 new fixable CRITICAL CVE(s) (1 KEV) across 2 system(s)" in text
    assert "`web-01`" in text and "`db-01`" in text
    assert "`CVE-2025-0001`" in text and "**KEV**" in text
    assert "`openssl` `3.0.1` → `3.0.2`" in text
    assert "`CVE-2025-0002`" in text and "`curl` `7.88.1` → `7.88.2`" in text

    # notify_new_cves off -> no send
    async with db_session_factory() as db:
        await _store_mm(db, test_vault, webhook_url="https://mm.example.com/hooks/sweep", notify_new_cves=False)
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock(assert_all_called=False) as mock,
    ):
        route = mock.post("https://mm.example.com/hooks/sweep").mock(return_value=httpx.Response(200, text="ok"))
        await notifier.notify_sweep_findings({}, urgent)
        assert route.call_count == 0

    # Failure is swallowed
    async with db_session_factory() as db:
        await _store_mm(db, test_vault, webhook_url="https://mm.example.com/hooks/sweep")
    with (
        patch("app.core.mattermost.get_session_factory", return_value=db_session_factory),
        patch("app.core.mattermost.get_settings", return_value=test_settings),
        respx.mock() as mock,
    ):
        mock.post("https://mm.example.com/hooks/sweep").mock(return_value=httpx.Response(500, text="err"))
        await notifier.notify_sweep_findings({}, urgent)


@pytest.mark.asyncio
async def test_operator_chat_from_telegram_is_forwarded_to_notifier(db_session):
    target = Target(name="chat-target", target_type="linux_ssh")
    db_session.add(target)
    await db_session.flush()
    job = UpgradeJob(target_id=target.id, autonomy_mode="plan_approval", status="upgrading", selected_cves_json=[])
    db_session.add(job)
    await db_session.commit()

    manager = AIUpgradeManager()
    manager._handles[job.id] = SimpleNamespace(awaiting_approval=False, chat_queue=asyncio.Queue())
    events: list[tuple[str, dict]] = []

    async def notifier(kind: str, payload: dict) -> None:
        events.append((kind, payload))

    manager.set_notifier(notifier)
    assert await manager.submit_chat_message(db_session, job.id, "Proceed from TG", source="telegram")
    assert events == [
        (
            "operator_chat",
            {
                "job_id": job.id,
                "target_name": "chat-target",
                "message": "Proceed from TG",
                "source": "telegram",
            },
        )
    ]


def test_long_fenced_line_produces_no_empty_chunks():
    long_line = "x" * 25000
    chunks = split_markdown_chunks(f"```bash\n{long_line}\n```", max_chars=10000)
    assert len(chunks) > 1
    for chunk in chunks:
        inner = chunk.strip()
        if inner.startswith("```"):
            inner = inner.split("\n", 1)[1] if "\n" in inner else ""
        if inner.endswith("```"):
            inner = inner[:-3].rstrip()
        assert inner, f"empty chunk: {chunk!r}"
    assert sum(c.count("x") for c in chunks) == len(long_line)


def test_mattermost_settings_url_validation():
    from pydantic import ValidationError

    from app.schemas.schemas import MattermostSettingsPayload

    assert MattermostSettingsPayload(webhook_url=" https://mm.example.com/hooks/a ").webhook_url == (
        "https://mm.example.com/hooks/a"
    )
    assert MattermostSettingsPayload(server_url="").server_url == ""
    with pytest.raises(ValidationError):
        MattermostSettingsPayload(webhook_url="ftp://mm.example.com/hook")
    with pytest.raises(ValidationError):
        MattermostSettingsPayload(server_url="mm.example.com")


@pytest.mark.asyncio
async def test_settings_api_mattermost_persistence_and_test_endpoint(db_session_factory, test_settings, test_vault):
    from app.main import create_app

    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        assert r.status_code == 201
        headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

        # Default GET includes mattermost object
        r = await client.get("/api/settings", headers=headers)
        assert r.status_code == 200
        mm = r.json()["mattermost"]
        assert mm["enabled"] is False
        assert mm["mode"] == "webhook"
        assert mm["has_webhook_url"] is False and mm["has_token"] is False
        assert mm["webhook_url_masked"] is None and mm["bot_token_masked"] is None

        # PUT stores secrets encrypted and normalizes server_url
        r = await client.put(
            "/api/settings",
            headers=headers,
            json={
                "mattermost": {
                    "enabled": True,
                    "mode": "bot",
                    "server_url": "https://mm.example.com///",
                    "channel_id": " chan-1 ",
                    "webhook_url": "https://mm.example.com/hooks/secret-hook",
                    "bot_token": "secret-bot-token-1234",
                }
            },
        )
        assert r.status_code == 200
        mm = r.json()["mattermost"]
        assert mm["enabled"] is True
        assert mm["mode"] == "bot"
        assert mm["server_url"] == "https://mm.example.com"
        assert mm["channel_id"] == "chan-1"
        assert mm["has_webhook_url"] is True and mm["has_token"] is True
        assert mm["webhook_url_masked"].endswith("hook")
        assert mm["bot_token_masked"].endswith("1234")
        assert "secret-bot-token" not in str(r.json())

        # Stored value is encrypted and decrypts with expected AAD
        async with db_session_factory() as db:
            row = (await db.execute(select(AppSetting).where(AppSetting.key == "mattermost_config"))).scalar_one()
            assert "secret-hook" not in str(row.value_json)
            dec_hook = test_vault.decrypt_dict(
                row.value_json["encrypted_webhook_url"], associated_data="app_setting:mattermost_config"
            )
            assert dec_hook["webhook_url"] == "https://mm.example.com/hooks/secret-hook"

        # Omitted / empty secrets preserve existing encrypted value
        r = await client.put(
            "/api/settings",
            headers=headers,
            json={"mattermost": {"enabled": True, "mode": "bot", "server_url": "https://mm.example.com", "channel_id": "chan-1", "webhook_url": "", "bot_token": None}},
        )
        assert r.status_code == 200
        mm = r.json()["mattermost"]
        assert mm["has_webhook_url"] is True and mm["has_token"] is True
        assert mm["bot_token_masked"].endswith("1234")
        assert mm["webhook_url_masked"].endswith("hook")

        # Test endpoint sends real message via respx
        with respx.mock() as mock:
            route = mock.post("https://mm.example.com/api/v4/posts").mock(return_value=httpx.Response(201, json={}))
            r = await client.post("/api/settings/test-mattermost", headers=headers)
        assert r.status_code == 200
        assert r.json()["ok"] is True
        assert route.call_count == 1
        assert route.calls[0].request.headers["Authorization"] == "Bearer secret-bot-token-1234"


@pytest.mark.asyncio
async def test_backup_exports_and_restores_mattermost_secrets(db_session_factory):
    from app.core.app_backup import export_encrypted_backup, restore_encrypted_backup

    vault_src = CredentialVault("source-server-master-key-1111111111")
    vault_dst = CredentialVault("destination-server-master-key-2222222222")

    async with db_session_factory() as db:
        await _store_mm(
            db,
            vault_src,
            mode="bot",
            server_url="https://mm.example.com",
            channel_id="chan-x",
            webhook_url="https://mm.example.com/hooks/BACKUP_HOOK_SECRET",
            bot_token="BACKUP_TOKEN_SECRET",
        )
        envelope = await export_encrypted_backup(db, vault_src, passphrase="super-strong-backup-pass")
        raw = json.dumps(envelope)
        assert "BACKUP_HOOK_SECRET" not in raw
        assert "BACKUP_TOKEN_SECRET" not in raw

        res = await restore_encrypted_backup(
            db, vault_dst, envelope=envelope, passphrase="super-strong-backup-pass", mode="merge"
        )
        assert res["ok"] is True
        row = (await db.execute(select(AppSetting).where(AppSetting.key == "mattermost_config"))).scalar_one()
        assert "BACKUP_HOOK_SECRET" not in json.dumps(row.value_json)
        hook = vault_dst.decrypt_dict(
            row.value_json["encrypted_webhook_url"], associated_data="app_setting:mattermost_config"
        )
        tok = vault_dst.decrypt_dict(
            row.value_json["encrypted_bot_token"], associated_data="app_setting:mattermost_config"
        )
        assert hook["webhook_url"] == "https://mm.example.com/hooks/BACKUP_HOOK_SECRET"
        assert tok["bot_token"] == "BACKUP_TOKEN_SECRET"
        assert row.value_json["mode"] == "bot"
        assert row.value_json["channel_id"] == "chan-x"
