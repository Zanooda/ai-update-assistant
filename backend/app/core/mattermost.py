"""One-way Mattermost notifications via incoming webhook or bot account."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_session_factory
from app.core.telegram_bot import split_markdown_chunks
from app.core.vault import CredentialVault, mask_secret
from app.models.models import AppSetting

logger = logging.getLogger(__name__)

MAX_MESSAGE_CHARS = 10000
TEST_MESSAGE = "Update Assistant test notification — Mattermost is configured."


async def load_mattermost_config(
    db: AsyncSession,
    vault: CredentialVault,
    *,
    include_secret: bool = False,
) -> dict[str, Any]:
    row = (await db.execute(select(AppSetting).where(AppSetting.key == "mattermost_config"))).scalar_one_or_none()
    raw = dict(row.value_json) if (row and isinstance(row.value_json, dict)) else {}

    webhook_url = ""
    if raw.get("encrypted_webhook_url"):
        try:
            dec = vault.decrypt_dict(raw["encrypted_webhook_url"], associated_data="app_setting:mattermost_config")
            webhook_url = str(dec.get("webhook_url") or "")
        except Exception:
            webhook_url = ""

    bot_token = ""
    if raw.get("encrypted_bot_token"):
        try:
            dec = vault.decrypt_dict(raw["encrypted_bot_token"], associated_data="app_setting:mattermost_config")
            bot_token = str(dec.get("bot_token") or "")
        except Exception:
            bot_token = ""

    mode = str(raw.get("mode") or "webhook")
    if mode not in ("webhook", "bot"):
        mode = "webhook"

    cfg: dict[str, Any] = {
        "enabled": bool(raw.get("enabled", False)),
        "mode": mode,
        "server_url": str(raw.get("server_url") or "").strip().rstrip("/"),
        "channel_id": str(raw.get("channel_id") or "").strip(),
        "notify_new_cves": bool(raw.get("notify_new_cves", True)),
        "notify_job_events": bool(raw.get("notify_job_events", True)),
        "webhook_url_masked": mask_secret(webhook_url) if webhook_url else None,
        "has_webhook_url": bool(webhook_url),
        "bot_token_masked": mask_secret(bot_token) if bot_token else None,
        "has_token": bool(bot_token),
    }
    if include_secret:
        cfg["webhook_url"] = webhook_url
        cfg["bot_token"] = bot_token
    return cfg


def _missing_fields(cfg: dict[str, Any]) -> list[str]:
    if cfg.get("mode") == "bot":
        missing = []
        if not str(cfg.get("server_url") or "").strip():
            missing.append("server URL")
        if not str(cfg.get("channel_id") or "").strip():
            missing.append("channel ID")
        if not str(cfg.get("bot_token") or "").strip():
            missing.append("bot token")
        return missing
    if not str(cfg.get("webhook_url") or "").strip():
        return ["webhook URL"]
    return []


def _redact(text: str, cfg: dict[str, Any]) -> str:
    for key in ("webhook_url", "bot_token"):
        secret = str(cfg.get(key) or "")
        if secret:
            text = text.replace(secret, mask_secret(secret) or "***")
    return text


class MattermostNotifier:
    def __init__(self) -> None:
        self._send_lock = asyncio.Lock()

    async def _post_text(self, cfg: dict[str, Any], text: str, client: httpx.AsyncClient) -> None:
        mode = cfg.get("mode") or "webhook"
        if mode == "webhook":
            url = str(cfg.get("webhook_url") or "").strip()
            if not url:
                raise ValueError("Mattermost webhook URL is missing.")
            resp = await client.post(url, json={"text": text})
        else:
            server_url = str(cfg.get("server_url") or "").strip().rstrip("/")
            channel_id = str(cfg.get("channel_id") or "").strip()
            token = str(cfg.get("bot_token") or "").strip()
            missing = _missing_fields(cfg)
            if missing:
                raise ValueError(f"Mattermost bot config is missing: {', '.join(missing)}.")
            resp = await client.post(
                f"{server_url}/api/v4/posts",
                headers={"Authorization": f"Bearer {token}"},
                json={"channel_id": channel_id, "message": text},
            )
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(f"Mattermost returned HTTP {resp.status_code}")

    async def _send(self, cfg: dict[str, Any], text: str) -> None:
        chunks = split_markdown_chunks(text, max_chars=MAX_MESSAGE_CHARS)
        if not chunks:
            return
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                for chunk in chunks:
                    try:
                        await self._post_text(cfg, chunk, client)
                    except Exception as exc:
                        logger.warning("Failed to send Mattermost message: %s", _redact(str(exc), cfg))
        except Exception as exc:
            logger.warning("Failed to send Mattermost message: %s", _redact(str(exc), cfg))

    async def _load_secret_config(self) -> dict[str, Any]:
        cfg_settings = get_settings()
        vault = CredentialVault(cfg_settings.vault_master_key)
        sf = get_session_factory()
        async with sf() as db:
            return await load_mattermost_config(db, vault, include_secret=True)

    async def test_connection(self, db: AsyncSession, vault: CredentialVault) -> dict[str, Any]:
        cfg = await load_mattermost_config(db, vault, include_secret=True)
        if not cfg["enabled"]:
            return {"ok": False, "message": "Mattermost notifications are disabled."}
        missing = _missing_fields(cfg)
        if missing:
            return {"ok": False, "message": f"Mattermost config is missing: {', '.join(missing)}."}
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                await self._post_text(cfg, TEST_MESSAGE, client)
            return {"ok": True, "message": "Test notification sent to Mattermost."}
        except Exception as exc:
            return {"ok": False, "message": f"Mattermost test failed: {_redact(str(exc), cfg)}"}

    async def _send_if_enabled(self, text: str, *, require_flag: str) -> None:
        try:
            cfg = await self._load_secret_config()
            if not cfg["enabled"] or not cfg.get(require_flag, True):
                return
            if _missing_fields(cfg):
                return
            async with self._send_lock:
                await self._send(cfg, text)
        except Exception as exc:
            logger.warning("Mattermost notification failed: %s", exc)

    async def handle_job_event(self, event_kind: str, payload: dict[str, Any]) -> None:
        try:
            text = self._format_job_event(event_kind, payload)
        except Exception as exc:
            logger.warning("Failed to format Mattermost job event %s: %s", event_kind, exc)
            return
        if text:
            await self._send_if_enabled(text, require_flag="notify_job_events")

    def _format_job_event(self, event_kind: str, payload: dict[str, Any]) -> str:
        job_id = str(payload.get("job_id") or "")
        short_id = job_id[:8]
        target = str(payload.get("target_name") or "target")
        who = f"**Target:** `{target}` · **Job:** `{short_id}`"

        if event_kind == "approval_needed":
            action = payload.get("action") or {}
            kind = str(action.get("kind") or "approval")
            if kind == "plan_approval":
                plan_md = str(action.get("plan_preview") or "")
                return "\n".join(
                    [
                        "### Upgrade Plan Ready",
                        who,
                        "",
                        plan_md,
                        "",
                        "_Review the plan and approve or cancel it in the Web UI._",
                    ]
                )
            if kind == "agent_question":
                question_md = str(action.get("description") or "AI needs your input.")
                options = [str(o) for o in (action.get("options") or []) if str(o).strip()]
                parts = ["### Input Needed", who, "", question_md]
                if options:
                    parts.extend(["", "**Options:**"])
                    parts.extend(f"- `{opt}`" for opt in options)
                parts.extend(["", "_Answer in the Web UI._"])
                return "\n".join(parts)
            cmd = str(action.get("command") or action.get("path") or action.get("title") or "Action")
            risk = str(action.get("risk") or "")
            reason = str(action.get("reason") or action.get("description") or "")
            parts = ["### Action Approval Required", who]
            if risk:
                parts[1] = f"{who} · **Risk:** {risk}"
            parts.extend(["", f"```\n{cmd}\n```"])
            if reason:
                parts.extend(["", f"_{reason}_"])
            parts.extend(["", "_Approve or reject in the Web UI._"])
            return "\n".join(parts)

        if event_kind == "approval_resolved":
            source = str(payload.get("source") or "web")
            kind = str(payload.get("kind") or "")
            approved = bool(payload.get("approved", True))
            feedback = str(payload.get("feedback") or "").strip()
            lines = [
                "### Approval Resolved",
                who,
                "",
                f"- **Source:** `{source}`",
                f"- **Kind:** `{kind or 'approval'}`",
                f"- **Approved:** {'true' if approved else 'false'}",
            ]
            if feedback:
                lines.append(f"- **Feedback:** {feedback}")
            return "\n".join(lines)

        if event_kind == "operator_chat":
            if str(payload.get("source") or "web") == "mattermost":
                return ""
            source = str(payload.get("source") or "web")
            msg_text = str(payload.get("message") or "").strip()
            if not msg_text:
                return ""
            quoted = "\n".join(f"> {line}" for line in msg_text.splitlines())
            label = "Web UI" if source == "web" else source.replace("_", " ").title()
            return "\n".join([f"### Operator Reply ({label})", who, "", quoted])

        if event_kind == "job_finished":
            raw_status = str(payload.get("status") or "completed").lower()
            title_map = {
                "completed": "Upgrade Completed",
                "failed": "Upgrade Failed",
                "cancelled": "Upgrade Cancelled",
                "rolled_back": "Upgrade Rolled Back",
            }
            title = title_map.get(raw_status, f"Upgrade {raw_status.title()}")
            summary_md = str(payload.get("summary") or "")
            diff = payload.get("diff_summary") or {}
            upg_cnt = len(diff.get("upgraded_packages") or [])
            res_cnt = len(diff.get("resolved_cves") or [])
            lines = [f"### {title}", who]
            if upg_cnt or res_cnt:
                lines.append(f"{upg_cnt} package(s) upgraded · {res_cnt} CVE(s) resolved")
            if summary_md:
                lines.extend(["", summary_md])
            return "\n".join(lines)

        if event_kind == "wave_halted":
            fid = str(payload.get("failed_job_id") or "")[:8]
            cancelled = int(payload.get("cancelled_count") or 0)
            return "\n".join(
                [
                    "### Rolling Patch Wave Halted",
                    "",
                    f"Job `{fid}` did not finish cleanly.",
                    f"{cancelled} remaining target(s) were paused to prevent cascading issues.",
                ]
            )

        return ""

    async def notify_sweep_findings(self, summary: dict[str, Any], urgent_cves: list[dict[str, Any]]) -> None:
        if not urgent_cves:
            return
        try:
            by_target: dict[str, dict[str, Any]] = {}
            for item in urgent_cves:
                tid = str(item.get("target_id") or "")
                tname = str(item.get("target_name") or tid[:8] or "target")
                key = tid or tname
                bucket = by_target.setdefault(key, {"target_name": tname, "cves": set(), "kev": 0})
                cid = str(item.get("cve_id") or "")
                if cid:
                    bucket["cves"].add(cid)
                if item.get("is_kev"):
                    bucket["kev"] += 1

            kev_cnt = sum(1 for item in urgent_cves if item.get("is_kev"))
            lines = [
                "### New Fixable CRITICAL CVEs Found",
                "",
                f"{len(urgent_cves)} new fixable CRITICAL CVE(s)"
                + (f" ({kev_cnt} KEV)" if kev_cnt else "")
                + f" across {len(by_target)} system(s):",
                "",
            ]
            for b in by_target.values():
                kev_tag = f", {b['kev']} KEV" if b["kev"] else ""
                lines.append(f"- `{b['target_name']}` — {len(b['cves'])} fixable{kev_tag}")
            lines.append("")
            for item in urgent_cves:
                tname = str(item.get("target_name") or "target")
                cve_id = str(item.get("cve_id") or "")
                package = str(item.get("package_name") or "")
                installed = str(item.get("installed_version") or "")
                fixed = item.get("fixed_version")
                kev = " **KEV**" if item.get("is_kev") else ""
                fix = f" → `{fixed}`" if fixed else ""
                lines.append(
                    f"- `{cve_id}`{kev} — `{tname}` · `{package}` `{installed}`{fix}"
                )
            text = "\n".join(lines)
        except Exception as exc:
            logger.warning("Failed to format Mattermost sweep notification: %s", exc)
            return
        await self._send_if_enabled(text, require_flag="notify_new_cves")


mattermost_notifier = MattermostNotifier()
