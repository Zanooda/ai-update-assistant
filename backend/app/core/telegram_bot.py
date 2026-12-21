"""Interactive Telegram Bot service for fleet status, CVE alerts, and AI upgrade approvals/Q&A.

Uses Telegram Bot API long-polling via httpx — no public webhook URL required.
Renders clean Telegram HTML cards with collapsible blockquotes and in-place inline keyboards.
"""

from __future__ import annotations

import asyncio
import html
import logging
import re
from typing import Any
import uuid

import httpx
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.engine import ApprovalDecision, ai_upgrade_manager
from app.core.config import Settings, get_settings
from app.core.database import get_session_factory
from app.core.scheduler import periodic_scheduler
from app.core.vault import CredentialVault, mask_secret
from app.models.models import AppSetting, Target, UpgradeJob, VulnerabilityFinding

logger = logging.getLogger(__name__)

TELEGRAM_API_BASE = "https://api.telegram.org"

DEFAULT_TELEGRAM_CONFIG: dict[str, Any] = {
    "enabled": False,
    "allowed_chat_ids": [],
    "notify_new_cves": True,
    "notify_job_events": True,
}

BOT_COMMANDS = [
    {"command": "status", "description": "Fleet health, KEV & fixable CVE overview"},
    {"command": "targets", "description": "List systems, CVE counts & reboot status"},
    {"command": "cves", "description": "Top urgent fixable & KEV CVEs"},
    {"command": "jobs", "description": "Active & recent AI upgrade runs"},
    {"command": "sweep", "description": "Trigger immediate inventory & CVE scan"},
    {"command": "help", "description": "Show all commands"},
]

_SEV_ICON = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "UNKNOWN": "⚪",
}

_JOB_ICON = {
    "completed": "✅",
    "failed": "❌",
    "cancelled": "🚫",
    "rolled_back": "↩️",
    "awaiting_plan_approval": "📋",
    "awaiting_approval": "❓",
    "troubleshooting": "🔧",
    "upgrading": "⚙️",
    "planning": "🧠",
    "backing_up": "💾",
    "verifying": "🔍",
    "queued": "⏳",
}


def _esc(text: Any) -> str:
    return html.escape(str(text or ""), quote=False)


def split_markdown_chunks(md: str, max_chars: int = 2600) -> list[str]:
    """Split long Markdown into clean chunks without truncating content or breaking fenced code blocks."""
    src = (md or "").strip()
    if not src:
        return []
    if len(src) <= max_chars:
        return [src]

    chunks: list[str] = []
    cur_lines: list[str] = []
    cur_len = 0
    in_fence = False
    fence_header = "```"

    def _has_content(lines: list[str]) -> bool:
        return any(not line.lstrip().startswith("```") for line in lines)

    def _flush() -> None:
        nonlocal cur_lines, cur_len
        if not cur_lines:
            return
        if not _has_content(cur_lines):
            cur_lines = [fence_header] if in_fence else []
            cur_len = len(fence_header) + 1 if in_fence else 0
            return
        body = "\n".join(cur_lines).strip()
        if in_fence:
            body += "\n```"
        if body:
            chunks.append(body)
        cur_lines = [fence_header] if in_fence else []
        cur_len = len(fence_header) + 1 if in_fence else 0

    for line in src.splitlines():
        stripped = line.lstrip()
        toggles_fence = stripped.startswith("```")

        # Handle unusually long single lines cleanly
        if len(line) > max_chars - 64:
            if cur_lines:
                _flush()
            pos = 0
            step = max(200, max_chars - 64)
            while pos < len(line):
                piece = line[pos : pos + step]
                chunks.append(f"{fence_header}\n{piece}\n```" if in_fence else piece)
                pos += step
            continue

        if cur_lines and cur_len + len(line) + 1 > max_chars:
            _flush()

        cur_lines.append(line)
        cur_len += len(line) + 1
        if toggles_fence:
            if not in_fence:
                in_fence = True
                fence_header = stripped.split()[0] if stripped else "```"
            else:
                in_fence = False
                fence_header = "```"

    if cur_lines and _has_content(cur_lines):
        body = "\n".join(cur_lines).strip()
        if in_fence:
            body += "\n```"
        if body:
            chunks.append(body)

    return chunks or [src]


def md_to_tg_html(md: str, max_len: int | None = None) -> str:
    """Convert common Markdown (headings, bold, inline code, fenced blocks) to safe Telegram HTML."""
    src = (md or "").strip()
    if max_len is not None and len(src) > max_len:
        src = src[:max_len].rsplit("\n", 1)[0] + "\n…"

    # Split out fenced code blocks first so their contents stay untouched
    parts = re.split(r"```(?:[a-zA-Z0-9_+-]*)\n?(.*?)```", src, flags=re.DOTALL)
    out: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(f"<pre>{_esc(part.strip())}</pre>")
            continue
        lines = []
        for raw_line in part.splitlines():
            # Headings: ### Title -> bold line
            hm = re.match(r"^\s{0,3}#{1,6}\s+(.+)$", raw_line)
            if hm:
                lines.append(f"<b>{_esc(hm.group(1).strip().strip('*'))}</b>")
                continue
            # Bullet lists: - item or * item -> • item
            raw_line = re.sub(r"^\s*[-*]\s+", "• ", raw_line)
            escaped = _esc(raw_line)
            # Inline code `...`
            escaped = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", escaped)
            # Bold **...**
            escaped = re.sub(r"\*\*([^*\n]+)\*\*", r"<b>\1</b>", escaped)
            lines.append(escaped)
        out.append("\n".join(lines))
    return "\n".join(p for p in out if p).strip()


async def load_telegram_config(
    db: AsyncSession,
    vault: CredentialVault,
    *,
    include_secret: bool = False,
) -> dict[str, Any]:
    row = (await db.execute(select(AppSetting).where(AppSetting.key == "telegram_config"))).scalar_one_or_none()
    raw = dict(row.value_json) if (row and isinstance(row.value_json, dict)) else {}
    token = ""
    if raw.get("encrypted_bot_token"):
        try:
            dec = vault.decrypt_dict(raw["encrypted_bot_token"], associated_data="app_setting:telegram_config")
            token = str(dec.get("bot_token") or "")
        except Exception:
            token = ""

    cfg = {
        "enabled": bool(raw.get("enabled", False)),
        "allowed_chat_ids": [str(x).strip() for x in (raw.get("allowed_chat_ids") or []) if str(x).strip()],
        "notify_new_cves": bool(raw.get("notify_new_cves", True)),
        "notify_job_events": bool(raw.get("notify_job_events", True)),
        "bot_token_masked": mask_secret(token) if token else None,
        "has_token": bool(token),
    }
    if include_secret:
        cfg["bot_token"] = token
    return cfg


class TelegramBotService:
    """Long-polling Telegram bot with HTML cards, collapsible plans, inline buttons, and reply Q&A."""

    def __init__(self) -> None:
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._offset: int = 0
        self._commands_registered_token: str | None = None
        self._message_job_map: dict[tuple[str, int], str] = {}
        self._pending_approval_msgs: dict[str, list[tuple[str, int, str]]] = {}  # job_id -> [(chat_id, msg_id, kind)]
        self._option_cache: dict[str, tuple[str, str]] = {}  # callback_key -> (job_id, option_text)
        self._multi_select_cache: dict[str, dict[str, Any]] = {}  # ms_key -> {job_id, options, selected}
        self._alert_cache: dict[str, dict[str, list[str]]] = {}  # alert_id -> {target_id: [cve_ids]}
        self._bot_username: str | None = None
        self.connected: bool = False
        self.last_error: str | None = None

    def start(self, settings: Settings | None = None) -> None:
        if self._task and not self._task.done():
            return
        self._stop_event.clear()
        cfg = settings or get_settings()
        self._task = asyncio.create_task(self._poll_loop(cfg), name="telegram-bot-poller")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        self.connected = False

    def status_dict(self) -> dict[str, Any]:
        return {
            "connected": self.connected,
            "bot_username": self._bot_username,
            "last_error": self.last_error,
        }

    async def _api_call(
        self,
        client: httpx.AsyncClient,
        token: str,
        method: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 35.0,
    ) -> dict[str, Any]:
        url = f"{TELEGRAM_API_BASE}/bot{token}/{method}"
        resp = await client.post(url, json=payload or {}, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        if not data.get("ok"):
            raise RuntimeError(data.get("description") or f"Telegram API error on {method}")
        return data

    async def _ensure_commands_menu(self, client: httpx.AsyncClient, token: str) -> None:
        if self._commands_registered_token == token:
            return
        try:
            await self._api_call(client, token, "setMyCommands", {"commands": BOT_COMMANDS}, timeout=15.0)
            self._commands_registered_token = token
        except Exception:
            pass

    async def test_connection(self, db: AsyncSession, vault: CredentialVault) -> dict[str, Any]:
        cfg = await load_telegram_config(db, vault, include_secret=True)
        token = cfg.get("bot_token")
        if not token:
            return {"ok": False, "message": "No Telegram bot token saved yet."}
        async with httpx.AsyncClient(timeout=15.0) as client:
            try:
                data = await self._api_call(client, token, "getMe", timeout=15.0)
                me = data.get("result") or {}
                self._bot_username = me.get("username")
                await self._ensure_commands_menu(client, token)
                return {
                    "ok": True,
                    "message": f"Connected as @{self._bot_username} (allowed chats: {len(cfg['allowed_chat_ids'])})",
                    "bot_username": self._bot_username,
                }
            except Exception as exc:
                return {"ok": False, "message": f"Telegram test failed: {exc}"}

    async def send_message(
        self,
        chat_id: str,
        text: str,
        *,
        token: str,
        reply_markup: dict[str, Any] | None = None,
        reply_to_message_id: int | None = None,
        job_id: str | None = None,
        parse_mode: str | None = "HTML",
        client: httpx.AsyncClient | None = None,
    ) -> int | None:
        owns = client is None
        c = client or httpx.AsyncClient(timeout=20.0)
        try:
            payload: dict[str, Any] = {
                "chat_id": chat_id,
                "text": text[:4090],
                "disable_web_page_preview": True,
            }
            if parse_mode:
                payload["parse_mode"] = parse_mode
            if reply_markup:
                payload["reply_markup"] = reply_markup
            if reply_to_message_id:
                payload["reply_to_message_id"] = reply_to_message_id
            try:
                res = await self._api_call(c, token, "sendMessage", payload, timeout=20.0)
            except Exception:
                # Fallback to plain text if Telegram rejects any HTML tag
                if parse_mode:
                    payload.pop("parse_mode", None)
                    payload["text"] = re.sub(r"<[^>]+>", "", text)[:4090]
                    res = await self._api_call(c, token, "sendMessage", payload, timeout=20.0)
                else:
                    raise

            msg_id = (res.get("result") or {}).get("message_id")
            if msg_id and job_id:
                self._message_job_map[(str(chat_id), int(msg_id))] = job_id
                if len(self._message_job_map) > 500:
                    oldest = next(iter(self._message_job_map))
                    self._message_job_map.pop(oldest, None)
            return int(msg_id) if msg_id else None
        except Exception as exc:
            logger.warning("Failed to send Telegram message to %s: %s", chat_id, exc)
            return None
        finally:
            if owns:
                await c.aclose()

    async def clear_reply_markup(
        self,
        chat_id: str,
        message_id: int,
        *,
        token: str,
        client: httpx.AsyncClient,
    ) -> None:
        try:
            await self._api_call(
                client,
                token,
                "editMessageReplyMarkup",
                {"chat_id": chat_id, "message_id": message_id, "reply_markup": {"inline_keyboard": []}},
                timeout=15.0,
            )
        except Exception:
            pass

    async def edit_message(
        self,
        chat_id: str,
        message_id: int,
        text: str,
        *,
        token: str,
        reply_markup: dict[str, Any] | None = None,
        client: httpx.AsyncClient,
    ) -> None:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text[:4090],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        try:
            await self._api_call(client, token, "editMessageText", payload, timeout=15.0)
        except Exception:
            pass

    async def broadcast(
        self,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        job_id: str | None = None,
        track_approval_kind: str | None = None,
        require_flag: str | None = None,
        settings: Settings | None = None,
    ) -> list[tuple[str, int]]:
        cfg_settings = settings or get_settings()
        vault = CredentialVault(cfg_settings.vault_master_key)
        sf = get_session_factory()
        async with sf() as db:
            tcfg = await load_telegram_config(db, vault, include_secret=True)
        if not tcfg["enabled"] or not tcfg.get("bot_token") or not tcfg["allowed_chat_ids"]:
            return []
        if require_flag and not tcfg.get(require_flag, True):
            return []
        sent: list[tuple[str, int]] = []
        async with httpx.AsyncClient(timeout=20.0) as client:
            for cid in tcfg["allowed_chat_ids"]:
                mid = await self.send_message(
                    cid,
                    text,
                    token=tcfg["bot_token"],
                    reply_markup=reply_markup,
                    job_id=job_id,
                    client=client,
                )
                if mid:
                    sent.append((str(cid), mid))
                    if job_id and track_approval_kind:
                        self._pending_approval_msgs.setdefault(job_id, []).append((str(cid), mid, track_approval_kind))
        return sent

    async def broadcast_chunked(
        self,
        *,
        header_html: str,
        body_md: str,
        footer_html: str = "",
        use_expandable_quote: bool = False,
        reply_markup: dict[str, Any] | None = None,
        job_id: str | None = None,
        track_approval_kind: str | None = None,
        require_flag: str | None = None,
        settings: Settings | None = None,
    ) -> list[tuple[str, int]]:
        """Send full Markdown content across 1..N Telegram messages with zero truncation."""
        chunks = split_markdown_chunks(body_md, max_chars=2600)
        messages: list[str] = []
        if not chunks:
            parts = [p for p in (header_html, footer_html) if p]
            messages.append("\n\n".join(parts))
        elif len(chunks) == 1:
            body_html = md_to_tg_html(chunks[0])
            if use_expandable_quote and len(body_html) > 600:
                body_block = f"<blockquote expandable>{body_html}</blockquote>"
            else:
                body_block = body_html
            parts = [p for p in (header_html, body_block, footer_html) if p]
            messages.append("\n\n".join(parts))
        else:
            total = len(chunks)
            for idx, ch in enumerate(chunks, start=1):
                body_html = md_to_tg_html(ch)
                if idx == 1:
                    msg = f"{header_html}  <i>(1/{total})</i>\n\n{body_html}"
                elif idx == total:
                    tail = f"\n\n{footer_html}" if footer_html else ""
                    msg = f"<i>({idx}/{total})</i>\n\n{body_html}{tail}"
                else:
                    msg = f"<i>({idx}/{total})</i>\n\n{body_html}"
                messages.append(msg)

        cfg_settings = settings or get_settings()
        vault = CredentialVault(cfg_settings.vault_master_key)
        sf = get_session_factory()
        async with sf() as db:
            tcfg = await load_telegram_config(db, vault, include_secret=True)
        if not tcfg["enabled"] or not tcfg.get("bot_token") or not tcfg["allowed_chat_ids"]:
            return []
        if require_flag and not tcfg.get(require_flag, True):
            return []

        sent: list[tuple[str, int]] = []
        async with httpx.AsyncClient(timeout=20.0) as client:
            for cid in tcfg["allowed_chat_ids"]:
                last_mid: int | None = None
                for idx, msg_text in enumerate(messages):
                    is_last = idx == len(messages) - 1
                    mid = await self.send_message(
                        cid,
                        msg_text,
                        token=tcfg["bot_token"],
                        reply_markup=reply_markup if is_last else None,
                        job_id=job_id,
                        client=client,
                    )
                    if mid:
                        last_mid = mid
                        sent.append((str(cid), mid))
                if last_mid and job_id and track_approval_kind:
                    self._pending_approval_msgs.setdefault(job_id, []).append((str(cid), last_mid, track_approval_kind))
        return sent

    @staticmethod
    def _build_multi_select_kb(ms_key: str, options: list[str], selected: set[int]) -> dict[str, Any]:
        rows: list[list[dict[str, str]]] = []
        for idx, opt in enumerate(options):
            mark = "☑️" if idx in selected else "⬜"
            rows.append([{"text": f"{mark} {opt[:54]}", "callback_data": f"mst:{ms_key}:{idx}"}])
        rows.append([{"text": f"✅ Submit Selection ({len(selected)})", "callback_data": f"mss:{ms_key}"}])
        return {"inline_keyboard": rows}

    async def handle_job_event(self, event_kind: str, payload: dict[str, Any]) -> None:
        """Hook called by AIUpgradeManager when a job needs approval, gets answered, or finishes."""
        job_id = str(payload.get("job_id") or "")
        short_id = job_id[:8]
        target = _esc(payload.get("target_name") or "target")

        if event_kind == "approval_needed":
            action = payload.get("action") or {}
            kind = str(action.get("kind") or "approval")
            if kind == "plan_approval":
                plan_md = str(action.get("plan_preview") or "")
                header = (
                    f"📋 <b>Upgrade Plan Ready</b>\n"
                    f"<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>"
                )
                footer = "<i>Review the full plan above and tap to start. Non-blocked steps run automatically.</i>"
                kb = {
                    "inline_keyboard": [
                        [
                            {"text": "✅ Approve & Run", "callback_data": f"approve:{short_id}"},
                            {"text": "❌ Cancel", "callback_data": f"reject:{short_id}"},
                        ]
                    ]
                }
                await self.broadcast_chunked(
                    header_html=header,
                    body_md=plan_md,
                    footer_html=footer,
                    use_expandable_quote=True,
                    reply_markup=kb,
                    job_id=job_id,
                    track_approval_kind=kind,
                    require_flag="notify_job_events",
                )

            elif kind == "agent_question":
                question_md = str(action.get("description") or "AI needs your input.")
                options = [str(o) for o in (action.get("options") or []) if str(o).strip()]
                qtype = str(action.get("question_type") or ("single_select" if options else "free_text"))
                type_label = (
                    "Multiple Choice"
                    if qtype == "multi_select" and options
                    else ("Single Choice" if qtype == "single_select" and options else "Reply")
                )
                header = (
                    f"❓ <b>Input Needed</b> <i>({type_label})</i>\n"
                    f"<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>"
                )
                if qtype == "multi_select" and options:
                    ms_key = f"{short_id}:{uuid.uuid4().hex[:4]}"
                    trimmed_opts = options[:8]
                    self._multi_select_cache[ms_key] = {
                        "job_id": job_id,
                        "options": trimmed_opts,
                        "selected": set(),
                    }
                    if len(self._multi_select_cache) > 100:
                        self._multi_select_cache.pop(next(iter(self._multi_select_cache)), None)
                    kb: dict[str, Any] | None = self._build_multi_select_kb(ms_key, trimmed_opts, set())
                    footer = "<i>Tap options to toggle (⬜ / ☑️), then tap Submit — or swipe-reply with custom text.</i>"
                elif options:
                    rows = []
                    for idx, opt in enumerate(options[:8]):
                        cb_key = f"opt:{short_id}:{idx}"
                        self._option_cache[cb_key] = (job_id, opt)
                        rows.append([{"text": f"▸ {opt[:55]}", "callback_data": cb_key}])
                    kb = {"inline_keyboard": rows}
                    footer = "<i>Tap one option below, or swipe-reply to this message with custom instructions.</i>"
                else:
                    kb = None
                    footer = "<i>Swipe-reply to this message with your answer.</i>"

                await self.broadcast_chunked(
                    header_html=header,
                    body_md=question_md,
                    footer_html=footer,
                    use_expandable_quote=False,
                    reply_markup=kb,
                    job_id=job_id,
                    track_approval_kind=kind,
                    require_flag="notify_job_events",
                )

            else:
                cmd = _esc(action.get("command") or action.get("path") or action.get("title") or "Action")
                risk = str(action.get("risk") or "")
                risk_tag = f"  •  🚫 <b>{_esc(risk)}</b>" if risk == "BLOCKED" else ""
                reason = _esc(action.get("reason") or action.get("description") or "")
                text = (
                    f"⚠️ <b>Action Approval Required</b>\n"
                    f"<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>{risk_tag}\n\n"
                    f"<pre>{cmd}</pre>\n"
                    + (f"<i>{reason}</i>" if reason else "")
                )
                kb = {
                    "inline_keyboard": [
                        [
                            {"text": "✅ Approve", "callback_data": f"approve:{short_id}"},
                            {"text": "❌ Reject", "callback_data": f"reject:{short_id}"},
                        ]
                    ]
                }
                await self.broadcast(
                    text,
                    reply_markup=kb,
                    job_id=job_id,
                    track_approval_kind=kind,
                    require_flag="notify_job_events",
                )

        elif event_kind == "approval_resolved":
            source = str(payload.get("source") or "web")
            pending_msgs = self._pending_approval_msgs.pop(job_id, [])
            if source == "telegram":
                # If resolved by swipe-reply in Telegram, still clear stale inline buttons from the prompt
                if pending_msgs:
                    await self._clear_pending_buttons(pending_msgs)
                return

            # Resolved in Web UI: clear stale buttons on Telegram prompt(s) and post a threaded reply!
            kind = str(payload.get("kind") or "")
            approved = bool(payload.get("approved", True))
            feedback = str(payload.get("feedback") or "").strip()

            if kind == "agent_question":
                reply_body = md_to_tg_html(feedback) if feedback else ("<i>Approved</i>" if approved else "<i>Rejected</i>")
                sync_text = (
                    f"💬 <b>Answered in Web UI</b>\n"
                    f"<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>\n\n"
                    f"<blockquote>{reply_body}</blockquote>"
                )
            elif kind == "plan_approval":
                badge = "✅ <b>Plan Approved in Web UI</b>" if approved else "❌ <b>Plan Cancelled in Web UI</b>"
                extra = f"\n\n<blockquote>{_esc(feedback)}</blockquote>" if feedback else ""
                sync_text = f"{badge}\n<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>{extra}"
            else:
                badge = "✅ <b>Approved in Web UI</b>" if approved else "❌ <b>Rejected in Web UI</b>"
                extra = f"\n\n<blockquote>{_esc(feedback)}</blockquote>" if feedback else ""
                sync_text = f"{badge}\n<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>{extra}"

            await self._sync_reply_to_telegram(pending_msgs, sync_text, job_id=job_id)

        elif event_kind == "operator_chat":
            if str(payload.get("source") or "web") == "telegram":
                return
            msg_text = str(payload.get("message") or "").strip()
            if not msg_text:
                return
            sync_text = (
                f"💬 <b>Operator Reply (Web UI)</b>\n"
                f"<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>\n\n"
                f"<blockquote>{_esc(msg_text)}</blockquote>"
            )
            await self.broadcast(sync_text, job_id=job_id, require_flag="notify_job_events")

        elif event_kind == "job_finished":
            self._pending_approval_msgs.pop(job_id, None)
            raw_status = str(payload.get("status") or "completed").lower()
            icon = _JOB_ICON.get(raw_status, "ℹ️")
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
            stats = ""
            if upg_cnt or res_cnt:
                stats = f"\n📦 <b>{upg_cnt}</b> pkg(s) upgraded  •  🛡 <b>{res_cnt}</b> CVE(s) resolved"

            header = (
                f"{icon} <b>{title}</b>\n"
                f"<b>Target:</b> <code>{target}</code>  •  <b>Job:</b> <code>{short_id}</code>{stats}"
            )
            if raw_status in ("failed", "cancelled"):
                kb = {
                    "inline_keyboard": [
                        [
                            {"text": "▶️ Resume Job", "callback_data": f"resume:{short_id}"},
                            {"text": "📊 Fleet Status", "callback_data": "nav:status"},
                        ]
                    ]
                }
            else:
                kb = {"inline_keyboard": [[{"text": "📊 Fleet Status", "callback_data": "nav:status"}]]}
            await self.broadcast_chunked(
                header_html=header,
                body_md=summary_md,
                use_expandable_quote=True,
                reply_markup=kb,
                job_id=job_id,
                require_flag="notify_job_events",
            )

        elif event_kind == "wave_halted":
            fid = _esc(str(payload.get("failed_job_id") or "")[:8])
            cancelled = int(payload.get("cancelled_count") or 0)
            text = (
                f"🛑 <b>Rolling Patch Wave Halted</b>\n\n"
                f"Job <code>{fid}</code> did not finish cleanly.\n"
                f"<b>{cancelled}</b> remaining target(s) were paused to prevent cascading issues."
            )
            kb = {
                "inline_keyboard": [
                    [
                        {"text": "▶️ Resume Failed Job", "callback_data": f"resume:{fid}"},
                        {"text": "📋 Recent Jobs", "callback_data": "nav:jobs"},
                    ]
                ]
            }
            await self.broadcast(text, reply_markup=kb, require_flag="notify_job_events")

    async def _clear_pending_buttons(self, pending_msgs: list[tuple[str, int, str]]) -> None:
        cfg_settings = get_settings()
        vault = CredentialVault(cfg_settings.vault_master_key)
        sf = get_session_factory()
        async with sf() as db:
            tcfg = await load_telegram_config(db, vault, include_secret=True)
        if not tcfg["enabled"] or not tcfg.get("bot_token"):
            return
        async with httpx.AsyncClient(timeout=15.0) as client:
            for cid, mid, _ in pending_msgs:
                await self.clear_reply_markup(cid, mid, token=tcfg["bot_token"], client=client)

    async def _sync_reply_to_telegram(
        self,
        pending_msgs: list[tuple[str, int, str]],
        sync_text: str,
        *,
        job_id: str,
    ) -> None:
        cfg_settings = get_settings()
        vault = CredentialVault(cfg_settings.vault_master_key)
        sf = get_session_factory()
        async with sf() as db:
            tcfg = await load_telegram_config(db, vault, include_secret=True)
        if not tcfg["enabled"] or not tcfg.get("bot_token") or not tcfg["allowed_chat_ids"]:
            return
        if not tcfg.get("notify_job_events", True):
            return

        pending_by_chat: dict[str, int] = {cid: mid for cid, mid, _ in pending_msgs}
        async with httpx.AsyncClient(timeout=20.0) as client:
            for cid in tcfg["allowed_chat_ids"]:
                reply_mid = pending_by_chat.get(str(cid))
                if reply_mid:
                    await self.clear_reply_markup(str(cid), reply_mid, token=tcfg["bot_token"], client=client)
                await self.send_message(
                    str(cid),
                    sync_text,
                    token=tcfg["bot_token"],
                    reply_to_message_id=reply_mid,
                    job_id=job_id,
                    client=client,
                )

    async def notify_sweep_findings(self, summary: dict[str, Any], urgent_cves: list[dict[str, Any]]) -> None:
        if not urgent_cves:
            return
        # Group newly discovered fixable urgent CVEs by target
        by_target: dict[str, dict[str, Any]] = {}
        for item in urgent_cves:
            tid = str(item.get("target_id") or "")
            tname = str(item.get("target_name") or tid[:8] or "target")
            key = tid or tname
            bucket = by_target.setdefault(
                key, {"target_id": tid, "target_name": tname, "items": [], "cves": [], "kev": 0}
            )
            bucket["items"].append(item)
            cid = str(item.get("cve_id") or "")
            if cid and cid not in bucket["cves"]:
                bucket["cves"].append(cid)
            if item.get("is_kev"):
                bucket["kev"] += 1

        alert_id = uuid.uuid4().hex[:8]
        self._alert_cache[alert_id] = {
            b["target_id"]: b["cves"] for b in by_target.values() if b["target_id"]
        }
        if len(self._alert_cache) > 50:
            self._alert_cache.pop(next(iter(self._alert_cache)), None)

        kev_cnt = sum(1 for item in urgent_cves if item.get("is_kev"))
        header_lines = [
            "🔴 <b>New Fixable CRITICAL CVEs Found</b>",
            f"<b>{len(urgent_cves)}</b> new fixable CRITICAL CVE(s)"
            + (f" (🚨 <b>{kev_cnt} KEV</b>)" if kev_cnt else "")
            + f" across <b>{len(by_target)}</b> system(s):",
            "",
        ]
        for b in by_target.values():
            kev_tag = f", 🚨 <b>{b['kev']} KEV</b>" if b["kev"] else ""
            header_lines.append(f"• <code>{_esc(b['target_name'])}</code> — <b>{len(b['cves'])}</b> fixable{kev_tag}")

        detail_lines: list[str] = []
        for item in urgent_cves[:12]:
            icon = _SEV_ICON.get(str(item.get("severity", "")).upper(), "⚪")
            kev = " 🚨<b>KEV</b>" if item.get("is_kev") else ""
            fix = f" → <code>{_esc(item['fixed_version'])}</code>" if item.get("fixed_version") else ""
            detail_lines.append(
                f"{icon} <b>{_esc(item['cve_id'])}</b>{kev}\n"
                f"   <code>{_esc(item['target_name'])}</code> · <code>{_esc(item['package_name'])}</code> "
                f"<code>{_esc(item['installed_version'])}</code>{fix}"
            )
        if len(urgent_cves) > 12:
            detail_lines.append(f"<i>…and {len(urgent_cves) - 12} more</i>")

        text = "\n".join(header_lines) + "\n\n<blockquote expandable>" + "\n".join(detail_lines) + "</blockquote>"

        # Actionable inline buttons: 1-tap AI Remediation per target, Rolling Wave if multi-target, Ack & Mute
        rows: list[list[dict[str, str]]] = []
        fix_row: list[dict[str, str]] = []
        for b in list(by_target.values())[:4]:
            if not b["target_id"]:
                continue
            label = f"🔧 Fix {b['target_name'][:18]} ({len(b['cves'])})"
            fix_row.append({"text": label, "callback_data": f"fixt:{alert_id}:{b['target_id'][:8]}"})
            if len(fix_row) == 2:
                rows.append(fix_row)
                fix_row = []
        if fix_row:
            rows.append(fix_row)

        actionable_targets = [b for b in by_target.values() if b["target_id"]]
        if len(actionable_targets) > 1:
            rows.append([{"text": f"🌊 Roll Fix All ({len(actionable_targets)} targets)", "callback_data": f"fixall:{alert_id}"}])

        rows.append(
            [
                {"text": "✅ Acknowledge", "callback_data": "ack_cves"},
                {"text": "🔕 Mute CVE Alerts", "callback_data": "mute_cves"},
            ]
        )
        await self.broadcast(text, reply_markup={"inline_keyboard": rows}, require_flag="notify_new_cves")

    async def _poll_loop(self, settings: Settings) -> None:
        vault = CredentialVault(settings.vault_master_key)
        sf = get_session_factory()
        async with httpx.AsyncClient(timeout=40.0) as client:
            while not self._stop_event.is_set():
                try:
                    async with sf() as db:
                        tcfg = await load_telegram_config(db, vault, include_secret=True)

                    token = tcfg.get("bot_token") or ""
                    if not tcfg["enabled"] or not token:
                        self.connected = False
                        try:
                            await asyncio.wait_for(self._stop_event.wait(), timeout=10.0)
                            break
                        except asyncio.TimeoutError:
                            continue

                    await self._ensure_commands_menu(client, token)
                    data = await self._api_call(
                        client,
                        token,
                        "getUpdates",
                        {"offset": self._offset, "timeout": 25, "allowed_updates": ["message", "callback_query"]},
                        timeout=35.0,
                    )
                    self.connected = True
                    self.last_error = None

                    for upd in data.get("result") or []:
                        upd_id = int(upd.get("update_id", 0))
                        if upd_id >= self._offset:
                            self._offset = upd_id + 1
                        await self._handle_update(upd, token, tcfg["allowed_chat_ids"], client, settings, vault)

                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.connected = False
                    self.last_error = str(exc)
                    logger.warning("Telegram poll error: %s", exc)
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=8.0)
                        break
                    except asyncio.TimeoutError:
                        continue

    async def _handle_update(
        self,
        upd: dict[str, Any],
        token: str,
        allowed_chats: list[str],
        client: httpx.AsyncClient,
        settings: Settings,
        vault: CredentialVault,
    ) -> None:
        cb = upd.get("callback_query")
        if cb:
            msg = cb.get("message") or {}
            chat_id = str((msg.get("chat") or {}).get("id") or "")
            msg_id = int(msg.get("message_id") or 0)
            sender_id = str((cb.get("from") or {}).get("id") or "")
            # Buttons approve plans and start root-level jobs: both the chat and the person pressing must be allowed.
            if not allowed_chats or chat_id not in allowed_chats or sender_id not in allowed_chats:
                return
            cb_id = cb.get("id")
            cb_data = str(cb.get("data") or "")
            toast, new_text, new_kb = await self._handle_callback(cb_data, settings, vault)
            try:
                await self._api_call(
                    client, token, "answerCallbackQuery", {"callback_query_id": cb_id, "text": toast[:180]}
                )
            except Exception:
                pass
            if new_text and msg_id:
                await self.edit_message(chat_id, msg_id, new_text, token=token, reply_markup=new_kb, client=client)
            elif new_kb is not None and msg_id:
                try:
                    await self._api_call(
                        client,
                        token,
                        "editMessageReplyMarkup",
                        {"chat_id": chat_id, "message_id": msg_id, "reply_markup": new_kb},
                        timeout=15.0,
                    )
                except Exception:
                    pass
            elif toast and not new_text:
                await self.send_message(chat_id, toast, token=token, client=client)
            return

        msg = upd.get("message")
        if not msg:
            return
        chat_id = str((msg.get("chat") or {}).get("id") or "")
        text = str(msg.get("text") or "").strip()
        if not chat_id or not text:
            return

        sender_id = str((msg.get("from") or {}).get("id") or "")
        # Only allowed people in allowed chats (in a private chat both IDs are the same); a group chat
        # ID alone would let every group member steer jobs.
        if not allowed_chats or chat_id not in allowed_chats or sender_id not in allowed_chats:
            await self.send_message(
                chat_id,
                f"🔒 <b>Unauthorized Chat</b>\n\n"
                f"Your Chat ID is: <code>{_esc(chat_id)}</code>\n"
                f"Add it to <b>Settings → Interactive Telegram Bot → Allowed Chat IDs</b> to enable this bot.",
                token=token,
                client=client,
            )
            return

        # Direct swipe-reply to a bot notification routes straight to that AI job!
        reply_to = msg.get("reply_to_message")
        if reply_to and not text.startswith("/"):
            orig_id = int(reply_to.get("message_id", 0))
            mapped_job = self._message_job_map.get((chat_id, orig_id))
            if mapped_job:
                resp = await self._reply_to_job(mapped_job, text)
                await self.send_message(chat_id, resp, token=token, job_id=mapped_job, client=client)
                return

        response_html, kb = await self._dispatch_command(text, settings, vault)
        await self.send_message(chat_id, response_html, token=token, reply_markup=kb, client=client)

    async def _handle_callback(
        self,
        cb_data: str,
        settings: Settings,
        vault: CredentialVault,
    ) -> tuple[str, str | None, dict[str, Any] | None]:
        """Return (toast_text, replacement_message_html_or_None, replacement_keyboard_or_None)."""
        if cb_data.startswith("nav:"):
            view = cb_data.split(":", 1)[1]
            html_text, kb = await self._dispatch_command(f"/{view}", settings, vault)
            return "Updated", html_text, kb

        if cb_data == "ack_cves":
            return (
                "Acknowledged",
                "✅ <b>CVE Alert Acknowledged</b>\n<i>You will only be alerted again when new fixable CRITICAL CVEs appear.</i>",
                {"inline_keyboard": [[{"text": "📊 Fleet Status", "callback_data": "nav:status"}]]},
            )

        if cb_data == "mute_cves":
            sf = get_session_factory()
            async with sf() as db:
                row = (await db.execute(select(AppSetting).where(AppSetting.key == "telegram_config"))).scalar_one_or_none()
                data = dict(row.value_json) if row and isinstance(row.value_json, dict) else dict(DEFAULT_TELEGRAM_CONFIG)
                data["notify_new_cves"] = False
                if row:
                    row.value_json = data
                else:
                    db.add(AppSetting(key="telegram_config", value_json=data))
                await db.commit()
            return (
                "CVE alerts muted",
                "🔕 <b>CVE Sweep Alerts Muted</b>\n<i>Upgrade job notifications &amp; approvals remain active.</i>",
                {"inline_keyboard": [[{"text": "🔔 Re-enable CVE Alerts", "callback_data": "unmute_cves"}]]},
            )

        if cb_data == "unmute_cves":
            sf = get_session_factory()
            async with sf() as db:
                row = (await db.execute(select(AppSetting).where(AppSetting.key == "telegram_config"))).scalar_one_or_none()
                data = dict(row.value_json) if row and isinstance(row.value_json, dict) else dict(DEFAULT_TELEGRAM_CONFIG)
                data["notify_new_cves"] = True
                if row:
                    row.value_json = data
                else:
                    db.add(AppSetting(key="telegram_config", value_json=data))
                await db.commit()
            return (
                "CVE alerts re-enabled",
                "🔔 <b>CVE Sweep Alerts Enabled</b>\n<i>You will be notified only when new fixable CRITICAL CVEs are discovered.</i>",
                {"inline_keyboard": [[{"text": "📊 Fleet Status", "callback_data": "nav:status"}]]},
            )

        if cb_data.startswith("fixt:"):
            parts = cb_data.split(":")
            alert_id = parts[1] if len(parts) == 3 else ""
            t_prefix = parts[-1]
            sf = get_session_factory()
            async with sf() as db:
                target = (
                    await db.execute(select(Target).where(Target.id.like(f"{t_prefix}%")).limit(1))
                ).scalar_one_or_none()
                if not target:
                    return f"Target '{t_prefix}' not found.", None, None
                cve_ids = (self._alert_cache.get(alert_id) or {}).get(target.id) or []
                if not cve_ids:
                    rows = (
                        await db.execute(
                            select(VulnerabilityFinding.cve_id)
                            .where(
                                VulnerabilityFinding.target_id == target.id,
                                VulnerabilityFinding.status == "open",
                                VulnerabilityFinding.fixed_version.is_not(None),
                                (VulnerabilityFinding.is_kev.is_(True))
                                | (VulnerabilityFinding.severity.in_(["CRITICAL", "HIGH"])),
                            )
                            .distinct()
                        )
                    ).all()
                    cve_ids = [r[0] for r in rows]
                if not cve_ids:
                    return f"No open fixable urgent CVEs left on {target.name}.", None, None

                job = UpgradeJob(
                    target_id=target.id,
                    autonomy_mode=target.autonomy_mode or "plan_approval",
                    status="queued",
                    selected_cves_json=cve_ids,
                    user_instructions="Triggered from Telegram CVE alert — remediate urgent fixable CVEs.",
                    require_backup=False,
                    backup_providers_json=[],
                )
                db.add(job)
                await db.commit()
                await db.refresh(job)
                ai_upgrade_manager.start_job(job.id, vault=vault, settings=settings)
                return (
                    f"Started remediation on {target.name}",
                    f"🚀 <b>AI Remediation Started</b>\n"
                    f"<b>Target:</b> <code>{_esc(target.name)}</code>  •  <b>Job:</b> <code>{job.id[:8]}</code>\n"
                    f"<b>Scope:</b> {len(cve_ids)} fixable urgent CVE(s)  •  <b>Mode:</b> <code>{_esc(job.autonomy_mode)}</code>\n\n"
                    f"<i>You will receive the upgrade plan here shortly.</i>",
                    {"inline_keyboard": [[{"text": "📋 View Jobs", "callback_data": "nav:jobs"}]]},
                )

        if cb_data.startswith("fixall:"):
            alert_id = cb_data.split(":", 1)[1]
            target_map = self._alert_cache.get(alert_id) or {}
            if not target_map:
                return "Alert expired — use /cves to launch remediation.", None, None
            sf = get_session_factory()
            wave_id = str(uuid.uuid4())
            created_ids: list[str] = []
            target_names: list[str] = []
            async with sf() as db:
                for tid, cves in target_map.items():
                    if not cves:
                        continue
                    target = (await db.execute(select(Target).where(Target.id == tid))).scalar_one_or_none()
                    if not target:
                        continue
                    job = UpgradeJob(
                        target_id=target.id,
                        autonomy_mode=target.autonomy_mode or "plan_approval",
                        status="queued",
                        selected_cves_json=cves,
                        user_instructions="Triggered from Telegram CVE alert — rolling remediation of urgent fixable CVEs.",
                        require_backup=False,
                        backup_providers_json=[],
                        wave_id=wave_id,
                    )
                    db.add(job)
                    await db.flush()
                    created_ids.append(job.id)
                    target_names.append(target.name)
                await db.commit()
            if not created_ids:
                return "No eligible targets found.", None, None
            ai_upgrade_manager.start_rolling_wave(created_ids, vault=vault, settings=settings)
            return (
                f"Started rolling wave ({len(created_ids)} targets)",
                f"🌊 <b>Rolling Remediation Wave Started</b>\n"
                f"<b>Targets ({len(created_ids)}):</b> " + ", ".join(f"<code>{_esc(n)}</code>" for n in target_names) + "\n\n"
                f"<i>Running sequentially (1 system at a time).</i>",
                {"inline_keyboard": [[{"text": "📋 View Jobs", "callback_data": "nav:jobs"}]]},
            )

        if cb_data.startswith("mst:"):
            # Toggle one option in a multi-select Telegram question (in-place keyboard update)
            parts = cb_data.split(":")
            if len(parts) != 4:
                return "Invalid option.", None, None
            ms_key = f"{parts[1]}:{parts[2]}"
            try:
                opt_idx = int(parts[3])
            except ValueError:
                return "Invalid option.", None, None
            entry = self._multi_select_cache.get(ms_key)
            if not entry:
                return "Question expired — swipe-reply with your answer instead.", None, None
            sel: set[int] = entry["selected"]
            if opt_idx in sel:
                sel.remove(opt_idx)
            else:
                sel.add(opt_idx)
            updated_kb = self._build_multi_select_kb(ms_key, entry["options"], sel)
            return f"{len(sel)} selected", None, updated_kb

        if cb_data.startswith("mss:"):
            # Submit multi-select selection
            ms_key = cb_data.split(":", 1)[1]
            entry = self._multi_select_cache.get(ms_key)
            if not entry:
                return "Question expired — swipe-reply with your answer instead.", None, None
            sel_indices = sorted(entry["selected"])
            if not sel_indices:
                return "Tap at least one option first (or swipe-reply with custom text).", None, self._build_multi_select_kb(
                    ms_key, entry["options"], entry["selected"]
                )
            chosen = [entry["options"][i] for i in sel_indices if 0 <= i < len(entry["options"])]
            job_id = str(entry["job_id"])
            answer = "Selected: " + ", ".join(chosen)
            ok = ai_upgrade_manager.submit_approval(
                job_id, ApprovalDecision(approved=True, feedback=answer, source="telegram")
            )
            self._multi_select_cache.pop(ms_key, None)
            if ok:
                bullets = "\n".join(f"• <code>{_esc(c)}</code>" for c in chosen)
                return (
                    f"Submitted {len(chosen)} option(s)",
                    f"💬 <b>Replied to Job</b> <code>{job_id[:8]}</code>\n{bullets}\n\n<i>AI is continuing…</i>",
                    {"inline_keyboard": []},
                )
            return f"Job {job_id[:8]} is no longer waiting.", None, None

        if cb_data.startswith("opt:"):
            entry = self._option_cache.pop(cb_data, None)
            if not entry:
                return "Option expired — reply directly to the message instead.", None, None
            job_id, opt_text = entry
            ok = ai_upgrade_manager.submit_approval(
                job_id, ApprovalDecision(approved=True, feedback=opt_text, source="telegram")
            )
            if ok:
                return (
                    f"Sent: {opt_text}",
                    f"💬 <b>Replied to Job</b> <code>{job_id[:8]}</code>\nSelected: <code>{_esc(opt_text)}</code>\n\n<i>AI is continuing…</i>",
                    {"inline_keyboard": []},
                )
            return f"Job {job_id[:8]} is no longer waiting.", None, None

        if ":" not in cb_data:
            return "Unknown action.", None, None

        action, prefix = cb_data.split(":", 1)
        job_id = await self._resolve_job_id(prefix)
        if not job_id:
            return f"Job '{prefix}' not found.", None, None

        if action == "approve":
            ok = ai_upgrade_manager.submit_approval(job_id, ApprovalDecision(approved=True, source="telegram"))
            if ok:
                return (
                    f"Approved job {job_id[:8]}",
                    f"✅ <b>Approved</b> — Job <code>{job_id[:8]}</code> is now running.",
                    {"inline_keyboard": []},
                )
            return f"Job {job_id[:8]} is not waiting for approval.", None, None

        if action == "reject":
            ok = ai_upgrade_manager.submit_approval(
                job_id, ApprovalDecision(approved=False, feedback="Cancelled via Telegram", source="telegram")
            )
            if ok:
                return (
                    f"Cancelled job {job_id[:8]}",
                    f"❌ <b>Cancelled</b> — Job <code>{job_id[:8]}</code>.",
                    {"inline_keyboard": []},
                )
            return f"Job {job_id[:8]} is not waiting for approval.", None, None

        if action == "resume":
            ai_upgrade_manager.resume_job(job_id, vault=vault, settings=settings)
            return (
                f"Resumed job {job_id[:8]}",
                f"▶️ <b>Resumed</b> — Job <code>{job_id[:8]}</code> is running again.",
                {"inline_keyboard": [[{"text": "📋 View Jobs", "callback_data": "nav:jobs"}]]},
            )

        return "Unknown action.", None, None

    async def _resolve_job_id(self, prefix: str) -> str | None:
        sf = get_session_factory()
        async with sf() as db:
            rows = (
                await db.execute(
                    select(UpgradeJob.id).where(UpgradeJob.id.like(f"{prefix}%")).order_by(UpgradeJob.started_at.desc()).limit(1)
                )
            ).all()
            return rows[0][0] if rows else None

    async def _reply_to_job(self, job_id: str, message: str) -> str:
        sf = get_session_factory()
        async with sf() as db:
            delivered = await ai_upgrade_manager.submit_chat_message(db, job_id, message, source="telegram")
        return (
            f"💬 Delivered to job <code>{job_id[:8]}</code>."
            if delivered
            else f"ℹ️ Job <code>{job_id[:8]}</code> is not actively running.\nUse <code>/resume {job_id[:8]} {_esc(message)}</code> to resume it."
        )

    async def _dispatch_command(
        self,
        text: str,
        settings: Settings,
        vault: CredentialVault,
    ) -> tuple[str, dict[str, Any] | None]:
        parts = text.split(maxsplit=2)
        cmd = parts[0].split("@", 1)[0].lower()
        sf = get_session_factory()

        main_nav = {
            "inline_keyboard": [
                [
                    {"text": "🖥 Systems", "callback_data": "nav:targets"},
                    {"text": "🛡 Urgent CVEs", "callback_data": "nav:cves"},
                ],
                [
                    {"text": "⚙️ Jobs", "callback_data": "nav:jobs"},
                    {"text": "🔄 Run Sweep", "callback_data": "nav:sweep"},
                ],
            ]
        }

        if cmd in ("/start", "/help"):
            return (
                "<b>Update Assistant</b>\n\n"
                "• /status — Fleet health, KEV &amp; fixable CVE overview\n"
                "• /targets — List systems, CVE counts &amp; reboot status\n"
                "• /cves — Top urgent fixable &amp; KEV CVEs\n"
                "• /jobs — Active &amp; recent AI upgrade runs\n"
                "• /sweep — Trigger immediate inventory &amp; CVE scan\n"
                "• /approve <code>&lt;id&gt;</code> · /reject <code>&lt;id&gt;</code>\n"
                "• /reply <code>&lt;id&gt; &lt;msg&gt;</code> · /resume <code>&lt;id&gt;</code>\n\n"
                "<i>Tip: You can swipe-reply directly to any AI question card to answer it.</i>",
                main_nav,
            )

        if cmd == "/status":
            async with sf() as db:
                t_all = (await db.execute(select(Target))).scalars().all()
                online = sum(1 for t in t_all if t.status == "online")
                reboots = [t.name for t in t_all if (t.os_info_json or {}).get("reboot_required")]
                fixable = (
                    await db.execute(
                        select(func.count())
                        .select_from(VulnerabilityFinding)
                        .where(VulnerabilityFinding.status == "open", VulnerabilityFinding.fixed_version.is_not(None))
                    )
                ).scalar_one()
                kev_cnt = (
                    await db.execute(
                        select(func.count())
                        .select_from(VulnerabilityFinding)
                        .where(VulnerabilityFinding.status == "open", VulnerabilityFinding.is_kev.is_(True))
                    )
                ).scalar_one()
                active_jobs = (
                    await db.execute(
                        select(UpgradeJob, Target.name)
                        .join(Target, Target.id == UpgradeJob.target_id)
                        .where(UpgradeJob.status.not_in(["completed", "failed", "cancelled", "rolled_back"]))
                    )
                ).all()

            lines = [
                "📊 <b>Fleet Overview</b>",
                "",
                f"🖥 <b>Systems:</b> {online}/{len(t_all)} online",
                f"🛡 <b>Fixable CVEs:</b> {fixable}" + (f"  •  🚨 <b>CISA KEV:</b> {kev_cnt}" if kev_cnt else ""),
                f"🔄 <b>Reboot Needed:</b> {', '.join(f'<code>{_esc(r)}</code>' for r in reboots) if reboots else 'None'}",
                f"⚙️ <b>Active Upgrades:</b> {len(active_jobs)}",
            ]
            for j, tname in active_jobs[:5]:
                icon = _JOB_ICON.get(j.status, "⚙️")
                lines.append(f"   {icon} <code>{j.id[:8]}</code> · <code>{_esc(tname)}</code> ({_esc(j.status.replace('_', ' '))})")
            return "\n".join(lines), main_nav

        if cmd == "/targets":
            async with sf() as db:
                targets = (await db.execute(select(Target).order_by(Target.name.asc()))).scalars().all()
                if not targets:
                    return "🖥 <b>Systems</b>\n\nNo targets configured yet.", main_nav
                lines = [f"🖥 <b>Managed Systems ({len(targets)})</b>", ""]
                for t in targets[:20]:
                    fix_cnt = (
                        await db.execute(
                            select(func.count())
                            .select_from(VulnerabilityFinding)
                            .where(
                                VulnerabilityFinding.target_id == t.id,
                                VulnerabilityFinding.status == "open",
                                VulnerabilityFinding.fixed_version.is_not(None),
                            )
                        )
                    ).scalar_one()
                    dot = "🟢" if t.status == "online" else ("🔴" if t.status == "offline" else "⚪")
                    reb = "  •  🔄 <b>Reboot</b>" if (t.os_info_json or {}).get("reboot_required") else ""
                    lines.append(
                        f"{dot} <b>{_esc(t.name)}</b> <i>({_esc(t.target_type)})</i>\n"
                        f"   Fixable CVEs: <b>{fix_cnt}</b>{reb}"
                    )
                kb = {
                    "inline_keyboard": [
                        [
                            {"text": "🔄 Run Sweep", "callback_data": "nav:sweep"},
                            {"text": "📊 Status", "callback_data": "nav:status"},
                        ]
                    ]
                }
                return "\n".join(lines), kb

        if cmd == "/cves":
            async with sf() as db:
                sev_rank = case(
                    (VulnerabilityFinding.severity == "CRITICAL", 1),
                    (VulnerabilityFinding.severity == "HIGH", 2),
                    (VulnerabilityFinding.severity == "MEDIUM", 3),
                    (VulnerabilityFinding.severity == "LOW", 4),
                    else_=5,
                )
                rows = (
                    await db.execute(
                        select(VulnerabilityFinding, Target.name)
                        .join(Target, Target.id == VulnerabilityFinding.target_id)
                        .where(
                            VulnerabilityFinding.status == "open",
                            (VulnerabilityFinding.fixed_version.is_not(None)) | (VulnerabilityFinding.is_kev.is_(True)),
                        )
                        .order_by(VulnerabilityFinding.is_kev.desc(), sev_rank)
                        .limit(10)
                    )
                ).all()
                if not rows:
                    return "✅ <b>Urgent CVEs</b>\n\nNo fixable or KEV CVEs currently open.", main_nav
                lines = ["🛡 <b>Top Urgent CVEs</b>", ""]
                fixable_targets: dict[str, str] = {}
                for v, tname in rows:
                    icon = _SEV_ICON.get(v.severity, "⚪")
                    kev = " 🚨<b>KEV</b>" if v.is_kev else ""
                    fix = f" → <code>{_esc(v.fixed_version)}</code>" if v.fixed_version else " <i>(no fix yet)</i>"
                    if v.fixed_version and v.target_id not in fixable_targets:
                        fixable_targets[v.target_id] = tname
                    lines.append(
                        f"{icon} <b>{_esc(v.cve_id)}</b>{kev}\n"
                        f"   <code>{_esc(tname)}</code> · <code>{_esc(v.package_name)}</code> "
                        f"<code>{_esc(v.installed_version)}</code>{fix}"
                    )
                kb_rows: list[list[dict[str, str]]] = []
                fix_btns: list[dict[str, str]] = []
                for tid, tname in list(fixable_targets.items())[:4]:
                    fix_btns.append({"text": f"🔧 Fix {tname[:18]}", "callback_data": f"fixt:cves:{tid[:8]}"})
                    if len(fix_btns) == 2:
                        kb_rows.append(fix_btns)
                        fix_btns = []
                if fix_btns:
                    kb_rows.append(fix_btns)
                kb_rows.append(
                    [
                        {"text": "🔄 Refresh", "callback_data": "nav:cves"},
                        {"text": "📊 Status", "callback_data": "nav:status"},
                    ]
                )
                return "\n".join(lines), {"inline_keyboard": kb_rows}

        if cmd == "/jobs":
            async with sf() as db:
                rows = (
                    await db.execute(
                        select(UpgradeJob, Target.name)
                        .join(Target, Target.id == UpgradeJob.target_id)
                        .order_by(UpgradeJob.started_at.desc())
                        .limit(8)
                    )
                ).all()
                if not rows:
                    return "⚙️ <b>AI Upgrade Jobs</b>\n\nNo upgrade jobs yet.", main_nav
                lines = ["⚙️ <b>Recent AI Upgrade Jobs</b>", ""]
                btn_rows: list[list[dict[str, str]]] = []
                for j, tname in rows:
                    icon = _JOB_ICON.get(j.status, "⚙️")
                    lines.append(
                        f"{icon} <code>{j.id[:8]}</code> · <b>{_esc(tname)}</b>\n"
                        f"   Status: <i>{_esc(j.status.replace('_', ' '))}</i> ({_esc(j.autonomy_mode)})"
                    )
                    if j.status in ("failed", "cancelled") and len(btn_rows) < 3:
                        btn_rows.append([{"text": f"▶️ Resume {j.id[:8]} ({tname})", "callback_data": f"resume:{j.id[:8]}"}])
                btn_rows.append(
                    [
                        {"text": "🔄 Refresh", "callback_data": "nav:jobs"},
                        {"text": "📊 Status", "callback_data": "nav:status"},
                    ]
                )
                return "\n".join(lines), {"inline_keyboard": btn_rows}

        if cmd == "/sweep":
            if periodic_scheduler.is_running:
                return "⏳ A fleet inventory &amp; CVE sweep is already running.", main_nav
            asyncio.create_task(periodic_scheduler.run_sweep(settings=settings, vault=vault))
            return "🔄 <b>Fleet Sweep Started</b>\n\nCollecting software inventory and scanning CVEs across all targets in the background.", main_nav

        if cmd == "/approve" and len(parts) >= 2:
            jid = await self._resolve_job_id(parts[1])
            if not jid:
                return f"❌ Job <code>{_esc(parts[1])}</code> not found.", None
            ok = ai_upgrade_manager.submit_approval(jid, ApprovalDecision(approved=True))
            return (
                f"✅ Approved job <code>{jid[:8]}</code>."
                if ok
                else f"ℹ️ Job <code>{jid[:8]}</code> is not waiting for approval.",
                None,
            )

        if cmd == "/reject" and len(parts) >= 2:
            jid = await self._resolve_job_id(parts[1])
            if not jid:
                return f"❌ Job <code>{_esc(parts[1])}</code> not found.", None
            reason = parts[2] if len(parts) >= 3 else "Rejected via Telegram"
            ok = ai_upgrade_manager.submit_approval(jid, ApprovalDecision(approved=False, feedback=reason))
            return (
                f"❌ Rejected job <code>{jid[:8]}</code>."
                if ok
                else f"ℹ️ Job <code>{jid[:8]}</code> is not waiting for approval.",
                None,
            )

        if cmd == "/reply" and len(parts) >= 3:
            jid = await self._resolve_job_id(parts[1])
            if not jid:
                return f"❌ Job <code>{_esc(parts[1])}</code> not found.", None
            return await self._reply_to_job(jid, parts[2]), None

        if cmd == "/resume" and len(parts) >= 2:
            jid = await self._resolve_job_id(parts[1])
            if not jid:
                return f"❌ Job <code>{_esc(parts[1])}</code> not found.", None
            note = parts[2] if len(parts) >= 3 else ""
            ai_upgrade_manager.resume_job(jid, vault=vault, instructions=note, settings=settings)
            return f"▶️ Resumed job <code>{jid[:8]}</code>.", None

        return "Unknown command. Tap a button below or send /help.", main_nav


telegram_bot = TelegramBotService()
