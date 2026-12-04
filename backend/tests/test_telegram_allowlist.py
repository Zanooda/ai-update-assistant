"""Telegram bot: both the chat and the sender must be on the allow list."""

from __future__ import annotations

import pytest


from app.core.telegram_bot import TelegramBotService


def _bot(monkeypatch: pytest.MonkeyPatch) -> tuple[TelegramBotService, list[str], list[str]]:
    bot = TelegramBotService()
    callbacks: list[str] = []
    sent: list[str] = []

    async def fake_callback(cb_data, settings, vault):
        callbacks.append(cb_data)
        return "ok", None, None

    async def fake_api_call(*args, **kwargs):
        return {}

    async def fake_send(chat_id, text, **kwargs):
        sent.append(text)

    async def fake_dispatch(text, settings, vault):
        return "status", None

    monkeypatch.setattr(bot, "_handle_callback", fake_callback)
    monkeypatch.setattr(bot, "_api_call", fake_api_call)
    monkeypatch.setattr(bot, "send_message", fake_send)
    monkeypatch.setattr(bot, "_dispatch_command", fake_dispatch)
    return bot, callbacks, sent


def _cb(chat: int, sender: int) -> dict:
    return {"callback_query": {"id": "1", "data": "approve:x", "from": {"id": sender},
                               "message": {"message_id": 5, "chat": {"id": chat}}}}


@pytest.mark.parametrize(
    ("allowed", "chat", "sender", "runs"),
    [
        ([], 111, 111, False),             # empty list no longer means "everyone"
        (["111"], 111, 111, True),         # private chat of the allowed user
        (["-100200"], -100200, 999, False),  # allowed group, but sender not allowed
        (["111"], 222, 111, False),        # allowed user in a foreign chat
    ],
)
async def test_telegram_callbacks_need_allowed_chat_and_sender(monkeypatch, allowed, chat, sender, runs) -> None:
    bot, callbacks, _ = _bot(monkeypatch)
    await bot._handle_update(_cb(chat, sender), "t", allowed, None, None, None)
    assert bool(callbacks) is runs


async def test_telegram_messages_from_unlisted_sender_are_refused(monkeypatch) -> None:
    bot, _, sent = _bot(monkeypatch)
    upd = {"message": {"message_id": 1, "text": "/status", "chat": {"id": -100200}, "from": {"id": 999}}}
    await bot._handle_update(upd, "t", ["-100200"], None, None, None)
    assert sent and "Unauthorized" in sent[0]
