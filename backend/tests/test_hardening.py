"""Tests for the local hardening: SSH host key pinning, secret placeholders, Claude sampling params."""

from __future__ import annotations

from pathlib import Path

import asyncssh
import pytest

from app.agent.engine import sampling_kwargs
from app.core.config import Settings
from app.transports import ssh as ssh_mod


class _FakeKey:
    def export_public_key(self, fmt: str) -> bytes:
        assert fmt == "openssh"
        return b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests\n"


@pytest.fixture
def kh_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "known_hosts"
    monkeypatch.setattr(ssh_mod, "known_hosts_path", lambda: path)
    return path


async def test_accept_new_pins_key_once(kh_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int]] = []

    async def fake_get_key(host: str, port: int, tunnel=None):
        calls.append((host, port))
        return _FakeKey()

    monkeypatch.setattr(asyncssh, "get_server_host_key", fake_get_key)

    assert await ssh_mod.resolve_known_hosts("10.0.0.5", 22, "accept_new") == str(kh_path)
    assert await ssh_mod.resolve_known_hosts("10.0.0.5", 22, "accept_new") == str(kh_path)
    assert await ssh_mod.resolve_known_hosts("10.0.0.5", 2222, "accept_new") == str(kh_path)

    lines = kh_path.read_text().splitlines()
    assert lines[0].startswith("10.0.0.5 ssh-ed25519 ")
    assert lines[1].startswith("[10.0.0.5]:2222 ssh-ed25519 ")
    assert calls == [("10.0.0.5", 22), ("10.0.0.5", 2222)]  # second port-22 call used the pinned key


async def test_strict_rejects_unpinned_host(kh_path: Path) -> None:
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await ssh_mod.resolve_known_hosts("10.0.0.6", 22, "strict")


async def test_ignore_disables_verification(kh_path: Path) -> None:
    assert await ssh_mod.resolve_known_hosts("10.0.0.7", 22, "ignore") is None
    assert not kh_path.exists()


def test_placeholder_secrets_are_rejected(tmp_path: Path) -> None:
    s = Settings(data_dir=tmp_path, vault_master_key="change-me-to-a-long-random-master-key-in-production")
    with pytest.raises(RuntimeError):
        s.ensure_runtime_secrets()
    s = Settings(data_dir=tmp_path, jwt_secret="short")
    with pytest.raises(RuntimeError):
        s.ensure_runtime_secrets()


def test_claude_models_get_no_temperature() -> None:
    assert sampling_kwargs({"model": "claude-opus-5-5", "temperature": 0.1}) == {}
    assert sampling_kwargs({"model": "gpt-4o", "temperature": 0.1}) == {"temperature": 0.1}
