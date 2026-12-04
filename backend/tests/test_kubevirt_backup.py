"""Tests for the KubeVirt VM snapshot provider (kubectl calls are faked)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.backups import kubevirt as kv
from app.transports.ssh import CommandResult


class FakeTransport:
    def __init__(self, responses: dict[str, CommandResult]) -> None:
        self.responses = responses
        self.commands: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def run_shell(self, command: str, *, timeout: int = 120, stream_callback=None) -> CommandResult:
        self.commands.append(command)
        for needle, res in self.responses.items():
            if needle in command:
                return res
        return CommandResult(command=command, exit_code=0, stdout="", stderr="", duration_ms=1.0)


def _ok(stdout: str = "") -> CommandResult:
    return CommandResult(command="", exit_code=0, stdout=stdout, stderr="", duration_ms=1.0)


def _target(**cfg) -> SimpleNamespace:
    base = {"provider": "kubevirt", "namespace": "default", "vm_name": "my-vm"}
    return SimpleNamespace(hypervisor_credential_id="cred-1", hypervisor_config_json={**base, **cfg})


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch):
    holder: dict[str, FakeTransport] = {}

    async def fake_transport(self, target, db, vault):
        return holder["t"]

    monkeypatch.setattr(kv.KubeVirtBackupProvider, "_transport", fake_transport)
    return holder


def test_can_handle_requires_namespace_and_vm() -> None:
    p = kv.KubeVirtBackupProvider()
    assert p.can_handle(_target())
    assert not p.can_handle(_target(vm_name=""))
    assert not p.can_handle(SimpleNamespace(hypervisor_credential_id=None, hypervisor_config_json=_target().hypervisor_config_json))


def test_snapshot_name_is_dns_safe() -> None:
    assert kv._dns_name("ua", "MyVM_01", "20261204-091635") == "ua-myvm-01-20261204-091635"
    assert len(kv._dns_name("ua", "x" * 100)) <= 63


async def test_create_backup_success(fake) -> None:
    status = {"status": {"readyToUse": True, "phase": "Succeeded", "indications": ["Online", "NoGuestAgent"]}}
    fake["t"] = FakeTransport({"get vmsnapshot": _ok(json.dumps(status))})
    out = await kv.KubeVirtBackupProvider().create_backup(_target(), None, None, tag="ua-20261204-091635")
    assert out.ok, out.error
    assert out.snapshot_ref == "kubevirt:default/my-vm@ua-my-vm-20261204-091635"
    assert out.metadata["indications"] == ["Online", "NoGuestAgent"]
    assert any("kubectl apply -f -" in c and "VirtualMachineSnapshot" in c for c in fake["t"].commands)


async def test_create_backup_not_ready_cleans_up(fake) -> None:
    fake["t"] = FakeTransport({
        "wait vmsnapshot": CommandResult(command="", exit_code=1, stdout="", stderr="timed out", duration_ms=1.0),
        "get vmsnapshot": _ok(json.dumps({"status": {"readyToUse": False, "phase": "InProgress"}})),
    })
    out = await kv.KubeVirtBackupProvider().create_backup(_target(), None, None, tag="ua-1")
    assert not out.ok and "InProgress" in (out.error or "")
    assert any("delete vmsnapshot" in c for c in fake["t"].commands)


async def test_restore_stops_restores_and_restarts(fake) -> None:
    vm = {"spec": {"runStrategy": "Always"}}
    fake["t"] = FakeTransport({"get vm/": _ok(json.dumps(vm))})
    rec = SimpleNamespace(metadata_json={"namespace": "default", "vm_name": "my-vm", "snapshot_name": "ua-my-vm-1"})
    out = await kv.KubeVirtBackupProvider().restore_backup(_target(), rec, None, None)
    assert out.ok, out.message
    cmds = fake["t"].commands
    halt = next(i for i, c in enumerate(cmds) if "Halted" in c)
    restore = next(i for i, c in enumerate(cmds) if "VirtualMachineRestore" in c)
    start = next(i for i, c in enumerate(cmds) if '"runStrategy": "Always"' in c)
    assert halt < restore < start


def test_snapshot_manifest_sets_failure_deadline() -> None:
    m = kv._snapshot_manifest("default", "my-vm", "ua-my-vm-1", "ua-1", 1200)
    assert m["spec"]["failureDeadline"] == "1200s"
