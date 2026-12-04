"""The Kubernetes backup provider must use OADP/Velero correctly (namespace, volumes, waiting)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.backups import k8s_backup as kb


class FakeConnector:
    def __init__(self, phases: list[str], bsl_items: list[dict] | None = None, apply_ok: bool = True) -> None:
        self.phases = phases
        self.bsl_items = bsl_items if bsl_items is not None else [{
            "metadata": {"namespace": "openshift-adp", "name": "truenas"},
            "spec": {"default": True}, "status": {"phase": "Available"},
        }]
        self.apply_ok = apply_ok
        self.commands: list[str] = []

    async def execute_command(self, cmd: str, timeout: int = 60):
        self.commands.append(cmd)
        out, ok = "", True
        if "get deployments" in cmd:
            out = "apiVersion: v1\nkind: List\nitems: []\n"
        elif "helm list" in cmd:
            out = "[]"
        elif "backupstoragelocations" in cmd:
            out = json.dumps({"items": self.bsl_items})
        elif "get ns" in cmd:
            out = "default kube-system openshift-adp openshift-monitoring grafana buzz hypershift"
        elif "kubectl apply" in cmd:
            ok = self.apply_ok
        elif "get backups.velero.io" in cmd:
            out = self.phases.pop(0) if self.phases else "Completed"
        return SimpleNamespace(ok=ok, stdout=out, combined_output=out)


@pytest.fixture
def run(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(kb, "_POLL_INTERVAL_SEC", 0)
    monkeypatch.setattr(kb, "get_settings", lambda: SimpleNamespace(data_dir=tmp_path))

    async def _run(conn: FakeConnector):
        monkeypatch.setattr(kb.ConnectorRegistry, "create", lambda t, d, v: conn)
        target = SimpleNamespace(id="abcdef123456", target_type="kubernetes", connection_config_json={})
        return await kb.KubernetesBackupProvider().create_backup(target, None, None, tag="ua-20261204-120000")
    return _run


@pytest.mark.asyncio
async def test_oadp_backup_uses_openshift_adp_and_waits(run) -> None:
    conn = FakeConnector(["New", "InProgress", "Completed"])
    out = await run(conn)
    assert out.ok, out.error
    apply_cmd = next(c for c in conn.commands if "kubectl apply" in c)
    assert '"namespace": "openshift-adp"' in apply_cmd
    assert '"storageLocation": "truenas"' in apply_cmd
    assert '"defaultVolumesToFsBackup": true' in apply_cmd
    assert '"snapshotVolumes": false' in apply_cmd
    assert '"includedNamespaces": ["buzz", "grafana"]' in apply_cmd
    assert out.metadata["velero_backup"] and out.metadata["velero_namespace"] == "openshift-adp"


@pytest.mark.asyncio
async def test_failed_velero_backup_blocks_the_upgrade(run) -> None:
    out = await run(FakeConnector(["InProgress", "PartiallyFailed"]))
    assert not out.ok and "PartiallyFailed" in (out.error or "")


@pytest.mark.asyncio
async def test_without_velero_only_manifests_and_helm(run) -> None:
    conn = FakeConnector([], bsl_items=[])
    out = await run(conn)
    assert out.ok and out.metadata["velero_backup"] is None
    assert not any("kubectl apply" in c for c in conn.commands)
