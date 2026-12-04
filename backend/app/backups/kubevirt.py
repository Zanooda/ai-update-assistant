"""KubeVirt / OpenShift Virtualization VM snapshot provider.

Links a target (usually a Linux SSH target that is a KubeVirt VM) to the cluster that hosts the VM.
The hypervisor credential is a regular ``kubeconfig`` credential for the hosting cluster and the
hypervisor config is ``{"provider": "kubevirt", "namespace": "...", "vm_name": "..."}``.

Snapshots use ``snapshot.kubevirt.io/v1beta1`` VirtualMachineSnapshot objects, restores use
VirtualMachineRestore (the VM is stopped for the restore and its run state is put back afterwards).
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.backups.base import BackupOutcome, BackupRegistry, BaseBackupProvider, RestoreOutcome
from app.backups.hypervisor import _load_hypervisor_cred
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target
from app.transports.k8s import K8sTransport

API = "snapshot.kubevirt.io/v1beta1"
DEFAULT_TIMEOUT_SEC = 900


def _dns_name(*parts: str, max_len: int = 63) -> str:
    raw = "-".join(p for p in parts if p).lower()
    name = re.sub(r"[^a-z0-9-]+", "-", raw).strip("-")
    return name[:max_len].rstrip("-") or "ua-snapshot"


def _snapshot_manifest(namespace: str, vm_name: str, snap_name: str, tag: str, deadline_sec: int = DEFAULT_TIMEOUT_SEC) -> dict[str, Any]:
    return {
        "apiVersion": API,
        "kind": "VirtualMachineSnapshot",
        "metadata": {
            "name": snap_name,
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "update-assistant", "update-assistant/tag": tag},
        },
        "spec": {
            "source": {"apiGroup": "kubevirt.io", "kind": "VirtualMachine", "name": vm_name},
            # KubeVirt fails snapshots after 5m by default; keep it in line with our own wait.
            "failureDeadline": f"{deadline_sec}s",
        },
    }


def _restore_manifest(namespace: str, vm_name: str, snap_name: str, restore_name: str) -> dict[str, Any]:
    return {
        "apiVersion": API,
        "kind": "VirtualMachineRestore",
        "metadata": {
            "name": restore_name,
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "update-assistant"},
        },
        "spec": {
            "target": {"apiGroup": "kubevirt.io", "kind": "VirtualMachine", "name": vm_name},
            "virtualMachineSnapshotName": snap_name,
        },
    }


def _apply_cmd(manifest: dict[str, Any]) -> str:
    return f"printf '%s' {shlex.quote(json.dumps(manifest))} | kubectl apply -f -"


class KubeVirtBackupProvider(BaseBackupProvider):
    """Creates and restores KubeVirt VirtualMachineSnapshots on the cluster hosting the VM."""

    provider_name = "kubevirt"

    def can_handle(self, target: Target) -> bool:
        cfg = target.hypervisor_config_json or {}
        return bool(
            target.hypervisor_credential_id
            and cfg.get("provider") == "kubevirt"
            and cfg.get("namespace")
            and cfg.get("vm_name")
        )

    async def _transport(self, target: Target, db: AsyncSession, vault: CredentialVault) -> K8sTransport | None:
        loaded = await _load_hypervisor_cred(target, db, vault, "kubeconfig")
        if not loaded:
            return None
        _, secret = loaded
        return K8sTransport(mode="direct", kubeconfig_yaml=secret.get("kubeconfig_yaml"), context=secret.get("context"))

    async def create_backup(
        self,
        target: Target,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        tag: str,
        note: str = "",
    ) -> BackupOutcome:
        cfg = target.hypervisor_config_json or {}
        ns, vm = str(cfg["namespace"]), str(cfg["vm_name"])
        timeout = int(cfg.get("timeout_sec") or DEFAULT_TIMEOUT_SEC)
        snap = _dns_name("ua", vm, tag.removeprefix("ua-"))
        transport = await self._transport(target, db, vault)
        if transport is None:
            return BackupOutcome(ok=False, provider=self.provider_name, snapshot_ref=snap,
                                 error="Linked kubeconfig credential for the VM's cluster not found or wrong kind")

        q = shlex.quote
        async with transport as k:
            res = await k.run_shell(_apply_cmd(_snapshot_manifest(ns, vm, snap, tag, timeout)), timeout=60)
            if res.exit_code != 0:
                return BackupOutcome(ok=False, provider=self.provider_name, snapshot_ref=snap,
                                     error=f"Creating VirtualMachineSnapshot failed: {(res.stderr or res.stdout).strip()[:500]}")

            wait = await k.run_shell(
                f"kubectl -n {q(ns)} wait vmsnapshot/{q(snap)} --for=jsonpath='{{.status.readyToUse}}'=true --timeout={timeout}s",
                timeout=timeout + 30,
            )
            info = await k.run_shell(f"kubectl -n {q(ns)} get vmsnapshot/{q(snap)} -o json", timeout=60)
            status: dict[str, Any] = {}
            try:
                status = (json.loads(info.stdout or "{}").get("status") or {})
            except ValueError:
                pass

            if wait.exit_code != 0 or not status.get("readyToUse"):
                phase = status.get("phase") or "unknown"
                await k.run_shell(f"kubectl -n {q(ns)} delete vmsnapshot/{q(snap)} --ignore-not-found --wait=false", timeout=60)
                return BackupOutcome(ok=False, provider=self.provider_name, snapshot_ref=snap,
                                     error=f"VirtualMachineSnapshot not ready (phase={phase}): "
                                           f"{(wait.stderr or wait.stdout).strip()[:400]}")

        indications = status.get("indications") or []
        return BackupOutcome(
            ok=True,
            provider=self.provider_name,
            snapshot_ref=f"kubevirt:{ns}/{vm}@{snap}",
            metadata={
                "namespace": ns,
                "vm_name": vm,
                "snapshot_name": snap,
                "indications": indications,
                "creation_time": status.get("creationTime"),
            },
            rollback_instructions=(
                f"Stop VM {ns}/{vm}, then create a VirtualMachineRestore with virtualMachineSnapshotName={snap} "
                f"(or use 'Restore' in the Update Assistant). Snapshot indications: {', '.join(indications) or 'none'}."
            ),
        )

    async def restore_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        meta = record.metadata_json or {}
        ns, vm, snap = meta.get("namespace"), meta.get("vm_name"), meta.get("snapshot_name")
        if not (ns and vm and snap):
            return RestoreOutcome(ok=False, message="Backup record is missing namespace, VM or snapshot name")
        cfg = target.hypervisor_config_json or {}
        timeout = int(cfg.get("timeout_sec") or DEFAULT_TIMEOUT_SEC)
        transport = await self._transport(target, db, vault)
        if transport is None:
            return RestoreOutcome(ok=False, message="Linked kubeconfig credential for the VM's cluster not found")

        q = shlex.quote
        restore = _dns_name("ua-restore", snap)
        async with transport as k:
            vm_json = await k.run_shell(f"kubectl -n {q(ns)} get vm/{q(vm)} -o json", timeout=60)
            if vm_json.exit_code != 0:
                return RestoreOutcome(ok=False, message=f"VM {ns}/{vm} not found: {vm_json.stderr.strip()[:300]}")
            spec = json.loads(vm_json.stdout).get("spec") or {}
            run_strategy, running = spec.get("runStrategy"), spec.get("running")

            stop_patch = {"spec": {"runStrategy": "Halted"}} if run_strategy else {"spec": {"running": False}}
            steps = [
                f"kubectl -n {q(ns)} patch vm/{q(vm)} --type=merge -p {q(json.dumps(stop_patch))}",
                f"kubectl -n {q(ns)} wait vmi/{q(vm)} --for=delete --timeout=600s || true",
                f"kubectl -n {q(ns)} delete vmrestore/{q(restore)} --ignore-not-found",
                _apply_cmd(_restore_manifest(ns, vm, snap, restore)),
                f"kubectl -n {q(ns)} wait vmrestore/{q(restore)} --for=jsonpath='{{.status.complete}}'=true --timeout={timeout}s",
            ]
            for cmd in steps:
                res = await k.run_shell(cmd, timeout=timeout + 60)
                if res.exit_code != 0:
                    return RestoreOutcome(
                        ok=False,
                        message=f"KubeVirt restore failed at '{cmd.split(' |')[0][:80]}': {(res.stderr or res.stdout).strip()[:400]}. "
                                f"The VM is left stopped; check vmrestore/{restore} in {ns}.",
                    )

            start_patch = {"spec": {"runStrategy": run_strategy}} if run_strategy else {"spec": {"running": bool(running)}}
            start = await k.run_shell(f"kubectl -n {q(ns)} patch vm/{q(vm)} --type=merge -p {q(json.dumps(start_patch))}", timeout=60)

        return RestoreOutcome(
            ok=start.exit_code == 0,
            message=(f"Restored VM {ns}/{vm} from snapshot {snap}"
                     + ("" if start.exit_code == 0 else f", but restarting it failed: {start.stderr.strip()[:200]}")),
            details={"restore_name": restore, "run_strategy": run_strategy, "running": running},
        )

    async def delete_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        meta = record.metadata_json or {}
        ns, snap = meta.get("namespace"), meta.get("snapshot_name")
        if not (ns and snap):
            return RestoreOutcome(ok=True, message="No KubeVirt snapshot metadata recorded; removing record only.")
        transport = await self._transport(target, db, vault)
        if transport is None:
            return RestoreOutcome(ok=False, message="Linked kubeconfig credential for the VM's cluster not found")
        q = shlex.quote
        async with transport as k:
            res = await k.run_shell(
                f"kubectl -n {q(str(ns))} delete vmsnapshot/{q(str(snap))} --ignore-not-found",
                timeout=60,
            )
        if res.exit_code != 0:
            return RestoreOutcome(
                ok=False,
                message=f"Failed to delete KubeVirt snapshot {ns}/{snap}: {(res.stderr or res.stdout).strip()[:300]}",
            )
        return RestoreOutcome(ok=True, message=f"Deleted KubeVirt snapshot {ns}/{snap}")


BackupRegistry.register(KubeVirtBackupProvider())
