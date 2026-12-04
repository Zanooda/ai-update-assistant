"""Kubernetes & Helm pre-upgrade backup provider (manifests, Helm revisions/values, optional Velero)."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
import shlex
import shutil

from sqlalchemy.ext.asyncio import AsyncSession

from app.backups.base import BackupOutcome, BackupRegistry, BaseBackupProvider, RestoreOutcome
from app.connectors.base import ConnectorRegistry
from app.core.config import get_settings
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target


_VELERO_EXCLUDED_RESOURCES = (
    "events",
    "events.events.k8s.io",
    "orders.acme.cert-manager.io",
    "challenges.acme.cert-manager.io",
)
_SYSTEM_NS_PREFIXES = ("openshift", "kube-", "hypershift", "open-cluster-management", "multicluster-engine")
_SYSTEM_NS_NAMES = {"default", "velero", "openshift-adp"}


def _dns_label(name: str) -> str:
    out = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return out[:63].rstrip("-")


async def _default_backup_location(connector) -> tuple[str, str] | None:
    """Return (namespace, name) of the default Velero BackupStorageLocation (OADP uses openshift-adp)."""
    res = await connector.execute_command(
        "kubectl get backupstoragelocations.velero.io -A -o json 2>/dev/null || true", timeout=20
    )
    try:
        items = json.loads(res.stdout or "{}").get("items") or []
    except ValueError:
        return None
    usable = [i for i in items if (i.get("status") or {}).get("phase") == "Available"] or items
    if not usable:
        return None
    best = next((i for i in usable if (i.get("spec") or {}).get("default")), usable[0])
    meta = best.get("metadata") or {}
    return str(meta.get("namespace")), str(meta.get("name"))


async def _app_namespaces(connector, velero_ns: str) -> list[str]:
    res = await connector.execute_command("kubectl get ns -o jsonpath='{.items[*].metadata.name}'", timeout=20)
    names = (res.stdout or "").split()
    return sorted(
        n for n in names
        if n != velero_ns and n not in _SYSTEM_NS_NAMES and not n.startswith(_SYSTEM_NS_PREFIXES)
    )


async def _wait_for_velero_backup(connector, namespace: str, name: str, timeout_sec: int) -> str:
    """Poll a Velero Backup until it reaches a terminal phase; returns the phase (or 'Timeout')."""
    terminal = {"Completed", "PartiallyFailed", "Failed", "FailedValidation", "Deleting"}
    waited = 0
    phase = ""
    while waited <= timeout_sec:
        res = await connector.execute_command(
            f"kubectl -n {shlex.quote(namespace)} get backups.velero.io {shlex.quote(name)} "
            "-o jsonpath='{.status.phase}' 2>/dev/null || true",
            timeout=20,
        )
        phase = (res.stdout or "").strip()
        if phase in terminal:
            return phase
        await asyncio.sleep(_POLL_INTERVAL_SEC)
        waited += _POLL_INTERVAL_SEC
    return f"Timeout ({phase or 'unknown'})"


_POLL_INTERVAL_SEC = 10


class KubernetesBackupProvider(BaseBackupProvider):
    provider_name = "k8s_backup"

    def can_handle(self, target: Target) -> bool:
        return target.target_type == "kubernetes"

    async def create_backup(
        self,
        target: Target,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        tag: str,
        note: str = "",
    ) -> BackupOutcome:
        connector = ConnectorRegistry.create(target, db, vault)
        backup_root = get_settings().data_dir / "backups" / f"k8s-{target.id[:8]}-{tag}"
        backup_root.mkdir(parents=True, exist_ok=True)

        # 1. Export workload manifests
        manifests_res = await connector.execute_command(
            "kubectl get deployments,statefulsets,daemonsets,cronjobs,ingresses -A -o yaml",
            timeout=90,
        )
        if not manifests_res.ok:
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=tag,
                error=f"Failed to export cluster manifests: {manifests_res.stderr}",
            )
        (backup_root / "workloads.yaml").write_text(manifests_res.stdout, encoding="utf-8")

        # 2. Capture Helm releases & values + revision numbers for 1-click helm rollback
        helm_revisions: list[dict[str, str]] = []
        helm_res = await connector.execute_command("helm list -A -o json 2>/dev/null || echo '[]'", timeout=45)
        try:
            releases = json.loads(helm_res.stdout or "[]")
            if isinstance(releases, list):
                (backup_root / "helm-releases.json").write_text(
                    json.dumps(releases, indent=2), encoding="utf-8"
                )
                for rel in releases:
                    rname = str(rel.get("name", ""))
                    rns = str(rel.get("namespace", "default"))
                    rrev = str(rel.get("revision", ""))
                    if rname:
                        helm_revisions.append({"name": rname, "namespace": rns, "revision": rrev})
                        vals_res = await connector.execute_command(
                            f"helm get values {shlex.quote(rname)} -n {shlex.quote(rns)} -a -o yaml 2>/dev/null || true",
                            timeout=30,
                        )
                        if vals_res.ok and vals_res.stdout:
                            (backup_root / f"helm-values-{rns}-{rname}.yaml").write_text(
                                vals_res.stdout, encoding="utf-8"
                            )
        except Exception:
            pass

        # 3. Velero / OADP backup (with volume data) if a default BackupStorageLocation exists
        velero_backup_name: str | None = None
        velero_ns: str | None = None
        velero_error: str | None = None
        bsl = await _default_backup_location(connector)
        if bsl:
            velero_ns, bsl_name = bsl
            cfg = target.connection_config_json or {}
            namespaces = cfg.get("velero_namespaces") or await _app_namespaces(connector, velero_ns)
            vname = _dns_label(f"ua-{tag}-{target.id[:6]}")
            spec: dict = {
                "ttl": str(cfg.get("velero_ttl") or "168h0m0s"),
                "storageLocation": bsl_name,
                "defaultVolumesToFsBackup": bool(cfg.get("velero_fs_backup", True)),
                # CSI snapshots are only attempted for volumes no running pod mounts; on clusters whose
                # storage class has no VolumeSnapshotClass that fails the whole backup. Off by default.
                "snapshotVolumes": bool(cfg.get("velero_snapshot_volumes", False)),
                "excludedResources": list(_VELERO_EXCLUDED_RESOURCES),
            }
            if namespaces:
                spec["includedNamespaces"] = namespaces
            manifest = json.dumps(
                {
                    "apiVersion": "velero.io/v1",
                    "kind": "Backup",
                    "metadata": {"name": vname, "namespace": velero_ns,
                                 "labels": {"app.kubernetes.io/managed-by": "update-assistant"}},
                    "spec": spec,
                }
            )
            vres = await connector.execute_command(
                f"printf %s {shlex.quote(manifest)} | kubectl apply -f -", timeout=30
            )
            if not vres.ok:
                velero_error = f"Creating Velero backup failed: {vres.combined_output[:300]}"
            else:
                phase = await _wait_for_velero_backup(
                    connector, velero_ns, vname, int(cfg.get("velero_timeout_sec") or 3600)
                )
                if phase == "Completed":
                    velero_backup_name = vname
                else:
                    velero_error = f"Velero backup {velero_ns}/{vname} ended in phase {phase}"

        rollback_lines = [f"Manifests saved at {backup_root}/workloads.yaml"]
        for hr in helm_revisions[:10]:
            rollback_lines.append(f"helm rollback {hr['name']} {hr['revision']} -n {hr['namespace']}")
        if velero_backup_name:
            rollback_lines.append(
                f"Velero/OADP: create a velero.io/v1 Restore in namespace {velero_ns} with backupName={velero_backup_name} "
                f"(delete or rename the affected namespace first so volumes are restored)"
            )
        if velero_error:
            # A cluster with Velero configured must not be upgraded without a successful Velero backup.
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=f"k8s:{tag}",
                artifact_path=str(backup_root),
                metadata={"helm_revisions": helm_revisions, "velero_namespace": velero_ns, "note": note},
                rollback_instructions="\n".join(rollback_lines),
                error=velero_error,
            )

        return BackupOutcome(
            ok=True,
            provider=self.provider_name,
            snapshot_ref=velero_backup_name or f"k8s:{tag}",
            artifact_path=str(backup_root),
            metadata={
                "helm_revisions": helm_revisions,
                "velero_backup": velero_backup_name,
                "velero_namespace": velero_ns,
                "note": note,
            },
            rollback_instructions="\n".join(rollback_lines),
        )

    async def restore_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        connector = ConnectorRegistry.create(target, db, vault)
        meta = record.metadata_json or {}
        helm_revs = meta.get("helm_revisions") or []
        results: list[dict[str, object]] = []
        any_error = False

        for hr in helm_revs:
            cmd = (
                f"helm rollback {shlex.quote(hr['name'])} {shlex.quote(str(hr['revision']))} "
                f"-n {shlex.quote(hr['namespace'])} --wait --timeout 120s"
            )
            res = await connector.execute_command(cmd, timeout=150)
            results.append({"release": hr["name"], "ok": res.ok, "output": res.combined_output[:400]})
            if not res.ok:
                any_error = True

        # Also offer Velero restore hint or manifest apply if no Helm releases were recorded
        if not helm_revs and record.artifact_path:
            wf = Path(record.artifact_path) / "workloads.yaml"
            if wf.exists():
                content = wf.read_text(encoding="utf-8")
                res = await connector.execute_command(
                    f"cat <<'EOF' | kubectl apply -f -\n{content}\nEOF",
                    timeout=120,
                )
                results.append({"manifests": "workloads.yaml", "ok": res.ok, "output": res.combined_output[:400]})
                if not res.ok:
                    any_error = True

        return RestoreOutcome(
            ok=not any_error,
            message="Kubernetes/Helm rollback completed" if not any_error else "Some Kubernetes rollback steps failed",
            details={"steps": results},
        )

    async def delete_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        notes: list[str] = []
        # 1. Remove local exported manifests/values directory if inside data_dir/backups
        if record.artifact_path:
            try:
                backups_base = (get_settings().data_dir / "backups").resolve()
                art = Path(record.artifact_path).resolve()
                if art.is_relative_to(backups_base) and art != backups_base and art.exists():
                    shutil.rmtree(art, ignore_errors=True)
                    notes.append(f"Removed local backup archive {art.name}")
            except Exception:
                pass

        # 2. Delete Velero / OADP Backup (via DeleteBackupRequest so object-storage data is also purged)
        meta = record.metadata_json or {}
        velero_name = meta.get("velero_backup")
        velero_ns = str(meta.get("velero_namespace") or "velero")
        if velero_name:
            connector = ConnectorRegistry.create(target, db, vault)
            dbr_name = _dns_label(f"del-{velero_name}")
            dbr_manifest = json.dumps(
                {
                    "apiVersion": "velero.io/v1",
                    "kind": "DeleteBackupRequest",
                    "metadata": {"name": dbr_name, "namespace": velero_ns},
                    "spec": {"backupName": str(velero_name)},
                }
            )
            res = await connector.execute_command(
                f"printf %s {shlex.quote(dbr_manifest)} | kubectl apply -f -",
                timeout=45,
            )
            if not res.ok:
                return RestoreOutcome(
                    ok=False,
                    message=f"Failed to request deletion of Velero backup '{velero_ns}/{velero_name}': {res.stderr or res.stdout}",
                    details={"stdout": res.stdout, "stderr": res.stderr},
                )
            notes.append(f"Requested Velero/OADP deletion of {velero_ns}/{velero_name}")

        return RestoreOutcome(
            ok=True,
            message="; ".join(notes) if notes else "Kubernetes backup cleaned up.",
        )


BackupRegistry.register(KubernetesBackupProvider())
