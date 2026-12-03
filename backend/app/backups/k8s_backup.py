"""Kubernetes & Helm pre-upgrade backup provider (manifests, Helm revisions/values, optional Velero)."""

from __future__ import annotations

import json
from pathlib import Path
import shlex

from sqlalchemy.ext.asyncio import AsyncSession

from app.backups.base import BackupOutcome, BackupRegistry, BaseBackupProvider, RestoreOutcome
from app.connectors.base import ConnectorRegistry
from app.core.config import get_settings
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target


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

        # 3. Trigger Velero backup if Velero CRD is installed
        velero_backup_name: str | None = None
        velero_crd = await connector.execute_command(
            "kubectl get crd backups.velero.io -o name 2>/dev/null || true", timeout=15
        )
        if velero_crd.stdout.strip():
            vname = f"{tag.lower()}-{target.id[:6]}"
            velero_manifest = json.dumps(
                {
                    "apiVersion": "velero.io/v1",
                    "kind": "Backup",
                    "metadata": {"name": vname, "namespace": "velero"},
                    "spec": {"ttl": "168h0m0s"},
                }
            )
            vres = await connector.execute_command(
                f"printf %s {shlex.quote(velero_manifest)} | kubectl apply -f -",
                timeout=30,
            )
            if vres.ok:
                velero_backup_name = vname

        rollback_lines = [f"Manifests saved at {backup_root}/workloads.yaml"]
        for hr in helm_revisions[:10]:
            rollback_lines.append(f"helm rollback {hr['name']} {hr['revision']} -n {hr['namespace']}")
        if velero_backup_name:
            rollback_lines.append(f"velero restore create --from-backup {velero_backup_name}")

        return BackupOutcome(
            ok=True,
            provider=self.provider_name,
            snapshot_ref=velero_backup_name or f"k8s:{tag}",
            artifact_path=str(backup_root),
            metadata={
                "helm_revisions": helm_revisions,
                "velero_backup": velero_backup_name,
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


BackupRegistry.register(KubernetesBackupProvider())
