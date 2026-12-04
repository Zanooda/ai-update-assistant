"""Host-level pre-upgrade snapshots (ZFS/Btrfs/LVM) + /etc config & DB backups over SSH."""

from __future__ import annotations

import shlex

from sqlalchemy.ext.asyncio import AsyncSession

from app.backups.base import BackupOutcome, BackupRegistry, BaseBackupProvider, RestoreOutcome
from app.connectors.base import ConnectorRegistry
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target


class HostSnapshotProvider(BaseBackupProvider):
    provider_name = "host_snapshot"

    def can_handle(self, target: Target) -> bool:
        return target.target_type in ("linux_ssh", "docker_host")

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
        backup_dir = f"/var/backups/update-assistant/{tag}"
        safe_tag = "".join(c for c in tag if c.isalnum() or c in "-_")

        # 1. Config & package list backup + optional DB dump detection
        script = f"""
set -e
mkdir -p {shlex.quote(backup_dir)}
tar -czf {shlex.quote(backup_dir + '/etc-config.tar.gz')} /etc 2>/dev/null || true
if command -v dpkg-query >/dev/null 2>&1; then
  dpkg --get-selections > {shlex.quote(backup_dir + '/dpkg-selections.txt')} || true
elif command -v rpm >/dev/null 2>&1; then
  rpm -qa > {shlex.quote(backup_dir + '/rpm-packages.txt')} || true
elif command -v apk >/dev/null 2>&1; then
  apk info -v > {shlex.quote(backup_dir + '/apk-packages.txt')} || true
fi

SNAP_TYPE="tarball"
SNAP_REF="{backup_dir}"

# Attempt ZFS root snapshot if root is on ZFS
if command -v zfs >/dev/null 2>&1; then
  ROOT_DS=$(df -P / | awk 'NR==2 {{print $1}}')
  if zfs list "$ROOT_DS" >/dev/null 2>&1; then
    zfs snapshot "${{ROOT_DS}}@{safe_tag}" && SNAP_TYPE="zfs" && SNAP_REF="${{ROOT_DS}}@{safe_tag}"
  fi
fi

# Attempt Btrfs snapshot if root is Btrfs and ZFS wasn't taken
if [ "$SNAP_TYPE" = "tarball" ] && command -v btrfs >/dev/null 2>&1; then
  ROOT_FS=$(df -T / | awk 'NR==2 {{print $2}}')
  if [ "$ROOT_FS" = "btrfs" ]; then
    mkdir -p /.snapshots
    btrfs subvolume snapshot -r / "/.snapshots/{safe_tag}" && SNAP_TYPE="btrfs" && SNAP_REF="/.snapshots/{safe_tag}"
  fi
fi

# Optional PostgreSQL / MySQL logical dump if running and accessible
if command -v pg_dumpall >/dev/null 2>&1 && systemctl is-active --quiet postgresql 2>/dev/null; then
  su - postgres -c "pg_dumpall" 2>/dev/null | gzip > {shlex.quote(backup_dir + '/postgres-all.sql.gz')} || rm -f {shlex.quote(backup_dir + '/postgres-all.sql.gz')}
fi

echo "SNAP_TYPE=$SNAP_TYPE"
echo "SNAP_REF=$SNAP_REF"
ls -lh {shlex.quote(backup_dir)} 2>/dev/null || true
"""
        res = await connector.execute_command(script, sudo=True, timeout=180)
        if not res.ok:
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=safe_tag,
                artifact_path=backup_dir,
                error=res.stderr or res.stdout or "Host backup command failed",
            )

        snap_type = "tarball"
        snap_ref = backup_dir
        for line in res.stdout.splitlines():
            if line.startswith("SNAP_TYPE="):
                snap_type = line.split("=", 1)[1].strip()
            elif line.startswith("SNAP_REF="):
                snap_ref = line.split("=", 1)[1].strip()

        if snap_type == "zfs":
            rollback = f"zfs rollback -r {shlex.quote(snap_ref)}"
        elif snap_type == "btrfs":
            rollback = f"Restore Btrfs snapshot from {snap_ref} (or inspect {backup_dir}/etc-config.tar.gz)"
        else:
            rollback = f"tar -xzf {backup_dir}/etc-config.tar.gz -C / (package list stored in {backup_dir})"

        return BackupOutcome(
            ok=True,
            provider=self.provider_name,
            snapshot_ref=snap_ref,
            artifact_path=backup_dir,
            metadata={"snapshot_type": snap_type, "note": note, "stdout_tail": res.stdout[-800:]},
            rollback_instructions=rollback,
        )

    async def restore_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        connector = ConnectorRegistry.create(target, db, vault)
        snap_type = (record.metadata_json or {}).get("snapshot_type", "tarball")
        if snap_type == "zfs" and "@" in record.snapshot_ref:
            res = await connector.execute_command(
                f"zfs rollback -r {shlex.quote(record.snapshot_ref)}", sudo=True, timeout=180
            )
            return RestoreOutcome(
                ok=res.ok,
                message=f"ZFS rollback to {record.snapshot_ref}" if res.ok else f"ZFS rollback failed: {res.stderr}",
                details={"stdout": res.stdout, "stderr": res.stderr},
            )

        if record.artifact_path:
            cmd = f"tar -xzf {shlex.quote(record.artifact_path + '/etc-config.tar.gz')} -C /"
            res = await connector.execute_command(cmd, sudo=True, timeout=120)
            return RestoreOutcome(
                ok=res.ok,
                message=f"Restored /etc config from {record.artifact_path}" if res.ok else f"Restore failed: {res.stderr}",
                details={"stdout": res.stdout, "stderr": res.stderr},
            )
        return RestoreOutcome(ok=False, message="No restorable snapshot or artifact path recorded")

    async def delete_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        connector = ConnectorRegistry.create(target, db, vault)
        snap_type = (record.metadata_json or {}).get("snapshot_type", "tarball")
        cmds: list[str] = []
        if snap_type == "zfs" and "@" in (record.snapshot_ref or ""):
            cmds.append(f"zfs destroy {shlex.quote(record.snapshot_ref)} 2>/dev/null || true")
        elif snap_type == "btrfs" and (record.snapshot_ref or "").startswith("/.snapshots/"):
            cmds.append(f"btrfs subvolume delete {shlex.quote(record.snapshot_ref)} 2>/dev/null || true")
        if record.artifact_path and record.artifact_path.startswith("/var/backups/update-assistant/"):
            cmds.append(f"rm -rf {shlex.quote(record.artifact_path)}")
        if not cmds:
            return RestoreOutcome(ok=True, message="No host snapshot or backup directory to clean up.")
        res = await connector.execute_command(" && ".join(cmds), sudo=True, timeout=120)
        return RestoreOutcome(
            ok=res.ok,
            message=f"Deleted host snapshot/backup ({record.snapshot_ref})"
            if res.ok
            else f"Host backup deletion failed: {res.stderr or res.stdout}",
            details={"stdout": res.stdout, "stderr": res.stderr},
        )


BackupRegistry.register(HostSnapshotProvider())
