"""Docker pre-upgrade backup provider (compose files, image digests, container metadata)."""

from __future__ import annotations

import json
import shlex

from sqlalchemy.ext.asyncio import AsyncSession

from app.backups.base import BackupOutcome, BackupRegistry, BaseBackupProvider, RestoreOutcome
from app.connectors.base import ConnectorRegistry
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target


class DockerBackupProvider(BaseBackupProvider):
    provider_name = "docker_backup"

    def can_handle(self, target: Target) -> bool:
        return target.target_type == "docker_host"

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
        backup_dir = f"/var/backups/update-assistant/docker-{tag}"
        script = f"""
set -e
mkdir -p {shlex.quote(backup_dir)}
docker ps -aq | xargs -r docker inspect > {shlex.quote(backup_dir + '/containers-inspect.json')}
docker images --digests --format '{{{{json .}}}}' > {shlex.quote(backup_dir + '/images-digests.jsonl')}
docker compose ls --format json 2>/dev/null > {shlex.quote(backup_dir + '/compose-projects.json')} || echo '[]' > {shlex.quote(backup_dir + '/compose-projects.json')}

# Copy compose files referenced by running projects
python3 - <<'PY' 2>/dev/null || true
import json, os, shutil
dest = {json.dumps(backup_dir + "/compose-files")}
os.makedirs(dest, exist_ok=True)
with open({json.dumps(backup_dir + "/compose-projects.json")}) as f:
    projects = json.load(f)
for p in projects:
    for cf in (p.get("ConfigFiles") or "").split(","):
        cf = cf.strip()
        if cf and os.path.isfile(cf):
            safe_name = (p.get("Name", "stack") + "__" + os.path.basename(cf)).replace("/", "_")
            shutil.copy2(cf, os.path.join(dest, safe_name))
PY

echo "DOCKER_BACKUP_OK:{backup_dir}"
"""
        res = await connector.execute_command(script, sudo=True, timeout=180)
        if not res.ok:
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=tag,
                artifact_path=backup_dir,
                error=res.stderr or res.stdout,
            )

        return BackupOutcome(
            ok=True,
            provider=self.provider_name,
            snapshot_ref=f"docker:{tag}",
            artifact_path=backup_dir,
            metadata={"note": note, "backup_dir": backup_dir},
            rollback_instructions=(
                f"Restore compose files from {backup_dir}/compose-files and pin prior image digests "
                f"recorded in {backup_dir}/images-digests.jsonl, then run `docker compose up -d`."
            ),
        )

    async def restore_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        connector = ConnectorRegistry.create(target, db, vault)
        if not record.artifact_path:
            return RestoreOutcome(ok=False, message="No Docker backup artifact path stored")

        # Restore saved compose files back to their original paths using compose-projects.json
        restore_script = f"""
set -e
python3 - <<'PY'
import json, os, shutil, subprocess
bdir = {json.dumps(record.artifact_path)}
with open(os.path.join(bdir, "compose-projects.json")) as f:
    projects = json.load(f)
restored = []
for p in projects:
    for cf in (p.get("ConfigFiles") or "").split(","):
        cf = cf.strip()
        src = os.path.join(bdir, "compose-files", (p.get("Name", "stack") + "__" + os.path.basename(cf)).replace("/", "_"))
        if cf and os.path.isfile(src):
            shutil.copy2(src, cf)
            subprocess.run(["docker", "compose", "-f", cf, "up", "-d"], check=False)
            restored.append(cf)
print("RESTORED:", json.dumps(restored))
PY
"""
        res = await connector.execute_command(restore_script, sudo=True, timeout=180)
        return RestoreOutcome(
            ok=res.ok,
            message=f"Docker compose configs restored from {record.artifact_path}" if res.ok else f"Docker restore failed: {res.stderr}",
            details={"stdout": res.stdout, "stderr": res.stderr},
        )

    async def delete_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        if not record.artifact_path or not record.artifact_path.startswith("/var/backups/update-assistant/"):
            return RestoreOutcome(ok=True, message="No Docker backup directory to clean up.")
        connector = ConnectorRegistry.create(target, db, vault)
        res = await connector.execute_command(f"rm -rf {shlex.quote(record.artifact_path)}", sudo=True, timeout=60)
        return RestoreOutcome(
            ok=res.ok,
            message=f"Deleted Docker backup directory {record.artifact_path}"
            if res.ok
            else f"Docker backup deletion failed: {res.stderr or res.stdout}",
            details={"stdout": res.stdout, "stderr": res.stderr},
        )


BackupRegistry.register(DockerBackupProvider())
