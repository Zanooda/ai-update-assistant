"""Hypervisor & Cloud VM snapshot providers (Proxmox VE & Hetzner Cloud + extensible adapter base)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.backups.base import BackupOutcome, BackupRegistry, BaseBackupProvider, RestoreOutcome
from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Credential, Target


async def _load_hypervisor_cred(
    target: Target,
    db: AsyncSession,
    vault: CredentialVault,
    expected_kind: str,
) -> tuple[Credential, dict[str, Any]] | None:
    if not target.hypervisor_credential_id:
        return None
    res = await db.execute(select(Credential).where(Credential.id == target.hypervisor_credential_id))
    cred = res.scalar_one_or_none()
    if not cred or cred.kind != expected_kind:
        return None
    payload = vault.decrypt_dict(cred.encrypted_payload, associated_data=cred.id)
    return cred, payload


class ProxmoxBackupProvider(BaseBackupProvider):
    """Creates and rolls back Proxmox VE QEMU/LXC snapshots via the Proxmox REST API."""

    provider_name = "proxmox"

    def can_handle(self, target: Target) -> bool:
        cfg = target.hypervisor_config_json or {}
        return bool(target.hypervisor_credential_id and cfg.get("provider") == "proxmox" and cfg.get("vmid"))

    async def create_backup(
        self,
        target: Target,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        tag: str,
        note: str = "",
        http_client: httpx.AsyncClient | None = None,
    ) -> BackupOutcome:
        loaded = await _load_hypervisor_cred(target, db, vault, "hypervisor_proxmox")
        if not loaded:
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=tag,
                error="Linked Proxmox credential not found or invalid kind",
            )
        _, secret = loaded
        cfg = target.hypervisor_config_json or {}
        api_url = str(secret.get("api_url", "")).rstrip("/")
        token_id = str(secret.get("token_id", ""))
        token_secret = str(secret.get("token_secret", ""))
        verify_ssl = bool(secret.get("verify_ssl", False))
        node = str(cfg.get("node", "pve"))
        vmid = str(cfg.get("vmid"))
        vm_type = str(cfg.get("vm_type", "qemu"))  # qemu or lxc
        snapname = "".join(c for c in tag if c.isalnum() or c in "-_")[:40]

        headers = {"Authorization": f"PVEAPIToken={token_id}={token_secret}"}
        owns = http_client is None
        client = http_client or httpx.AsyncClient(verify=verify_ssl, timeout=30.0)
        try:
            url = f"{api_url}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot"
            resp = await client.post(
                url,
                headers=headers,
                data={
                    "snapname": snapname,
                    "description": note or f"Update Assistant pre-upgrade snapshot ({tag})",
                },
            )
            resp.raise_for_status()
            upid = resp.json().get("data")

            # Poll UPID task completion if returned
            if isinstance(upid, str) and upid.startswith("UPID:"):
                await self._wait_for_task(client, api_url, node, upid, headers)

            return BackupOutcome(
                ok=True,
                provider=self.provider_name,
                snapshot_ref=f"proxmox:{node}/{vm_type}/{vmid}@{snapname}",
                metadata={"node": node, "vmid": vmid, "vm_type": vm_type, "snapname": snapname, "upid": upid},
                rollback_instructions=f"Proxmox UI or API rollback to snapshot '{snapname}' on {node}/{vm_type}/{vmid}",
            )
        except Exception as exc:
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=snapname,
                error=f"Proxmox snapshot failed: {exc}",
            )
        finally:
            if owns:
                await client.aclose()

    async def restore_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> RestoreOutcome:
        loaded = await _load_hypervisor_cred(target, db, vault, "hypervisor_proxmox")
        if not loaded:
            return RestoreOutcome(ok=False, message="Linked Proxmox credential not found")
        _, secret = loaded
        meta = record.metadata_json or {}
        api_url = str(secret.get("api_url", "")).rstrip("/")
        headers = {"Authorization": f"PVEAPIToken={secret.get('token_id')}={secret.get('token_secret')}"}
        verify_ssl = bool(secret.get("verify_ssl", False))
        node, vm_type, vmid, snapname = meta.get("node"), meta.get("vm_type", "qemu"), meta.get("vmid"), meta.get("snapname")

        owns = http_client is None
        client = http_client or httpx.AsyncClient(verify=verify_ssl, timeout=30.0)
        try:
            url = f"{api_url}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}/rollback"
            resp = await client.post(url, headers=headers)
            resp.raise_for_status()
            upid = resp.json().get("data")
            if isinstance(upid, str) and upid.startswith("UPID:"):
                await self._wait_for_task(client, api_url, str(node), upid, headers)
            return RestoreOutcome(
                ok=True,
                message=f"Rolled back Proxmox {vm_type}/{vmid} to snapshot {snapname}",
                details={"upid": upid},
            )
        except Exception as exc:
            return RestoreOutcome(ok=False, message=f"Proxmox rollback failed: {exc}")
        finally:
            if owns:
                await client.aclose()

    async def delete_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> RestoreOutcome:
        loaded = await _load_hypervisor_cred(target, db, vault, "hypervisor_proxmox")
        if not loaded:
            return RestoreOutcome(ok=False, message="Linked Proxmox credential not found")
        _, secret = loaded
        meta = record.metadata_json or {}
        api_url = str(secret.get("api_url", "")).rstrip("/")
        headers = {"Authorization": f"PVEAPIToken={secret.get('token_id')}={secret.get('token_secret')}"}
        verify_ssl = bool(secret.get("verify_ssl", False))
        node, vm_type, vmid, snapname = meta.get("node"), meta.get("vm_type", "qemu"), meta.get("vmid"), meta.get("snapname")
        if not (node and vmid and snapname):
            return RestoreOutcome(ok=True, message="No Proxmox snapshot metadata recorded; removing record only.")

        owns = http_client is None
        client = http_client or httpx.AsyncClient(verify=verify_ssl, timeout=30.0)
        try:
            url = f"{api_url}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}"
            resp = await client.delete(url, headers=headers)
            if resp.status_code == 404 or "does not exist" in resp.text.lower():
                return RestoreOutcome(ok=True, message=f"Proxmox snapshot '{snapname}' already removed.")
            resp.raise_for_status()
            upid = resp.json().get("data")
            if isinstance(upid, str) and upid.startswith("UPID:"):
                await self._wait_for_task(client, api_url, str(node), upid, headers)
            return RestoreOutcome(
                ok=True,
                message=f"Deleted Proxmox snapshot '{snapname}' on {node}/{vm_type}/{vmid}",
                details={"upid": upid},
            )
        except Exception as exc:
            return RestoreOutcome(ok=False, message=f"Proxmox snapshot deletion failed: {exc}")
        finally:
            if owns:
                await client.aclose()

    async def _wait_for_task(
        self,
        client: httpx.AsyncClient,
        api_url: str,
        node: str,
        upid: str,
        headers: dict[str, str],
        max_wait_sec: int = 120,
    ) -> None:
        from urllib.parse import quote

        deadline = asyncio.get_event_loop().time() + max_wait_sec
        status_url = f"{api_url}/api2/json/nodes/{node}/tasks/{quote(upid, safe='')}/status"
        while asyncio.get_event_loop().time() < deadline:
            r = await client.get(status_url, headers=headers)
            r.raise_for_status()
            data = r.json().get("data") or {}
            if data.get("status") == "stopped":
                exitstatus = data.get("exitstatus")
                if exitstatus and exitstatus != "OK":
                    raise RuntimeError(f"Proxmox task failed with exitstatus={exitstatus}")
                return
            await asyncio.sleep(1.5)
        raise TimeoutError(f"Timed out waiting for Proxmox task {upid}")


class HetznerBackupProvider(BaseBackupProvider):
    """Creates Hetzner Cloud server snapshots via the Hetzner Cloud REST API."""

    provider_name = "hetzner"

    def can_handle(self, target: Target) -> bool:
        cfg = target.hypervisor_config_json or {}
        return bool(target.hypervisor_credential_id and cfg.get("provider") == "hetzner" and cfg.get("server_id"))

    async def create_backup(
        self,
        target: Target,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        tag: str,
        note: str = "",
        http_client: httpx.AsyncClient | None = None,
    ) -> BackupOutcome:
        loaded = await _load_hypervisor_cred(target, db, vault, "hypervisor_hetzner")
        if not loaded:
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=tag,
                error="Linked Hetzner credential not found or invalid kind",
            )
        _, secret = loaded
        cfg = target.hypervisor_config_json or {}
        server_id = str(cfg.get("server_id"))
        api_token = str(secret.get("api_token", ""))
        headers = {"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"}

        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=30.0)
        try:
            resp = await client.post(
                f"https://api.hetzner.cloud/v1/servers/{server_id}/actions/create_image",
                headers=headers,
                json={
                    "type": "snapshot",
                    "description": note or f"Update Assistant pre-upgrade snapshot ({tag})",
                    "labels": {"managed-by": "update-assistant", "tag": tag},
                },
            )
            resp.raise_for_status()
            data = resp.json()
            image = data.get("image") or {}
            action = data.get("action") or {}
            image_id = str(image.get("id") or tag)

            # Poll action status briefly
            action_id = action.get("id")
            if action_id:
                for _ in range(60):
                    ar = await client.get(f"https://api.hetzner.cloud/v1/actions/{action_id}", headers=headers)
                    ar.raise_for_status()
                    st = (ar.json().get("action") or {}).get("status")
                    if st == "success":
                        break
                    if st == "error":
                        raise RuntimeError(f"Hetzner snapshot action {action_id} failed")
                    await asyncio.sleep(2.0)

            return BackupOutcome(
                ok=True,
                provider=self.provider_name,
                snapshot_ref=f"hetzner:image:{image_id}",
                metadata={"server_id": server_id, "image_id": image_id, "action_id": action_id},
                rollback_instructions=f"Rebuild Hetzner server {server_id} from snapshot image {image_id}",
            )
        except Exception as exc:
            return BackupOutcome(
                ok=False,
                provider=self.provider_name,
                snapshot_ref=tag,
                error=f"Hetzner snapshot failed: {exc}",
            )
        finally:
            if owns:
                await client.aclose()

    async def restore_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> RestoreOutcome:
        loaded = await _load_hypervisor_cred(target, db, vault, "hypervisor_hetzner")
        if not loaded:
            return RestoreOutcome(ok=False, message="Linked Hetzner credential not found")
        _, secret = loaded
        meta = record.metadata_json or {}
        server_id = meta.get("server_id")
        image_id = meta.get("image_id")
        headers = {"Authorization": f"Bearer {secret.get('api_token')}", "Content-Type": "application/json"}

        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=30.0)
        try:
            resp = await client.post(
                f"https://api.hetzner.cloud/v1/servers/{server_id}/actions/rebuild",
                headers=headers,
                json={"image": str(image_id)},
            )
            resp.raise_for_status()
            return RestoreOutcome(
                ok=True,
                message=f"Triggered Hetzner rebuild of server {server_id} from snapshot {image_id}",
                details=resp.json(),
            )
        except Exception as exc:
            return RestoreOutcome(ok=False, message=f"Hetzner rebuild failed: {exc}")
        finally:
            if owns:
                await client.aclose()

    async def delete_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> RestoreOutcome:
        loaded = await _load_hypervisor_cred(target, db, vault, "hypervisor_hetzner")
        if not loaded:
            return RestoreOutcome(ok=False, message="Linked Hetzner credential not found")
        _, secret = loaded
        meta = record.metadata_json or {}
        image_id = meta.get("image_id")
        if not image_id:
            return RestoreOutcome(ok=True, message="No Hetzner image_id recorded; removing record only.")
        headers = {"Authorization": f"Bearer {secret.get('api_token')}", "Content-Type": "application/json"}

        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=30.0)
        try:
            resp = await client.delete(f"https://api.hetzner.cloud/v1/images/{image_id}", headers=headers)
            if resp.status_code == 404:
                return RestoreOutcome(ok=True, message=f"Hetzner snapshot {image_id} already removed.")
            resp.raise_for_status()
            return RestoreOutcome(ok=True, message=f"Deleted Hetzner snapshot image {image_id}")
        except Exception as exc:
            return RestoreOutcome(ok=False, message=f"Hetzner snapshot deletion failed: {exc}")
        finally:
            if owns:
                await client.aclose()


BackupRegistry.register(ProxmoxBackupProvider())
BackupRegistry.register(HetznerBackupProvider())
