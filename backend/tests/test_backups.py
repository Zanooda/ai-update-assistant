"""Tests for modular pre-upgrade backup providers (Proxmox VE, Hetzner Cloud, registry matching)."""

import httpx
import pytest
import respx

from app.backups.base import BackupRegistry
from app.backups.hypervisor import HetznerBackupProvider, ProxmoxBackupProvider
from app.models.models import BackupRecord, Credential, Target


@pytest.mark.asyncio
async def test_proxmox_snapshot_and_rollback(db_session, test_vault):
    cred = Credential(
        id="pve-cred-1",
        name="pve-homelab",
        kind="hypervisor_proxmox",
        encrypted_payload=test_vault.encrypt_dict(
            {
                "api_url": "https://pve.local:8006",
                "token_id": "root@pam!ua",
                "token_secret": "secret-token",
                "verify_ssl": False,
            },
            associated_data="pve-cred-1",
        ),
    )
    target = Target(
        name="debian-app",
        target_type="linux_ssh",
        hypervisor_credential_id="pve-cred-1",
        hypervisor_config_json={"provider": "proxmox", "node": "pve1", "vmid": "104", "vm_type": "qemu"},
    )
    db_session.add_all([cred, target])
    await db_session.commit()

    prov = ProxmoxBackupProvider()
    assert prov.can_handle(target)
    applicable = [p.provider_name for p in BackupRegistry.applicable_providers(target)]
    assert "proxmox" in applicable and "host_snapshot" in applicable

    upid = "UPID:pve1:00001234:00000001:65000000:qmsnapshot:104:root@pam!ua:"
    with respx.mock() as mock:
        mock.post("https://pve.local:8006/api2/json/nodes/pve1/qemu/104/snapshot").mock(
            return_value=httpx.Response(200, json={"data": upid})
        )
        mock.get(url__regex=r".*/tasks/.*/status").mock(
            return_value=httpx.Response(200, json={"data": {"status": "stopped", "exitstatus": "OK"}})
        )
        mock.post(url__regex=r".*/snapshot/ua-test-1/rollback").mock(
            return_value=httpx.Response(200, json={"data": upid})
        )

        async with httpx.AsyncClient() as client:
            outcome = await prov.create_backup(target, db_session, test_vault, tag="ua-test-1", http_client=client)
            assert outcome.ok
            assert outcome.snapshot_ref == "proxmox:pve1/qemu/104@ua-test-1"

            rec = BackupRecord(
                target_id=target.id,
                provider="proxmox",
                snapshot_ref=outcome.snapshot_ref,
                metadata_json=outcome.metadata,
            )
            r_outcome = await prov.restore_backup(target, rec, db_session, test_vault, http_client=client)
            assert r_outcome.ok


@pytest.mark.asyncio
async def test_hetzner_snapshot_and_rebuild(db_session, test_vault):
    cred = Credential(
        id="hz-cred-1",
        name="hetzner-prod",
        kind="hypervisor_hetzner",
        encrypted_payload=test_vault.encrypt_dict({"api_token": "hz-secret-token"}, associated_data="hz-cred-1"),
    )
    target = Target(
        name="docker-edge",
        target_type="docker_host",
        hypervisor_credential_id="hz-cred-1",
        hypervisor_config_json={"provider": "hetzner", "server_id": "987654"},
    )
    db_session.add_all([cred, target])
    await db_session.commit()

    prov = HetznerBackupProvider()
    assert prov.can_handle(target)

    with respx.mock() as mock:
        mock.post("https://api.hetzner.cloud/v1/servers/987654/actions/create_image").mock(
            return_value=httpx.Response(201, json={"image": {"id": 555111}, "action": {"id": 77, "status": "running"}})
        )
        mock.get("https://api.hetzner.cloud/v1/actions/77").mock(
            return_value=httpx.Response(200, json={"action": {"id": 77, "status": "success"}})
        )
        mock.post("https://api.hetzner.cloud/v1/servers/987654/actions/rebuild").mock(
            return_value=httpx.Response(201, json={"action": {"id": 88, "status": "running"}})
        )

        async with httpx.AsyncClient() as client:
            outcome = await prov.create_backup(target, db_session, test_vault, tag="ua-hz-1", http_client=client)
            assert outcome.ok
            assert outcome.snapshot_ref == "hetzner:image:555111"

            rec = BackupRecord(
                target_id=target.id,
                provider="hetzner",
                snapshot_ref=outcome.snapshot_ref,
                metadata_json=outcome.metadata,
            )
            r_outcome = await prov.restore_backup(target, rec, db_session, test_vault, http_client=client)
            assert r_outcome.ok
