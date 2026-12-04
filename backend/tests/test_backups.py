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
        mock.delete("https://pve.local:8006/api2/json/nodes/pve1/qemu/104/snapshot/ua-test-1").mock(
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
            d_outcome = await prov.delete_backup(target, rec, db_session, test_vault, http_client=client)
            assert d_outcome.ok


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
        mock.delete("https://api.hetzner.cloud/v1/images/555111").mock(return_value=httpx.Response(204))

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
            d_outcome = await prov.delete_backup(target, rec, db_session, test_vault, http_client=client)
            assert d_outcome.ok


@pytest.mark.asyncio
async def test_delete_backup_api_removes_remote_and_db_record(db_session_factory, test_settings, test_vault, monkeypatch):
    """DELETE /api/backups/{id} invokes provider deletion and removes the row from the DB list."""
    from app.api.deps import get_vault
    from app.backups.base import RestoreOutcome
    from app.connectors.base import ConnectorRegistry
    from app.core.config import get_settings
    from app.core.database import get_db
    from app.main import create_app
    from app.transports.ssh import CommandResult

    executed: list[str] = []

    class DummyConn:
        async def execute_command(self, cmd: str, **kwargs):
            executed.append(cmd)
            return CommandResult(command=cmd, exit_code=0, stdout="", stderr="", duration_ms=1.0)

    monkeypatch.setattr(ConnectorRegistry, "create", lambda *a, **kw: DummyConn())

    async with db_session_factory() as db:
        t = Target(id="del-bak-target", name="app-01", target_type="linux_ssh", status="online")
        db.add(t)
        b1 = BackupRecord(
            id="bak-host-1",
            target_id=t.id,
            provider="host_snapshot",
            status="created",
            snapshot_ref="/var/backups/update-assistant/ua-20261204",
            artifact_path="/var/backups/update-assistant/ua-20261204",
            metadata_json={"snapshot_type": "tarball"},
        )
        db.add(b1)
        await db.commit()

    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_setup = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        headers = {"Authorization": f"Bearer {r_setup.json()['access_token']}"}

        r_list = await client.get("/api/targets/del-bak-target/backups", headers=headers)
        assert len(r_list.json()) == 1

        # Fleet backups listing endpoint returns target_name and supports filters/search
        r_fleet = await client.get("/api/backups", params={"provider": "host_snapshot", "search": "app-01"}, headers=headers)
        assert r_fleet.status_code == 200
        assert len(r_fleet.json()) == 1
        assert r_fleet.json()[0]["target_name"] == "app-01"

        r_fleet_miss = await client.get("/api/backups", params={"provider": "proxmox"}, headers=headers)
        assert r_fleet_miss.status_code == 200
        assert r_fleet_miss.json() == []

        r_del = await client.delete("/api/backups/bak-host-1", headers=headers)
        assert r_del.status_code == 200
        assert r_del.json()["ok"] is True
        assert r_del.json()["remote_deleted"] is True
        assert any("rm -rf /var/backups/update-assistant/ua-20261204" in c for c in executed)

        r_list2 = await client.get("/api/targets/del-bak-target/backups", headers=headers)
        assert r_list2.json() == []
