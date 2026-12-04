"""Real multi-hop AsyncSSH bastion/jumphost integration tests."""

from __future__ import annotations

import asyncio

import asyncssh
import pytest

from app.core.vault import CredentialVault
from app.models.models import Credential
from app.transports.ssh import (
    JumphostCycleError,
    SSHHop,
    SSHTransportManager,
    resolve_ssh_hop_chain,
    validate_no_jumphost_cycle,
)


class _TestSSHServer(asyncssh.SSHServer):
    def __init__(self, expected_user: str, expected_pass: str) -> None:
        self.expected_user = expected_user
        self.expected_pass = expected_pass

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return username == self.expected_user and password == self.expected_pass

    def connection_requested(self, dest_host: str, dest_port: int, orig_host: str, orig_port: int) -> bool:
        # Allow TCP forwarding / ProxyJump tunneling
        return True


async def _handle_target_process(process: asyncssh.SSHServerProcess) -> None:
    cmd = process.command or ""
    if "hostname" in cmd:
        process.stdout.write("isolated-app-01\n")
        process.exit(0)
    elif "echo_err" in cmd:
        process.stdout.write("partial out\n")
        process.stderr.write("simulated failure\n")
        process.exit(1)
    else:
        process.stdout.write(f"ran:{cmd}\n")
        process.exit(0)


@pytest.mark.asyncio
async def test_multi_hop_ssh_jumphost_execution_and_tcp_forwarding():
    host_key_bastion = asyncssh.generate_private_key("ssh-ed25519")
    host_key_target = asyncssh.generate_private_key("ssh-ed25519")

    # Spin up a tiny internal TCP echo service behind the target host to verify TCP port forwarding
    async def _echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        data = await reader.read(1024)
        writer.write(b"ECHO:" + data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    echo_server = await asyncio.start_server(_echo_handler, "127.0.0.1", 0)
    echo_port = echo_server.sockets[0].getsockname()[1]

    bastion_server = await asyncssh.create_server(
        lambda: _TestSSHServer("jumpuser", "jumppass"),
        "127.0.0.1",
        0,
        server_host_keys=[host_key_bastion],
    )
    bastion_port = bastion_server.sockets[0].getsockname()[1]

    target_server = await asyncssh.create_server(
        lambda: _TestSSHServer("appuser", "apppass"),
        "127.0.0.1",
        0,
        server_host_keys=[host_key_target],
        process_factory=_handle_target_process,
    )
    target_port = target_server.sockets[0].getsockname()[1]

    hops = [
        SSHHop(name="bastion", host="127.0.0.1", port=bastion_port, username="jumpuser", password="jumppass"),
        SSHHop(name="isolated-target", host="127.0.0.1", port=target_port, username="appuser", password="apppass"),
    ]

    try:
        chunks: list[tuple[str, str]] = []

        async def _cb(stream: str, chunk: str) -> None:
            chunks.append((stream, chunk))

        async with SSHTransportManager(hops) as mgr:
            assert len(mgr.hop_diagnostics) == 2
            assert all(h.ok for h in mgr.hop_diagnostics)

            res = await mgr.run("hostname", stream_callback=_cb)
            assert res.ok
            assert res.stdout.strip() == "isolated-app-01"
            assert any("isolated-app-01" in c[1] for c in chunks)

            err_res = await mgr.run("echo_err")
            assert not err_res.ok
            assert err_res.exit_code == 1
            assert "simulated failure" in err_res.stderr

            # Verify local TCP port forwarding across the entire 2-hop chain
            async with mgr.forward_local_tcp("127.0.0.1", echo_port) as (lhost, lport):
                reader, writer = await asyncio.open_connection(lhost, lport)
                writer.write(b"k8s-api-hello")
                await writer.drain()
                reply = await reader.read(1024)
                writer.close()
                await writer.wait_closed()
                assert reply == b"ECHO:k8s-api-hello"
    finally:
        bastion_server.close()
        target_server.close()
        echo_server.close()
        await bastion_server.wait_closed()
        await target_server.wait_closed()
        await echo_server.wait_closed()


@pytest.mark.asyncio
async def test_jumphost_chain_resolution_and_cycle_detection(db_session, test_vault: CredentialVault):
    c_bastion = Credential(
        id="cred-bastion",
        name="bastion-eu",
        kind="ssh",
        encrypted_payload=test_vault.encrypt_dict(
            {"host": "bastion.example.com", "port": 2222, "username": "jump"}, associated_data="cred-bastion"
        ),
        metadata_json={"host": "bastion.example.com", "port": 2222, "username": "jump"},
    )
    c_target = Credential(
        id="cred-target",
        name="internal-db",
        kind="ssh",
        jumphost_credential_id="cred-bastion",
        encrypted_payload=test_vault.encrypt_dict(
            {"host": "10.0.1.50", "port": 22, "username": "ubuntu"}, associated_data="cred-target"
        ),
        metadata_json={"host": "10.0.1.50", "port": 22, "username": "ubuntu"},
    )
    db_session.add_all([c_bastion, c_target])
    await db_session.commit()

    hops = await resolve_ssh_hop_chain(db_session, test_vault, "cred-target", target_name="db-01")
    assert [h.host for h in hops] == ["bastion.example.com", "10.0.1.50"]
    assert hops[0].port == 2222

    # Attempting to point bastion -> target must fail with JumphostCycleError
    with pytest.raises(JumphostCycleError):
        await validate_no_jumphost_cycle(db_session, "cred-bastion", "cred-target")

    # Reusing the SAME credential for both bastion override and a distinct private target host must succeed!
    same_key_hops = await resolve_ssh_hop_chain(
        db_session,
        test_vault,
        "cred-bastion",
        target_host="10.0.2.80",
        target_port=22,
        override_jumphost_id="cred-bastion",
        target_name="app-nfs-01",
    )
    assert [h.host for h in same_key_hops] == ["bastion.example.com", "10.0.2.80"]
    assert same_key_hops[0].port == 2222
    assert same_key_hops[1].port == 22

    # Jumping to the exact same host:port as the jumphost itself must still fail
    with pytest.raises(JumphostCycleError):
        await resolve_ssh_hop_chain(
            db_session,
            test_vault,
            "cred-bastion",
            override_jumphost_id="cred-bastion",
            target_name="self-loop",
        )


@pytest.mark.asyncio
async def test_ssh_sudo_falls_back_to_saved_ssh_password():
    """When sudo_password is unset and sudo -n fails, SSHTransportManager pipes the saved SSH password to sudo -S."""
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    received_commands: list[tuple[str, str]] = []

    async def _sudo_process(process: asyncssh.SSHServerProcess) -> None:
        cmd = process.command or ""
        if cmd == "sudo -n true":
            received_commands.append((cmd, ""))
            process.stderr.write("sudo: a password is required\n")
            process.exit(1)
            return
        stdin_pw = await process.stdin.read()
        received_commands.append((cmd, stdin_pw))
        if cmd.startswith("sudo -S -p ''") and stdin_pw.strip() == "loginpass123":
            process.stdout.write("root\n")
            process.exit(0)
        else:
            process.stderr.write("wrong sudo password\n")
            process.exit(1)

    server = await asyncssh.create_server(
        lambda: _TestSSHServer("ubuntu", "loginpass123"),
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        process_factory=_sudo_process,
    )
    port = server.sockets[0].getsockname()[1]

    try:
        hop = SSHHop(
            name="pw-host",
            host="127.0.0.1",
            port=port,
            username="ubuntu",
            password="loginpass123",
            sudo_password=None,
        )
        async with SSHTransportManager([hop]) as mgr:
            r1 = await mgr.run("whoami", sudo=True)
            assert r1.ok
            assert r1.stdout.strip() == "root"

            # Second sudo command in same session should NOT re-run `sudo -n true`
            r2 = await mgr.run("id -u", sudo=True)
            assert r2.ok
            assert [c for c, _ in received_commands].count("sudo -n true") == 1
            assert received_commands[-1][1].strip() == "loginpass123"
    finally:
        server.close()
        await server.wait_closed()
