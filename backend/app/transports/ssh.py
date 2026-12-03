"""Multi-hop SSH transport manager built on AsyncSSH.

Supports arbitrary ProxyJump chains (A -> B -> C -> Target), cycle detection,
streaming stdout/stderr callbacks, remote file I/O, and TCP local port forwarding
through the entire jumphost chain (used for Docker-over-SSH and private K8s APIs).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
import shlex
import time
from typing import Any

import asyncssh
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.vault import CredentialVault
from app.models.models import Credential

MAX_JUMPHOST_HOPS = 5

StreamCallback = Callable[[str, str], Awaitable[None] | None]

_known_hosts_lock = asyncio.Lock()


def known_hosts_path() -> Path:
    from app.core.config import get_settings

    return get_settings().data_dir / "known_hosts"


def _known_hosts_name(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def _has_known_host(path: Path, name: str) -> bool:
    if not path.exists():
        return False
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split(None, 1)
        if parts and name in parts[0].split(","):
            return True
    return False


async def resolve_known_hosts(
    host: str, port: int, mode: str, tunnel: asyncssh.SSHClientConnection | None = None
) -> str | None:
    """Return the known_hosts file asyncssh must verify the server key against.

    - ``strict``: the host must already be pinned in DATA_DIR/known_hosts.
    - ``accept_new`` (default): trust on first use, pin the key, reject any later change.
    - ``ignore``: no verification (explicit opt-in only).
    """
    if mode == "ignore":
        return None
    path = known_hosts_path()
    name = _known_hosts_name(host, port)
    async with _known_hosts_lock:
        if not _has_known_host(path, name):
            if mode == "strict":
                raise asyncssh.HostKeyNotVerifiable(f"Host key for {name} is not pinned (strict mode)")
            key = await asyncssh.get_server_host_key(host, port, tunnel=tunnel)
            if key is None:
                raise asyncssh.HostKeyNotVerifiable(f"Could not fetch host key for {name}")
            line = f"{name} {key.export_public_key('openssh').decode().strip()}\n"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line)
            path.chmod(0o600)
    return str(path)


class JumphostCycleError(ValueError):
    """Raised when SSH jumphost references form a cycle or exceed max depth."""


@dataclass
class SSHHop:
    name: str
    host: str
    port: int = 22
    username: str = "root"
    password: str | None = None
    private_key: str | None = None
    passphrase: str | None = None
    sudo_password: str | None = None
    known_hosts_mode: str = "accept_new"  # accept_new, ignore, strict
    timeout: int = 20
    credential_id: str | None = None


@dataclass
class CommandResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def combined_output(self) -> str:
        parts = []
        if self.stdout:
            parts.append(self.stdout)
        if self.stderr:
            parts.append(self.stderr)
        return "\n".join(parts).strip()


@dataclass
class HopDiagnosticResult:
    name: str
    host: str
    port: int
    ok: bool
    latency_ms: float | None = None
    error: str | None = None


def _parse_client_keys(hop: SSHHop) -> list[asyncssh.SSHKey] | None:
    if not hop.private_key:
        return None
    key = asyncssh.import_private_key(hop.private_key, passphrase=hop.passphrase or None)
    return [key]


async def resolve_ssh_hop_chain(
    db: AsyncSession,
    vault: CredentialVault,
    credential_id: str | None,
    *,
    target_host: str | None = None,
    target_port: int | None = None,
    target_username: str | None = None,
    override_jumphost_id: str | None = None,
    target_name: str = "target",
) -> list[SSHHop]:
    """Resolve an ordered list of SSHHops from outermost bastion to final target.

    Allows reusing the same SSH credential for both the target host (when target_host
    differs from the bastion host) and the jumphost override, while still detecting
    cycles within the jumphost chain itself.
    """
    visited_jumphosts: set[str] = set()
    hops_reversed: list[SSHHop] = []

    async def _load_cred(cid: str) -> tuple[Credential, dict[str, Any]]:
        res = await db.execute(select(Credential).where(Credential.id == cid))
        cred = res.scalar_one_or_none()
        if not cred:
            raise ValueError(f"Referenced SSH credential {cid} not found")
        if cred.kind != "ssh":
            raise ValueError(f"Credential '{cred.name}' is of kind '{cred.kind}', expected 'ssh'")
        payload = vault.decrypt_dict(cred.encrypted_payload, associated_data=cred.id)
        return cred, payload

    # Build final target hop if credential_id is an SSH credential
    next_jump_id = override_jumphost_id
    final_host_port: tuple[str, int] | None = None
    if credential_id:
        cred, payload = await _load_cred(credential_id)
        host = target_host or payload.get("host") or cred.metadata_json.get("host")
        if not host:
            raise ValueError(f"Target host not configured on target or SSH credential '{cred.name}'")
        port = int(target_port or payload.get("port") or cred.metadata_json.get("port") or 22)
        username = target_username or payload.get("username") or cred.metadata_json.get("username") or "root"
        final_host_port = (str(host).strip().lower(), port)
        hops_reversed.append(
            SSHHop(
                name=target_name,
                host=host,
                port=port,
                username=username,
                password=payload.get("password") or None,
                private_key=payload.get("private_key") or None,
                passphrase=payload.get("passphrase") or None,
                sudo_password=payload.get("sudo_password") or None,
                known_hosts_mode=payload.get("known_hosts_mode", "accept_new"),
                credential_id=cred.id,
            )
        )
        # If target explicitly specifies a jumphost override, start from it; otherwise follow credential's jumphost
        if override_jumphost_id:
            next_jump_id = override_jumphost_id
        else:
            visited_jumphosts.add(cred.id)
            next_jump_id = cred.jumphost_credential_id

    # Walk parent jumphosts from inner to outer
    while next_jump_id:
        if next_jump_id in visited_jumphosts:
            raise JumphostCycleError(f"Detected SSH jumphost cycle involving credential {next_jump_id}")
        if len(visited_jumphosts) >= MAX_JUMPHOST_HOPS:
            raise JumphostCycleError(f"SSH jumphost chain exceeds maximum of {MAX_JUMPHOST_HOPS} hops")
        visited_jumphosts.add(next_jump_id)

        jcred, jpayload = await _load_cred(next_jump_id)
        jhost = jpayload.get("host") or jcred.metadata_json.get("host")
        if not jhost:
            raise ValueError(f"Jumphost credential '{jcred.name}' is missing a host address")
        jport = int(jpayload.get("port") or jcred.metadata_json.get("port") or 22)

        # Reject jumping through the exact same host:port as the final target
        if final_host_port and (str(jhost).strip().lower(), jport) == final_host_port:
            raise JumphostCycleError(
                f"Target '{target_name}' and jumphost '{jcred.name}' point to the same address ({jhost}:{jport})"
            )

        hops_reversed.append(
            SSHHop(
                name=jcred.name,
                host=jhost,
                port=jport,
                username=jpayload.get("username") or jcred.metadata_json.get("username") or "root",
                password=jpayload.get("password") or None,
                private_key=jpayload.get("private_key") or None,
                passphrase=jpayload.get("passphrase") or None,
                sudo_password=jpayload.get("sudo_password") or None,
                known_hosts_mode=jpayload.get("known_hosts_mode", "accept_new"),
                credential_id=jcred.id,
            )
        )
        next_jump_id = jcred.jumphost_credential_id

    hops_reversed.reverse()
    return hops_reversed


async def describe_jumphost_chain(
    db: AsyncSession,
    start_jumphost_id: str | None,
) -> list[dict[str, Any]]:
    """Return non-sensitive hop descriptors (outermost -> innermost) for UI display."""
    visited: set[str] = set()
    chain_rev: list[dict[str, Any]] = []
    cid = start_jumphost_id
    while cid:
        if cid in visited or len(visited) >= MAX_JUMPHOST_HOPS:
            break
        visited.add(cid)
        res = await db.execute(select(Credential).where(Credential.id == cid))
        cred = res.scalar_one_or_none()
        if not cred:
            break
        meta = cred.metadata_json or {}
        chain_rev.append(
            {
                "id": cred.id,
                "name": cred.name,
                "host": meta.get("host", ""),
                "port": meta.get("port", 22),
                "username": meta.get("username", "root"),
            }
        )
        cid = cred.jumphost_credential_id
    chain_rev.reverse()
    return chain_rev


async def validate_no_jumphost_cycle(
    db: AsyncSession,
    credential_id: str | None,
    proposed_jumphost_id: str | None,
) -> None:
    """Ensure setting proposed_jumphost_id on credential_id does not introduce a cycle."""
    if not proposed_jumphost_id:
        return
    if credential_id and proposed_jumphost_id == credential_id:
        raise JumphostCycleError("A credential cannot reference itself as its own jumphost")
    visited: set[str] = {credential_id} if credential_id else set()
    cid: str | None = proposed_jumphost_id
    hops = 0
    while cid:
        if cid in visited:
            raise JumphostCycleError("Setting this jumphost would create a circular reference")
        hops += 1
        if hops > MAX_JUMPHOST_HOPS:
            raise JumphostCycleError(f"Jumphost chain cannot exceed {MAX_JUMPHOST_HOPS} hops")
        visited.add(cid)
        res = await db.execute(select(Credential).where(Credential.id == cid))
        cred = res.scalar_one_or_none()
        if not cred:
            raise ValueError(f"Jumphost credential '{cid}' does not exist")
        if cred.kind != "ssh":
            raise ValueError(f"Jumphost credential '{cred.name}' must be of kind 'ssh'")
        cid = cred.jumphost_credential_id


class SSHTransportManager:
    """Async context manager maintaining a multi-hop AsyncSSH connection."""

    def __init__(self, hops: list[SSHHop]) -> None:
        if not hops:
            raise ValueError("SSHTransportManager requires at least one SSHHop")
        self.hops = hops
        self._exit_stack: AsyncExitStack | None = None
        self._connections: list[asyncssh.SSHClientConnection] = []
        self.hop_diagnostics: list[HopDiagnosticResult] = []
        self._sudo_mode: str | None = None  # None | "nopasswd" | "password"

    @property
    def target_hop(self) -> SSHHop:
        return self.hops[-1]

    @property
    def connection(self) -> asyncssh.SSHClientConnection:
        if not self._connections:
            raise RuntimeError("SSHTransportManager is not connected")
        return self._connections[-1]

    async def __aenter__(self) -> "SSHTransportManager":
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def connect(self) -> list[HopDiagnosticResult]:
        self._exit_stack = AsyncExitStack()
        self._connections = []
        self.hop_diagnostics = []

        parent_conn: asyncssh.SSHClientConnection | None = None
        try:
            for hop in self.hops:
                t0 = time.perf_counter()
                try:
                    client_keys = _parse_client_keys(hop)
                    connect_kwargs: dict[str, Any] = {
                        "host": hop.host,
                        "port": hop.port,
                        "username": hop.username,
                        "known_hosts": await resolve_known_hosts(
                            hop.host, hop.port, hop.known_hosts_mode, tunnel=parent_conn
                        ),
                        "connect_timeout": hop.timeout,
                        "login_timeout": hop.timeout,
                    }
                    if client_keys is not None:
                        connect_kwargs["client_keys"] = client_keys
                    if hop.password is not None:
                        connect_kwargs["password"] = hop.password
                    if parent_conn is not None:
                        connect_kwargs["tunnel"] = parent_conn

                    conn = await self._exit_stack.enter_async_context(asyncssh.connect(**connect_kwargs))
                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                    self._connections.append(conn)
                    self.hop_diagnostics.append(
                        HopDiagnosticResult(
                            name=hop.name,
                            host=hop.host,
                            port=hop.port,
                            ok=True,
                            latency_ms=elapsed_ms,
                        )
                    )
                    parent_conn = conn
                except Exception as exc:
                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                    self.hop_diagnostics.append(
                        HopDiagnosticResult(
                            name=hop.name,
                            host=hop.host,
                            port=hop.port,
                            ok=False,
                            latency_ms=elapsed_ms,
                            error=str(exc),
                        )
                    )
                    await self.close()
                    raise
        except Exception:
            raise
        return self.hop_diagnostics

    async def close(self) -> None:
        if self._exit_stack is not None:
            await self._exit_stack.aclose()
            self._exit_stack = None
        self._connections = []

    async def run(
        self,
        command: str,
        *,
        timeout: int = 120,
        sudo: bool = False,
        stream_callback: StreamCallback | None = None,
    ) -> CommandResult:
        """Execute a command on the final hop with optional live chunk streaming."""
        t0 = time.perf_counter()
        exec_cmd = command
        stdin_data: str | None = None

        if sudo and self.target_hop.username != "root":
            sudo_pw = self.target_hop.sudo_password
            if sudo_pw:
                exec_cmd = f"sudo -S -p '' bash -lc {shlex.quote(command)}"
                stdin_data = f"{sudo_pw}\n"
            elif self.target_hop.password:
                # Probe once per session whether NOPASSWD sudo works; if a password is required,
                # automatically use the saved SSH login password for `sudo -S`.
                if self._sudo_mode is None:
                    try:
                        probe = await asyncio.wait_for(
                            self.connection.run("sudo -n true", check=False),
                            timeout=10,
                        )
                        self._sudo_mode = "nopasswd" if probe.exit_status == 0 else "password"
                    except Exception:
                        self._sudo_mode = "password"
                if self._sudo_mode == "password":
                    exec_cmd = f"sudo -S -p '' bash -lc {shlex.quote(command)}"
                    stdin_data = f"{self.target_hop.password}\n"
                else:
                    exec_cmd = f"sudo -n bash -lc {shlex.quote(command)}"
            else:
                exec_cmd = f"sudo -n bash -lc {shlex.quote(command)}"

        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []

        async def _emit(stream_name: str, chunk: str) -> None:
            if not stream_callback or not chunk:
                return
            maybe = stream_callback(stream_name, chunk)
            if asyncio.iscoroutine(maybe):
                await maybe

        async def _pump(reader: Any, sink: list[str], stream_name: str) -> None:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                sink.append(data)
                await _emit(stream_name, data)

        process = await self.connection.create_process(exec_cmd, encoding="utf-8", errors="replace")
        try:
            if stdin_data:
                process.stdin.write(stdin_data)
                process.stdin.write_eof()

            await asyncio.wait_for(
                asyncio.gather(
                    _pump(process.stdout, stdout_chunks, "stdout"),
                    _pump(process.stderr, stderr_chunks, "stderr"),
                    process.wait(),
                ),
                timeout=timeout,
            )
            exit_code = process.exit_status if process.exit_status is not None else -1
        except asyncio.TimeoutError:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except Exception:
                process.kill()
            stderr_chunks.append(f"\n[Timed out after {timeout}s]")
            exit_code = 124

        duration_ms = round((time.perf_counter() - t0) * 1000, 1)
        return CommandResult(
            command=command,
            exit_code=exit_code,
            stdout="".join(stdout_chunks),
            stderr="".join(stderr_chunks),
            duration_ms=duration_ms,
        )

    async def read_file(self, path: str, *, max_bytes: int = 512_000, sudo: bool = False) -> str:
        res = await self.run(f"head -c {max_bytes} {shlex.quote(path)}", sudo=sudo, timeout=30)
        if not res.ok:
            raise RuntimeError(f"Failed to read {path}: {res.stderr or res.stdout}")
        return res.stdout

    async def write_file(self, path: str, content: str, *, sudo: bool = False) -> None:
        # Use base64 over stdin/shell to avoid quoting/newline corruption
        import base64

        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        cmd = f"printf %s {shlex.quote(encoded)} | base64 -d > {shlex.quote(path)}"
        res = await self.run(cmd, sudo=sudo, timeout=30)
        if not res.ok:
            raise RuntimeError(f"Failed to write {path}: {res.stderr or res.stdout}")

    @asynccontextmanager
    async def forward_local_tcp(self, remote_host: str, remote_port: int):
        """Open a local ephemeral TCP port forwarded through the entire SSH hop chain."""
        listener = await self.connection.forward_local_port(
            "127.0.0.1",
            0,
            remote_host,
            remote_port,
        )
        local_port = listener.get_port()
        try:
            yield ("127.0.0.1", local_port)
        finally:
            listener.close()
            await listener.wait_closed()
