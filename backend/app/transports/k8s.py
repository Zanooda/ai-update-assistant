"""Kubernetes transport supporting direct kubeconfig, SSH-tunneled API server, and bastion CLI mode."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import os
from pathlib import Path
import shlex
import tempfile
import time
from typing import Any
from urllib.parse import urlparse, urlunparse

import yaml

from app.transports.ssh import CommandResult, HopDiagnosticResult, SSHHop, SSHTransportManager, StreamCallback


class K8sTransport:
    """Runs kubectl/helm commands against a cluster directly or via an SSH jumphost.

    Modes:
      - `direct`: Uses kubeconfig YAML locally with kubectl/helm.
      - `ssh_tunnel`: Forwards the kubeconfig API server endpoint through an SSH jumphost
        chain to 127.0.0.1:<ephemeral_port> and rewrites a temporary kubeconfig while
        preserving TLS server-name verification.
      - `ssh_bastion_cli`: Executes kubectl/helm directly on the SSH bastion/control-plane
        host (useful when cluster credentials or binaries already live on the bastion).
    """

    def __init__(
        self,
        *,
        mode: str = "direct",
        kubeconfig_yaml: str | None = None,
        context: str | None = None,
        ssh_hops: list[SSHHop] | None = None,
        bastion_kubeconfig_path: str | None = None,
    ) -> None:
        self.mode = mode
        self.kubeconfig_yaml = kubeconfig_yaml
        self.context = context
        self.ssh_hops = ssh_hops or []
        self.bastion_kubeconfig_path = bastion_kubeconfig_path

        self._exit_stack: AsyncExitStack | None = None
        self._ssh: SSHTransportManager | None = None
        self._temp_kubeconfig_path: Path | None = None
        self.hop_diagnostics: list[HopDiagnosticResult] = []

    async def __aenter__(self) -> "K8sTransport":
        self._exit_stack = AsyncExitStack()
        if self.mode == "ssh_bastion_cli":
            if not self.ssh_hops:
                raise ValueError("ssh_bastion_cli mode requires an SSH credential / jumphost chain")
            self._ssh = await self._exit_stack.enter_async_context(SSHTransportManager(self.ssh_hops))
            self.hop_diagnostics = list(self._ssh.hop_diagnostics)
            return self

        if not self.kubeconfig_yaml:
            raise ValueError("Kubeconfig YAML is required for direct or ssh_tunnel Kubernetes modes")

        kc_data = yaml.safe_load(self.kubeconfig_yaml)
        if not isinstance(kc_data, dict):
            raise ValueError("Invalid kubeconfig YAML")

        if self.mode == "ssh_tunnel":
            if not self.ssh_hops:
                raise ValueError("ssh_tunnel mode requires an SSH jumphost chain")
            self._ssh = await self._exit_stack.enter_async_context(SSHTransportManager(self.ssh_hops))
            self.hop_diagnostics = list(self._ssh.hop_diagnostics)

            # Rewrite active cluster server through local forwarded port
            kc_data = await self._tunnel_kubeconfig(kc_data)

        fd, tmp_name = tempfile.mkstemp(prefix="ua-kubeconfig-", suffix=".yaml")
        os.close(fd)
        tmp_path = Path(tmp_name)
        tmp_path.chmod(0o600)
        tmp_path.write_text(yaml.safe_dump(kc_data), encoding="utf-8")
        self._temp_kubeconfig_path = tmp_path
        self._exit_stack.callback(self._cleanup_temp_kubeconfig)
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._exit_stack is not None:
            await self._exit_stack.aclose()
            self._exit_stack = None
        self._ssh = None

    def _cleanup_temp_kubeconfig(self) -> None:
        if self._temp_kubeconfig_path and self._temp_kubeconfig_path.exists():
            try:
                self._temp_kubeconfig_path.unlink()
            except OSError:
                pass
            self._temp_kubeconfig_path = None

    async def _tunnel_kubeconfig(self, kc_data: dict[str, Any]) -> dict[str, Any]:
        assert self._ssh is not None and self._exit_stack is not None
        clusters = kc_data.get("clusters") or []
        if not clusters:
            raise ValueError("Kubeconfig contains no clusters")

        # Determine target cluster name from context or fallback to first cluster
        target_cluster_name: str | None = None
        ctx_name = self.context or kc_data.get("current-context")
        if ctx_name:
            for ctx_entry in kc_data.get("contexts") or []:
                if ctx_entry.get("name") == ctx_name:
                    target_cluster_name = (ctx_entry.get("context") or {}).get("cluster")
                    break

        for entry in clusters:
            if target_cluster_name and entry.get("name") != target_cluster_name:
                continue
            cluster_cfg = entry.get("cluster") or {}
            server_url = cluster_cfg.get("server")
            if not server_url:
                continue
            parsed = urlparse(server_url)
            remote_host = parsed.hostname
            remote_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if not remote_host:
                continue

            local_host, local_port = await self._exit_stack.enter_async_context(
                self._ssh.forward_local_tcp(remote_host, remote_port)
            )
            new_netloc = f"{local_host}:{local_port}"
            cluster_cfg["server"] = urlunparse(parsed._replace(netloc=new_netloc))
            # Preserve original hostname for TLS SNI / certificate verification
            if parsed.scheme == "https" and not cluster_cfg.get("tls-server-name"):
                cluster_cfg["tls-server-name"] = remote_host
            break

        return kc_data

    async def run_shell(
        self,
        command: str,
        *,
        timeout: int = 120,
        stream_callback: StreamCallback | None = None,
    ) -> CommandResult:
        """Run a kubectl/helm shell command using the active transport mode."""
        if self.mode == "ssh_bastion_cli":
            assert self._ssh is not None
            prefix = ""
            if self.bastion_kubeconfig_path:
                prefix += f"KUBECONFIG={shlex.quote(self.bastion_kubeconfig_path)} "
            if self.context:
                prefix += f"KUBECTL_CONTEXT={shlex.quote(self.context)} "
            return await self._ssh.run(f"{prefix}{command}", timeout=timeout, stream_callback=stream_callback)

        t0 = time.perf_counter()
        env = os.environ.copy()
        if self._temp_kubeconfig_path:
            env["KUBECONFIG"] = str(self._temp_kubeconfig_path)

        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )

        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []

        async def _emit(name: str, chunk: str) -> None:
            if not stream_callback or not chunk:
                return
            maybe = stream_callback(name, chunk)
            if asyncio.iscoroutine(maybe):
                await maybe

        async def _pump(stream: asyncio.StreamReader | None, sink: list[str], name: str) -> None:
            if stream is None:
                return
            while True:
                raw = await stream.read(4096)
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace")
                sink.append(text)
                await _emit(name, text)

        try:
            await asyncio.wait_for(
                asyncio.gather(
                    _pump(proc.stdout, stdout_chunks, "stdout"),
                    _pump(proc.stderr, stderr_chunks, "stderr"),
                    proc.wait(),
                ),
                timeout=timeout,
            )
            exit_code = proc.returncode if proc.returncode is not None else -1
        except asyncio.TimeoutError:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except Exception:
                proc.kill()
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
