"""Docker & Docker Compose host connector (works over direct SSH or multi-hop SSH jumphost)."""

from __future__ import annotations

import json
import time
from typing import Any

from app.connectors.base import (
    BaseConnector,
    ConnectionCheckResult,
    ConnectorRegistry,
    DiscoveredSoftware,
    HealthCheckResult,
    InventorySnapshot,
)
from app.connectors.registry_updates import enrich_container_image_updates
from app.transports.ssh import CommandResult, SSHHop, SSHTransportManager, StreamCallback, resolve_ssh_hop_chain


def parse_docker_inventory(
    containers_json_lines: str,
    compose_json: str,
) -> list[DiscoveredSoftware]:
    items: list[DiscoveredSoftware] = []

    # Parse compose stacks
    if compose_json.strip():
        try:
            stacks = json.loads(compose_json)
            if isinstance(stacks, list):
                for st in stacks:
                    items.append(
                        DiscoveredSoftware(
                            name=st.get("Name", "unknown-stack"),
                            version=st.get("Status", ""),
                            ecosystem="DockerCompose",
                            source_type="docker_compose",
                            metadata={
                                "config_files": st.get("ConfigFiles", ""),
                                "status": st.get("Status", ""),
                            },
                        )
                    )
        except json.JSONDecodeError:
            pass

    # Parse inspected containers (JSON array or newline-delimited JSON)
    raw_containers: list[dict[str, Any]] = []
    stripped = containers_json_lines.strip()
    if stripped:
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                raw_containers = parsed
            elif isinstance(parsed, dict):
                raw_containers = [parsed]
        except json.JSONDecodeError:
            for line in stripped.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        raw_containers.append(obj)
                except json.JSONDecodeError:
                    continue

    for c in raw_containers:
        cfg = c.get("Config") or {}
        labels = cfg.get("Labels") or {}
        state = c.get("State") or {}
        image_ref = cfg.get("Image") or c.get("Image") or ""
        name = (c.get("Name") or "").lstrip("/") or c.get("Id", "")[:12]

        # Split image:tag cleanly
        img_name, img_tag = image_ref, "latest"
        if ":" in image_ref and "/" not in image_ref.rsplit(":", 1)[1]:
            img_name, img_tag = image_ref.rsplit(":", 1)

        items.append(
            DiscoveredSoftware(
                name=img_name or name,
                version=img_tag,
                ecosystem="DockerImage",
                source_type="docker_container",
                metadata={
                    "container_id": (c.get("Id") or "")[:12],
                    "container_name": name,
                    "image": image_ref,
                    "image_id": c.get("Image", ""),
                    "status": state.get("Status", ""),
                    "running": bool(state.get("Running", False)),
                    "restart_count": c.get("RestartCount", 0),
                    "health": (state.get("Health") or {}).get("Status"),
                    "compose_project": labels.get("com.docker.compose.project"),
                    "compose_service": labels.get("com.docker.compose.service"),
                    "compose_config_files": labels.get("com.docker.compose.project.config_files"),
                    "compose_working_dir": labels.get("com.docker.compose.project.working_dir"),
                    "mounts": [
                        {"type": m.get("Type"), "name": m.get("Name"), "source": m.get("Source"), "dest": m.get("Destination")}
                        for m in (c.get("Mounts") or [])
                    ],
                },
            )
        )

    return items


@ConnectorRegistry.register
class DockerHostConnector(BaseConnector):
    target_type = "docker_host"

    async def _resolve_hops(self) -> list[SSHHop]:
        cfg = self.target.connection_config_json or {}
        hops = await resolve_ssh_hop_chain(
            self.db,
            self.vault,
            self.target.credential_id,
            target_host=cfg.get("host"),
            target_port=cfg.get("port"),
            target_username=cfg.get("username"),
            override_jumphost_id=self.target.jumphost_credential_id,
            target_name=self.target.name,
        )
        if not hops:
            raise ValueError("No SSH credential assigned to this Docker target — edit the target and select an SSH credential.")
        return hops

    async def _detect_docker_sudo(self, ssh: SSHTransportManager) -> tuple[bool, CommandResult]:
        """Detect whether `docker` works directly or requires `sudo` on this host."""
        res = await ssh.run("docker version --format '{{.Server.Version}}'", timeout=20, sudo=False)
        if res.ok and res.stdout.strip():
            return False, res
        sudo_res = await ssh.run("docker version --format '{{.Server.Version}}'", timeout=20, sudo=True)
        if sudo_res.ok and sudo_res.stdout.strip():
            return True, sudo_res
        # Return whichever error is more informative (prefer direct permission error if sudo also failed)
        return False, res if (res.stderr or res.stdout) else sudo_res

    async def test_connection(self) -> ConnectionCheckResult:
        t0 = time.perf_counter()
        try:
            hops = await self._resolve_hops()
        except Exception as exc:
            return ConnectionCheckResult(ok=False, message=f"Docker SSH config error: {exc}")

        mgr = SSHTransportManager(hops)
        try:
            async with mgr:
                use_sudo, ver_res = await self._detect_docker_sudo(mgr)
                latency = round((time.perf_counter() - t0) * 1000, 1)
                if not ver_res.ok or not ver_res.stdout.strip():
                    return ConnectionCheckResult(
                        ok=False,
                        message=f"SSH succeeded but docker daemon unreachable: {(ver_res.stderr or ver_res.stdout).strip()}",
                        latency_ms=latency,
                        hops=mgr.hop_diagnostics,
                    )
                docker_ver = ver_res.stdout.strip().splitlines()[0]
                comp_res = await mgr.run("docker compose version --short 2>/dev/null || true", timeout=15, sudo=use_sudo)
                compose_ver = comp_res.stdout.strip().splitlines()[0] if comp_res.stdout.strip() else ""
                sudo_note = " (via sudo)" if use_sudo else ""
                return ConnectionCheckResult(
                    ok=True,
                    message=f"Connected to Docker {docker_ver}{sudo_note} via {len(hops)} hop(s)",
                    latency_ms=latency,
                    hops=mgr.hop_diagnostics,
                    details={
                        "docker_version": docker_ver,
                        "compose_version": compose_ver,
                        "docker_requires_sudo": use_sudo,
                        "hop_count": len(hops),
                    },
                )
        except Exception as exc:
            latency = round((time.perf_counter() - t0) * 1000, 1)
            return ConnectionCheckResult(
                ok=False,
                message=f"Connection failed: {exc}",
                latency_ms=latency,
                hops=mgr.hop_diagnostics,
            )

    async def collect_inventory(self) -> InventorySnapshot:
        hops = await self._resolve_hops()
        async with SSHTransportManager(hops) as ssh:
            use_sudo, ver_res = await self._detect_docker_sudo(ssh)
            if not ver_res.ok or not ver_res.stdout.strip():
                raise RuntimeError(
                    f"Docker daemon unreachable on {self.target.name}: {(ver_res.stderr or ver_res.stdout).strip()}"
                )

            info_res = await ssh.run(
                "docker info --format '{{json .}}' 2>/dev/null || true",
                timeout=20,
                sudo=use_sudo,
            )
            docker_info: dict[str, Any] = {}
            try:
                raw_info = json.loads(info_res.stdout)
                docker_info = {
                    "hostname": raw_info.get("Name", ""),
                    "docker_version": raw_info.get("ServerVersion", ""),
                    "os": raw_info.get("OperatingSystem", ""),
                    "kernel": raw_info.get("KernelVersion", ""),
                    "containers_running": raw_info.get("ContainersRunning", 0),
                    "containers_stopped": raw_info.get("ContainersStopped", 0),
                    "docker_requires_sudo": use_sudo,
                    "pretty_name": f"Docker {raw_info.get('ServerVersion', '')} on {raw_info.get('OperatingSystem', 'Linux')}",
                }
            except Exception:
                docker_info = {"pretty_name": "Docker Host", "docker_requires_sudo": use_sudo}

            ids_res = await ssh.run("docker ps -aq", timeout=20, sudo=use_sudo)
            cids = [ln.strip() for ln in ids_res.stdout.splitlines() if ln.strip()]
            containers_raw = "[]"
            if cids:
                insp_res = await ssh.run(f"docker inspect {' '.join(cids)}", timeout=45, sudo=use_sudo)
                if insp_res.ok:
                    containers_raw = insp_res.stdout

            compose_res = await ssh.run(
                "docker compose ls --format json 2>/dev/null || echo '[]'",
                timeout=20,
                sudo=use_sudo,
            )
            items = parse_docker_inventory(containers_raw, compose_res.stdout)
            await enrich_container_image_updates(items)
            return InventorySnapshot(os_info=docker_info, items=items)

    async def execute_command(
        self,
        command: str,
        *,
        timeout: int = 180,
        sudo: bool = False,
        stream_callback: StreamCallback | None = None,
    ) -> CommandResult:
        hops = await self._resolve_hops()
        async with SSHTransportManager(hops) as ssh:
            return await ssh.run(command, timeout=timeout, sudo=sudo, stream_callback=stream_callback)

    async def read_file(self, path: str, *, sudo: bool = False) -> str:
        hops = await self._resolve_hops()
        async with SSHTransportManager(hops) as ssh:
            return await ssh.read_file(path, sudo=sudo)

    async def write_file(self, path: str, content: str, *, sudo: bool = False) -> None:
        hops = await self._resolve_hops()
        async with SSHTransportManager(hops) as ssh:
            await ssh.write_file(path, content, sudo=sudo)

    async def check_health(self, services: list[str] | None = None) -> HealthCheckResult:
        hops = await self._resolve_hops()
        checks: list[dict[str, Any]] = []
        all_ok = True
        async with SSHTransportManager(hops) as ssh:
            use_sudo, _ = await self._detect_docker_sudo(ssh)
            res = await ssh.run(
                "docker ps -a --format '{{.Names}}\\t{{.Status}}' 2>/dev/null",
                timeout=20,
                sudo=use_sudo,
            )
            for line in res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) < 2:
                    continue
                cname, status_str = parts[0], parts[1]
                if services and cname not in services:
                    continue
                unhealthy = "unhealthy" in status_str.lower() or status_str.lower().startswith("restarting")
                exited_err = "exited (" in status_str.lower() and "exited (0)" not in status_str.lower()
                ok = not (unhealthy or exited_err)
                checks.append({"name": f"container:{cname}", "ok": ok, "details": status_str})
                if not ok:
                    all_ok = False

        custom = await self.run_custom_health_probes()
        checks.extend(custom)
        if any(not c["ok"] for c in custom):
            all_ok = False

        summary = "All containers healthy" if all_ok else "One or more containers/probes failed"
        return HealthCheckResult(healthy=all_ok, summary=summary, checks=checks)

    def build_agent_context(self) -> str:
        info = self.target.os_info_json or {}
        sudo_tip = (
            " NOTE: The SSH user requires `sudo=true` to access the Docker daemon socket on this host."
            if info.get("docker_requires_sudo")
            else ""
        )
        return (
            f"Target '{self.target.name}' (type: docker_host)\n"
            f"Docker Engine: {info.get('docker_version', 'unknown')} on {info.get('os', 'Linux')}\n"
            f"Containers running: {info.get('containers_running', '?')} | stopped: {info.get('containers_stopped', '?')}\n"
            f"Tip: ALWAYS investigate how each container is deployed first (`docker inspect` labels, compose files, sibling `.env` files, systemd units, Portainer/Dockge, or Git repos). "
            f"For Compose-managed services, update image tags in the compose/`.env` file and run `docker compose pull && docker compose up -d` (never replace Compose-managed containers with raw `docker run`). "
            f"Always check `docker ps` and `docker logs --tail 50 <container>` after restarting.{sudo_tip}"
        )
