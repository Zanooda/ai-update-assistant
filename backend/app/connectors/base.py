"""Base connector interface and plugin registry for heterogeneous infrastructure targets."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.vault import CredentialVault
from app.models.models import Target
from app.transports.ssh import CommandResult, HopDiagnosticResult, StreamCallback


@dataclass
class DiscoveredSoftware:
    name: str
    version: str
    ecosystem: str = ""
    source_type: str = "os_package"
    available_version: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class InventorySnapshot:
    os_info: dict[str, Any] = field(default_factory=dict)
    items: list[DiscoveredSoftware] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class ConnectionCheckResult:
    ok: bool
    message: str
    latency_ms: float | None = None
    hops: list[HopDiagnosticResult] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class HealthCheckResult:
    healthy: bool
    summary: str
    checks: list[dict[str, Any]] = field(default_factory=list)


class BaseConnector(ABC):
    """Abstract plugin contract implemented by every target type."""

    target_type: str = ""

    def __init__(self, target: Target, db: AsyncSession, vault: CredentialVault) -> None:
        self.target = target
        self.db = db
        self.vault = vault

    @abstractmethod
    async def test_connection(self) -> ConnectionCheckResult:
        """Verify reachability across all hops/transports and return diagnostic metadata."""

    @abstractmethod
    async def collect_inventory(self) -> InventorySnapshot:
        """Discover installed software, containers, Helm charts, workloads, and OS details."""

    @abstractmethod
    async def execute_command(
        self,
        command: str,
        *,
        timeout: int = 120,
        sudo: bool = False,
        stream_callback: StreamCallback | None = None,
    ) -> CommandResult:
        """Execute a diagnostic or remediation command on this target."""

    async def read_file(self, path: str, *, sudo: bool = False) -> str:
        res = await self.execute_command(f"cat {path}", sudo=sudo, timeout=30)
        if not res.ok:
            raise RuntimeError(res.stderr or res.stdout)
        return res.stdout

    async def write_file(self, path: str, content: str, *, sudo: bool = False) -> None:
        raise NotImplementedError(f"write_file is not supported for connector '{self.target_type}'")

    @abstractmethod
    async def check_health(self, services: list[str] | None = None) -> HealthCheckResult:
        """Run health checks appropriate to this target type."""

    async def run_custom_health_probes(self) -> list[dict[str, Any]]:
        """Execute user-defined HTTP or shell smoke probes attached to this target."""
        probes = self.target.health_probes_json or []
        results: list[dict[str, Any]] = []
        if not probes:
            return results

        async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as client:
            for probe in probes:
                if not isinstance(probe, dict):
                    continue
                pname = str(probe.get("name") or probe.get("url") or probe.get("command") or "probe")
                ptype = str(probe.get("type") or "http").lower()
                if ptype == "http":
                    url = str(probe.get("url") or "")
                    expected = int(probe.get("expected_status") or 200)
                    contains = str(probe.get("contains") or "")
                    try:
                        r = await client.get(url)
                        ok = r.status_code == expected and (not contains or contains in r.text)
                        results.append(
                            {
                                "name": f"probe:{pname}",
                                "ok": ok,
                                "details": f"HTTP {r.status_code} (expected {expected})",
                            }
                        )
                    except Exception as exc:
                        results.append({"name": f"probe:{pname}", "ok": False, "details": str(exc)})
                elif ptype == "command":
                    cmd = str(probe.get("command") or "")
                    try:
                        cres = await self.execute_command(cmd, timeout=25)
                        results.append(
                            {
                                "name": f"probe:{pname}",
                                "ok": cres.ok,
                                "details": cres.combined_output[:300] or f"exit={cres.exit_code}",
                            }
                        )
                    except Exception as exc:
                        results.append({"name": f"probe:{pname}", "ok": False, "details": str(exc)})
        return results

    @abstractmethod
    def build_agent_context(self) -> str:
        """Return concise target environment context to ground the AI upgrade agent."""


class ConnectorRegistry:
    """Registry mapping target_type strings to BaseConnector subclasses."""

    _registry: dict[str, type[BaseConnector]] = {}

    @classmethod
    def register(cls, connector_cls: type[BaseConnector]) -> type[BaseConnector]:
        if not connector_cls.target_type:
            raise ValueError("Connector class must define target_type")
        cls._registry[connector_cls.target_type] = connector_cls
        return connector_cls

    @classmethod
    def create(cls, target: Target, db: AsyncSession, vault: CredentialVault) -> BaseConnector:
        connector_cls = cls._registry.get(target.target_type)
        if not connector_cls:
            raise ValueError(f"Unsupported target type: {target.target_type}")
        return connector_cls(target=target, db=db, vault=vault)

    @classmethod
    def available_types(cls) -> list[str]:
        return sorted(cls._registry.keys())
