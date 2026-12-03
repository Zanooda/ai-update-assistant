"""Connectors package — imports all built-in connectors so they self-register."""

from app.connectors.base import (
    BaseConnector,
    ConnectionCheckResult,
    ConnectorRegistry,
    DiscoveredSoftware,
    HealthCheckResult,
    InventorySnapshot,
)
from app.connectors.docker_host import DockerHostConnector
from app.connectors.kubernetes import KubernetesConnector
from app.connectors.linux_ssh import LinuxSSHConnector

__all__ = [
    "BaseConnector",
    "ConnectionCheckResult",
    "ConnectorRegistry",
    "DiscoveredSoftware",
    "DockerHostConnector",
    "HealthCheckResult",
    "InventorySnapshot",
    "KubernetesConnector",
    "LinuxSSHConnector",
]
