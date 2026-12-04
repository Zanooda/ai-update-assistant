"""Tests for Linux SSH, Docker, and Kubernetes/Helm inventory parsers."""

import json

import pytest

from app.connectors.docker_host import parse_docker_inventory
from app.connectors.kubernetes import parse_helm_releases, parse_k8s_workloads
from app.connectors.linux_ssh import (
    map_osv_ecosystem,
    parse_apk_output,
    parse_dpkg_output,
    parse_os_release,
    parse_rpm_output,
)


def test_linux_dpkg_and_ecosystem_parsing():
    os_rel = parse_os_release('ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"')
    eco = map_osv_ecosystem(os_rel, "apt-get")
    assert eco == "Debian:12"

    dpkg_raw = (
        "openssl\t3.0.11-1~deb12u2\tinstall ok installed\tamd64\topenssl\n"
        "libssl3\t3.0.11-1~deb12u2\tinstall ok installed\tamd64\topenssl\n"
        "removed-pkg\t1.0\tdeinstall ok config-files\tamd64\tremoved-pkg\n"
    )
    upg_raw = "Listing...\nopenssl/bookworm-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.11-1~deb12u2]\n"
    items = parse_dpkg_output(dpkg_raw, upg_raw, eco)
    assert len(items) == 2
    openssl = next(i for i in items if i.name == "openssl")
    assert openssl.available_version == "3.0.15-1~deb12u1"
    assert openssl.metadata["source_package"] == "openssl"


def test_linux_rpm_and_apk_parsing():
    rpm_items = parse_rpm_output(
        "curl\t7.76.1-26.el9\tx86_64\ngpg-pubkey\t1234\t(none)\n",
        "curl.x86_64 7.76.1-29.el9 baseos\n",
        "Rocky Linux:9",
    )
    assert len(rpm_items) == 1
    assert rpm_items[0].available_version == "7.76.1-29.el9"

    apk_items = parse_apk_output("busybox-1.36.1-r15\nopenssl-3.1.4-r5\n", "openssl-3.1.4-r5 < 3.1.6-r0\n", "Alpine:v3.19")
    assert len(apk_items) == 2
    assert next(i for i in apk_items if i.name == "openssl").available_version == "3.1.6-r0"


def test_docker_inventory_parsing():
    containers = json.dumps(
        [
            {
                "Id": "abc123456789def",
                "Name": "/web-proxy",
                "Image": "sha256:deadbeef",
                "RestartCount": 0,
                "Config": {
                    "Image": "nginx:1.25.3-alpine",
                    "Labels": {
                        "com.docker.compose.project": "edge",
                        "com.docker.compose.service": "proxy",
                        "com.docker.compose.project.config_files": "/opt/edge/docker-compose.yml",
                    },
                },
                "State": {"Status": "running", "Running": True, "Health": {"Status": "healthy"}},
                "Mounts": [{"Type": "volume", "Name": "edge_certs", "Source": "/var/lib/docker/...", "Destination": "/etc/certs"}],
            }
        ]
    )
    compose = json.dumps([{"Name": "edge", "Status": "running(1)", "ConfigFiles": "/opt/edge/docker-compose.yml"}])
    items = parse_docker_inventory(containers, compose)
    assert len(items) == 2
    c_item = next(i for i in items if i.source_type == "docker_container")
    assert c_item.name == "nginx"
    assert c_item.version == "1.25.3-alpine"
    assert c_item.metadata["compose_project"] == "edge"


def test_k8s_helm_and_manual_workloads_parsing():
    helm_json = json.dumps(
        [
            {
                "name": "ingress-nginx",
                "namespace": "ingress",
                "revision": "4",
                "status": "deployed",
                "chart": "ingress-nginx-4.9.0",
                "app_version": "1.9.5",
            }
        ]
    )
    helm_items = parse_helm_releases(helm_json)
    assert len(helm_items) == 1
    assert helm_items[0].name == "ingress/ingress-nginx"
    assert helm_items[0].metadata["revision"] == "4"
    assert helm_items[0].metadata["chart_version"] == "4.9.0"

    wl_json = json.dumps(
        {
            "items": [
                {
                    "kind": "Deployment",
                    "metadata": {"name": "manual-api", "namespace": "prod", "labels": {"app": "api"}},
                    "spec": {
                        "template": {
                            "spec": {
                                "containers": [{"name": "api", "image": "ghcr.io/org/api:2.1.0"}]
                            }
                        }
                    },
                },
                {
                    "kind": "Deployment",
                    "metadata": {
                        "name": "nginx-ctrl",
                        "namespace": "ingress",
                        "labels": {"app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": "ingress-nginx"},
                    },
                    "spec": {
                        "template": {
                            "spec": {
                                "containers": [{"name": "controller", "image": "registry.k8s.io/ingress-nginx/controller:v1.9.5"}]
                            }
                        }
                    },
                },
            ]
        }
    )
    wl_items = parse_k8s_workloads(wl_json)
    assert len(wl_items) == 2
    manual = next(w for w in wl_items if w.metadata["workload_name"] == "manual-api")
    helm_wl = next(w for w in wl_items if w.metadata["workload_name"] == "nginx-ctrl")
    assert manual.metadata["managed_by"] == "manual"
    assert helm_wl.metadata["managed_by"] == "helm"

    from app.connectors.kubernetes import attach_pods_to_k8s_workloads

    pods_json = json.dumps(
        {
            "items": [
                {
                    "metadata": {
                        "name": "manual-api-7f8d9c-abc12",
                        "namespace": "prod",
                        "ownerReferences": [{"kind": "ReplicaSet", "name": "manual-api-7f8d9c"}],
                    },
                    "spec": {"containers": [{"name": "api", "image": "ghcr.io/org/api:2.1.0"}]},
                    "status": {"phase": "Running"},
                },
                {
                    "metadata": {
                        "name": "manual-api-old-completed",
                        "namespace": "prod",
                        "ownerReferences": [{"kind": "ReplicaSet", "name": "manual-api-old"}],
                    },
                    "spec": {"containers": [{"name": "api", "image": "ghcr.io/org/api:2.1.0"}]},
                    "status": {"phase": "Succeeded"},
                },
                {
                    "metadata": {"name": "debug-standalone", "namespace": "ops"},
                    "spec": {"containers": [{"name": "curl", "image": "curlimages/curl:8.10.0"}]},
                    "status": {"phase": "Running"},
                },
            ]
        }
    )
    enriched = attach_pods_to_k8s_workloads(wl_items, pods_json)
    assert len(enriched) == 3
    manual2 = next(w for w in enriched if w.metadata["workload_name"] == "manual-api")
    assert manual2.metadata["pod_names"] == ["manual-api-7f8d9c-abc12"]
    standalone = next(w for w in enriched if w.metadata["kind"] == "Pod")
    assert standalone.metadata["namespace"] == "ops"
    assert standalone.metadata["pod_names"] == ["debug-standalone"]


@pytest.mark.asyncio
async def test_docker_host_connector_falls_back_to_sudo_on_socket_permission_denied(monkeypatch):
    """When the SSH user isn't in the docker group, DockerHostConnector automatically retries with sudo=True."""
    from types import SimpleNamespace

    from app.connectors import docker_host as dh
    from app.transports.ssh import CommandResult

    calls: list[tuple[str, bool]] = []

    class FakeSSH:
        def __init__(self, hops):
            self.hop_diagnostics = []

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def run(self, command: str, timeout: int = 20, sudo: bool = False, **kwargs):
            calls.append((command, sudo))
            if not sudo:
                return CommandResult(
                    command=command,
                    exit_code=1,
                    stdout="",
                    stderr="permission denied while trying to connect to the docker API at unix:///var/run/docker.sock",
                    duration_ms=1.0,
                )
            if "docker version" in command:
                return CommandResult(command=command, exit_code=0, stdout="27.3.1\n", stderr="", duration_ms=1.0)
            if "docker info" in command:
                return CommandResult(
                    command=command,
                    exit_code=0,
                    stdout=json.dumps({"Name": "docker-01", "ServerVersion": "27.3.1", "OperatingSystem": "Ubuntu 24.04", "ContainersRunning": 1}),
                    stderr="",
                    duration_ms=1.0,
                )
            if "docker ps -aq" in command:
                return CommandResult(command=command, exit_code=0, stdout="abc123def456\n", stderr="", duration_ms=1.0)
            if "docker inspect" in command:
                return CommandResult(
                    command=command,
                    exit_code=0,
                    stdout=json.dumps([{"Id": "abc123def456", "Name": "/web", "Config": {"Image": "nginx:1.27"}, "State": {"Status": "running", "Running": True}}]),
                    stderr="",
                    duration_ms=1.0,
                )
            if "docker compose ls" in command:
                return CommandResult(command=command, exit_code=0, stdout="[]", stderr="", duration_ms=1.0)
            return CommandResult(command=command, exit_code=0, stdout="", stderr="", duration_ms=1.0)

    async def _noop_enrich(items):
        return None

    monkeypatch.setattr(dh, "SSHTransportManager", FakeSSH)
    monkeypatch.setattr(dh, "enrich_container_image_updates", _noop_enrich)

    target = SimpleNamespace(name="docker-01", connection_config_json={}, credential_id="c1", jumphost_credential_id=None, os_info_json={})
    conn = dh.DockerHostConnector(target=target, db=None, vault=None)

    async def _fake_hops():
        return [SimpleNamespace(host="10.0.0.5")]

    monkeypatch.setattr(conn, "_resolve_hops", _fake_hops)

    snap = await conn.collect_inventory()
    assert snap.os_info["docker_version"] == "27.3.1"
    assert snap.os_info["docker_requires_sudo"] is True
    assert len(snap.items) == 1
    assert snap.items[0].name == "nginx"
    assert snap.items[0].version == "1.27"
    assert any(cmd == "docker ps -aq" and sudo is True for cmd, sudo in calls)
