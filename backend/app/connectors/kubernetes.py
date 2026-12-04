"""Kubernetes & Helm connector supporting direct kubeconfig, SSH-tunneled API, and bastion CLI."""

from __future__ import annotations

import json
import time
from typing import Any

from sqlalchemy import select

from app.connectors.base import (
    BaseConnector,
    ConnectionCheckResult,
    ConnectorRegistry,
    DiscoveredSoftware,
    HealthCheckResult,
    InventorySnapshot,
)
from app.connectors.registry_updates import enrich_container_image_updates
from app.models.models import Credential
from app.transports.k8s import K8sTransport
from app.transports.ssh import CommandResult, SSHHop, StreamCallback, resolve_ssh_hop_chain


def parse_helm_releases(raw_json: str) -> list[DiscoveredSoftware]:
    items: list[DiscoveredSoftware] = []
    if not raw_json.strip():
        return items
    try:
        releases = json.loads(raw_json)
    except json.JSONDecodeError:
        return items
    if not isinstance(releases, list):
        return items

    for rel in releases:
        chart_full = rel.get("chart", "")
        # chart format: <chart-name>-<chart-version>
        chart_name, chart_ver = chart_full, ""
        if "-" in chart_full:
            idx = chart_full.rfind("-")
            chart_name, chart_ver = chart_full[:idx], chart_full[idx + 1 :]
        items.append(
            DiscoveredSoftware(
                name=f"{rel.get('namespace', 'default')}/{rel.get('name', 'release')}",
                version=rel.get("app_version") or chart_ver,
                ecosystem="HelmChart",
                source_type="helm_release",
                metadata={
                    "release_name": rel.get("name", ""),
                    "namespace": rel.get("namespace", "default"),
                    "chart": chart_full,
                    "chart_name": chart_name,
                    "chart_version": chart_ver,
                    "app_version": rel.get("app_version", ""),
                    "revision": rel.get("revision", ""),
                    "status": rel.get("status", ""),
                    "updated": rel.get("updated", ""),
                },
            )
        )
    return items


def parse_k8s_workloads(raw_json: str) -> list[DiscoveredSoftware]:
    items: list[DiscoveredSoftware] = []
    if not raw_json.strip():
        return items
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return items

    for obj in data.get("items") or []:
        kind = obj.get("kind", "Workload")
        meta = obj.get("metadata") or {}
        labels = meta.get("labels") or {}
        ns = meta.get("namespace", "default")
        wname = meta.get("name", "unknown")
        managed_by_helm = (
            labels.get("app.kubernetes.io/managed-by") == "Helm"
            or "meta.helm.sh/release-name" in (meta.get("annotations") or {})
        )

        # Extract pod template containers (CronJob wraps pod template inside jobTemplate)
        spec = obj.get("spec") or {}
        if kind == "CronJob":
            pod_spec = (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
        else:
            pod_spec = (spec.get("template") or {}).get("spec") or {}

        containers = (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or [])
        for c in containers:
            image = c.get("image", "")
            img_name, img_tag = image, "latest"
            if ":" in image and "/" not in image.rsplit(":", 1)[1]:
                img_name, img_tag = image.rsplit(":", 1)
            items.append(
                DiscoveredSoftware(
                    name=img_name or f"{ns}/{wname}/{c.get('name', '')}",
                    version=img_tag,
                    ecosystem="DockerImage",
                    source_type="k8s_workload",
                    metadata={
                        "kind": kind,
                        "namespace": ns,
                        "workload_name": wname,
                        "pod_names": [],
                        "container_name": c.get("name", ""),
                        "image": image,
                        "managed_by": "helm" if managed_by_helm else "manual",
                        "helm_release": (meta.get("annotations") or {}).get("meta.helm.sh/release-name")
                        or labels.get("app.kubernetes.io/instance"),
                    },
                )
            )
    return items


def attach_pods_to_k8s_workloads(
    workloads: list[DiscoveredSoftware], pods_raw_json: str
) -> list[DiscoveredSoftware]:
    """Attach active running Pod names to matching k8s_workload items and discover standalone Pods."""
    if not pods_raw_json.strip():
        return workloads
    try:
        data = json.loads(pods_raw_json)
    except json.JSONDecodeError:
        return workloads

    # Index workloads by (namespace, kind, workload_name) for fast matching
    by_ns: dict[str, list[DiscoveredSoftware]] = {}
    for w in workloads:
        if w.source_type == "k8s_workload":
            ns = str(w.metadata.get("namespace") or "default")
            by_ns.setdefault(ns, []).append(w)

    standalone_items: list[DiscoveredSoftware] = []

    for pod in data.get("items") or []:
        phase = str((pod.get("status") or {}).get("phase") or "")
        if phase in ("Succeeded", "Failed"):
            continue
        meta = pod.get("metadata") or {}
        ns = str(meta.get("namespace") or "default")
        pod_name = str(meta.get("name") or "")
        if not pod_name:
            continue
        owners = meta.get("ownerReferences") or []
        spec = pod.get("spec") or {}
        containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
        pod_container_names = {str(c.get("name") or "") for c in containers}
        pod_images = {str(c.get("image") or "") for c in containers}

        matched_any = False
        for w in by_ns.get(ns, []):
            kind = str(w.metadata.get("kind") or "")
            wname = str(w.metadata.get("workload_name") or "")
            if not wname:
                continue

            owner_match = False
            for o in owners:
                okind = str(o.get("kind") or "")
                oname = str(o.get("name") or "")
                if kind in ("StatefulSet", "DaemonSet") and okind == kind and oname == wname:
                    owner_match = True
                    break
                if kind == "Deployment" and okind == "ReplicaSet" and "-" in oname:
                    if oname.rsplit("-", 1)[0] == wname:
                        owner_match = True
                        break
                if kind == "CronJob" and okind == "Job" and oname.startswith(f"{wname}-"):
                    owner_match = True
                    break

            if owner_match:
                cname = str(w.metadata.get("container_name") or "")
                img = str(w.metadata.get("image") or "")
                if (cname and cname in pod_container_names) or (img and img in pod_images) or not containers:
                    pods_list = list(w.metadata.get("pod_names") or [])
                    if pod_name not in pods_list:
                        pods_list.append(pod_name)
                        pods_list.sort()
                        w.metadata["pod_names"] = pods_list
                    matched_any = True

        # Capture standalone / static pods (e.g. bare Pod or Node-owned control-plane pod)
        if not matched_any:
            labels = meta.get("labels") or {}
            managed_by_helm = (
                labels.get("app.kubernetes.io/managed-by") == "Helm"
                or "meta.helm.sh/release-name" in (meta.get("annotations") or {})
            )
            for c in containers:
                image = str(c.get("image") or "")
                if not image:
                    continue
                img_name, img_tag = image, "latest"
                if ":" in image and "/" not in image.rsplit(":", 1)[1]:
                    img_name, img_tag = image.rsplit(":", 1)
                standalone_items.append(
                    DiscoveredSoftware(
                        name=img_name or f"{ns}/{pod_name}/{c.get('name', '')}",
                        version=img_tag,
                        ecosystem="DockerImage",
                        source_type="k8s_workload",
                        metadata={
                            "kind": "Pod",
                            "namespace": ns,
                            "workload_name": pod_name,
                            "pod_names": [pod_name],
                            "container_name": str(c.get("name") or ""),
                            "image": image,
                            "managed_by": "helm" if managed_by_helm else "manual",
                            "helm_release": (meta.get("annotations") or {}).get("meta.helm.sh/release-name")
                            or labels.get("app.kubernetes.io/instance"),
                        },
                    )
                )

    return workloads + standalone_items


@ConnectorRegistry.register
class KubernetesConnector(BaseConnector):
    target_type = "kubernetes"

    async def _build_transport(self) -> K8sTransport:
        cfg = self.target.connection_config_json or {}
        mode = cfg.get("k8s_mode", "direct")  # direct | ssh_tunnel | ssh_bastion_cli
        context = cfg.get("context") or None
        bastion_kubeconfig_path = cfg.get("bastion_kubeconfig_path") or None

        kubeconfig_yaml: str | None = None
        ssh_hops: list[SSHHop] = []

        if self.target.credential_id:
            res = await self.db.execute(select(Credential).where(Credential.id == self.target.credential_id))
            cred = res.scalar_one_or_none()
            if not cred:
                raise ValueError("Configured Kubernetes credential not found")
            payload = self.vault.decrypt_dict(cred.encrypted_payload, associated_data=cred.id)

            if cred.kind == "kubeconfig":
                kubeconfig_yaml = payload.get("kubeconfig_yaml")
                context = context or payload.get("context")
                jump_id = self.target.jumphost_credential_id or cred.jumphost_credential_id
                if mode == "ssh_tunnel" or (mode == "direct" and jump_id):
                    # Auto-enable ssh_tunnel whenever a jumphost is attached to a kubeconfig target
                    if jump_id:
                        mode = "ssh_tunnel"
                        ssh_hops = await resolve_ssh_hop_chain(
                            self.db,
                            self.vault,
                            credential_id=jump_id,
                            target_name=f"{self.target.name}-bastion",
                        )
            elif cred.kind == "ssh":
                mode = "ssh_bastion_cli"
                ssh_hops = await resolve_ssh_hop_chain(
                    self.db,
                    self.vault,
                    credential_id=cred.id,
                    target_host=cfg.get("host"),
                    target_port=cfg.get("port"),
                    target_username=cfg.get("username"),
                    override_jumphost_id=self.target.jumphost_credential_id,
                    target_name=self.target.name,
                )
            else:
                raise ValueError(f"Unsupported credential kind '{cred.kind}' for Kubernetes target")
        elif mode == "ssh_bastion_cli" and self.target.jumphost_credential_id:
            ssh_hops = await resolve_ssh_hop_chain(
                self.db,
                self.vault,
                credential_id=self.target.jumphost_credential_id,
                target_name=self.target.name,
            )

        return K8sTransport(
            mode=mode,
            kubeconfig_yaml=kubeconfig_yaml,
            context=context,
            ssh_hops=ssh_hops,
            bastion_kubeconfig_path=bastion_kubeconfig_path,
        )

    async def test_connection(self) -> ConnectionCheckResult:
        t0 = time.perf_counter()
        try:
            transport = await self._build_transport()
        except Exception as exc:
            return ConnectionCheckResult(ok=False, message=f"Kubernetes config error: {exc}")

        try:
            async with transport:
                ver_res = await transport.run_shell("kubectl version -o json", timeout=25)
                latency = round((time.perf_counter() - t0) * 1000, 1)
                if not ver_res.ok:
                    return ConnectionCheckResult(
                        ok=False,
                        message=f"kubectl probe failed: {ver_res.stderr or ver_res.stdout}",
                        latency_ms=latency,
                        hops=transport.hop_diagnostics,
                    )
                server_ver = "unknown"
                try:
                    parsed = json.loads(ver_res.stdout)
                    server_ver = (parsed.get("serverVersion") or {}).get("gitVersion", "unknown")
                except Exception:
                    pass
                helm_res = await transport.run_shell("helm version --short 2>/dev/null || true", timeout=15)
                return ConnectionCheckResult(
                    ok=True,
                    message=f"Connected to Kubernetes {server_ver} (mode: {transport.mode})",
                    latency_ms=latency,
                    hops=transport.hop_diagnostics,
                    details={
                        "mode": transport.mode,
                        "server_version": server_ver,
                        "helm_version": helm_res.stdout.strip(),
                    },
                )
        except Exception as exc:
            latency = round((time.perf_counter() - t0) * 1000, 1)
            return ConnectionCheckResult(
                ok=False,
                message=f"Kubernetes connection failed: {exc}",
                latency_ms=latency,
                hops=transport.hop_diagnostics,
            )

    async def collect_inventory(self) -> InventorySnapshot:
        transport = await self._build_transport()
        async with transport:
            ver_res = await transport.run_shell("kubectl version -o json 2>/dev/null || echo '{}'", timeout=25)
            nodes_res = await transport.run_shell("kubectl get nodes -o json 2>/dev/null || echo '{}'", timeout=30)
            velero_res = await transport.run_shell(
                "kubectl get crd backups.velero.io -o name 2>/dev/null || true", timeout=15
            )

            server_ver = "unknown"
            try:
                server_ver = (json.loads(ver_res.stdout).get("serverVersion") or {}).get("gitVersion", "unknown")
            except Exception:
                pass

            nodes_summary: list[dict[str, str]] = []
            try:
                for n in json.loads(nodes_res.stdout).get("items") or []:
                    ni = (n.get("status") or {}).get("nodeInfo") or {}
                    nodes_summary.append(
                        {
                            "name": (n.get("metadata") or {}).get("name", ""),
                            "os_image": ni.get("osImage", ""),
                            "kubelet": ni.get("kubeletVersion", ""),
                            "runtime": ni.get("containerRuntimeVersion", ""),
                        }
                    )
            except Exception:
                pass

            os_info = {
                "pretty_name": f"Kubernetes {server_ver}",
                "server_version": server_ver,
                "k8s_mode": transport.mode,
                "node_count": len(nodes_summary),
                "nodes": nodes_summary[:20],
                "velero_installed": bool(velero_res.stdout.strip()),
            }

            helm_res = await transport.run_shell("helm list -A -o json 2>/dev/null || echo '[]'", timeout=45)
            # Best-effort Helm chart version lookup from configured repos
            helm_search_res = await transport.run_shell(
                "helm repo update >/dev/null 2>&1 || true; helm search repo -o json 2>/dev/null || echo '[]'",
                timeout=35,
            )
            workloads_res = await transport.run_shell(
                "kubectl get deployments,statefulsets,daemonsets,cronjobs -A -o json 2>/dev/null || echo '{}'",
                timeout=45,
            )
            pods_res = await transport.run_shell(
                "kubectl get pods -A -o json 2>/dev/null || echo '{}'",
                timeout=35,
            )

            helm_items = parse_helm_releases(helm_res.stdout)
            try:
                repo_charts = json.loads(helm_search_res.stdout or "[]")
                latest_by_chart: dict[str, tuple[str, str]] = {}
                if isinstance(repo_charts, list):
                    for ch in repo_charts:
                        cname = str(ch.get("name", "")).rsplit("/", 1)[-1]
                        cver = str(ch.get("version", ""))
                        app_ver = str(ch.get("app_version", ""))
                        if cname and cver and cname not in latest_by_chart:
                            latest_by_chart[cname] = (cver, app_ver)
                for hi in helm_items:
                    cname = hi.metadata.get("chart_name", "")
                    cur_cver = hi.metadata.get("chart_version", "")
                    entry = latest_by_chart.get(cname)
                    if entry:
                        latest_cver, latest_app_ver = entry
                        if latest_cver and cur_cver and latest_cver != cur_cver:
                            hi.available_version = latest_cver
                            if latest_app_ver:
                                hi.metadata["available_app_version"] = latest_app_ver
            except Exception:
                pass

            wl_items = parse_k8s_workloads(workloads_res.stdout)
            wl_items = attach_pods_to_k8s_workloads(wl_items, pods_res.stdout)
            await enrich_container_image_updates(wl_items)
            items = helm_items + wl_items
            return InventorySnapshot(os_info=os_info, items=items)

    async def execute_command(
        self,
        command: str,
        *,
        timeout: int = 180,
        sudo: bool = False,
        stream_callback: StreamCallback | None = None,
    ) -> CommandResult:
        transport = await self._build_transport()
        async with transport:
            return await transport.run_shell(command, timeout=timeout, stream_callback=stream_callback)

    async def check_health(self, services: list[str] | None = None) -> HealthCheckResult:
        transport = await self._build_transport()
        checks: list[dict[str, Any]] = []
        all_ok = True
        async with transport:
            pods_res = await transport.run_shell("kubectl get pods -A -o json 2>/dev/null", timeout=30)
            unhealthy_pods: list[str] = []
            try:
                for p in json.loads(pods_res.stdout).get("items") or []:
                    ns = (p.get("metadata") or {}).get("namespace", "default")
                    name = (p.get("metadata") or {}).get("name", "")
                    if services and ns not in services and f"{ns}/{name}" not in services:
                        continue
                    phase = (p.get("status") or {}).get("phase", "")
                    if phase not in ("Running", "Succeeded"):
                        unhealthy_pods.append(f"{ns}/{name} ({phase})")
                        continue
                    for cs in (p.get("status") or {}).get("containerStatuses") or []:
                        waiting = (cs.get("state") or {}).get("waiting") or {}
                        if waiting.get("reason") in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull"):
                            unhealthy_pods.append(f"{ns}/{name}:{cs.get('name')} ({waiting.get('reason')})")
            except Exception as exc:
                all_ok = False
                checks.append({"name": "pods_parse", "ok": False, "details": str(exc)})

            checks.append(
                {
                    "name": "cluster_pods",
                    "ok": len(unhealthy_pods) == 0,
                    "details": unhealthy_pods[:15] or "All pods Running/Succeeded",
                }
            )
            if unhealthy_pods:
                all_ok = False

        custom = await self.run_custom_health_probes()
        checks.extend(custom)
        if any(not c["ok"] for c in custom):
            all_ok = False

        summary = "Cluster workloads & probes healthy" if all_ok else "Unhealthy pod(s) or failed health probe(s) detected"
        return HealthCheckResult(healthy=all_ok, summary=summary, checks=checks)

    def build_agent_context(self) -> str:
        info = self.target.os_info_json or {}
        return (
            f"Target '{self.target.name}' (type: kubernetes, mode: {info.get('k8s_mode', 'direct')})\n"
            f"Kubernetes Server: {info.get('server_version', 'unknown')} | Nodes: {info.get('node_count', '?')}\n"
            f"Velero available: {info.get('velero_installed', False)}\n"
            f"Tip: For Helm releases use `helm repo update` and `helm upgrade --reuse-values` (or inspect `helm get values`). "
            f"For manual workloads use `kubectl set image` or `kubectl patch`/`kubectl apply`, then verify with `kubectl rollout status`."
        )
