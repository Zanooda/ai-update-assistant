"""Linux SSH target connector with multi-distro inventory & filesystem snapshot detection."""

from __future__ import annotations

import json
import re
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
from app.connectors.registry_updates import (
    parse_go_mod,
    parse_package_lock_json,
    parse_requirements_txt,
)
from app.transports.ssh import CommandResult, SSHHop, SSHTransportManager, StreamCallback, resolve_ssh_hop_chain


def parse_os_release(raw: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        info[k.strip()] = v.strip().strip('"').strip("'")
    return info


def map_osv_ecosystem(os_release: dict[str, str], pkg_manager: str) -> str:
    os_id = (os_release.get("ID") or "").lower()
    version_id = (os_release.get("VERSION_ID") or "").strip()
    if os_id == "debian":
        return f"Debian:{version_id}" if version_id else "Debian"
    if os_id == "ubuntu":
        if version_id:
            is_lts = "lts" in (os_release.get("PRETTY_NAME") or "").lower() or "lts" in (os_release.get("VERSION") or "").lower()
            return f"Ubuntu:{version_id}:LTS" if is_lts else f"Ubuntu:{version_id}"
        return "Ubuntu"
    if os_id == "alpine":
        major_minor = ".".join(version_id.split(".")[:2]) if version_id else ""
        return f"Alpine:v{major_minor}" if major_minor else "Alpine"
    if os_id in ("rocky", "rockylinux"):
        return f"Rocky Linux:{version_id.split('.')[0]}" if version_id else "Rocky Linux"
    if os_id in ("almalinux", "alma"):
        return f"AlmaLinux:{version_id.split('.')[0]}" if version_id else "AlmaLinux"
    if os_id in ("rhel", "centos"):
        return "Red Hat"
    if os_id == "arch":
        return "Arch Linux"
    if os_id in ("opensuse-leap", "opensuse-tumbleweed", "sles"):
        return "SUSE"
    return pkg_manager.upper()


def parse_dpkg_output(raw: str, upgradable_raw: str, ecosystem: str) -> list[DiscoveredSoftware]:
    upgradable: dict[str, str] = {}
    # Example line: openssl/bookworm-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]
    for line in upgradable_raw.splitlines():
        if "[upgradable" not in line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            pkg_name = parts[0].split("/", 1)[0]
            upgradable[pkg_name] = parts[1]

    items: list[DiscoveredSoftware] = []
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        name, version, status = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if "installed" not in status:
            continue
        arch = parts[3].strip() if len(parts) > 3 else ""
        source_pkg = parts[4].strip() if len(parts) > 4 else ""
        source_ver = parts[5].strip() if len(parts) > 5 else ""
        items.append(
            DiscoveredSoftware(
                name=name,
                version=version,
                available_version=upgradable.get(name),
                ecosystem=ecosystem,
                source_type="os_package",
                metadata={
                    "arch": arch,
                    "source_package": source_pkg.split()[0] if source_pkg else name,
                    "source_version": source_ver or version,
                },
            )
        )
    return items


def parse_rpm_output(raw: str, upgradable_raw: str, ecosystem: str) -> list[DiscoveredSoftware]:
    upgradable: dict[str, str] = {}
    for line in upgradable_raw.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "." in parts[0] and not line.startswith("Last metadata"):
            pkg_name = parts[0].rsplit(".", 1)[0]
            upgradable[pkg_name] = parts[1]

    items: list[DiscoveredSoftware] = []
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        name, version = parts[0].strip(), parts[1].strip()
        arch = parts[2].strip() if len(parts) > 2 else ""
        if not name or name == "gpg-pubkey":
            continue
        items.append(
            DiscoveredSoftware(
                name=name,
                version=version,
                available_version=upgradable.get(name),
                ecosystem=ecosystem,
                source_type="os_package",
                metadata={"arch": arch},
            )
        )
    return items


def parse_apk_output(raw: str, upgradable_raw: str, ecosystem: str) -> list[DiscoveredSoftware]:
    upgradable: dict[str, str] = {}
    # apk version -l '<': openssl-3.1.4-r5 < 3.1.6-r0
    for line in upgradable_raw.splitlines():
        m = re.match(r"^(\S+)-(\d[^\s]*)\s+<\s+(\S+)", line.strip())
        if m:
            upgradable[m.group(1)] = m.group(3)

    items: list[DiscoveredSoftware] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^(.+?)-(\d.+)$", line)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        items.append(
            DiscoveredSoftware(
                name=name,
                version=version,
                available_version=upgradable.get(name),
                ecosystem=ecosystem,
                source_type="os_package",
            )
        )
    return items


def parse_pacman_output(raw: str, upgradable_raw: str, ecosystem: str) -> list[DiscoveredSoftware]:
    upgradable: dict[str, str] = {}
    for line in upgradable_raw.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "->":
            upgradable[parts[0]] = parts[3]

    items: list[DiscoveredSoftware] = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        items.append(
            DiscoveredSoftware(
                name=parts[0],
                version=parts[1],
                available_version=upgradable.get(parts[0]),
                ecosystem=ecosystem,
                source_type="os_package",
            )
        )
    return items


def parse_ubuntu_pro_status(raw: str) -> dict[str, Any] | None:
    """Parse `pro status --format json` into {attached, enabled_services}; None if not available."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    services = [
        str(s.get("name"))
        for s in (data.get("services") or [])
        if isinstance(s, dict) and s.get("status") == "enabled" and s.get("name")
    ]
    return {"attached": bool(data.get("attached")), "enabled_services": sorted(services)}


@ConnectorRegistry.register
class LinuxSSHConnector(BaseConnector):
    target_type = "linux_ssh"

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
            raise ValueError("No SSH credential assigned to this target — edit the target and select an SSH credential.")
        return hops

    async def test_connection(self) -> ConnectionCheckResult:
        t0 = time.perf_counter()
        try:
            hops = await self._resolve_hops()
        except Exception as exc:
            return ConnectionCheckResult(ok=False, message=f"SSH configuration error: {exc}")

        mgr = SSHTransportManager(hops)
        try:
            async with mgr:
                res = await mgr.run("hostname && uname -sr", timeout=15)
                latency = round((time.perf_counter() - t0) * 1000, 1)
                if not res.ok:
                    return ConnectionCheckResult(
                        ok=False,
                        message=f"SSH connected but probe failed: {res.stderr or res.stdout}",
                        latency_ms=latency,
                        hops=mgr.hop_diagnostics,
                    )
                lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
                return ConnectionCheckResult(
                    ok=True,
                    message=f"Connected via {len(hops)} hop(s) to {lines[0] if lines else self.target.name}",
                    latency_ms=latency,
                    hops=mgr.hop_diagnostics,
                    details={
                        "hostname": lines[0] if lines else "",
                        "kernel": lines[1] if len(lines) > 1 else "",
                        "hop_count": len(hops),
                    },
                )
        except Exception as exc:
            latency = round((time.perf_counter() - t0) * 1000, 1)
            return ConnectionCheckResult(
                ok=False,
                message=f"SSH connection failed: {exc}",
                latency_ms=latency,
                hops=mgr.hop_diagnostics,
            )

    async def collect_inventory(self) -> InventorySnapshot:
        hops = await self._resolve_hops()
        async with SSHTransportManager(hops) as ssh:
            probe_cmd = (
                "echo '===OS_RELEASE==='; cat /etc/os-release 2>/dev/null || true; "
                "echo '===UNAME==='; uname -a; "
                "echo '===HOSTNAME==='; hostname -f 2>/dev/null || hostname; "
                "echo '===PKGMGR==='; "
                "for pm in apt-get dnf yum apk pacman zypper; do command -v $pm >/dev/null 2>&1 && echo $pm && break; done; "
                "echo '===FS_CAPS==='; "
                "for tool in zfs btrfs lvs pg_dumpall mysqldump; do command -v $tool >/dev/null 2>&1 && echo $tool; done; "
                "echo '===DF==='; df -T / 2>/dev/null | tail -n 1 || true; "
                "echo '===REBOOT==='; "
                "if [ -f /var/run/reboot-required ]; then echo YES; cat /var/run/reboot-required.pkgs 2>/dev/null || true; "
                "elif command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || echo YES; "
                "else echo NO; fi; "
                "echo '===UBUNTU_PRO==='; "
                "command -v pro >/dev/null 2>&1 && pro status --format json 2>/dev/null | tr -d '\\n' || true; echo; "
                "echo '===STALE_SVCS==='; "
                "if command -v needrestart >/dev/null 2>&1; then needrestart -b -r l 2>/dev/null | awk '/^NEEDRESTART-SVC:/ {print $2}' | head -n 30; fi"
            )
            probe = await ssh.run(probe_cmd, timeout=30)
            sections = self._split_sections(probe.stdout)
            os_rel = parse_os_release(sections.get("OS_RELEASE", ""))
            pkg_mgr = (sections.get("PKGMGR", "").strip().splitlines() or ["unknown"])[0].strip()
            fs_caps = [ln.strip() for ln in sections.get("FS_CAPS", "").splitlines() if ln.strip()]
            root_fs_line = sections.get("DF", "").strip().split()
            root_fs_type = root_fs_line[1] if len(root_fs_line) > 1 else "unknown"
            ecosystem = map_osv_ecosystem(os_rel, pkg_mgr)

            reboot_lines = [ln.strip() for ln in sections.get("REBOOT", "").splitlines() if ln.strip()]
            reboot_required = bool(reboot_lines and reboot_lines[0] == "YES")
            reboot_pkgs = reboot_lines[1:] if reboot_required else []
            stale_services = [ln.strip() for ln in sections.get("STALE_SVCS", "").splitlines() if ln.strip()]

            os_info: dict[str, Any] = {
                "hostname": sections.get("HOSTNAME", "").strip(),
                "pretty_name": os_rel.get("PRETTY_NAME") or os_rel.get("NAME") or "Linux",
                "distro_id": os_rel.get("ID", "linux"),
                "version_id": os_rel.get("VERSION_ID", ""),
                "kernel": sections.get("UNAME", "").strip(),
                "package_manager": pkg_mgr,
                "osv_ecosystem": ecosystem,
                "root_fs_type": root_fs_type,
                "snapshot_capabilities": fs_caps,
                "reboot_required": reboot_required,
                "reboot_required_pkgs": reboot_pkgs[:20],
                "stale_services": stale_services[:30],
            }
            pro = parse_ubuntu_pro_status(sections.get("UBUNTU_PRO", ""))
            if pro is not None:
                os_info["ubuntu_pro"] = pro

            items: list[DiscoveredSoftware] = []
            if pkg_mgr == "apt-get":
                dpkg_res = await ssh.run(
                    "dpkg-query -W -f='${Package}\\t${Version}\\t${Status}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\n'",
                    timeout=60,
                )
                upg_res = await ssh.run("apt list --upgradable 2>/dev/null || true", timeout=45)
                obs_res = await ssh.run(
                    "apt list --installed 2>/dev/null | grep ',local]' | cut -d/ -f1 || true",
                    timeout=30,
                )
                obsolete_pkgs = {ln.strip() for ln in obs_res.stdout.splitlines() if ln.strip()}
                parsed_pkgs = parse_dpkg_output(dpkg_res.stdout, upg_res.stdout, ecosystem)
                for p in parsed_pkgs:
                    if p.name in obsolete_pkgs:
                        p.metadata["obsolete"] = True
                os_info["obsolete_count"] = len(obsolete_pkgs)
                items.extend(parsed_pkgs)
            elif pkg_mgr in ("dnf", "yum", "zypper"):
                rpm_res = await ssh.run(
                    "rpm -qa --qf '%{NAME}\\t%{EVR}\\t%{ARCH}\\n'",
                    timeout=60,
                )
                upg_cmd = (
                    f"{pkg_mgr} -q check-update 2>/dev/null || true"
                    if pkg_mgr in ("dnf", "yum")
                    else "zypper -q list-updates 2>/dev/null || true"
                )
                upg_res = await ssh.run(upg_cmd, timeout=45)
                items.extend(parse_rpm_output(rpm_res.stdout, upg_res.stdout, ecosystem))
            elif pkg_mgr == "apk":
                apk_res = await ssh.run("apk info -v 2>/dev/null", timeout=45)
                upg_res = await ssh.run("apk version -l '<' 2>/dev/null || true", timeout=30)
                items.extend(parse_apk_output(apk_res.stdout, upg_res.stdout, ecosystem))
            elif pkg_mgr == "pacman":
                pac_res = await ssh.run("pacman -Q 2>/dev/null", timeout=45)
                upg_res = await ssh.run("pacman -Qu 2>/dev/null || true", timeout=30)
                items.extend(parse_pacman_output(pac_res.stdout, upg_res.stdout, ecosystem))

            # Collect active systemd services as context items
            svc_res = await ssh.run(
                "systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}' | head -n 60",
                timeout=20,
            )
            running_services = [ln.strip() for ln in svc_res.stdout.splitlines() if ln.strip().endswith(".service")]
            os_info["running_services"] = running_services

            # App-level lockfile discovery in /opt, /srv, /var/www (bounded so inventory stays fast)
            lf_res = await ssh.run(
                "find /opt /srv /var/www -maxdepth 3 -type f "
                "\\( -name 'requirements.txt' -o -name 'package-lock.json' -o -name 'go.mod' \\) "
                "2>/dev/null | head -n 10",
                timeout=15,
            )
            lockfiles = [ln.strip() for ln in lf_res.stdout.splitlines() if ln.strip()]
            for lf in lockfiles:
                try:
                    content = await ssh.read_file(lf, max_bytes=256_000)
                    if lf.endswith("requirements.txt"):
                        items.extend(parse_requirements_txt(content, lf))
                    elif lf.endswith("package-lock.json"):
                        items.extend(parse_package_lock_json(content, lf))
                    elif lf.endswith("go.mod"):
                        items.extend(parse_go_mod(content, lf))
                except Exception:
                    continue
            if lockfiles:
                os_info["discovered_lockfiles"] = lockfiles

            return InventorySnapshot(os_info=os_info, items=items)

    async def execute_command(
        self,
        command: str,
        *,
        timeout: int = 120,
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
            failed_res = await ssh.run(
                "systemctl --failed --no-pager --no-legend 2>/dev/null || true",
                timeout=20,
            )
            failed_units = [ln.strip() for ln in failed_res.stdout.splitlines() if ln.strip()]
            checks.append(
                {
                    "name": "systemd_failed_units",
                    "ok": len(failed_units) == 0,
                    "details": failed_units[:10],
                }
            )
            if failed_units:
                all_ok = False

            for svc in services or []:
                sres = await ssh.run(f"systemctl is-active {svc} 2>/dev/null || true", timeout=15)
                active = sres.stdout.strip() == "active"
                checks.append({"name": f"service:{svc}", "ok": active, "details": sres.stdout.strip()})
                if not active:
                    all_ok = False

        custom = await self.run_custom_health_probes()
        checks.extend(custom)
        if any(not c["ok"] for c in custom):
            all_ok = False

        summary = "All host health checks passed" if all_ok else f"{len([c for c in checks if not c['ok']])} health check(s) failed"
        return HealthCheckResult(healthy=all_ok, summary=summary, checks=checks)

    def build_agent_context(self) -> str:
        info = self.target.os_info_json or {}
        return (
            f"Target '{self.target.name}' (type: linux_ssh)\n"
            f"OS: {info.get('pretty_name', 'Unknown Linux')} | Kernel: {info.get('kernel', 'unknown')}\n"
            f"Package manager: {info.get('package_manager', 'unknown')} | Root FS: {info.get('root_fs_type', 'unknown')}\n"
            f"Snapshot capabilities: {', '.join(info.get('snapshot_capabilities', [])) or 'tarball/config only'}\n"
            f"Running services sample: {', '.join((info.get('running_services') or [])[:15])}\n"
            f"Tip: Use non-interactive flags (e.g., DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold') when updating Debian/Ubuntu."
        )

    @staticmethod
    def _split_sections(text: str) -> dict[str, str]:
        sections: dict[str, list[str]] = {}
        current = "DEFAULT"
        sections[current] = []
        for line in text.splitlines():
            m = re.match(r"^===([A-Z0-9_]+)===$", line.strip())
            if m:
                current = m.group(1)
                sections.setdefault(current, [])
            else:
                sections.setdefault(current, []).append(line)
        return {k: "\n".join(v) for k, v in sections.items()}
