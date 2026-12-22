"""Linux SSH target connector with multi-distro inventory & filesystem snapshot detection."""

from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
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


_PROCESS_RUNTIMES = ("Python", "Node.js", "Java", "Ruby", "Perl", "PHP", ".NET", "Lua", "Shell")
_PROCESS_EXTENSIONS = (".pyw", ".py", ".mjs", ".cjs", ".js", ".ts", ".rb", ".pl", ".php", ".jar", ".war", ".sh", ".dll", ".exe", ".lua")
_GENERIC_PROCESS_NAMES = {"main", "app", "server", "index", "run", "start", "worker", "manage", "cli", "__main__"}
_PROCESS_SKIP_SEGMENTS = {
    "bin", "sbin", "lib", "lib32", "lib64", "share", "usr", "local", "opt", "home", "root",
    "srv", "var", "www", "etc", "tmp", "proc", "run", "venv", ".venv", "env", "virtualenv",
    "site-packages", "dist-packages", "node_modules", "jvm", "jre", "jdk", "java", "go",
    "gopath",
}
_PROCESS_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "Python": frozenset({"-W", "-X", "--check-hash-based-pycs"}),
    "Node.js": frozenset({
        "-r", "--require", "--loader", "--experimental-loader", "--import", "--env-file",
        "--conditions", "--max-old-space-size", "--inspect-port", "--input-type", "--title",
    }),
    "Ruby": frozenset({"-r", "-I", "-C", "-E", "-K", "-T", "--require"}),
    "Perl": frozenset({"-I", "-M", "-m", "-F"}),
    "PHP": frozenset({"-c", "-d", "-z", "-t", "--php-ini", "--define", "--zend-extension"}),
    "Shell": frozenset({"-o", "-O", "--rcfile", "--init-file"}),
    "Lua": frozenset({"-l"}),
}
_PROCESS_INLINE_SHORT_FLAGS: dict[str, frozenset[str]] = {
    "Python": frozenset({"c"}),
    "Node.js": frozenset({"e", "p"}),
    "Ruby": frozenset({"e"}),
    "Perl": frozenset({"e", "E"}),
    "PHP": frozenset({"r"}),
    "Shell": frozenset({"c"}),
    "Lua": frozenset({"e"}),
}
_PROCESS_INLINE_LONG_FLAGS: dict[str, frozenset[str]] = {
    "Node.js": frozenset({"--eval", "--print"}),
    "PHP": frozenset({"--run"}),
    "Lua": frozenset({"--eval"}),
}
_JAVA_LIBRARY_DIRS = {"lib", "libs", "lib64", "jars"}
_DOTNET_SKIP_SUBCOMMANDS = {
    "exec", "run", "watch", "build", "test", "publish", "restore", "clean", "format",
    "msbuild", "vstest", "pack", "sln", "add", "remove", "list", "install", "new", "help",
    "tool", "nuget", "workload",
}
_UNMANAGED_PROCESS_PREFIXES = (
    "/opt/", "/usr/local/", "/home/", "/root/", "/srv/", "/var/www/", "/app/", "/tmp/",
)
_OWNER_PKG_MGRS = {"apt-get", "dnf", "yum", "zypper", "apk", "pacman"}
_VERSIONED_SEGMENT_RE = re.compile(r"^(.+?)(?:[-_@]v?)(\d+(?:\.\d+)+)$")
_VERSION_ONLY_SEGMENT_RE = re.compile(r"^[vV]?(\d+(?:\.\d+)+)$")
_RUNTIME_SEGMENT_RE = re.compile(r"^(?:python|node|nodejs|ruby|perl|php|lua|go|java|jdk|jre|dotnet|mono)[-_]?\d")


def parse_proc_meta(raw: str) -> dict[int, dict[str, Any]]:
    meta: dict[int, dict[str, Any]] = {}
    for line in (raw or "").splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        pid_s, exe = parts[0].strip(), parts[1].strip()
        if len(parts) >= 4 and parts[2].strip() in {"0", "1"}:
            in_docker = parts[2].strip() == "1"
            cmdline = "\t".join(parts[3:])
        else:
            in_docker = False
            cmdline = "\t".join(parts[2:])
        if not pid_s.isdigit():
            continue
        argv = cmdline.split("\x1f")
        if argv and argv[-1] == "":
            argv.pop()
        if exe or argv:
            meta[int(pid_s)] = {"exe": exe, "argv": argv, "in_docker": in_docker}
    return meta


def _is_transient_sshd_session(args: str) -> bool:
    if not args.startswith("sshd: "):
        return False
    rest = args[len("sshd: "):].strip()
    if "[listener]" in rest.lower():
        return False
    if rest and "@" in rest.split(None, 1)[0]:
        return True
    return bool(re.match(r"^\S+\s+\[priv\]", rest))


def parse_ps_processes(raw: str, proc_meta_raw: str = "") -> list[dict[str, Any]]:
    """Parse new 5-column ps, legacy 4-column ps, and `ps -ef` fallback output."""
    ps_raw = raw or ""
    if "===PROC_META===" in ps_raw:
        ps_raw, embedded_meta = ps_raw.split("===PROC_META===", 1)
        if embedded_meta.strip() and not proc_meta_raw:
            proc_meta_raw = embedded_meta
    proc_meta = parse_proc_meta(proc_meta_raw)
    meta_available = bool(proc_meta)
    rows: list[dict[str, Any]] = []
    for line in ps_raw.splitlines():
        line = line.strip()
        if not line or line.startswith("==="):
            continue
        tokens = line.split()
        if tokens[0] == "UID":
            continue
        ppid: int | None = None
        is_ps_ef = (
            len(tokens) >= 8
            and tokens[1].isdigit()
            and tokens[2].isdigit()
            and tokens[3].isdigit()
            and bool(re.match(r"^(?:\d+-)?\d+:\d{2}(?::\d{2})?$", tokens[6]))
        )
        if is_ps_ef:
            parts = line.split(None, 7)
            if len(parts) < 8:
                continue
            user = parts[0]
            pid = int(parts[1])
            ppid = int(parts[2])
            args = parts[7].strip()
            comm = os.path.basename(args.split(None, 1)[0]) if args else ""
        elif tokens[0].isdigit():
            if len(tokens) >= 5 and tokens[1].isdigit():
                parts = line.split(None, 4)
                if len(parts) < 5:
                    continue
                pid = int(parts[0])
                ppid = int(parts[1])
                user = parts[2]
                comm = parts[3]
                args = parts[4].strip()
            else:
                parts = line.split(None, 3)
                if len(parts) < 4:
                    continue
                pid = int(parts[0])
                user = parts[1]
                comm = parts[2]
                args = parts[3].strip()
        else:
            continue
        if (pid == 2 and comm == "kthreadd") or (ppid == 2 and (not meta_available or pid not in proc_meta)):
            continue
        if not args or args.startswith("[") or comm.startswith("["):
            continue
        if _is_transient_sshd_session(args):
            continue
        argv0 = os.path.basename(args.split(None, 1)[0])
        if comm in {"ps", "head"} or argv0 in {"ps", "head"} or os.path.basename(comm) in {"ps", "head"}:
            continue
        row: dict[str, Any] = {"pid": pid, "ppid": ppid, "user": user, "comm": comm, "args": args}
        meta = proc_meta.get(pid)
        if meta is not None:
            if meta.get("in_docker"):
                continue
            row["exe"] = meta["exe"]
            row["argv"] = meta["argv"]
        rows.append(row)
    return rows


def detect_process_runtime(executable: str, comm: str) -> str:
    for token in (executable, comm):
        base = os.path.basename(token or "").lower()
        if not base:
            continue
        if base == "python" or re.match(r"^python\d+(\.\d+)*$", base):
            return "Python"
        if base in {"node", "nodejs"}:
            return "Node.js"
        if base == "java":
            return "Java"
        if base == "ruby":
            return "Ruby"
        if base == "perl" or re.match(r"^perl\d+(\.\d+)*$", base):
            return "Perl"
        if base == "php" or re.match(r"^php\d+(\.\d+)*$", base):
            return "PHP"
        if base in {"dotnet", "mono"}:
            return ".NET"
        if base in {"lua", "luajit"} or re.match(r"^lua\d+(\.\d+)*$", base):
            return "Lua"
        if base in {"sh", "bash", "dash", "ash", "zsh", "ksh", "fish"}:
            return "Shell"
    return "Native"


def _split_process_args(args: str) -> list[str]:
    try:
        return shlex.split(args, posix=True)
    except ValueError:
        return args.split()


def _unwrap_env_tokens(tokens: list[str]) -> list[str]:
    while tokens and os.path.basename(tokens[0]) == "env":
        idx = 1
        split_tokens: list[str] | None = None
        while idx < len(tokens):
            token = tokens[idx]
            if token in {"--", "-"}:
                idx += 1
                break
            if token in {"-u", "--unset", "-C", "--chdir"}:
                idx += 2
                continue
            if token.startswith(("--unset=", "--chdir=")):
                idx += 1
                continue
            if token in {"-S", "--split-string"}:
                if idx + 1 >= len(tokens):
                    return []
                split_tokens = _split_process_args(tokens[idx + 1])
                tokens = split_tokens + tokens[idx + 2:]
                break
            if token.startswith("--split-string="):
                split_tokens = _split_process_args(token.split("=", 1)[1])
                tokens = split_tokens + tokens[idx + 1:]
                break
            if token.startswith("-u") and len(token) > 2:
                idx += 1
                continue
            if token.startswith("-C") and len(token) > 2:
                idx += 1
                continue
            if token.startswith("-"):
                idx += 1
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                idx += 1
                continue
            break
        if split_tokens is not None:
            continue
        tokens = tokens[idx:]
    return tokens


def _artifact_kind(token: str) -> tuple[str, str] | None:
    token = token.strip()
    if not token:
        return None
    return (token, "path" if token.startswith("/") else "relative")


def _extract_java_artifact(tokens: list[str]) -> tuple[str, str] | None:
    cp_values: list[str] = []
    main_token: str | None = None
    idx = 1
    while idx < len(tokens):
        token = tokens[idx]
        if token == "-jar":
            return _artifact_kind(tokens[idx + 1]) if idx + 1 < len(tokens) else None
        if token in {"-cp", "-classpath", "--class-path"}:
            if idx + 1 < len(tokens):
                cp_values.append(tokens[idx + 1])
            idx += 2
            continue
        if token.startswith("--class-path="):
            cp_values.append(token.split("=", 1)[1])
            idx += 1
            continue
        if token in {"-p", "--module-path", "--upgrade-module-path", "--add-modules", "--add-opens", "--add-exports"}:
            idx += 2
            continue
        if token.startswith("-"):
            idx += 1
            continue
        if main_token is None:
            main_token = token
        idx += 1

    entries: list[str] = []
    for cp_value in cp_values:
        for entry in cp_value.split(":"):
            entry = entry.strip()
            if entry.endswith("/*"):
                entry = entry[:-2]
            entry = entry.rstrip("/") or "/"
            if entry and entry not in entries:
                entries.append(entry)
    if entries:
        try:
            common = posixpath.commonpath(entries)
        except ValueError:
            common = entries[0]
        base = posixpath.basename(common)
        if base in _JAVA_LIBRARY_DIRS:
            common = posixpath.dirname(common)
        elif common.endswith((".jar", ".war")) and posixpath.basename(posixpath.dirname(common)) in _JAVA_LIBRARY_DIRS:
            common = posixpath.dirname(posixpath.dirname(common))
        if common in {"", "."} and main_token:
            return (main_token, "relative")
        if common:
            return _artifact_kind(common)
    if main_token:
        return _artifact_kind(main_token)
    return None


def _extract_dotnet_artifact(tokens: list[str]) -> tuple[str, str] | None:
    idx = 1
    if idx < len(tokens) and tokens[idx] == "watch":
        idx += 1
    if idx < len(tokens) and tokens[idx] in {"exec", "run"}:
        subcommand = tokens[idx]
        idx += 1
        if subcommand == "exec":
            while idx < len(tokens):
                token = tokens[idx]
                if token.startswith("-"):
                    idx += 2 if token in {"--depsfile", "--runtimeconfig", "--additionalprobingpath"} else 1
                    continue
                return _artifact_kind(token)
            return None
        project: str | None = None
        remaining = tokens[idx:]
        for pos, token in enumerate(remaining):
            if token in {"--project", "-p"}:
                if pos + 1 < len(remaining):
                    project = remaining[pos + 1]
                break
            if token.startswith("--project="):
                project = token.split("=", 1)[1]
                break
        if project:
            return _artifact_kind(project)
    else:
        while idx < len(tokens) and tokens[idx] in _DOTNET_SKIP_SUBCOMMANDS:
            idx += 1
    while idx < len(tokens):
        token = tokens[idx]
        if token in _DOTNET_SKIP_SUBCOMMANDS or token.startswith("-"):
            idx += 1
            continue
        if "/" in token or token.endswith(".dll") or token.startswith("."):
            return _artifact_kind(token)
        idx += 1
    return None


def _is_value_flag(token: str, value_flags: frozenset[str]) -> tuple[bool, bool]:
    """Return (matched, consumes_next_token)."""
    if token in value_flags:
        return True, True
    if token.startswith("--"):
        return (token.split("=", 1)[0] in value_flags and "=" in token), False
    for flag in value_flags:
        if len(flag) == 2 and not flag.startswith("--") and token.startswith(flag) and len(token) > 2:
            return True, False
    return False, False


def _is_inline_code_flag(token: str, runtime: str) -> bool:
    if token.startswith("--"):
        return token.split("=", 1)[0] in _PROCESS_INLINE_LONG_FLAGS.get(runtime, frozenset())
    if not token.startswith("-") or len(token) < 2:
        return False
    short_flags = _PROCESS_INLINE_SHORT_FLAGS.get(runtime, frozenset())
    return any(ch in short_flags for ch in token[1:])


def _extract_interpreter_artifact(tokens: list[str], runtime: str) -> tuple[str, str] | None:
    value_flags = _PROCESS_VALUE_FLAGS.get(runtime, frozenset())
    idx = 1
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--":
            return _artifact_kind(tokens[idx + 1]) if idx + 1 < len(tokens) else None
        matched, consumes_next = _is_value_flag(token, value_flags)
        if matched:
            idx += 2 if consumes_next else 1
            continue
        if runtime == "Python":
            if token == "-m":
                return (tokens[idx + 1], "relative") if idx + 1 < len(tokens) else None
            if token.startswith("-m") and len(token) > 2 and not token.startswith("--"):
                return (token[2:], "relative")
            if token.startswith("-") and not token.startswith("--") and "m" in token[1:] and "c" not in token[1:]:
                return (tokens[idx + 1], "relative") if idx + 1 < len(tokens) else None
        if _is_inline_code_flag(token, runtime):
            return None
        if token.startswith("-"):
            idx += 1
            continue
        return _artifact_kind(token)
    return None


def _extract_native_artifact(tokens: list[str], comm: str) -> tuple[str, str] | None:
    first = tokens[0]
    if "/" in first:
        return _artifact_kind(first)
    if first.endswith(":") or first == f"{comm}:":
        for token in tokens:
            cleaned = token.rstrip(":;,)")
            if cleaned.startswith("/"):
                return cleaned, "path"
        fallback = first.rstrip(":") or comm
        return (fallback, "bare") if fallback else None
    artifact = first or comm
    return (artifact, "bare") if artifact else None


def extract_process_candidate(row: dict[str, Any]) -> dict[str, Any] | None:
    args = str(row.get("args") or "").strip()
    raw_argv = row.get("argv")
    if isinstance(raw_argv, list) and raw_argv:
        tokens = [str(token) for token in raw_argv]
    else:
        tokens = _split_process_args(args)
    if not tokens:
        return None
    tokens = _unwrap_env_tokens(tokens)
    if not tokens:
        return None
    executable = tokens[0]
    comm = str(row.get("comm") or os.path.basename(executable))
    runtime = detect_process_runtime(executable, comm)
    proc_exe = str(row.get("exe") or "").strip()
    if runtime == "Java":
        target = _extract_java_artifact(tokens)
    elif runtime == ".NET":
        target = _extract_dotnet_artifact(tokens)
    elif runtime in _PROCESS_RUNTIMES:
        target = _extract_interpreter_artifact(tokens, runtime)
    elif proc_exe.startswith("/"):
        target = (proc_exe, "path")
    else:
        target = _extract_native_artifact(tokens, comm)
    if not target:
        return None
    artifact, kind = target
    if not artifact:
        return None
    if runtime == "Native" and proc_exe.startswith("/"):
        executable = proc_exe
    return {
        **row,
        "args": args,
        "runtime": runtime,
        "artifact": artifact,
        "kind": kind,
        "executable": executable if (runtime != "Native" or "/" in executable) else "",
    }


def build_owner_lookup_command(
    candidates: list[str],
    pkg_mgr: str,
    candidate_kinds: dict[str, str] | None = None,
) -> str:
    """Build one POSIX sh command that resolves each candidate and looks up package ownership."""
    lines = [
        "export LC_ALL=C",
        f"PKG_MGR={shlex.quote(pkg_mgr or 'unknown')}",
        "case \"$PKG_MGR\" in",
        "  apt-get)",
        "    command -v dpkg-query >/dev/null 2>&1 || exit 0",
        "    [ -n \"$(dpkg-query -W -f='${Package}\\n' 2>/dev/null | head -n1)\" ] || exit 0",
        "    ;;",
        "  dnf|yum|zypper)",
        "    command -v rpm >/dev/null 2>&1 || exit 0",
        "    [ -n \"$(rpm -qa 2>/dev/null | head -n1)\" ] || exit 0",
        "    ;;",
        "  apk)",
        "    command -v apk >/dev/null 2>&1 || exit 0",
        "    [ -n \"$(apk info 2>/dev/null | head -n1)\" ] || exit 0",
        "    ;;",
        "  pacman)",
        "    command -v pacman >/dev/null 2>&1 || exit 0",
        "    [ -n \"$(pacman -Q 2>/dev/null | head -n1)\" ] || exit 0",
        "    ;;",
        "esac",
        "lookup_owner() {",
        "  p=\"$1\"",
        "  [ -n \"$p\" ] || return 0",
        "  case \"$PKG_MGR\" in",
        "    apt-get)",
        "      out=$(dpkg-query -S \"$p\" 2>/dev/null | awk -v target=\"$p\" 'index($0, \"diversion by \")==1 { next } { i=index($0, \": \"); if (i && substr($0, i+2)==target) { print; exit } }')",
        "      [ -n \"$out\" ] || return 0",
        "      owner=${out%%:*}",
        "      printf '%s' \"${owner%%,*}\"",
        "      ;;",
        "    dnf|yum|zypper)",
        "      out=$(rpm -qf --qf '%{NAME}\\n' \"$p\" 2>/dev/null) || return 0",
        "      [ -n \"$out\" ] || return 0",
        "      printf '%s\\n' \"$out\" | head -n1",
        "      ;;",
        "    apk)",
        "      out=$(apk info -W \"$p\" 2>/dev/null | head -n1)",
        "      [ -n \"$out\" ] || return 0",
        "      owner=${out##* is owned by }",
        "      printf '%s' \"$owner\" | sed 's/-[0-9][0-9A-Za-z._~-]*-r[0-9][0-9]*$//'",
        "      ;;",
        "    pacman)",
        "      out=$(pacman -Qoq -- \"$p\" 2>/dev/null | head -n1)",
        "      if [ -z \"$out\" ]; then",
        "        out=$(pacman -Qo \"$p\" 2>/dev/null | head -n1)",
        "        case \"$out\" in",
        "          *\" is owned by \"*) rest=${out#* is owned by }; pkg=${rest%% *}; out=${pkg##*/} ;;",
        "          *) out=\"\" ;;",
        "        esac",
        "      fi",
        "      printf '%s' \"$out\"",
        "      ;;",
        "  esac",
        "}",
        "emit_candidate() {",
        "  cand=\"$1\"",
        "  p=\"$2\"",
        "  case \"$p\" in /*) ;; *) p=\"\" ;; esac",
        "  real=\"\"",
        "  if [ -n \"$p\" ]; then",
        "    real=$(readlink -f \"$p\" 2>/dev/null || true)",
        "  fi",
        "  owner=\"\"",
        "  if [ -n \"$p\" ]; then",
        "    owner=$(lookup_owner \"$p\")",
        "  fi",
        "  if [ -z \"$owner\" ] && [ -n \"$real\" ] && [ \"$real\" != \"$p\" ]; then",
        "    owner=$(lookup_owner \"$real\")",
        "  fi",
        "  printf '%s\\037%s\\037%s\\n' \"$cand\" \"${real:-$p}\" \"$owner\"",
        "}",
    ]
    for candidate in candidates:
        quoted = shlex.quote(candidate)
        kind = (candidate_kinds or {}).get(candidate)
        if kind is None:
            kind = "path" if candidate.startswith("/") else ("relative" if "/" in candidate else "bare")
        if kind == "path":
            lines.append(f"emit_candidate {quoted} {quoted}")
        elif kind == "relative":
            lines.append(f"printf '%s\\037%s\\037%s\\n' {quoted} '' ''")
        else:
            lines.extend(
                [
                    f"cand={quoted}",
                    "p=$(command -v -- \"$cand\" 2>/dev/null || true)",
                    "case \"$p\" in /*) ;; *) p=\"\" ;; esac",
                    "if [ -z \"$p\" ]; then",
                    "  for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do",
                    "    if [ -x \"$d/$cand\" ]; then p=\"$d/$cand\"; break; fi",
                    "  done",
                    "fi",
                    "emit_candidate \"$cand\" \"$p\"",
                ]
            )
    return "\n".join(lines)


def parse_owner_lookup_output(raw: str) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for line in (raw or "").splitlines():
        if not line.strip():
            continue
        parts = line.split("\x1f")
        if len(parts) < 3:
            continue
        key = parts[0]
        if not key:
            continue
        result[key] = {"resolved": parts[1], "owner": parts[2]}
    return result


def _is_unmanaged_path(path: str) -> bool:
    for prefix in _UNMANAGED_PROCESS_PREFIXES:
        if path.startswith(prefix) or path == prefix.rstrip("/"):
            return True
    return False


def _parse_versioned_segment(segment: str) -> tuple[str, str] | None:
    match = _VERSIONED_SEGMENT_RE.match(segment)
    if match:
        name = match.group(1).rstrip("-_@")
        return (name, match.group(2)) if name else None
    match = _VERSION_ONLY_SEGMENT_RE.match(segment)
    if match:
        return "", match.group(1)
    return None


def _strip_process_extension(filename: str) -> str:
    low = filename.lower()
    for ext in _PROCESS_EXTENSIONS:
        if low.endswith(ext):
            return filename[: -len(ext)]
    return filename


def _skip_process_segment(segment: str) -> bool:
    low = segment.lower()
    return low in {".", ".."} or low in _PROCESS_SKIP_SEGMENTS or bool(_RUNTIME_SEGMENT_RE.match(low))


def infer_process_name_version(artifact_path: str) -> tuple[str, str]:
    path = artifact_path.rstrip("/")
    base = path.rsplit("/", 1)[-1] if path else artifact_path
    base_no_ext = _strip_process_extension(base)
    parsed_base = _parse_versioned_segment(base_no_ext)
    if parsed_base:
        base_name, base_version = parsed_base
    else:
        base_name, base_version = base_no_ext, ""
    generic = base_no_ext.lower() in _GENERIC_PROCESS_NAMES or base_name.lower() in _GENERIC_PROCESS_NAMES

    dir_part = path.rsplit("/", 1)[0] if "/" in path else ""
    parent_name = ""
    parent_version = ""
    parent_plain = ""
    for segment in reversed([s for s in dir_part.split("/") if s]):
        if _skip_process_segment(segment):
            continue
        parsed_segment = _parse_versioned_segment(segment)
        if parsed_segment:
            seg_name, seg_version = parsed_segment
            if seg_name and seg_version and not parent_name:
                parent_name, parent_version = seg_name, seg_version
                break
            if seg_version and not parent_version:
                parent_version = seg_version
            if seg_name and not parent_plain:
                parent_plain = seg_name
            continue
        if not parent_plain:
            parent_plain = segment
    if generic and (parent_name or parent_plain):
        name = parent_name or parent_plain
    else:
        name = base_name or parent_name or parent_plain or base_no_ext or "unknown"
    version = base_version or parent_version
    return name, version


def analyze_process_inventory(
    process_rows: list[dict[str, Any]],
    ownership: dict[str, dict[str, str]],
    lookup_ok: bool,
    items: list[DiscoveredSoftware],
) -> tuple[list[DiscoveredSoftware], dict[str, Any]]:
    package_items: dict[str, DiscoveredSoftware] = {}
    package_items_lower: dict[str, DiscoveredSoftware] = {}
    for item in items:
        if item.source_type == "os_package":
            package_items.setdefault(item.name, item)
            package_items_lower.setdefault(item.name.lower(), item)

    annotations: dict[str, dict[str, Any]] = {}
    groups: dict[tuple[str, str], dict[str, Any]] = {}

    for row in process_rows:
        proc = extract_process_candidate(row)
        if not proc:
            continue
        token = proc["artifact"]
        info = ownership.get(token) or {}
        resolved = str(info.get("resolved") or "").strip()
        owner = str(info.get("owner") or "").strip()
        if owner:
            pkg_item = package_items.get(owner) or package_items_lower.get(owner.lower())
            if pkg_item is not None:
                ann = annotations.setdefault(pkg_item.name, {"item": pkg_item, "pids": set(), "users": set()})
                ann["pids"].add(int(proc["pid"]))
                ann["users"].add(str(proc["user"]))
            continue

        kind = proc["kind"]
        if kind == "relative":
            artifact_path = resolved or token
            include = True
        elif kind == "bare":
            artifact_path = resolved or token
            include = lookup_ok or _is_unmanaged_path(artifact_path)
        else:
            artifact_path = resolved or token
            if not artifact_path:
                continue
            include = lookup_ok or _is_unmanaged_path(artifact_path)
        if not include:
            continue

        key = (artifact_path, proc["runtime"])
        group = groups.get(key)
        if group is None:
            group = {
                "artifact_path": artifact_path,
                "runtime": proc["runtime"],
                "executable": proc["executable"],
                "pids": set(),
                "users": set(),
                "commands": [],
            }
            groups[key] = group
        elif not group["executable"] and proc["executable"]:
            group["executable"] = proc["executable"]
        group["pids"].add(int(proc["pid"]))
        group["users"].add(str(proc["user"]))
        command = proc["args"][:300]
        if command not in group["commands"] and len(group["commands"]) < 3:
            group["commands"].append(command)

    for ann in annotations.values():
        metadata = ann["item"].metadata
        metadata["running"] = True
        metadata["running_pids"] = sorted(ann["pids"])
        metadata["running_users"] = sorted(ann["users"])

    entries: list[dict[str, Any]] = []
    for (artifact_path, runtime), group in groups.items():
        name, version = infer_process_name_version(artifact_path)
        entries.append(
            {
                "name": name,
                "version": version,
                "artifact_path": artifact_path,
                "runtime": runtime,
                "executable": group["executable"],
                "pids": sorted(group["pids"])[:20],
                "users": sorted(group["users"])[:10],
                "commands": group["commands"][:3],
            }
        )
    entries.sort(key=lambda entry: (entry["name"], entry["artifact_path"]))

    unmanaged_items = [
        DiscoveredSoftware(
            name=entry["name"],
            version=entry["version"],
            ecosystem=entry["runtime"],
            source_type="running_process",
            available_version=None,
            metadata={
                "artifact_path": entry["artifact_path"],
                "executable": entry["executable"],
                "runtime": entry["runtime"],
                "pids": entry["pids"],
                "users": entry["users"],
                "commands": entry["commands"],
                "managed_by_package_manager": False,
                "version_source": "path" if entry["version"] else "",
            },
        )
        for entry in entries[:100]
    ]
    stats = {
        "running_process_count": len(process_rows),
        "unmanaged_process_count": len(entries),
        "unmanaged_processes": [f"{entry['name']} ({entry['artifact_path']})" for entry in entries[:25]],
        "running_package_count": len(annotations),
    }
    return unmanaged_items, stats


async def discover_process_inventory(
    ssh: Any,
    pkg_mgr: str,
    items: list[DiscoveredSoftware],
    procs_raw: str,
    *,
    proc_meta_raw: str = "",
    timeout: int = 30,
) -> tuple[list[DiscoveredSoftware], dict[str, Any]]:
    rows = parse_ps_processes(procs_raw, proc_meta_raw)
    extracted = [candidate for row in rows if (candidate := extract_process_candidate(row)) is not None]
    candidate_kinds: dict[str, str] = {}
    for candidate in extracted:
        candidate_kinds.setdefault(candidate["artifact"], candidate["kind"])
    candidates = sorted(candidate_kinds)
    ownership: dict[str, dict[str, str]] = {}
    lookup_ok = False
    if candidates:
        lookup_res = await ssh.run(
            build_owner_lookup_command(candidates, pkg_mgr, candidate_kinds), timeout=timeout
        )
        ownership = parse_owner_lookup_output(lookup_res.stdout)
        lookup_ok = bool(lookup_res.ok) and pkg_mgr in _OWNER_PKG_MGRS and bool(ownership)
    return analyze_process_inventory(rows, ownership, lookup_ok, items)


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
                "if command -v needrestart >/dev/null 2>&1; then needrestart -b -r l 2>/dev/null | awk '/^NEEDRESTART-SVC:/ {print $2}' | head -n 30; fi; "
                "echo '===PROCS==='; "
                "(LC_ALL=C ps -eo pid=,ppid=,user=,comm=,args= 2>/dev/null || LC_ALL=C ps -ef 2>/dev/null) | head -n 500 || true; "
                "printf '\\n===PROC_META===\\n'; "
                "ls -d /proc/[0-9]* 2>/dev/null | head -n 500 | while IFS= read -r d; do "
                "pid=${d##*/}; "
                "exe=$(readlink -f \"$d/exe\" 2>/dev/null || readlink \"$d/exe\" 2>/dev/null || true); "
                "cmdline=$(tr '\\000' '\\037' < \"$d/cmdline\" 2>/dev/null | tr '\\n' ' ' || true); "
                "in_docker=0; "
                "while IFS= read -r cg; do case \"$cg\" in */docker/*|*docker-*.scope*) in_docker=1; break;; esac; done 2>/dev/null < \"$d/cgroup\"; "
                "if [ -n \"$exe\" ] || [ -n \"$cmdline\" ]; then printf '%s\\t%s\\t%s\\t%s\\n' \"$pid\" \"$exe\" \"$in_docker\" \"$cmdline\"; fi; "
                "done"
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

            try:
                proc_items, proc_stats = await discover_process_inventory(
                    ssh, pkg_mgr, items, sections.get("PROCS", ""),
                    proc_meta_raw=sections.get("PROC_META", ""),
                )
                items.extend(proc_items)
                os_info.update(proc_stats)
            except Exception:
                os_info["running_process_count"] = 0
                os_info["unmanaged_process_count"] = 0
                os_info["unmanaged_processes"] = []
                os_info["running_package_count"] = 0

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
            f"Unmanaged running processes: {', '.join((info.get('unmanaged_processes') or [])[:15]) or 'none detected'}\n"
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
