"""Parsers for importing targets and SSH jumphost chains from ~/.ssh/config or Ansible inventories."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

import yaml


@dataclass
class ImportedHost:
    name: str
    host: str
    port: int = 22
    username: str = ""
    proxy_jump: str = ""
    tags: list[str] = field(default_factory=list)


def parse_ssh_config(content: str) -> list[ImportedHost]:
    """Parse an OpenSSH client config file (~/.ssh/config), preserving HostName, User, Port, and ProxyJump."""
    hosts: list[ImportedHost] = []
    current_aliases: list[str] = []
    current_opts: dict[str, str] = {}

    def _flush() -> None:
        if not current_aliases:
            return
        for alias in current_aliases:
            if any(ch in alias for ch in ("*", "?", "!")):
                continue
            hostname = current_opts.get("hostname") or alias
            try:
                port = int(current_opts.get("port") or 22)
            except ValueError:
                port = 22
            hosts.append(
                ImportedHost(
                    name=alias,
                    host=hostname,
                    port=port,
                    username=current_opts.get("user", ""),
                    proxy_jump=current_opts.get("proxyjump", ""),
                )
            )

    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9_-]+)(?:\s+|\s*=\s*)(.+)$", line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip().strip('"')
        if key == "host":
            _flush()
            current_aliases = [tok for tok in val.split() if tok]
            current_opts = {}
        elif key == "match":
            _flush()
            current_aliases = []
            current_opts = {}
        else:
            if key not in current_opts:
                current_opts[key] = val

    _flush()
    return hosts


def parse_ansible_inventory(content: str) -> list[ImportedHost]:
    """Parse an Ansible YAML or INI inventory into ImportedHost records."""
    stripped = content.strip()
    if not stripped:
        return []

    # Try YAML first if it doesn't look like INI sections
    if not stripped.startswith("["):
        try:
            data = yaml.safe_load(stripped)
            if isinstance(data, dict):
                return _parse_ansible_yaml(data)
        except Exception:
            pass

    return _parse_ansible_ini(stripped)


def _parse_ansible_yaml(data: dict[str, Any]) -> list[ImportedHost]:
    by_name: dict[str, ImportedHost] = {}

    def _walk(node: Any, group_tags: list[str], inherited_vars: dict[str, Any]) -> None:
        if not isinstance(node, dict):
            return
        group_vars = {**inherited_vars, **(node.get("vars") or {})}
        hosts_map = node.get("hosts")
        if isinstance(hosts_map, dict):
            for hname, hvars in hosts_map.items():
                hv = {**group_vars, **(hvars if isinstance(hvars, dict) else {})}
                host_addr = str(hv.get("ansible_host") or hname)
                try:
                    port = int(hv.get("ansible_port") or 22)
                except (ValueError, TypeError):
                    port = 22
                user = str(hv.get("ansible_user") or "")
                proxy = ""
                ssh_args = str(hv.get("ansible_ssh_common_args") or "")
                jm = re.search(r"-J\s+(\S+)|ProxyJump=(\S+)", ssh_args)
                if jm:
                    proxy = jm.group(1) or jm.group(2) or ""
                existing = by_name.get(str(hname))
                if existing:
                    for tg in group_tags:
                        if tg not in existing.tags:
                            existing.tags.append(tg)
                else:
                    by_name[str(hname)] = ImportedHost(
                        name=str(hname),
                        host=host_addr,
                        port=port,
                        username=user,
                        proxy_jump=proxy,
                        tags=list(dict.fromkeys(group_tags)),
                    )

        children = node.get("children")
        if isinstance(children, dict):
            for cname, cnode in children.items():
                _walk(cnode, group_tags + ([str(cname)] if cname != "all" else []), group_vars)

        # Support top-level groups directly (e.g. `all:` or `webservers:`)
        for k, v in node.items():
            if k not in ("hosts", "children", "vars") and isinstance(v, dict):
                _walk(v, group_tags + ([str(k)] if k != "all" else []), group_vars)

    _walk(data, [], {})
    return list(by_name.values())


def _parse_ansible_ini(content: str) -> list[ImportedHost]:
    by_name: dict[str, ImportedHost] = {}
    current_group = ""
    skip_section = False

    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            if ":" in sec:
                skip_section = True
            else:
                skip_section = False
                current_group = sec
            continue
        if skip_section:
            continue

        tokens = line.split()
        if not tokens:
            continue
        hname = tokens[0]
        kv: dict[str, str] = {}
        for tok in tokens[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k.strip()] = v.strip().strip('"').strip("'")

        host_addr = kv.get("ansible_host") or hname
        try:
            port = int(kv.get("ansible_port") or 22)
        except ValueError:
            port = 22
        user = kv.get("ansible_user", "")
        existing = by_name.get(hname)
        if existing:
            if current_group and current_group not in existing.tags:
                existing.tags.append(current_group)
        else:
            by_name[hname] = ImportedHost(
                name=hname,
                host=host_addr,
                port=port,
                username=user,
                tags=[current_group] if current_group else [],
            )
    return list(by_name.values())
