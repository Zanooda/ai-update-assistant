"""OpenAI-compatible tool definitions exposed to the AI upgrade & remediation agent."""

from __future__ import annotations

from typing import Any

AGENT_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "run_command",
            "description": (
                "Execute a command on the target system (SSH shell for Linux/Docker hosts, or "
                "kubectl/helm shell for Kubernetes clusters). Use for inspection, upgrading packages, "
                "updating Docker Compose stacks, upgrading Helm charts, inspecting logs, and troubleshooting."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "The exact shell, docker, kubectl, or helm command to run.",
                    },
                    "reason": {
                        "type": "string",
                        "description": "Concise explanation of why this command is needed.",
                    },
                    "sudo": {
                        "type": "boolean",
                        "description": "Whether to run with sudo (for Linux/Docker SSH targets).",
                        "default": True,
                    },
                    "timeout_sec": {
                        "type": "integer",
                        "description": "Timeout in seconds (default 180).",
                        "default": 180,
                    },
                },
                "required": ["command", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_remote_file",
            "description": "Read a configuration file, docker-compose.yml, systemd unit, or log file from the target.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Absolute path to read."},
                    "sudo": {"type": "boolean", "default": False},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_remote_file",
            "description": (
                "Write or update a configuration file (e.g., docker-compose.yml, nginx config, Helm values) "
                "on the target system to apply an upgrade or fix a broken upgrade."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Absolute path to write."},
                    "content": {"type": "string", "description": "Full replacement content of the file."},
                    "reason": {"type": "string", "description": "Why this file change is needed."},
                    "sudo": {"type": "boolean", "default": True},
                },
                "required": ["path", "content", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_backup",
            "description": "Trigger an additional snapshot/backup before a risky remediation step.",
            "parameters": {
                "type": "object",
                "properties": {
                    "providers": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of provider names (host_snapshot, docker_backup, k8s_backup, proxmox, hetzner). Leave empty for all applicable.",
                    },
                    "note": {"type": "string", "description": "Description of why this backup is taken."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "restore_backup",
            "description": "Restore a previously taken pre-upgrade snapshot/backup if an upgrade fails unrecoverably.",
            "parameters": {
                "type": "object",
                "properties": {
                    "backup_id": {"type": "string", "description": "ID of the BackupRecord to restore."},
                    "reason": {"type": "string", "description": "Why rollback is necessary."},
                },
                "required": ["backup_id", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_service_health",
            "description": "Run connector-native health checks (failed systemd units, unhealthy Docker containers, CrashLoopBackOff K8s pods).",
            "parameters": {
                "type": "object",
                "properties": {
                    "services": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional specific systemd units, container names, or K8s namespaces to check.",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_vendor_docs",
            "description": (
                "Search the public internet for official vendor upgrade guides, migration notes, Helm chart changelogs, "
                "or breaking-change advisories (runs from Update Assistant, not on the target server). Use this before "
                "performing major or multi-minor version jumps (e.g. Harbor, cert-manager, PostgreSQL, MariaDB, ingress-nginx) "
                "to check whether intermediate upgrades or manual migration steps are required."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search query, e.g. 'Harbor upgrade 2.11 to 2.15 migration guide' or 'cert-manager 1.20 to 1.21 breaking changes'.",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fetch_vendor_docs",
            "description": (
                "Fetch and read a public vendor documentation page, changelog, UPGRADING.md, or GitHub Releases API URL "
                "(e.g. https://api.github.com/repos/goharbor/harbor/releases) to verify exact migration steps, CRD updates, "
                "or breaking Helm value changes before upgrading."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Public http(s) URL to read (private/internal IPs are blocked).",
                    },
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ask_user",
            "description": (
                "Pause and ask the human operator a structured question when encountering an ambiguous breaking change, "
                "downtime/reboot decision, Helm-chart vs container-image version mismatch, or multi-item selection. "
                "Choose `single_select` when the operator should pick one option, `multi_select` when they can select "
                "multiple options (e.g. which workloads/packages to upgrade), or `free_text` for open-ended input."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "question": {"type": "string", "description": "Clear question (Markdown supported) for the operator."},
                    "question_type": {
                        "type": "string",
                        "enum": ["single_select", "multi_select", "free_text"],
                        "description": "UI presentation style: single_select (pick one), multi_select (checkboxes, pick any subset), or free_text.",
                        "default": "single_select",
                    },
                    "suggested_options": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Choice labels for single_select or multi_select questions (keep concise, <= 60 chars each).",
                    },
                    "allow_custom": {
                        "type": "boolean",
                        "description": "Whether the operator may also type a custom reply alongside options (default true).",
                        "default": True,
                    },
                },
                "required": ["question"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish_upgrade",
            "description": (
                "Mark the upgrade workflow finished after all updates and health checks have succeeded "
                "(or failed cleanly) AND after removing any temporary/scratch files you created on the target."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["completed", "failed", "rolled_back"],
                        "description": "Final outcome of the upgrade.",
                    },
                    "summary": {
                        "type": "string",
                        "description": "Clear summary of packages/charts/containers upgraded, issues fixed, and verification results.",
                    },
                },
                "required": ["status", "summary"],
            },
        },
    },
]
