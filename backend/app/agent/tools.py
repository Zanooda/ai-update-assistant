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
            "name": "ask_user",
            "description": (
                "Pause and ask the human operator a direct question when encountering an ambiguous breaking change, "
                "downtime decision, or unexpected configuration conflict."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "question": {"type": "string", "description": "Clear question for the operator."},
                    "suggested_options": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional suggested answers.",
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
