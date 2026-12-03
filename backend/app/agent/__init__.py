"""AI Upgrade & Interactive Remediation Agent package."""

from app.agent.engine import AIUpgradeManager, AIUpgradeRunner, ApprovalDecision, ai_upgrade_manager, resolve_ai_config
from app.agent.events import JobEventHub, job_event_hub
from app.agent.safety import CommandClassification, classify_command, requires_human_approval
from app.agent.tools import AGENT_TOOLS

__all__ = [
    "AGENT_TOOLS",
    "AIUpgradeManager",
    "AIUpgradeRunner",
    "ApprovalDecision",
    "CommandClassification",
    "JobEventHub",
    "ai_upgrade_manager",
    "classify_command",
    "job_event_hub",
    "requires_human_approval",
    "resolve_ai_config",
]
