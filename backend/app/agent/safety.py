"""Command safety guardrail policy engine (hard-block catastrophic commands only)."""

from __future__ import annotations

from dataclasses import dataclass
import re

RiskLevel = str  # "BLOCKED" | "SAFE"


@dataclass(frozen=True)
class CommandClassification:
    risk: RiskLevel
    reason: str


# Hard-blocked catastrophic patterns (rejected in ALL modes)
_BLOCKED_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$|\*)"), "Catastrophic recursive delete on root filesystem"),
    (re.compile(r"\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+/(?:\s|$|\*)"), "Catastrophic recursive delete on root filesystem"),
    (re.compile(r"\bmkfs(\.[a-z0-9]+)?\b"), "Filesystem formatting command is blocked"),
    (re.compile(r"\bdd\b.*\bof=/dev/(sd|nvme|vd|hd|xvd)"), "Direct raw block device overwrite is blocked"),
    (re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;\s*:"), "Fork bomb pattern blocked"),
    (re.compile(r"\bshred\b.*\s/dev/"), "Block device shredding is blocked"),
    (re.compile(r">\s*/dev/(sd|nvme|vd|hd)"), "Raw redirect to block device is blocked"),
]


def classify_command(command: str) -> CommandClassification:
    """Classify a shell command into BLOCKED (catastrophic only) or SAFE."""
    cmd = command.strip()
    if not cmd:
        return CommandClassification("SAFE", "Empty command")

    for pat, reason in _BLOCKED_PATTERNS:
        if pat.search(cmd):
            return CommandClassification("BLOCKED", reason)

    return CommandClassification("SAFE", "Allowed command")


def requires_human_approval(risk: RiskLevel, autonomy_mode: str) -> bool:
    """Return True if executing a command must pause for operator approval.

    Modes:
      - `plan_approval` (default): Approve plan once; auto-run all non-blocked commands.
        (The AI still explicitly calls `ask_user` whenever operator input is genuinely needed.)
      - `autonomous`: Auto-run all non-blocked commands without pausing for plan approval.
      - `semi_autonomous`: Legacy alias treated identically to `plan_approval`.
      - `interactive`: Step-by-step mode — pause before every command.
    """
    if risk == "BLOCKED":
        return True
    if autonomy_mode == "interactive":
        return True
    return False
