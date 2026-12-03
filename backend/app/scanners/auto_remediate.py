"""Per-target automatic CVE remediation trigger evaluated after inventory/CVE scans."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.engine import ai_upgrade_manager
from app.core.config import Settings
from app.core.vault import CredentialVault
from app.models.models import Target, UpgradeJob, VulnerabilityFinding

logger = logging.getLogger(__name__)

_TERMINAL_JOB_STATUSES = ("completed", "failed", "cancelled", "rolled_back")
_SEVERITY_BUCKETS: dict[str, tuple[str, ...]] = {
    "CRITICAL": ("CRITICAL",),
    "HIGH": ("CRITICAL", "HIGH"),
    "MEDIUM": ("CRITICAL", "HIGH", "MEDIUM"),
    "LOW": ("CRITICAL", "HIGH", "MEDIUM", "LOW"),
    "ALL": ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"),
}
_RECENT_RETRY_COOLDOWN = timedelta(hours=6)


def normalize_auto_remediate_policy(raw: dict[str, Any] | None) -> dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    min_sev = str(data.get("min_severity") or "HIGH").upper()
    if min_sev not in _SEVERITY_BUCKETS:
        min_sev = "HIGH"
    mode = str(data.get("autonomy_mode") or "plan_approval")
    if mode not in ("plan_approval", "autonomous", "interactive", "semi_autonomous"):
        mode = "plan_approval"
    return {
        "enabled": bool(data.get("enabled", False)),
        "autonomy_mode": mode,
        "min_severity": min_sev,
        "kev_only": bool(data.get("kev_only", False)),
        "require_backup": bool(data.get("require_backup", False)),
        "user_instructions": str(data.get("user_instructions") or "").strip(),
    }


async def maybe_trigger_auto_remediation(
    db: AsyncSession,
    target: Target,
    *,
    vault: CredentialVault,
    settings: Settings,
    start_runner: bool = True,
) -> UpgradeJob | None:
    """Evaluate a target's auto-remediation policy after a CVE scan and launch an AI job if matched."""
    policy = normalize_auto_remediate_policy(target.auto_remediate_policy_json)
    if not policy["enabled"]:
        return None

    # 1. Never overlap with an already-active upgrade job on this target
    active = (
        await db.execute(
            select(UpgradeJob.id)
            .where(
                UpgradeJob.target_id == target.id,
                UpgradeJob.status.notin_(_TERMINAL_JOB_STATUSES),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if active:
        logger.info("Auto-remediate skipped for %s: active job %s already running", target.name, active[:8])
        return None

    # 2. Query open FIXABLE vulnerabilities matching policy thresholds
    allowed_sevs = _SEVERITY_BUCKETS[policy["min_severity"]]
    q = select(VulnerabilityFinding).where(
        VulnerabilityFinding.target_id == target.id,
        VulnerabilityFinding.status == "open",
        VulnerabilityFinding.fixed_version.is_not(None),
        VulnerabilityFinding.severity.in_(allowed_sevs),
    )
    if policy["kev_only"]:
        q = q.where(VulnerabilityFinding.is_kev.is_(True))

    matches = list((await db.execute(q)).scalars().all())
    if not matches:
        return None

    # Deduplicate CVE IDs in priority order (KEV -> severity -> EPSS)
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    matches.sort(
        key=lambda v: (
            0 if v.is_kev else 1,
            sev_rank.get(v.severity, 5),
            -(v.epss_score or 0.0),
            v.cve_id,
        )
    )
    cve_ids = list(dict.fromkeys(v.cve_id for v in matches))

    # 3. Cooldown guard: don't repeatedly re-launch on the exact same CVE set if a recent auto-job failed/cancelled
    cutoff = datetime.now(timezone.utc) - _RECENT_RETRY_COOLDOWN
    recent_jobs = (
        await db.execute(
            select(UpgradeJob)
            .where(
                UpgradeJob.target_id == target.id,
                UpgradeJob.started_at >= cutoff,
                UpgradeJob.status.in_(("failed", "cancelled")),
            )
            .order_by(UpgradeJob.started_at.desc())
            .limit(5)
        )
    ).scalars().all()
    target_set = set(cve_ids)
    for rj in recent_jobs:
        prev_set = set(rj.selected_cves_json or [])
        if prev_set and prev_set == target_set:
            logger.info(
                "Auto-remediate skipped for %s: identical CVE set (%d) already attempted by job %s within cooldown",
                target.name,
                len(cve_ids),
                rj.id[:8],
            )
            return None

    policy_summary = (
        f"[Auto-Remediation Policy] Triggered automatically after CVE scan "
        f"(min_severity={policy['min_severity']}, kev_only={policy['kev_only']}, "
        f"fixable_only=True, matched={len(cve_ids)} CVE(s))."
    )
    extra = policy["user_instructions"]
    instructions = f"{policy_summary}\n{extra}".strip() if extra else policy_summary

    job = UpgradeJob(
        target_id=target.id,
        autonomy_mode=policy["autonomy_mode"],
        status="queued",
        selected_cves_json=cve_ids,
        user_instructions=instructions,
        require_backup=policy["require_backup"],
        backup_providers_json=[],
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    logger.info(
        "Auto-remediation triggered for %s: job=%s mode=%s cves=%d",
        target.name,
        job.id[:8],
        job.autonomy_mode,
        len(cve_ids),
    )
    if start_runner:
        ai_upgrade_manager.start_job(job.id, vault=vault, settings=settings)
    return job
