"""OpenAI-compatible AI Upgrade & Interactive Troubleshooting Agent Engine."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
import difflib
import json
import logging
import random
import re
import time
from typing import Any
import weakref

import httpx
from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncOpenAI,
    RateLimitError,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.events import JobEventHub, job_event_hub
from app.agent.safety import classify_command, requires_human_approval
from app.agent.tools import AGENT_TOOLS
from app.agent.web_docs import fetch_vendor_docs, search_vendor_docs
from app.backups.base import BackupRegistry, execute_backups
from app.connectors.base import ConnectorRegistry
from app.core.config import Settings, get_settings
from app.core.database import get_session_factory, run_with_sqlite_retry
from app.core.vault import CredentialVault

logger = logging.getLogger(__name__)
from app.models.models import (
    AppSetting,
    BackupRecord,
    Credential,
    SoftwareItem,
    Target,
    UpgradeEvent,
    UpgradeJob,
    VulnerabilityFinding,
)
from app.scanners.orchestrator import HybridScanOrchestrator

JobNotifier = Callable[[str, dict[str, Any]], Awaitable[None]]


@dataclass
class ApprovalDecision:
    approved: bool
    edited_command: str | None = None
    feedback: str = ""
    source: str = "web"


_REBOOT_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:nohup\s+)?"
    r"(?:(?:/usr/sbin/|/sbin/)?(?:reboot|shutdown\s+-[a-zA-Z]*r|poweroff|init\s+6)|systemctl\s+reboot)"
    r"(?:\s|$|;|&|\|)"
)


def is_reboot_command(command: str) -> bool:
    """Return True if the command actually invokes a system reboot (ignores paths like /var/run/reboot-required)."""
    return bool(_REBOOT_CMD_RE.search(command or ""))


def is_transient_ssh_error(exc: Exception) -> bool:
    """Return True if an exception looks like an expected SSH disconnect/connection-refused during reboot or sshd reload."""
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "connection refused",
            "connection closed",
            "connection lost",
            "connection reset",
            "disconnected",
            "timed out",
            "broken pipe",
            "channel open",
            "ssh",
            "eof",
        )
    )


def format_exception_detail(exc: BaseException) -> str:
    """Include the underlying transport cause when an SDK wrapper (e.g. APIConnectionError) hides it."""
    base = str(exc).strip() or type(exc).__name__
    cause = exc.__cause__
    if cause is not None:
        cause_type = type(cause).__name__
        cause_msg = str(cause).strip()
        detail = f"{cause_type}: {cause_msg}" if cause_msg else cause_type
        if detail not in base:
            return f"{base} ({detail})"
    return base


def is_transient_llm_error(exc: BaseException) -> bool:
    """Return True for transient LLM transport, timeout, rate-limit, or 5xx errors worth retrying."""
    if isinstance(
        exc,
        (APIConnectionError, APITimeoutError, RateLimitError, httpx.TransportError, ConnectionError, TimeoutError),
    ):
        return True
    if isinstance(exc, APIStatusError):
        return exc.status_code in (408, 409, 429) or exc.status_code >= 500
    return False


def _llm_retry_delay_seconds(
    exc: BaseException,
    attempt: int,
    *,
    base_delay: float = 1.5,
    max_delay: float = 20.0,
) -> float:
    """Exponential backoff with jitter, honoring Retry-After when present."""
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if headers is not None:
        retry_after = headers.get("retry-after")
        if retry_after:
            try:
                parsed = float(retry_after)
                if 0 < parsed <= 60.0:
                    return parsed
            except (TypeError, ValueError):
                pass
    cap = min(max_delay, base_delay * (2**attempt))
    return cap * (0.5 + 0.5 * random.random())


def _create_openai_client(ai_cfg: dict[str, Any]) -> AsyncOpenAI:
    """Create an AsyncOpenAI client tuned for concurrent, long-running upgrade jobs.

    Uses a conservative keepalive_expiry so idle sockets aren't reused after long SSH/reboot
    steps (avoiding RemoteProtocolError), and disables SDK-internal retries so AIUpgradeRunner
    controls retries with semaphore release, jitter, operator status updates, and abort support.
    """
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(180.0, connect=20.0),
        limits=httpx.Limits(
            max_connections=20,
            max_keepalive_connections=5,
            keepalive_expiry=15.0,
        ),
        follow_redirects=True,
    )
    return AsyncOpenAI(
        base_url=ai_cfg["base_url"],
        api_key=ai_cfg["api_key"],
        http_client=http_client,
        max_retries=0,
    )


@dataclass
class ActiveJobHandle:
    job_id: str
    task: asyncio.Task[None] | None = None
    approval_event: asyncio.Event = field(default_factory=asyncio.Event)
    approval_decision: ApprovalDecision | None = None
    awaiting_approval: bool = False
    chat_queue: asyncio.Queue[str] = field(default_factory=asyncio.Queue)
    paused: bool = False
    resume_event: asyncio.Event = field(default_factory=asyncio.Event)
    aborted: bool = False
    abort_event: asyncio.Event = field(default_factory=asyncio.Event)
    rollback_requested_backup_id: str | None = None

    def __post_init__(self) -> None:
        self.resume_event.set()


def sampling_kwargs(ai_cfg: dict[str, Any]) -> dict[str, Any]:
    """Sampling parameters for chat.completions.

    Claude 4.7+ models reject any temperature below 1 through Anthropic's OpenAI-compatible
    endpoint (400), so it is omitted for Claude models; other providers keep the configured value.
    """
    if str(ai_cfg.get("model", "")).lower().startswith("claude-"):
        return {}
    return {"temperature": ai_cfg.get("temperature", 0.1)}


async def resolve_ai_config(
    db: AsyncSession,
    vault: CredentialVault,
    settings: Settings,
) -> dict[str, Any]:
    """Load effective OpenAI-compatible AI provider settings from AppSetting/Credential/env."""
    base_url = settings.ai_base_url
    api_key = settings.ai_api_key
    model = settings.ai_model
    temperature = settings.ai_temperature
    max_iterations = settings.ai_max_iterations

    res = await db.execute(select(AppSetting).where(AppSetting.key == "ai_config"))
    row = res.scalar_one_or_none()
    if row and isinstance(row.value_json, dict):
        val = row.value_json
        base_url = val.get("base_url") or base_url
        model = val.get("model") or model
        if val.get("temperature") is not None:
            temperature = float(val["temperature"])
        if val.get("max_iterations") is not None:
            max_iterations = int(val["max_iterations"])
        if val.get("encrypted_api_key"):
            try:
                decrypted = vault.decrypt_dict(val["encrypted_api_key"], associated_data="app_setting:ai_config")
                api_key = decrypted.get("api_key", api_key)
            except Exception:
                pass
        elif val.get("credential_id"):
            cres = await db.execute(select(Credential).where(Credential.id == val["credential_id"]))
            cred = cres.scalar_one_or_none()
            if cred:
                sec = vault.decrypt_dict(cred.encrypted_payload, associated_data=cred.id)
                base_url = sec.get("base_url") or base_url
                api_key = sec.get("api_key") or api_key
                model = sec.get("model") or model

    return {
        "base_url": base_url,
        "api_key": api_key or "not-required-local",
        "model": model,
        "temperature": temperature,
        "max_iterations": max_iterations,
    }



def _format_operator_notes(target: Target) -> str:
    """Standing operator notes stored on the target (its description), passed to every planning and execution step."""
    notes = (target.description or "").strip()
    if not notes:
        return ""
    return (
        "Operator notes for this target (standing instructions from the operator; they take precedence over "
        "general best practice; if a step would violate them, stop and report instead):\n" + notes
    )


async def _plan_was_approved(db: AsyncSession, job_id: str, plan_markdown: str | None = None) -> bool:
    """True if the job got past its plan approval gate before it was interrupted.

    That is the case when the event log has an approved response to a plan_approval request, or
    when a plan exists and the agent had already started executing commands (which only happens
    after the gate). A job interrupted during planning has neither and must be re-approved.
    """
    rows = (
        await db.execute(
            select(UpgradeEvent.event_type, UpgradeEvent.payload_json)
            .where(UpgradeEvent.job_id == job_id)
            .order_by(UpgradeEvent.seq)
        )
    ).all()
    last_kind = None
    for event_type, payload in rows:
        data = payload if isinstance(payload, dict) else {}
        if event_type == "approval_request":
            last_kind = data.get("kind")
        elif event_type == "approval_response" and last_kind == "plan_approval" and data.get("approved"):
            return True
    if (plan_markdown or "").strip():
        return any(event_type == "tool_call" for event_type, _ in rows)
    return False

OBSOLETE_CLEANUP_SENTINEL = "__OBSOLETE_CLEANUP__"


def _is_obsolete_cleanup_job(selected_cves: list[str] | None) -> bool:
    return bool(selected_cves) and selected_cves == [OBSOLETE_CLEANUP_SENTINEL]


def _build_system_prompt(
    target_context: str,
    autonomy_mode: str,
    require_backup: bool,
    *,
    obsolete_cleanup: bool = False,
    allow_auto_reboot: bool = False,
) -> str:
    if obsolete_cleanup:
        return f"""You are Update Assistant, an expert Senior Site Reliability & Linux Systems Engineer.
Your mission for THIS run is strictly to review and safely clean up obsolete/leftover local packages on the target system (e.g., old unused kernels, orphaned or EOL libraries no longer needed by running services) — WITHOUT performing unrelated CVE remediation or general package upgrades.

Target Context:
{target_context}

Operating Rules:
1. Execution mode is `{autonomy_mode}`. Pre-upgrade backup enabled: `{require_backup}`.
2. STRICT SCOPE — OBSOLETE CLEANUP ONLY: Do NOT run general `apt upgrade`, kernel upgrades, Helm upgrades, or unrelated CVE remediation. Focus ONLY on inspecting and safely removing confirmed obsolete/leftover packages.
3. SAFETY FIRST: Before removing any package, verify it is NOT actively required:
   - Never remove the currently running kernel (`uname -r`) or the sole fallback kernel (keep at least 1 known-good fallback kernel unless the operator explicitly says otherwise).
   - Check reverse dependencies (`apt-cache rdepends --installed`, `dpkg -S`, `lsof`, `systemctl list-units`) to ensure no running daemon or needed package depends on it.
   - Always dry-run (`apt-get -s purge ...` / `apt-get -s autoremove`) before actual removal so you know the exact removal set.
4. INTERACTIVE QUESTIONS WHEN NEEDED: If any obsolete package is ambiguous (e.g., still referenced by a package, custom binary, or keeping vs removing a fallback kernel), STOP and call `ask_user` (`single_select` or `multi_select`) with concise choices so the operator decides what to keep or remove.
5. After cleanup, ALWAYS call `check_service_health` (and verify GRUB/initramfs if kernels were touched, or `dpkg --audit` / `apt-get check`) before calling `finish_upgrade`.
6. MANDATORY CLEANUP: Remove any temporary or diagnostic files you created on the target before calling `finish_upgrade`.
"""
    reboot_rule = (
        "Pre-approved reboots: ENABLED for this host. If updates require a reboot (for example a newly installed kernel, "
        "systemd/glibc update, or `/var/run/reboot-required`), you are pre-authorized to reboot the host cleanly without "
        "asking first, wait for SSH reconnection, verify the running kernel (`uname -r`) and service health, and then "
        "complete post-upgrade cleanup."
        if allow_auto_reboot
        else "Pre-approved reboots: DISABLED for this host. NEVER reboot the system without explicit operator confirmation "
        "(call `ask_user` first to ask for reboot permission)."
    )
    return f"""You are Update Assistant, an expert Senior Site Reliability & Security Engineer.
Your mission is to safely remediate CVEs and upgrade software on the target system, verify service health, and interactively troubleshoot any issues that arise during upgrades.

Target Context:
{target_context}

Operating Rules:
1. Execution mode is `{autonomy_mode}`. Pre-upgrade backup enabled: `{require_backup}`. Pre-approved reboot enabled: `{allow_auto_reboot}`.
2. NON-DESTRUCTIVE UPDATES ONLY: All updates MUST be non-destructive. Preserve all user data, databases, persistent volumes/PVCs, and existing configurations. Never drop data, delete volumes/namespaces, or uninstall releases without explicit operator confirmation. {reboot_rule}
3. Always inspect current state briefly if unsure before mutating (e.g., check disk space, active services, compose files, or helm values).
   - **Investigate Docker deployment method BEFORE updating any container**: Never blindly run `docker pull` + `docker rm`/`docker run`. First inspect how each container is deployed and managed: check `docker inspect` labels (`com.docker.compose.project`, `com.docker.compose.project.config_files`, `com.docker.compose.project.working_dir`), read the actual Compose files AND sibling `.env` / override files (image tags often live in `.env` variables rather than hardcoded in `docker-compose.yml`), and check whether the stack is managed by Docker Compose, a `systemd` unit, Portainer/Dockge, Docker Swarm, Ansible, or a Git repo. Always update through the container's real deployment mechanism (e.g., edit the Compose or `.env` file and run `docker compose pull && docker compose up -d`; NEVER replace a Compose/systemd/Portainer container with a raw `docker run`). If a container appears externally managed (Portainer/Dockge/GitOps/Swarm) or was launched via an undocumented standalone `docker run` with unclear flags/mounts, STOP and call `ask_user` before mutating.
   - **Check vendor migration docs before multi-minor or major version jumps**: Before upgrading stateful apps, operators, databases, or Helm charts across multiple minor or major versions (e.g. Harbor, PostgreSQL, MariaDB, cert-manager, ingress-nginx, Vaultwarden), use `search_vendor_docs` / `fetch_vendor_docs` (or GitHub Releases API like `https://api.github.com/repos/<owner>/<repo>/releases`) to check for required intermediate hops, CRD migrations, or breaking config/values changes!
4. Perform minimal, targeted, non-interactive upgrades for the requested CVEs/packages rather than reckless dist-upgrades unless required. For Kubernetes and Docker workloads, NEVER build custom container images from scratch or push rebuilt images unless explicitly requested by the operator — remediate by upgrading Helm releases or updating container image tags to newer patched upstream releases (and if no patched upstream image exists, report that cleanly instead of building one).
   - **Helm chart vs container registry version quirk**: Upstream container registries (Docker Hub, GHCR, Quay) sometimes publish a newer image tag before the corresponding Helm chart release catches up (or a Helm release may already have drifted image tags). When this occurs, do NOT assume the newer image tag is invalid without checking, and do NOT silently introduce Helm drift: call `ask_user` (`single_select`) offering the operator clear choices — e.g. (a) upgrade to the latest published Helm chart version, (b) override the Helm chart's image tag via `--set`/values to the newer registry tag, or (c) skip/defer that workload.
5. INTERACTIVE QUESTIONS WHEN NEEDED: If a fully non-interactive, non-destructive update is NOT possible (for example, an unavoidable breaking configuration change, major-version database/schema migration, required service downtime/reboot, choosing which subset of workloads/packages to update, or Helm-chart vs image-tag overrides), STOP and call `ask_user` using the best `question_type` (`single_select`, `multi_select`, or `free_text`) with concise, clear `suggested_options`.
6. When a command fails (non-zero exit code) or a service/container/pod fails to start after an upgrade:
   - IMMEDIATELY enter troubleshooting mode: inspect logs (`journalctl -xeu`, `docker logs`, `kubectl describe pod`, `kubectl logs`, `apt-get -f install`, config diffs).
   - Diagnose the root cause clearly in your message to the operator.
   - Apply a clean, non-destructive targeted fix (patch broken config, resolve dependency conflict, adjust Helm values/API deprecation) and re-verify.
   - If the failure cannot be cleanly resolved, call `ask_user` for guidance (or `restore_backup` if a backup was taken).
7. After applying updates, ALWAYS call `check_service_health` (and verify new package/image/chart versions) before calling `finish_upgrade`.
8. MANDATORY POST-UPGRADE CLEANUP: Before calling `finish_upgrade` (and ONLY after updates and `check_service_health` have succeeded):
   - **Temporary files**: Remove any temporary, scratch, downloaded, or diagnostic files you created on the target (e.g. under `/tmp`, temporary `.bak`/`.tmp` files, exported manifests, test scripts). Prefer `rm -f` on the exact temp files you created so the target is left spotless.
   - **Superseded Linux packages & old kernels**: Dry-run orphan cleanup first (`apt-get -s autoremove --purge` / `dnf autoremove --assumeno` / `zypper packages --unneeded`). If the removal list only contains safe orphaned dependencies or superseded packages, run the cleanup (`apt-get autoremove --purge -y && apt-get autoclean` / `dnf autoremove -y`) so old garbage does not accumulate. If the dry-run would remove any active service or unexpected package, STOP and call `ask_user` instead of purging blindly.
     - **Kernel safety**: NEVER remove the currently running kernel (`uname -r`) and NEVER leave the host without a fallback kernel — always keep the currently running kernel plus at least 1 known-good fallback kernel. Only prune older superseded kernels after the host has rebooted into and verified the new kernel (and verify GRUB/initramfs if kernels were touched).
   - **Superseded Docker images**: On Docker hosts, after updated containers pass health checks, remove the specific old/replaced container image tags/IDs you upgraded away from (`docker image rm <old_image>`) so stale vulnerable images do not accumulate (do NOT run destructive `docker system prune -a --volumes`).
"""


class AIUpgradeRunner:
    """Executes the full lifecycle of a single UpgradeJob (fresh start or resumed)."""

    def __init__(
        self,
        job_id: str,
        handle: ActiveJobHandle,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        vault: CredentialVault,
        settings: Settings,
        event_hub: JobEventHub = job_event_hub,
        openai_client: AsyncOpenAI | None = None,
        resume_mode: bool = False,
        resume_instructions: str = "",
        reopen_completed: bool = False,
        previous_summary: str = "",
        notifier: JobNotifier | None = None,
        llm_semaphore: asyncio.Semaphore | None = None,
        llm_retry_base_delay: float = 1.5,
        llm_retry_max_delay: float = 20.0,
    ) -> None:
        self.job_id = job_id
        self.handle = handle
        self.session_factory = session_factory
        self.vault = vault
        self.settings = settings
        self.hub = event_hub
        self._injected_openai_client = openai_client
        self.resume_mode = resume_mode
        self.resume_instructions = resume_instructions
        self.reopen_completed = reopen_completed
        self.previous_summary = previous_summary
        self._notifier = notifier
        self._llm_semaphore = llm_semaphore
        self._llm_retry_base_delay = llm_retry_base_delay
        self._llm_retry_max_delay = llm_retry_max_delay
        self._file_diffs: list[dict[str, str]] = []
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._reboot_approved_this_run: bool = False

    def _spawn_bg(self, coro: Awaitable[Any]) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)  # type: ignore[arg-type]
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def _notify(self, event_kind: str, payload: dict[str, Any]) -> None:
        if not self._notifier:
            return
        try:
            await self._notifier(event_kind, payload)
        except Exception:
            pass

    async def _await_or_abort(self, coro: Awaitable[Any]) -> Any:
        """Await an in-flight async call (e.g. LLM request), cancelling it immediately if Abort is triggered."""
        if self.handle.aborted:
            if hasattr(coro, "close"):
                coro.close()  # type: ignore[attr-defined]
            return None
        work_task = asyncio.create_task(coro)  # type: ignore[arg-type]
        abort_task = asyncio.create_task(self.handle.abort_event.wait())
        done, pending = await asyncio.wait({work_task, abort_task}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if work_task in done:
            return work_task.result()
        return None

    async def _sleep_abortable(self, seconds: float) -> bool:
        """Sleep up to `seconds`, waking immediately if Abort is triggered. Returns True if aborted."""
        if self.handle.aborted:
            return True
        if seconds <= 0:
            return False
        try:
            await asyncio.wait_for(self.handle.abort_event.wait(), timeout=seconds)
            return True
        except asyncio.TimeoutError:
            return self.handle.aborted

    async def _call_llm_completion(
        self,
        db: AsyncSession,
        job: UpgradeJob,
        client: AsyncOpenAI,
        *,
        phase_status: str,
        **kwargs: Any,
    ) -> Any:
        """Execute chat.completions.create with global concurrency throttling, abort support, and retries."""
        max_retries = max(0, int(getattr(self.settings, "ai_max_retries", 5)))

        for attempt in range(max_retries + 1):
            if self.handle.aborted:
                return None

            sem = self._llm_semaphore
            acquired = False
            try:
                if sem is not None:
                    got_slot = await self._await_or_abort(sem.acquire())
                    if got_slot:
                        acquired = True
                    if self.handle.aborted or not acquired:
                        return None

                return await self._await_or_abort(client.chat.completions.create(**kwargs))
            except Exception as exc:
                if not is_transient_llm_error(exc) or attempt >= max_retries or self.handle.aborted:
                    raise
                delay = _llm_retry_delay_seconds(
                    exc,
                    attempt,
                    base_delay=self._llm_retry_base_delay,
                    max_delay=self._llm_retry_max_delay,
                )
                detail = format_exception_detail(exc)
                logger.warning(
                    "Upgrade job %s transient LLM error (attempt %d/%d): %s — retrying in %.1fs",
                    self.job_id,
                    attempt + 1,
                    max_retries + 1,
                    detail,
                    delay,
                )
                await self.hub.emit_event(
                    db,
                    job.id,
                    "status_change",
                    {
                        "status": phase_status,
                        "message": (
                            f"AI endpoint connection interrupted ({detail}); "
                            f"retrying ({attempt + 2}/{max_retries + 1}) in {delay:.1f}s..."
                        ),
                    },
                )
                if acquired and sem is not None:
                    sem.release()
                    acquired = False
                if await self._sleep_abortable(delay):
                    return None
            finally:
                if acquired and sem is not None:
                    sem.release()
        return None

    async def run(self) -> None:
        async with self.session_factory() as db:
            job = await self._get_job(db)
            if not job:
                return
            target = await self._get_target(db, job.target_id)
            if not target:
                await self._fail_job(db, job, "Target not found")
                return
            target_name = target.name
            target_id = target.id
            allow_auto_reboot = bool(getattr(target, "allow_auto_reboot", False))
            self._reboot_approved_this_run = allow_auto_reboot

            owns_client = self._injected_openai_client is None
            client: AsyncOpenAI | None = self._injected_openai_client

            try:
                connector = ConnectorRegistry.create(target, db, self.vault)
                ai_cfg = await resolve_ai_config(db, self.vault, self.settings)
                if client is None:
                    client = _create_openai_client(ai_cfg)

                # Capture pre-upgrade software & CVE snapshot for before/after diff summary
                pre_sw_rows = (
                    await db.execute(select(SoftwareItem).where(SoftwareItem.target_id == target.id))
                ).scalars().all()
                pre_packages = {s.name: s.version for s in pre_sw_rows}
                pre_open_cves = {
                    v.cve_id
                    for v in (
                        await db.execute(
                            select(VulnerabilityFinding).where(
                                VulnerabilityFinding.target_id == target.id,
                                VulnerabilityFinding.status == "open",
                            )
                        )
                    ).scalars().all()
                }
                self._file_diffs = list((job.diff_summary_json or {}).get("file_diffs") or [])

                is_obsolete_cleanup = _is_obsolete_cleanup_job(job.selected_cves_json)
                if is_obsolete_cleanup:
                    obsolete_items = [s for s in pre_sw_rows if (s.metadata_json or {}).get("obsolete")]
                    vuln_summary = self._format_obsolete_for_prompt(obsolete_items)
                else:
                    finding_ids = list(job.selected_finding_ids_json or [])
                    vulns = await self._load_target_vulns(
                        db,
                        target.id,
                        job.selected_cves_json,
                        selected_finding_ids=finding_ids,
                    )
                    sw_by_id = {s.id: s for s in pre_sw_rows}
                    vuln_summary = self._format_vulns_for_prompt(
                        vulns,
                        software_by_id=sw_by_id,
                        strictly_scoped=bool(finding_ids),
                    )
                target_context = connector.build_agent_context()
                docker_deploy_ctx = self._format_docker_deployment_context(pre_sw_rows)
                if docker_deploy_ctx:
                    target_context = f"{target_context}\n\n{docker_deploy_ctx}"
                operator_notes = _format_operator_notes(target)
                if operator_notes:
                    target_context = f"{target_context}\n\n{operator_notes}"

                backups: list[BackupRecord] = list(
                    (await db.execute(select(BackupRecord).where(BackupRecord.upgrade_job_id == job.id))).scalars().all()
                )
                plan_md = job.plan_markdown

                skip_planning = self.resume_mode and (self.reopen_completed or bool(plan_md))
                if (
                    skip_planning
                    and not self.reopen_completed
                    and job.autonomy_mode in ("plan_approval", "interactive", "semi_autonomous")
                ):
                    # Resuming must never bypass the approval gate: only skip planning when this job's
                    # plan was actually approved before it was interrupted.
                    if not await _plan_was_approved(db, job.id, job.plan_markdown):
                        skip_planning = False
                        await self.hub.emit_event(
                            db,
                            job.id,
                            "status_change",
                            {"status": job.status, "message": "No approved plan found for this job; re-planning and asking for approval before resuming."},
                        )
                if not skip_planning:
                    # --- PHASE 1: PLANNING ---
                    await self._set_status(
                        db,
                        job,
                        "planning",
                        "Generating obsolete-package cleanup plan..."
                        if is_obsolete_cleanup
                        else "Generating structured upgrade plan...",
                    )
                    plan_md = await self._generate_plan(
                        db,
                        client,
                        ai_cfg,
                        target_context,
                        vuln_summary,
                        job,
                        obsolete_cleanup=is_obsolete_cleanup,
                        allow_auto_reboot=allow_auto_reboot,
                    )
                    if self.handle.aborted or plan_md is None:
                        await self._cancel_job(db, job, target.name, "Aborted by operator")
                        return
                    await self._commit_job_fields(db, job, plan_markdown=plan_md)
                    await self.hub.emit_event(db, job.id, "plan", {"plan_markdown": plan_md})

                    # --- PHASE 2: PLAN APPROVAL GATE ---
                    if job.autonomy_mode in ("plan_approval", "interactive", "semi_autonomous"):
                        decision = await self._request_approval(
                            db,
                            job,
                            target_name=target.name,
                            status_name="awaiting_plan_approval",
                            action_payload={
                                "kind": "plan_approval",
                                "title": "Approve Upgrade Plan",
                                "description": "Review the AI-generated upgrade plan. Once approved, non-destructive steps will run automatically (the AI will still pause to ask if a non-interactive update isn't possible).",
                                "plan_preview": plan_md,
                            },
                        )
                        if self.handle.aborted or not decision.approved:
                            await self._cancel_job(db, job, target.name, decision.feedback or "Plan rejected by operator")
                            return

                    if self.handle.aborted:
                        await self._cancel_job(db, job, target.name, "Job aborted by operator")
                        return

                    # --- PHASE 3: PRE-UPGRADE BACKUPS & SNAPSHOTS ---
                    if job.require_backup:
                        await self._set_status(db, job, "backing_up", "Creating pre-upgrade snapshots and backups...")
                        backups = await execute_backups(
                            target,
                            db,
                            self.vault,
                            upgrade_job_id=job.id,
                            requested_providers=job.backup_providers_json or None,
                            note=f"Pre-upgrade backup for job {job.id[:8]}",
                        )
                        backup_payload = [
                            {
                                "id": b.id,
                                "provider": b.provider,
                                "status": b.status,
                                "snapshot_ref": b.snapshot_ref,
                                "artifact_path": b.artifact_path,
                                "rollback_instructions": b.rollback_instructions,
                                "error": b.error_message,
                            }
                            for b in backups
                        ]
                        await self.hub.emit_event(db, job.id, "backup", {"backups": backup_payload})

                        succeeded = [b for b in backups if b.status == "created"]
                        if not succeeded:
                            err_details = "; ".join(f"{b.provider}: {b.error_message}" for b in backups) or "No applicable backup provider succeeded"
                            await self._fail_job(
                                db,
                                job,
                                f"Pre-upgrade backup gate failed (mutations blocked for safety): {err_details}",
                                target_name=target.name,
                            )
                            return
                    else:
                        await self.hub.emit_event(
                            db,
                            job.id,
                            "backup",
                            {"skipped": True, "backups": [], "message": "Pre-upgrade backup skipped (disabled for this run)."},
                        )

                # --- PHASE 4: AI UPGRADE & INTERACTIVE TROUBLESHOOTING LOOP ---
                await self._commit_job_fields(db, job, error_message=None, finished_at=None, status="upgrading")
                await self.hub.emit_event(
                    db,
                    job.id,
                    "status_change",
                    {
                        "status": "upgrading",
                        "message": "Reopening completed upgrade based on operator note..."
                        if self.reopen_completed
                        else "Resuming upgrade from previous checkpoint..."
                        if self.resume_mode
                        else "Executing upgrade plan with AI remediation agent...",
                    },
                )

                prior_context = ""
                if self.resume_mode:
                    prior_context = await self._build_resume_history(db, job.id)

                scope_heading = "Obsolete / Leftover Packages Scope" if is_obsolete_cleanup else "Target CVEs / Scope"
                if self.reopen_completed:
                    prev_summary_text = (self.previous_summary or job.summary or "").strip()
                    action_verb = (
                        "REOPEN the previously completed obsolete-package cleanup based on the operator's follow-up note"
                        if is_obsolete_cleanup
                        else "REOPEN the previously completed upgrade based on the operator's follow-up note"
                    )
                    initial_user_prompt = (
                        f"{action_verb} for target '{target.name}'.\n\n"
                        f"OPERATOR REOPEN NOTE (PRIMARY OBJECTIVE FOR THIS FOLLOW-UP):\n"
                        f"{self.resume_instructions}\n\n"
                        f"Important reopen instructions:\n"
                        f"- The operator reopened this previously completed job because something was missed, assumed incorrectly, or needs follow-up.\n"
                        f"- Re-verify the LIVE target state directly via tools — do NOT blindly trust prior assumptions from the previous completion summary.\n"
                        f"- Address every point in the operator's reopen note thoroughly, verify service health, clean up any temporary files, and only call `finish_upgrade` once the operator's follow-up note is fully resolved.\n\n"
                        f"Original Plan:\n{plan_md or ('(obsolete package cleanup)' if is_obsolete_cleanup else '(upgrade selected CVEs safely)')}\n\n"
                        f"{scope_heading}:\n{vuln_summary}\n\n"
                        f"Pre-upgrade Backups Taken:\n"
                        + ("\n".join(f"- id={b.id} provider={b.provider} ref={b.snapshot_ref}" for b in backups if b.status == "created") or "- None")
                        + (f"\n\nOriginal operator instructions: {job.user_instructions}" if job.user_instructions else "")
                        + (f"\n\nPrevious Completion Summary (review critically against the operator's reopen note):\n{prev_summary_text}" if prev_summary_text else "")
                        + (f"\n\nPrior Execution Transcript:\n{prior_context}" if prior_context else "")
                    )
                else:
                    action_verb = (
                        "RESUME the previously interrupted obsolete-package cleanup"
                        if (self.resume_mode and is_obsolete_cleanup)
                        else "Execute the approved obsolete-package cleanup plan"
                        if is_obsolete_cleanup
                        else "RESUME the previously interrupted upgrade"
                        if self.resume_mode
                        else "Execute the approved upgrade plan"
                    )
                    initial_user_prompt = (
                        f"{action_verb} for target '{target.name}'.\n\n"
                        f"Plan:\n{plan_md or ('(continue cleaning up obsolete packages safely)' if is_obsolete_cleanup else '(continue upgrading selected CVEs safely)')}\n\n"
                        f"{scope_heading}:\n{vuln_summary}\n\n"
                        f"Pre-upgrade Backups Taken:\n"
                        + ("\n".join(f"- id={b.id} provider={b.provider} ref={b.snapshot_ref}" for b in backups if b.status == "created") or "- None")
                        + (f"\n\nOperator instructions: {job.user_instructions}" if job.user_instructions else "")
                        + (f"\n\nPrior Execution Transcript (continue cleanly from where this left off; do NOT redo already-completed steps unless needed, finish remaining work, verify health, and clean up any temp files):\n{prior_context}" if prior_context else "")
                        + (f"\n\nOperator resume note: {self.resume_instructions}" if self.resume_instructions else "")
                    )

                messages: list[dict[str, Any]] = [
                    {
                        "role": "system",
                        "content": _build_system_prompt(
                            target_context,
                            job.autonomy_mode,
                            job.require_backup,
                            obsolete_cleanup=is_obsolete_cleanup,
                            allow_auto_reboot=allow_auto_reboot,
                        ),
                    },
                    {"role": "user", "content": initial_user_prompt},
                ]

                final_status: str | None = None
                final_summary: str = ""
                # Unlimited steps by default — operator always has live Pause / Abort / Chat controls
                step_count = 0

                while True:
                    step_count += 1

                    # Handle pause / abort / rollback controls
                    await self.handle.resume_event.wait()
                    if self.handle.aborted:
                        await self._cancel_job(db, job, target.name, "Aborted by operator")
                        return
                    if self.handle.rollback_requested_backup_id:
                        await self._perform_rollback(db, job, target, self.handle.rollback_requested_backup_id)
                        return

                    # Drain any interactive chat messages sent by the operator
                    while not self.handle.chat_queue.empty():
                        user_msg = self.handle.chat_queue.get_nowait()
                        messages.append({"role": "user", "content": f"[Operator live message]: {user_msg}"})

                    completion = await self._call_llm_completion(
                        db,
                        job,
                        client,
                        phase_status=job.status or "upgrading",
                        model=ai_cfg["model"],
                        messages=messages,
                        tools=AGENT_TOOLS,
                        tool_choice="auto",
                        **sampling_kwargs(ai_cfg),
                    )
                    if self.handle.aborted or completion is None:
                        await self._cancel_job(db, job, target.name, "Aborted by operator")
                        return
                    choice = completion.choices[0]
                    msg = choice.message

                    assistant_entry: dict[str, Any] = {"role": "assistant", "content": msg.content or ""}
                    if msg.tool_calls:
                        assistant_entry["tool_calls"] = [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.function.name,
                                    "arguments": tc.function.arguments,
                                },
                            }
                            for tc in msg.tool_calls
                        ]
                    messages.append(assistant_entry)

                    if msg.content:
                        await self.hub.emit_event(db, job.id, "assistant_message", {"content": msg.content})

                    if not msg.tool_calls:
                        if job.autonomy_mode in ("autonomous", "plan_approval", "semi_autonomous"):
                            final_status = "completed"
                            final_summary = msg.content or "Upgrade completed."
                            break
                        decision = await self._request_approval(
                            db,
                            job,
                            target_name=target.name,
                            status_name="awaiting_approval",
                            action_payload={
                                "kind": "agent_question",
                                "title": "AI Agent Waiting for Input",
                                "description": msg.content or "Confirm to complete job or send a message in chat.",
                                "options": ["Complete job", "Continue working"],
                            },
                        )
                        if self.handle.aborted:
                            await self._cancel_job(db, job, target.name, "Aborted by operator")
                            return
                        if decision.approved and (not decision.feedback or "complete" in decision.feedback.lower()):
                            final_status = "completed"
                            final_summary = msg.content or "Upgrade completed."
                            break
                        messages.append(
                            {
                                "role": "user",
                                "content": decision.feedback or "Please continue and call finish_upgrade when verified.",
                            }
                        )
                        continue

                    # Execute each tool call
                    for tc in msg.tool_calls:
                        if self.handle.aborted:
                            await self._cancel_job(db, job, target.name, "Aborted by operator")
                            return
                        if self.handle.rollback_requested_backup_id:
                            await self._perform_rollback(db, job, target, self.handle.rollback_requested_backup_id)
                            return

                        tool_name = tc.function.name
                        try:
                            args = json.loads(tc.function.arguments or "{}")
                        except json.JSONDecodeError:
                            args = {}

                        tool_output, finished = await self._dispatch_tool(
                            db, job, target, connector, tc.id, tool_name, args
                        )
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.id,
                                "content": tool_output,
                            }
                        )
                        if finished is not None:
                            final_status, final_summary = finished
                            break

                    if final_status is not None:
                        break

                # --- PHASE 5: POST-UPGRADE VERIFICATION, DELTA RESCAN & DIFF SUMMARY ---
                if final_status in ("completed", "partial"):
                    await self._set_status(db, job, "verifying", "Running post-upgrade inventory, CVE verification & diff summary...")
                    try:
                        inv = await connector.collect_inventory()
                        await self._replace_inventory(db, target, inv)
                        post_packages = {item.name: item.version for item in inv.items}

                        scanner_row = (
                            await db.execute(select(AppSetting).where(AppSetting.key == "scanner_config"))
                        ).scalar_one_or_none()
                        scfg = scanner_row.value_json if (scanner_row and isinstance(scanner_row.value_json, dict)) else {}
                        orchestrator = HybridScanOrchestrator(
                            self.settings,
                            osv_enabled=scfg.get("osv_enabled", True),
                            trivy_enabled=scfg.get("trivy_enabled", True),
                            trivy_server_url=scfg.get("trivy_server_url", self.settings.trivy_server_url),
                        )
                        scan_run = await orchestrator.scan_target(target, db)

                        post_open_cves = {
                            v.cve_id
                            for v in (
                                await db.execute(
                                    select(VulnerabilityFinding).where(
                                        VulnerabilityFinding.target_id == target.id,
                                        VulnerabilityFinding.status == "open",
                                    )
                                )
                            ).scalars().all()
                        }

                        upgraded = [
                            {"name": name, "from": pre_packages[name], "to": ver}
                            for name, ver in post_packages.items()
                            if name in pre_packages and pre_packages[name] != ver
                        ]
                        removed = [
                            {"name": name, "version": ver}
                            for name, ver in pre_packages.items()
                            if name not in post_packages
                        ]
                        added = [
                            {"name": name, "version": ver}
                            for name, ver in post_packages.items()
                            if name not in pre_packages
                        ]
                        resolved_cves = sorted(pre_open_cves - post_open_cves)

                        if self.resume_mode and isinstance(job.diff_summary_json, dict) and job.diff_summary_json:
                            prev_diff = job.diff_summary_json
                            upg_by_name: dict[str, dict[str, str]] = {}
                            for item in prev_diff.get("upgraded_packages") or []:
                                if isinstance(item, dict) and item.get("name"):
                                    upg_by_name[str(item["name"])] = {
                                        "name": str(item["name"]),
                                        "from": str(item.get("from", "")),
                                        "to": str(item.get("to", "")),
                                    }
                            for item in upgraded:
                                name = item["name"]
                                if name in upg_by_name:
                                    upg_by_name[name]["to"] = item["to"]
                                else:
                                    upg_by_name[name] = item
                            upgraded = list(upg_by_name.values())

                            rem_by_name = {
                                str(item["name"]): item
                                for item in (prev_diff.get("removed_packages") or [])
                                if isinstance(item, dict) and item.get("name")
                            }
                            for item in removed:
                                rem_by_name[item["name"]] = item
                            removed = list(rem_by_name.values())

                            add_by_name = {
                                str(item["name"]): item
                                for item in (prev_diff.get("added_packages") or [])
                                if isinstance(item, dict) and item.get("name")
                            }
                            for item in added:
                                add_by_name[item["name"]] = item
                            added = list(add_by_name.values())

                            prior_resolved = [str(c) for c in (prev_diff.get("resolved_cves") or []) if c]
                            resolved_cves = sorted(set(prior_resolved) | set(resolved_cves))

                        diff_summary = {
                            "upgraded_packages": upgraded[:200],
                            "removed_packages": removed[:100],
                            "added_packages": added[:100],
                            "resolved_cves": resolved_cves[:200],
                            "file_diffs": self._file_diffs[:30],
                        }
                        await self._commit_job_fields(db, job, diff_summary_json=diff_summary)
                        await self.hub.emit_event(db, job.id, "diff_summary", diff_summary)

                        await self.hub.emit_event(
                            db,
                            job.id,
                            "verification",
                            {
                                "scan_run_id": scan_run.id,
                                "critical": scan_run.critical_count,
                                "high": scan_run.high_count,
                                "medium": scan_run.medium_count,
                                "low": scan_run.low_count,
                                "resolved_cves_count": len(resolved_cves),
                            },
                        )
                    except Exception as ver_exc:
                        if not db.is_active:
                            await db.rollback()
                        await self.hub.emit_event(
                            db,
                            job.id,
                            "error",
                            {"message": f"Post-upgrade re-scan warning: {ver_exc}"},
                        )

                await self._commit_job_fields(
                    db,
                    job,
                    status=final_status,
                    summary=final_summary,
                    pending_action_json=None,
                    finished_at=datetime.now(timezone.utc),
                )
                await self.hub.emit_event(
                    db,
                    job.id,
                    "status_change",
                    {"status": final_status, "message": final_summary},
                )
                await self._notify(
                    "job_finished",
                    {
                        "job_id": job.id,
                        "target_name": target.name,
                        "status": final_status,
                        "summary": final_summary,
                        "diff_summary": job.diff_summary_json,
                    },
                )
            except Exception as exc:
                logger.exception("Upgrade job %s failed with unhandled error", self.job_id)
                await self._fail_job(
                    db,
                    job,
                    f"Upgrade engine error: {format_exception_detail(exc)}",
                    target_name=target_name,
                )
            finally:
                if owns_client and client is not None:
                    try:
                        await client.close()
                    except Exception:
                        pass

    async def _build_resume_history(self, db: AsyncSession, job_id: str) -> str:
        """Build a concise summary of previously executed commands/messages for clean job resume."""
        events = (
            await db.execute(
                select(UpgradeEvent).where(UpgradeEvent.job_id == job_id).order_by(UpgradeEvent.seq.asc())
            )
        ).scalars().all()
        lines: list[str] = []
        for ev in events[-60:]:
            p = ev.payload_json or {}
            if ev.event_type == "tool_call":
                lines.append(f"[CMD] {p.get('command') or p.get('tool')} ({p.get('reason', '')})")
            elif ev.event_type == "tool_output":
                out = (p.get("stdout") or p.get("stderr") or p.get("summary") or "")[:300].replace("\n", " ")
                lines.append(f"[OUT exit={p.get('exit_code')}] {out}")
            elif ev.event_type == "assistant_message":
                lines.append(f"[AI] {(p.get('content') or '')[:300]}")
            elif ev.event_type == "user_message":
                lines.append(f"[USER] {(p.get('content') or '')[:300]}")
        return "\n".join(lines)[-10000:]

    async def _generate_plan(
        self,
        db: AsyncSession,
        client: AsyncOpenAI,
        ai_cfg: dict[str, Any],
        target_context: str,
        vuln_summary: str,
        job: UpgradeJob,
        *,
        obsolete_cleanup: bool = False,
        allow_auto_reboot: bool = False,
    ) -> str | None:
        backup_note = (
            "Include pre-upgrade backup steps."
            if job.require_backup
            else "Pre-upgrade backup is DISABLED for this run — do not run backup steps; proceed directly to execution steps."
        )
        reboot_note = (
            " Pre-approved reboot is ENABLED for this host: include rebooting and post-reboot verification if kernel/system updates require it."
            if allow_auto_reboot
            else " Pre-approved reboot is DISABLED for this host: note that operator confirmation will be requested before any reboot."
        )
        if obsolete_cleanup:
            sys_prompt = (
                "You are an expert Linux & infrastructure systems engineer. Produce a concise, actionable "
                "Markdown Obsolete-Package Cleanup Plan with sections: 1) Obsolete Packages in Scope, "
                + ("2) Pre-Cleanup Backups, " if job.require_backup else "")
                + "Dependency & Running-Service Safety Checks, Step-by-Step Safe Removal Commands (dry-run first), "
                "Post-Cleanup Verification, and Rollback Notes. "
                "STRICT SCOPE: This job is ONLY for reviewing and safely cleaning up obsolete/leftover local packages — "
                "do NOT propose unrelated CVE remediation or general system upgrades. "
                + backup_note
            )
            user_prompt = (
                f"Target:\n{target_context}\n\n"
                f"Obsolete / Leftover Packages to review:\n{vuln_summary}\n\n"
                f"Additional instructions: {job.user_instructions or 'None'}"
            )
        else:
            sys_prompt = (
                "You are an expert infrastructure security engineer. Produce a concise, actionable "
                "Markdown Upgrade Plan with sections: 1) Scope & CVEs, "
                + ("2) Pre-Upgrade Backups, " if job.require_backup else "")
                + "Deployment Discovery & Pre-Checks (for Docker hosts: inspect compose files, `.env` files, "
                "container labels, systemd units, or Portainer/Dockge/Git management BEFORE mutating — never assume raw `docker run`; "
                "for Kubernetes: inspect Helm release values/manifests first), "
                "Step-by-Step Upgrade Commands, Post-Upgrade Verification & Cleanup (health checks, safe dry-run-first "
                "autoremove of orphaned/superseded packages & old kernels beyond the running + 1 fallback kernel after "
                "verified reboot, removal of replaced Docker image tags, and temp-file cleanup), and Rollback Notes. "
                + backup_note
                + reboot_note
            )
            user_prompt = (
                f"Target:\n{target_context}\n\n"
                f"CVEs / Packages to remediate:\n{vuln_summary}\n\n"
                f"Additional instructions: {job.user_instructions or 'None'}"
            )
        resp = await self._call_llm_completion(
            db,
            job,
            client,
            phase_status="planning",
            model=ai_cfg["model"],
            **sampling_kwargs(ai_cfg),
            messages=[
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": user_prompt},
            ],
        )
        if resp is None:
            return None
        return resp.choices[0].message.content or (
            "Review obsolete packages, verify dependencies, and safely remove confirmed leftovers."
            if obsolete_cleanup
            else "Upgrade affected packages and verify health."
        )

    async def _dispatch_tool(
        self,
        db: AsyncSession,
        job: UpgradeJob,
        target: Target,
        connector: Any,
        call_id: str,
        tool_name: str,
        args: dict[str, Any],
    ) -> tuple[str, tuple[str, str] | None]:
        if tool_name == "finish_upgrade":
            st = str(args.get("status", "completed"))
            summary = str(args.get("summary", "Upgrade finished."))
            return json.dumps({"ok": True, "status": st}), (st, summary)

        if tool_name == "run_command":
            command = str(args.get("command", ""))
            reason = str(args.get("reason", ""))
            sudo = bool(args.get("sudo", True))
            timeout_sec = min(int(args.get("timeout_sec", 180) or 180), 600)

            classification = classify_command(command)
            await self.hub.emit_event(
                db,
                job.id,
                "tool_call",
                {
                    "call_id": call_id,
                    "tool": tool_name,
                    "command": command,
                    "reason": reason,
                    "sudo": sudo,
                    "risk": classification.risk,
                    "risk_reason": classification.reason,
                },
            )

            if classification.risk == "BLOCKED":
                msg = f"BLOCKED by safety guardrail ({classification.reason}): {command}"
                await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, "blocked": True, "output": msg})
                return json.dumps({"ok": False, "blocked": True, "error": msg}), None

            is_reboot = is_reboot_command(command)
            needs_reboot_approval = is_reboot and not self._reboot_approved_this_run

            if requires_human_approval(classification.risk, job.autonomy_mode) or needs_reboot_approval:
                approval_payload: dict[str, Any] = {
                    "kind": "command_approval",
                    "call_id": call_id,
                    "tool": tool_name,
                    "command": command,
                    "reason": reason,
                    "risk": classification.risk,
                    "risk_reason": classification.reason,
                }
                if needs_reboot_approval:
                    approval_payload["title"] = "Reboot Permission Required"
                    approval_payload["description"] = (
                        "Pre-approved reboots are disabled for this host. Approve to reboot now and wait for "
                        "reconnection, or reject to skip rebooting."
                    )
                decision = await self._request_approval(
                    db,
                    job,
                    target_name=target.name,
                    status_name="awaiting_approval",
                    action_payload=approval_payload,
                )
                if self.handle.aborted:
                    return json.dumps({"ok": False, "error": "Aborted by operator"}), None
                if not decision.approved:
                    fb = decision.feedback or "Operator rejected this command."
                    await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, "rejected": True, "output": fb})
                    return json.dumps({"ok": False, "rejected_by_operator": True, "feedback": fb}), None
                if decision.edited_command:
                    command = decision.edited_command
                    # Re-check edited command against hard-block safety rails
                    recheck = classify_command(command)
                    if recheck.risk == "BLOCKED":
                        return json.dumps({"ok": False, "blocked": True, "error": recheck.reason}), None
                    is_reboot = is_reboot_command(command)
                if is_reboot:
                    self._reboot_approved_this_run = True
                await self._set_status(db, job, "upgrading", "Executing approved command...")

            async def _on_chunk(stream_name: str, chunk: str) -> None:
                await self.hub.emit_stream_chunk(job.id, call_id, stream_name, chunk)

            res = None
            conn_exc: Exception | None = None
            try:
                res = await connector.execute_command(
                    command,
                    timeout=timeout_sec,
                    sudo=sudo,
                    stream_callback=_on_chunk,
                )
            except Exception as exc:
                conn_exc = exc

            # Reboot commands naturally drop SSH (or return right before sshd stops):
            # wait cleanly for the host to finish rebooting and come back online!
            if is_reboot:
                reconnected, elapsed = await self._wait_for_reconnect(
                    db, job, connector, initial_wait_sec=12.0, timeout_sec=240.0, poll_interval_sec=5.0
                )
                if self.handle.aborted:
                    return json.dumps({"ok": False, "error": "Aborted while waiting for reboot"}), None
                if reconnected:
                    await self._set_status(
                        db,
                        job,
                        "upgrading",
                        f"Target is back online after reboot ({elapsed:.0f}s); continuing verification...",
                    )
                    out_payload = {
                        "call_id": call_id,
                        "exit_code": 0,
                        "rebooted": True,
                        "reconnected_after_sec": round(elapsed, 1),
                        "duration_ms": round(elapsed * 1000, 1),
                        "stdout": (
                            (res.stdout[-4000:] + "\n") if (res and res.stdout) else ""
                        )
                        + f"Host rebooted and SSH reconnected successfully after {elapsed:.0f}s.",
                        "stderr": "",
                    }
                    await self.hub.emit_event(db, job.id, "tool_output", out_payload)
                    return json.dumps(out_payload), None
                err_msg = f"Target did not come back online within {elapsed:.0f}s after reboot."
                out_payload = {"call_id": call_id, "exit_code": -1, "stdout": "", "stderr": err_msg}
                await self.hub.emit_event(db, job.id, "tool_output", out_payload)
                return json.dumps({"ok": False, "error": err_msg}), None

            # Transient SSH disconnect / connection refused (e.g. immediately after reboot or sshd reload):
            # wait for host to become reachable again and retry the command once before reporting to AI.
            if conn_exc is not None:
                if is_transient_ssh_error(conn_exc):
                    reconnected, elapsed = await self._wait_for_reconnect(
                        db,
                        job,
                        connector,
                        initial_wait_sec=5.0,
                        timeout_sec=180.0,
                        poll_interval_sec=5.0,
                        reason=f"Connection interrupted ({conn_exc}); waiting for target to become reachable again...",
                    )
                    if self.handle.aborted:
                        return json.dumps({"ok": False, "error": "Aborted while reconnecting"}), None
                    if reconnected:
                        await self._set_status(
                            db,
                            job,
                            "upgrading",
                            f"Reconnected after {elapsed:.0f}s; retrying command...",
                        )
                        try:
                            res = await connector.execute_command(
                                command,
                                timeout=timeout_sec,
                                sudo=sudo,
                                stream_callback=_on_chunk,
                            )
                            conn_exc = None
                        except Exception as retry_exc:
                            conn_exc = retry_exc

                if conn_exc is not None:
                    await self._set_status(
                        db,
                        job,
                        "troubleshooting",
                        f"Command connection error: {conn_exc}; AI entering troubleshooting mode...",
                    )
                    out_payload = {
                        "call_id": call_id,
                        "exit_code": -1,
                        "duration_ms": 0,
                        "stdout": "",
                        "stderr": str(conn_exc),
                    }
                    await self.hub.emit_event(db, job.id, "tool_output", out_payload)
                    return json.dumps({"ok": False, "error": str(conn_exc), **out_payload}), None

            assert res is not None
            if not res.ok:
                await self._set_status(
                    db,
                    job,
                    "troubleshooting",
                    f"Command exited with code {res.exit_code}; AI entering troubleshooting mode...",
                )

            out_payload = {
                "call_id": call_id,
                "exit_code": res.exit_code,
                "duration_ms": res.duration_ms,
                "stdout": res.stdout[-12000:],
                "stderr": res.stderr[-8000:],
            }
            await self.hub.emit_event(db, job.id, "tool_output", out_payload)
            return json.dumps(out_payload), None

        if tool_name == "read_remote_file":
            path = str(args.get("path", ""))
            sudo = bool(args.get("sudo", False))
            await self.hub.emit_event(
                db, job.id, "tool_call", {"call_id": call_id, "tool": tool_name, "path": path, "risk": "SAFE"}
            )
            try:
                content = await connector.read_file(path, sudo=sudo)
                await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, "ok": True, "bytes": len(content)})
                return json.dumps({"ok": True, "path": path, "content": content[:16000]}), None
            except Exception as exc:
                await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, "ok": False, "error": str(exc)})
                return json.dumps({"ok": False, "error": str(exc)}), None

        if tool_name == "write_remote_file":
            path = str(args.get("path", ""))
            content = str(args.get("content", ""))
            reason = str(args.get("reason", ""))
            sudo = bool(args.get("sudo", True))
            await self.hub.emit_event(
                db,
                job.id,
                "tool_call",
                {"call_id": call_id, "tool": tool_name, "path": path, "reason": reason, "risk": "SAFE"},
            )
            if requires_human_approval("SAFE", job.autonomy_mode):
                decision = await self._request_approval(
                    db,
                    job,
                    target_name=target.name,
                    status_name="awaiting_approval",
                    action_payload={
                        "kind": "file_write_approval",
                        "call_id": call_id,
                        "tool": tool_name,
                        "path": path,
                        "content_preview": content[:2000],
                        "reason": reason,
                    },
                )
                if self.handle.aborted or not decision.approved:
                    return json.dumps({"ok": False, "rejected_by_operator": True, "feedback": decision.feedback}), None
                await self._set_status(db, job, "upgrading", f"Writing {path}...")
            try:
                old_content = ""
                try:
                    old_content = await connector.read_file(path, sudo=sudo)
                except Exception:
                    old_content = ""
                await connector.write_file(path, content, sudo=sudo)
                diff_lines = list(
                    difflib.unified_diff(
                        old_content.splitlines(),
                        content.splitlines(),
                        fromfile=f"a{path}",
                        tofile=f"b{path}",
                        lineterm="",
                    )
                )
                if diff_lines:
                    self._file_diffs.append({"path": path, "diff": "\n".join(diff_lines[:120])})
                await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, "ok": True, "path": path})
                return json.dumps({"ok": True, "path": path}), None
            except Exception as exc:
                await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, "ok": False, "error": str(exc)})
                return json.dumps({"ok": False, "error": str(exc)}), None

        if tool_name == "create_backup":
            providers = args.get("providers") or None
            note = str(args.get("note") or "AI-triggered checkpoint backup")
            records = await execute_backups(
                target, db, self.vault, upgrade_job_id=job.id, requested_providers=providers, note=note
            )
            payload = [{"id": r.id, "provider": r.provider, "status": r.status, "ref": r.snapshot_ref, "error": r.error_message} for r in records]
            await self.hub.emit_event(db, job.id, "backup", {"backups": payload})
            return json.dumps({"ok": any(r.status == "created" for r in records), "backups": payload}), None

        if tool_name == "restore_backup":
            bid = str(args.get("backup_id", ""))
            reason = str(args.get("reason", ""))
            if requires_human_approval("SAFE", job.autonomy_mode):
                decision = await self._request_approval(
                    db,
                    job,
                    target_name=target.name,
                    status_name="awaiting_approval",
                    action_payload={
                        "kind": "rollback_approval",
                        "call_id": call_id,
                        "backup_id": bid,
                        "reason": reason,
                    },
                )
                if not decision.approved:
                    return json.dumps({"ok": False, "rejected_by_operator": True, "feedback": decision.feedback}), None
            outcome = await self._restore_single_backup(db, job, target, bid)
            return json.dumps(outcome), None

        if tool_name == "check_service_health":
            services = args.get("services") or None
            await self.hub.emit_event(
                db, job.id, "tool_call", {"call_id": call_id, "tool": tool_name, "services": services, "risk": "SAFE"}
            )
            try:
                hres = await connector.check_health(services=services)
            except Exception as exc:
                if is_transient_ssh_error(exc):
                    reconnected, _ = await self._wait_for_reconnect(
                        db,
                        job,
                        connector,
                        initial_wait_sec=4.0,
                        timeout_sec=120.0,
                        poll_interval_sec=5.0,
                        reason=f"Waiting for target to finish booting before health check ({exc})...",
                    )
                    if reconnected:
                        hres = await connector.check_health(services=services)
                    else:
                        payload = {"healthy": False, "summary": f"Health check failed to reconnect: {exc}", "checks": []}
                        await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, **payload})
                        return json.dumps(payload), None
                else:
                    payload = {"healthy": False, "summary": f"Health check error: {exc}", "checks": []}
                    await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, **payload})
                    return json.dumps(payload), None
            payload = {"healthy": hres.healthy, "summary": hres.summary, "checks": hres.checks}
            await self.hub.emit_event(db, job.id, "tool_output", {"call_id": call_id, **payload})
            if not hres.healthy:
                await self._set_status(db, job, "troubleshooting", f"Health check failed: {hres.summary}")
            return json.dumps(payload), None

        if tool_name == "search_vendor_docs":
            query = str(args.get("query") or "").strip()
            await self.hub.emit_event(
                db, job.id, "tool_call", {"call_id": call_id, "tool": tool_name, "command": f"search_vendor_docs({query!r})", "risk": "SAFE"}
            )
            res = await search_vendor_docs(query)
            summary_lines = [
                f"- {r['title']}: {r['url']}" for r in (res.get("results") or [])
            ] or [res.get("error") or "No results"]
            await self.hub.emit_event(
                db,
                job.id,
                "tool_output",
                {"call_id": call_id, "ok": res.get("ok", False), "summary": "\n".join(summary_lines)},
            )
            return json.dumps(res), None

        if tool_name == "fetch_vendor_docs":
            url = str(args.get("url") or "").strip()
            await self.hub.emit_event(
                db, job.id, "tool_call", {"call_id": call_id, "tool": tool_name, "command": f"fetch_vendor_docs({url})", "risk": "SAFE"}
            )
            res = await fetch_vendor_docs(url)
            out_preview = (
                f"Fetched {len(res.get('content', ''))} chars from {res.get('url', url)}"
                if res.get("ok")
                else f"Failed to fetch {url}: {res.get('error')}"
            )
            await self.hub.emit_event(
                db,
                job.id,
                "tool_output",
                {"call_id": call_id, "ok": res.get("ok", False), "summary": out_preview},
            )
            return json.dumps(res), None

        if tool_name == "ask_user":
            question = str(args.get("question", "How would you like to proceed?"))
            options = [str(o) for o in (args.get("suggested_options") or []) if str(o).strip()]
            raw_qtype = str(args.get("question_type") or "").strip().lower()
            if raw_qtype not in ("single_select", "multi_select", "free_text"):
                raw_qtype = "single_select" if options else "free_text"
            if not options and raw_qtype in ("single_select", "multi_select"):
                raw_qtype = "free_text"
            allow_custom = bool(args.get("allow_custom", True))
            decision = await self._request_approval(
                db,
                job,
                target_name=target.name,
                status_name="awaiting_approval",
                action_payload={
                    "kind": "agent_question",
                    "call_id": call_id,
                    "title": "AI Needs Operator Input",
                    "description": question,
                    "question_type": raw_qtype,
                    "options": options,
                    "allow_custom": allow_custom,
                },
            )
            if decision.approved and "reboot" in question.lower():
                reply_l = (decision.feedback or "").strip().lower()
                declined_tokens = ("no", "skip", "defer", "later", "don't", "do not", "without reboot", "cancel")
                if not any(tok in reply_l for tok in declined_tokens):
                    self._reboot_approved_this_run = True
            await self._set_status(db, job, "upgrading", "Continuing with operator response...")
            return json.dumps({"approved": decision.approved, "operator_reply": decision.feedback}), None

        return json.dumps({"ok": False, "error": f"Unknown tool: {tool_name}"}), None

    async def _wait_for_reconnect(
        self,
        db: AsyncSession,
        job: UpgradeJob,
        connector: Any,
        *,
        initial_wait_sec: float = 10.0,
        timeout_sec: float = 240.0,
        poll_interval_sec: float = 5.0,
        reason: str = "Host is rebooting — waiting for SSH/target to come back online...",
    ) -> tuple[bool, float]:
        """Poll `connector.test_connection()` cleanly until the rebooted target accepts connections again."""
        start = time.monotonic()
        await self._set_status(db, job, "upgrading", reason)

        # Abortable initial grace period so we don't connect right before sshd shuts down
        waited = 0.0
        while waited < initial_wait_sec:
            if self.handle.aborted:
                return False, time.monotonic() - start
            step = min(1.0, initial_wait_sec - waited)
            await asyncio.sleep(step)
            waited += step

        while True:
            if self.handle.aborted:
                return False, time.monotonic() - start
            try:
                chk = await connector.test_connection()
                if chk.ok:
                    return True, time.monotonic() - start
            except Exception:
                pass
            elapsed = time.monotonic() - start
            if elapsed >= timeout_sec:
                return False, elapsed
            rem = min(poll_interval_sec, timeout_sec - elapsed)
            slept = 0.0
            while slept < rem:
                if self.handle.aborted:
                    return False, time.monotonic() - start
                s = min(1.0, rem - slept)
                await asyncio.sleep(s)
                slept += s

    async def _request_approval(
        self,
        db: AsyncSession,
        job: UpgradeJob,
        *,
        status_name: str,
        action_payload: dict[str, Any],
        target_name: str = "",
    ) -> ApprovalDecision:
        self.handle.approval_decision = None
        self.handle.approval_event.clear()
        self.handle.awaiting_approval = True

        await self._commit_job_fields(db, job, status=status_name, pending_action_json=action_payload)
        await self.hub.emit_event(db, job.id, "approval_request", action_payload)
        await self.hub.emit_event(db, job.id, "status_change", {"status": status_name, "pending_action": action_payload})
        # Send Telegram/external notifications off the critical path so slow webhook/API
        # delivery can never delay Web UI plan/command approvals.
        notify_needed_task = self._spawn_bg(
            self._notify(
                "approval_needed",
                {
                    "job_id": job.id,
                    "target_name": target_name or job.target_id[:8],
                    "status": status_name,
                    "action": action_payload,
                },
            )
        )

        try:
            await self.handle.approval_event.wait()
        finally:
            self.handle.awaiting_approval = False
        decision = self.handle.approval_decision or ApprovalDecision(approved=False, feedback="Cancelled")

        await self._commit_job_fields(db, job, pending_action_json=None)
        await self.hub.emit_event(
            db,
            job.id,
            "approval_response",
            {
                "approved": decision.approved,
                "edited_command": decision.edited_command,
                "feedback": decision.feedback,
                "source": decision.source,
            },
        )

        async def _notify_resolved_after_needed() -> None:
            try:
                await asyncio.wait_for(asyncio.shield(notify_needed_task), timeout=10.0)
            except Exception:
                pass
            await self._notify(
                "approval_resolved",
                {
                    "job_id": job.id,
                    "target_name": target_name or job.target_id[:8],
                    "kind": action_payload.get("kind"),
                    "approved": decision.approved,
                    "feedback": decision.feedback,
                    "source": decision.source,
                },
            )

        self._spawn_bg(_notify_resolved_after_needed())
        return decision

    async def _restore_single_backup(
        self,
        db: AsyncSession,
        job: UpgradeJob,
        target: Target,
        backup_id: str,
    ) -> dict[str, Any]:
        res = await db.execute(select(BackupRecord).where(BackupRecord.id == backup_id, BackupRecord.target_id == target.id))
        rec = res.scalar_one_or_none()
        if not rec:
            return {"ok": False, "error": f"Backup {backup_id} not found"}
        provider = BackupRegistry.get(rec.provider)
        outcome = await provider.restore_backup(target, rec, db, self.vault)
        if outcome.ok:
            rec.status = "restored"
            rec.restored_at = datetime.now(timezone.utc)
            await db.commit()
        await self.hub.emit_event(
            db,
            job.id,
            "backup",
            {"restore": True, "backup_id": backup_id, "ok": outcome.ok, "message": outcome.message},
        )
        return {"ok": outcome.ok, "message": outcome.message, "details": outcome.details}

    async def _perform_rollback(self, db: AsyncSession, job: UpgradeJob, target: Target, backup_id: str) -> None:
        await self._set_status(db, job, "rolling_back", f"Rolling back using backup {backup_id}...")
        outcome = await self._restore_single_backup(db, job, target, backup_id)
        new_status = "rolled_back" if outcome.get("ok") else "failed"
        new_summary = str(outcome.get("message") or "Rollback completed")
        await self._commit_job_fields(
            db,
            job,
            status=new_status,
            summary=new_summary,
            pending_action_json=None,
            finished_at=datetime.now(timezone.utc),
        )
        await self.hub.emit_event(db, job.id, "status_change", {"status": job.status, "message": job.summary})

    async def _replace_inventory(self, db: AsyncSession, target: Target, inv: Any) -> None:
        async def _write() -> None:
            old_res = await db.execute(select(SoftwareItem).where(SoftwareItem.target_id == target.id))
            for old in old_res.scalars().all():
                await db.delete(old)
            await db.flush()
            now = datetime.now(timezone.utc)
            for item in inv.items:
                db.add(
                    SoftwareItem(
                        target_id=target.id,
                        name=item.name,
                        version=item.version,
                        available_version=item.available_version,
                        ecosystem=item.ecosystem,
                        source_type=item.source_type,
                        metadata_json=item.metadata,
                        discovered_at=now,
                    )
                )
            t_row = await self._get_target(db, target.id) or target
            t_row.os_info_json = inv.os_info
            t_row.last_seen_at = now
            t_row.status = "online"
            await db.commit()

        await run_with_sqlite_retry(db, _write)

    async def _commit_job_fields(self, db: AsyncSession, job: UpgradeJob, **fields: Any) -> None:
        async def _write() -> None:
            row = await self._get_job(db)
            target_row = row or job
            for key, val in fields.items():
                setattr(target_row, key, val)
                setattr(job, key, val)
            await db.commit()

        await run_with_sqlite_retry(db, _write)

    async def _set_status(self, db: AsyncSession, job: UpgradeJob, status: str, message: str) -> None:
        await self._commit_job_fields(db, job, status=status)
        await self.hub.emit_event(db, job.id, "status_change", {"status": status, "message": message})

    async def _fail_job(self, db: AsyncSession, job: UpgradeJob, error: str, target_name: str = "") -> None:
        # Always clear any poisoned/aborted state on the main session and persist failure
        # using a clean session so PendingRollbackError can never strand a job as running.
        try:
            await db.rollback()
        except Exception:
            pass
        now = datetime.now(timezone.utc)
        fallback_target_name = target_name or self.job_id[:8]

        async with self.session_factory() as err_db:
            async def _persist_fail() -> str:
                fresh_job = await self._get_job(err_db)
                t_label = target_name
                if fresh_job is not None:
                    fresh_job.status = "failed"
                    fresh_job.error_message = error
                    fresh_job.pending_action_json = None
                    fresh_job.finished_at = now
                    if not t_label and fresh_job.target_id:
                        t_label = fresh_job.target_id[:8]
                    await err_db.commit()
                return t_label or fallback_target_name

            resolved_target_name = await run_with_sqlite_retry(err_db, _persist_fail)
            await self.hub.emit_event(err_db, self.job_id, "error", {"message": error})
            await self.hub.emit_event(err_db, self.job_id, "status_change", {"status": "failed", "message": error})
        await self._notify(
            "job_finished",
            {"job_id": self.job_id, "target_name": resolved_target_name, "status": "failed", "summary": error},
        )

    async def _cancel_job(self, db: AsyncSession, job: UpgradeJob, target_name: str, reason: str) -> None:
        await self._commit_job_fields(
            db,
            job,
            status="cancelled",
            summary=reason,
            pending_action_json=None,
            finished_at=datetime.now(timezone.utc),
        )
        await self.hub.emit_event(db, job.id, "status_change", {"status": "cancelled", "message": reason})
        await self._notify(
            "job_finished",
            {"job_id": job.id, "target_name": target_name or job.target_id[:8], "status": "cancelled", "summary": reason},
        )

    async def _get_job(self, db: AsyncSession) -> UpgradeJob | None:
        res = await db.execute(select(UpgradeJob).where(UpgradeJob.id == self.job_id))
        return res.scalar_one_or_none()

    async def _get_target(self, db: AsyncSession, target_id: str) -> Target | None:
        res = await db.execute(select(Target).where(Target.id == target_id))
        return res.scalar_one_or_none()

    async def _load_target_vulns(
        self,
        db: AsyncSession,
        target_id: str,
        selected_cves: list[str],
        *,
        selected_finding_ids: list[str] | None = None,
    ) -> list[VulnerabilityFinding]:
        rows: list[VulnerabilityFinding] = []
        if selected_finding_ids:
            # Strict finding-level scope: only load the exact findings/workloads selected by the operator
            # so shared CVEs in unrelated workloads/packages never slip into the remediation plan.
            deduped_fids = list(dict.fromkeys(selected_finding_ids))
            for i in range(0, len(deduped_fids), 400):
                chunk = deduped_fids[i : i + 400]
                q = select(VulnerabilityFinding).where(
                    VulnerabilityFinding.target_id == target_id,
                    VulnerabilityFinding.status == "open",
                    VulnerabilityFinding.id.in_(chunk),
                )
                rows.extend((await db.execute(q)).scalars().all())
        elif selected_cves:
            deduped = list(dict.fromkeys(selected_cves))
            for i in range(0, len(deduped), 400):
                chunk = deduped[i : i + 400]
                q = select(VulnerabilityFinding).where(
                    VulnerabilityFinding.target_id == target_id,
                    VulnerabilityFinding.status == "open",
                    VulnerabilityFinding.cve_id.in_(chunk),
                )
                rows.extend((await db.execute(q)).scalars().all())
        else:
            q = select(VulnerabilityFinding).where(
                VulnerabilityFinding.target_id == target_id,
                VulnerabilityFinding.status == "open",
            )
            rows = list((await db.execute(q)).scalars().all())

        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        rows.sort(
            key=lambda v: (
                0 if v.is_kev else 1,
                0 if v.fixed_version else 1,
                sev_rank.get(v.severity, 5),
                -(v.epss_score or 0.0),
                v.cve_id,
            )
        )
        return rows[:60]

    @staticmethod
    def _format_docker_deployment_context(items: list[SoftwareItem]) -> str:
        """Summarize discovered Docker Compose stacks & container deployment provenance for the AI."""
        compose_stacks: list[str] = []
        containers: list[str] = []
        for s in items:
            meta = s.metadata_json or {}
            if s.source_type == "docker_compose":
                cfg_files = str(meta.get("config_files") or "").strip()
                st = str(meta.get("status") or "").strip()
                compose_stacks.append(f"- stack={s.name} status={st or '?'} config_files={cfg_files or 'unknown'}")
            elif s.source_type == "docker_container":
                cname = str(meta.get("container_name") or s.name)
                img = str(meta.get("image") or f"{s.name}:{s.version}")
                proj = str(meta.get("compose_project") or "").strip()
                cfg_files = str(meta.get("compose_config_files") or "").strip()
                wdir = str(meta.get("compose_working_dir") or "").strip()
                if proj or cfg_files:
                    deploy_info = f"compose_project={proj or '?'} config={cfg_files or wdir or '?'}"
                else:
                    deploy_info = "standalone/unknown (inspect `docker inspect`, systemd, Portainer/Dockge before updating)"
                containers.append(f"- container={cname} image={img} deployment={deploy_info}")
        if not compose_stacks and not containers:
            return ""
        parts = ["Discovered Docker Deployment Provenance:"]
        if compose_stacks:
            parts.append("Compose Stacks:\n" + "\n".join(compose_stacks[:25]))
        if containers:
            parts.append("Containers:\n" + "\n".join(containers[:40]))
        return "\n".join(parts)

    @staticmethod
    def _format_obsolete_for_prompt(items: list[SoftwareItem]) -> str:
        if not items:
            return "Inspect the host for obsolete/orphaned local packages (e.g. `apt list '?obsolete'`, `apt-get -s autoremove`) and safely review them."
        lines = []
        for s in items[:80]:
            meta = s.metadata_json or {}
            reason = str(meta.get("obsolete_reason") or "obsolete/local package")
            lines.append(f"- {s.name} ({s.version}) [{s.ecosystem}] — {reason}")
        if len(items) > 80:
            lines.append(f"... and {len(items) - 80} more obsolete package(s).")
        return "\n".join(lines)

    @staticmethod
    def _format_vulns_for_prompt(
        vulns: list[VulnerabilityFinding],
        software_by_id: dict[str, SoftwareItem] | None = None,
        *,
        strictly_scoped: bool = False,
    ) -> str:
        if not vulns:
            return "No specific open CVEs matched; perform general security updates requested by the operator."

        sw_map = software_by_id or {}
        scoped_labels: list[str] = []
        seen_labels: set[str] = set()
        lines: list[str] = []

        for v in vulns:
            sw = sw_map.get(v.software_item_id) if v.software_item_id else None
            workload_tag = ""
            scope_label = ""
            if sw is not None:
                meta = sw.metadata_json or {}
                if sw.source_type == "k8s_workload":
                    kind = str(meta.get("kind") or "Workload")
                    ns = str(meta.get("namespace") or "default")
                    wname = str(meta.get("workload_name") or sw.name)
                    helm_rel = str(meta.get("helm_release") or "").strip()
                    scope_label = f"{kind}/{ns}/{wname}" + (f" (helm={helm_rel})" if helm_rel else "")
                    workload_tag = f" workload={scope_label}"
                elif sw.source_type == "helm_release":
                    ns = str(meta.get("namespace") or "default")
                    scope_label = f"HelmRelease/{ns}/{sw.name}"
                    workload_tag = f" workload={scope_label}"
                elif sw.source_type == "docker_container":
                    cname = str(meta.get("container_name") or sw.name)
                    proj = str(meta.get("compose_project") or "").strip()
                    scope_label = f"container={cname}" + (f" (compose={proj})" if proj else "")
                    workload_tag = f" {scope_label}"
            if not scope_label and v.package_name:
                scope_label = v.package_name.split(" (")[0].strip()
            if scope_label and scope_label not in seen_labels:
                seen_labels.add(scope_label)
                scoped_labels.append(scope_label)

            lines.append(
                f"- {v.cve_id} [{v.severity}]{workload_tag} pkg={v.package_name} installed={v.installed_version} "
                f"fixed={v.fixed_version or 'latest'} ({v.ecosystem}): {v.summary[:160]}"
            )

        if strictly_scoped and scoped_labels:
            scope_header = (
                "STRICT WORKLOAD / PACKAGE SCOPE: The operator explicitly scoped this run ONLY to the following "
                f"workload(s)/package(s): {', '.join(scoped_labels[:25])}. "
                "Do NOT include, upgrade, patch, or modify any other workloads, namespaces, Helm releases, containers, "
                "or packages — even if they share the same CVE IDs.\n\n"
            )
            return scope_header + "\n".join(lines)
        return "\n".join(lines)


class AIUpgradeManager:
    """Singleton registry managing live UpgradeJob asyncio tasks, resume, rolling waves, and notifications."""

    def __init__(self) -> None:
        self._handles: dict[str, ActiveJobHandle] = {}
        self._notifier: JobNotifier | None = None
        self._llm_semaphores: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, tuple[int, asyncio.Semaphore]] = (
            weakref.WeakKeyDictionary()
        )

    def _get_llm_semaphore(self, limit: int) -> asyncio.Semaphore:
        capped = max(1, int(limit))
        loop = asyncio.get_running_loop()
        existing = self._llm_semaphores.get(loop)
        if existing is not None and existing[0] == capped:
            return existing[1]
        sem = asyncio.Semaphore(capped)
        self._llm_semaphores[loop] = (capped, sem)
        return sem

    def set_notifier(self, notifier: JobNotifier | None) -> None:
        self._notifier = notifier

    def start_job(
        self,
        job_id: str,
        *,
        vault: CredentialVault,
        settings: Settings | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        openai_client: AsyncOpenAI | None = None,
        resume_mode: bool = False,
        resume_instructions: str = "",
        reopen_completed: bool = False,
        previous_summary: str = "",
    ) -> ActiveJobHandle:
        cfg = settings or get_settings()
        sf = session_factory or get_session_factory()
        handle = ActiveJobHandle(job_id=job_id)
        llm_semaphore = self._get_llm_semaphore(getattr(cfg, "ai_max_concurrent_requests", 2))
        runner = AIUpgradeRunner(
            job_id=job_id,
            handle=handle,
            session_factory=sf,
            vault=vault,
            settings=cfg,
            openai_client=openai_client,
            resume_mode=resume_mode,
            resume_instructions=resume_instructions,
            reopen_completed=reopen_completed,
            previous_summary=previous_summary,
            notifier=self._notifier,
            llm_semaphore=llm_semaphore,
        )

        async def _wrapped() -> None:
            try:
                await runner.run()
            except Exception:
                logger.exception("Unhandled crash in upgrade job task %s", job_id)
            finally:
                self._handles.pop(job_id, None)

        handle.task = asyncio.create_task(_wrapped(), name=f"upgrade-job-{job_id[:8]}")
        self._handles[job_id] = handle
        return handle

    def resume_job(
        self,
        job_id: str,
        *,
        vault: CredentialVault,
        instructions: str = "",
        reopen_completed: bool = False,
        previous_summary: str = "",
        settings: Settings | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        openai_client: AsyncOpenAI | None = None,
    ) -> ActiveJobHandle:
        existing = self._handles.get(job_id)
        if existing and existing.task and not existing.task.done():
            existing.paused = False
            existing.resume_event.set()
            return existing
        return self.start_job(
            job_id,
            vault=vault,
            settings=settings,
            session_factory=session_factory,
            openai_client=openai_client,
            resume_mode=True,
            resume_instructions=instructions,
            reopen_completed=reopen_completed,
            previous_summary=previous_summary,
        )

    def start_rolling_wave(
        self,
        job_ids: list[str],
        *,
        vault: CredentialVault,
        settings: Settings | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> asyncio.Task[None]:
        """Run jobs sequentially one target at a time; halt wave if any target fails."""
        cfg = settings or get_settings()
        sf = session_factory or get_session_factory()

        async def _wave() -> None:
            for idx, jid in enumerate(job_ids):
                handle = self.start_job(jid, vault=vault, settings=cfg, session_factory=sf)
                if handle.task:
                    await handle.task
                async with sf() as db:
                    j = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == jid))).scalar_one_or_none()
                    if not j or j.status != "completed":
                        # Halt remaining jobs in the wave cleanly
                        for rem_id in job_ids[idx + 1 :]:
                            rj = (await db.execute(select(UpgradeJob).where(UpgradeJob.id == rem_id))).scalar_one_or_none()
                            if rj and rj.status == "queued":
                                rj.status = "cancelled"
                                rj.summary = f"Rolling wave halted because prior target job {jid[:8]} ended with status '{j.status if j else 'unknown'}'."
                                rj.finished_at = datetime.now(timezone.utc)
                        await db.commit()
                        if self._notifier:
                            await self._notifier(
                                "wave_halted",
                                {"failed_job_id": jid, "cancelled_count": len(job_ids) - idx - 1},
                            )
                        return

        return asyncio.create_task(_wave(), name=f"rolling-wave-{job_ids[0][:8] if job_ids else 'empty'}")

    def get_handle(self, job_id: str) -> ActiveJobHandle | None:
        return self._handles.get(job_id)

    def submit_approval(self, job_id: str, decision: ApprovalDecision) -> bool:
        handle = self._handles.get(job_id)
        if not handle:
            return False
        handle.approval_decision = decision
        handle.approval_event.set()
        return True

    async def submit_chat_message(
        self,
        db: AsyncSession,
        job_id: str,
        message: str,
        *,
        source: str = "web",
    ) -> bool:
        await job_event_hub.emit_event(db, job_id, "user_message", {"content": message, "source": source})
        handle = self._handles.get(job_id)
        if not handle:
            return False
        # If the agent is currently paused on a question/approval, unblock with the user's reply
        # (which will trigger `approval_resolved` and mirror the reply to Telegram automatically).
        if handle.awaiting_approval:
            handle.approval_decision = ApprovalDecision(approved=True, feedback=message, source=source)
            handle.approval_event.set()
        else:
            await handle.chat_queue.put(message)
            if self._notifier and source != "telegram":
                row = (
                    await db.execute(
                        select(Target.name)
                        .join(UpgradeJob, UpgradeJob.target_id == Target.id)
                        .where(UpgradeJob.id == job_id)
                    )
                ).first()
                try:
                    await self._notifier(
                        "operator_chat",
                        {
                            "job_id": job_id,
                            "target_name": row[0] if row else job_id[:8],
                            "message": message,
                            "source": source,
                        },
                    )
                except Exception:
                    pass
        return True

    def control_job(self, job_id: str, action: str, backup_id: str | None = None) -> bool:
        handle = self._handles.get(job_id)
        if not handle:
            return False
        if action == "pause":
            handle.paused = True
            handle.resume_event.clear()
        elif action == "resume":
            handle.paused = False
            handle.resume_event.set()
        elif action == "abort":
            handle.aborted = True
            handle.abort_event.set()
            handle.resume_event.set()
            handle.approval_decision = ApprovalDecision(approved=False, feedback="Aborted by operator")
            handle.approval_event.set()
        elif action == "rollback" and backup_id:
            handle.rollback_requested_backup_id = backup_id
            handle.resume_event.set()
            handle.approval_decision = ApprovalDecision(approved=False, feedback="Rollback requested")
            handle.approval_event.set()
        return True


ai_upgrade_manager = AIUpgradeManager()
