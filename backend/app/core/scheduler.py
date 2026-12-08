"""Background periodic scheduler for automated fleet inventory collection and CVE scanning."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.connectors.base import ConnectorRegistry
from app.core.config import Settings, get_settings
from app.core.database import get_session_factory
from app.core.maintenance import prune_database
from app.core.vault import CredentialVault
from app.models.models import AppSetting, SoftwareItem, Target, VulnerabilityFinding
from app.scanners.auto_remediate import maybe_trigger_auto_remediation
from app.scanners.orchestrator import HybridScanOrchestrator, replace_target_inventory

logger = logging.getLogger(__name__)

DEFAULT_SCHEDULE_CONFIG: dict[str, Any] = {
    "enabled": True,
    "interval_minutes": 60,
    "collect_inventory": True,
    "scan_cves": True,
}


async def load_schedule_config(db: AsyncSession) -> dict[str, Any]:
    row = (await db.execute(select(AppSetting).where(AppSetting.key == "schedule_config"))).scalar_one_or_none()
    if row and isinstance(row.value_json, dict):
        return {**DEFAULT_SCHEDULE_CONFIG, **row.value_json}
    return dict(DEFAULT_SCHEDULE_CONFIG)


class PeriodicScanScheduler:
    """Runs periodic inventory & CVE scans across all configured targets."""

    def __init__(self) -> None:
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._sweep_lock = asyncio.Lock()
        self.is_running: bool = False
        self.last_run_at: datetime | None = None
        self.next_run_at: datetime | None = None
        self.last_summary: dict[str, Any] = {}
        self._last_prune_at: datetime | None = None
        self._sweep_notifier: Any = None
        # Live progress of the current (or last) sweep, polled by the UI progress bar.
        self.progress: dict[str, Any] | None = None

    def set_sweep_notifier(self, notifier: Any) -> None:
        self._sweep_notifier = notifier

    def start(self, settings: Settings | None = None) -> None:
        if self._task and not self._task.done():
            return
        self._stop_event.clear()
        cfg = settings or get_settings()
        self._task = asyncio.create_task(self._loop(cfg), name="periodic-scan-scheduler")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None

    def status_dict(self) -> dict[str, Any]:
        return {
            "is_running": self.is_running,
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "next_run_at": self.next_run_at.isoformat() if self.next_run_at else None,
            "last_summary": self.last_summary,
            "progress": dict(self.progress) if self.progress else None,
        }

    async def _loop(self, settings: Settings) -> None:
        sf = get_session_factory()
        # Short initial grace period after boot before checking due targets
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=20.0)
            return
        except asyncio.TimeoutError:
            pass

        while not self._stop_event.is_set():
            try:
                async with sf() as db:
                    sched = await load_schedule_config(db)

                interval_min = max(5, int(sched.get("interval_minutes", 60) or 60))
                if sched.get("enabled", True):
                    now = datetime.now(timezone.utc)
                    due = self.last_run_at is None or (now - self.last_run_at) >= timedelta(minutes=interval_min)
                    if due:
                        await self.run_sweep(settings=settings, session_factory=sf)
                        self.next_run_at = datetime.now(timezone.utc) + timedelta(minutes=interval_min)
                    else:
                        self.next_run_at = self.last_run_at + timedelta(minutes=interval_min)
                else:
                    self.next_run_at = None

                # Run automatic database retention pruning once every 24 hours
                now_prune = datetime.now(timezone.utc)
                if self._last_prune_at is None or (now_prune - self._last_prune_at) >= timedelta(hours=24):
                    try:
                        await prune_database(
                            session_factory=sf,
                            settings=settings,
                            resolved_retention_days=14,
                            cache_ttl_hours=max(24, settings.vuln_cache_ttl_hours * 2),
                            scan_retention_days=95,
                            vacuum=True,
                        )
                        self._last_prune_at = now_prune
                    except Exception:
                        logger.exception("Scheduled database pruning failed")
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Periodic scan scheduler loop error")

            # Wake every 60s to re-check settings or trigger due sweeps promptly
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=60.0)
                break
            except asyncio.TimeoutError:
                continue

    async def run_sweep(
        self,
        *,
        settings: Settings | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        vault: CredentialVault | None = None,
        collect_inventory: bool | None = None,
        scan_cves: bool | None = None,
        trigger: str = "scheduled",
    ) -> dict[str, Any]:
        """Execute one inventory + CVE scan sweep across all configured targets.

        ``collect_inventory`` / ``scan_cves`` override the schedule config for a manual run
        (e.g. "inventory all" or "scan all" from the UI). Progress is published in ``self.progress``.
        """
        if self._sweep_lock.locked():
            return {"status": "already_running", **self.last_summary}

        async with self._sweep_lock:
            self.is_running = True
            # Publish progress immediately so a UI that triggered the sweep sees it at once.
            self.progress = {
                "trigger": trigger,
                "collect_inventory": collect_inventory,
                "scan_cves": scan_cves,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None,
                "targets_total": 0,
                "targets_done": 0,
                "steps_total": 0,
                "steps_done": 0,
                "succeeded": 0,
                "failed": 0,
                "current_target_id": None,
                "current_target_name": None,
                "current_phase": "preparing",
                "errors": [],
            }
            cfg = settings or get_settings()
            sf = session_factory or get_session_factory()
            vlt = vault or CredentialVault(cfg.vault_master_key)
            started = datetime.now(timezone.utc)
            scanned = 0
            succeeded = 0
            failed = 0
            auto_jobs_started = 0
            auto_remediated_target_ids: set[str] = set()
            errors: list[dict[str, str]] = []

            try:
                async with sf() as db:
                    sched = await load_schedule_config(db)
                    scanner_row = (
                        await db.execute(select(AppSetting).where(AppSetting.key == "scanner_config"))
                    ).scalar_one_or_none()
                    scfg = scanner_row.value_json if scanner_row else {}
                    target_rows = (await db.execute(select(Target.id, Target.name).order_by(Target.name))).all()
                    target_ids = [row[0] for row in target_rows]
                    target_names = {row[0]: row[1] for row in target_rows}

                do_inventory = bool(sched.get("collect_inventory", True)) if collect_inventory is None else collect_inventory
                do_scan = bool(sched.get("scan_cves", True)) if scan_cves is None else scan_cves
                phases_per_target = int(do_inventory) + int(do_scan)
                prog = self.progress
                prog.update(
                    collect_inventory=do_inventory,
                    scan_cves=do_scan,
                    targets_total=len(target_ids),
                    steps_total=len(target_ids) * phases_per_target,
                )

                for tid in target_ids:
                    if self._stop_event.is_set():
                        break
                    scanned += 1
                    steps_before = prog["steps_done"]
                    prog.update(current_target_id=tid, current_target_name=target_names.get(tid) or tid)
                    try:
                        async with sf() as db:
                            target = (await db.execute(select(Target).where(Target.id == tid))).scalar_one_or_none()
                            if not target:
                                continue

                            if do_inventory:
                                prog["current_phase"] = "inventory"
                                connector = ConnectorRegistry.create(target, db, vlt)
                                snapshot = await connector.collect_inventory()
                                await replace_target_inventory(db, target, snapshot)
                                prog["steps_done"] += 1

                            if do_scan:
                                prog["current_phase"] = "scan"
                                orchestrator = HybridScanOrchestrator(
                                    cfg,
                                    osv_enabled=scfg.get("osv_enabled", True),
                                    trivy_enabled=scfg.get("trivy_enabled", True),
                                    trivy_server_url=scfg.get("trivy_server_url", cfg.trivy_server_url),
                                )
                                await orchestrator.scan_target(target, db)
                                refreshed = (await db.execute(select(Target).where(Target.id == tid))).scalar_one_or_none()
                                if refreshed:
                                    job = await maybe_trigger_auto_remediation(db, refreshed, vault=vlt, settings=cfg)
                                    if job is not None:
                                        auto_jobs_started += 1
                                        auto_remediated_target_ids.add(tid)
                                prog["steps_done"] += 1
                            succeeded += 1
                            prog["succeeded"] = succeeded
                    except Exception as exc:
                        failed += 1
                        errors.append({"target_id": tid, "error": str(exc)})
                        prog["failed"] = failed
                        prog["errors"] = (
                            prog["errors"] + [{"target_id": tid, "target_name": target_names.get(tid) or tid, "error": str(exc)[:300]}]
                        )[-10:]
                        logger.warning("Scheduled sweep failed for target %s: %s", tid, exc)
                        try:
                            async with sf() as db:
                                t = (await db.execute(select(Target).where(Target.id == tid))).scalar_one_or_none()
                                if t:
                                    t.status = "offline"
                                    t.last_error = str(exc)
                                    await db.commit()
                        except Exception:
                            pass
                    finally:
                        # A failed or skipped target still counts all its steps as processed.
                        prog["steps_done"] = steps_before + phases_per_target
                        prog["targets_done"] += 1

                prog.update(current_target_id=None, current_target_name=None, current_phase="finishing")
                finished_at = datetime.now(timezone.utc)
                # Only a full sweep resets the periodic schedule; a partial manual run must not delay CVE scans.
                if do_inventory and do_scan:
                    self.last_run_at = finished_at
                self.last_summary = {
                    "started_at": started.isoformat(),
                    "finished_at": finished_at.isoformat(),
                    "trigger": trigger,
                    "collect_inventory": do_inventory,
                    "scan_cves": do_scan,
                    "targets_total": len(target_ids),
                    "scanned": scanned,
                    "succeeded": succeeded,
                    "failed": failed,
                    "auto_remediation_jobs": auto_jobs_started,
                    "errors": errors[:10],
                }
                if self._sweep_notifier and succeeded > 0:
                    try:
                        async with sf() as db:
                            rows = (
                                await db.execute(
                                    select(VulnerabilityFinding, Target.name)
                                    .join(Target, Target.id == VulnerabilityFinding.target_id)
                                    .where(
                                        VulnerabilityFinding.status == "open",
                                        VulnerabilityFinding.fixed_version.is_not(None),
                                        VulnerabilityFinding.severity == "CRITICAL",
                                    )
                                )
                            ).all()

                            # Load previously alerted (target_id, cve_id) pairs so we ONLY alert on NEW CVEs
                            state_row = (
                                await db.execute(select(AppSetting).where(AppSetting.key == "telegram_notified_cves"))
                            ).scalar_one_or_none()
                            prev_notified: set[str] = set(
                                (state_row.value_json or {}).get("keys", [])
                                if state_row and isinstance(state_row.value_json, dict)
                                else []
                            )

                            current_keys: set[str] = set()
                            newly_urgent: list[dict[str, Any]] = []
                            for v, tname in rows:
                                k = f"{v.target_id}:{v.cve_id}"
                                current_keys.add(k)
                                # Skip already-alerted CVEs and targets that just started an auto-remediation job
                                if k in prev_notified or v.target_id in auto_remediated_target_ids:
                                    continue
                                newly_urgent.append(
                                    {
                                        "target_id": v.target_id,
                                        "cve_id": v.cve_id,
                                        "severity": v.severity,
                                        "is_kev": v.is_kev,
                                        "target_name": tname,
                                        "package_name": v.package_name,
                                        "installed_version": v.installed_version,
                                        "fixed_version": v.fixed_version,
                                    }
                                )

                            # Persist active alerted keys (pruning resolved ones) so future sweeps never repeat spam
                            new_state = {"keys": sorted(current_keys)}
                            if state_row:
                                state_row.value_json = new_state
                            else:
                                db.add(AppSetting(key="telegram_notified_cves", value_json=new_state))
                            await db.commit()

                        if newly_urgent:
                            sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
                            newly_urgent.sort(
                                key=lambda x: (0 if x.get("is_kev") else 1, sev_rank.get(str(x.get("severity")), 5), x["cve_id"])
                            )
                            await self._sweep_notifier(self.last_summary, newly_urgent)
                    except Exception:
                        logger.warning("Sweep notifier warning", exc_info=True)
                return self.last_summary
            finally:
                if self.progress is not None:
                    self.progress.update(
                        current_target_id=None,
                        current_target_name=None,
                        current_phase="done",
                        finished_at=datetime.now(timezone.utc).isoformat(),
                    )
                self.is_running = False


periodic_scheduler = PeriodicScanScheduler()
