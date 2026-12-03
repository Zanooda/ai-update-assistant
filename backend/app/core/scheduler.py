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
from app.core.vault import CredentialVault
from app.models.models import AppSetting, SoftwareItem, Target, VulnerabilityFinding
from app.scanners.auto_remediate import maybe_trigger_auto_remediation
from app.scanners.orchestrator import HybridScanOrchestrator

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
        self._sweep_notifier: Any = None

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
    ) -> dict[str, Any]:
        """Execute one inventory + CVE scan sweep across all configured targets."""
        if self._sweep_lock.locked():
            return {"status": "already_running", **self.last_summary}

        async with self._sweep_lock:
            self.is_running = True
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
                    target_ids = [
                        row[0] for row in (await db.execute(select(Target.id))).all()
                    ]

                do_inventory = bool(sched.get("collect_inventory", True))
                do_scan = bool(sched.get("scan_cves", True))

                for tid in target_ids:
                    if self._stop_event.is_set():
                        break
                    scanned += 1
                    try:
                        async with sf() as db:
                            target = (await db.execute(select(Target).where(Target.id == tid))).scalar_one_or_none()
                            if not target:
                                continue

                            if do_inventory:
                                connector = ConnectorRegistry.create(target, db, vlt)
                                snapshot = await connector.collect_inventory()
                                old_items = (
                                    await db.execute(select(SoftwareItem).where(SoftwareItem.target_id == target.id))
                                ).scalars().all()
                                for old in old_items:
                                    await db.delete(old)
                                await db.flush()
                                now = datetime.now(timezone.utc)
                                for item in snapshot.items:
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
                                target.os_info_json = snapshot.os_info
                                target.status = "online"
                                target.last_error = None
                                target.last_seen_at = now
                                await db.commit()

                            if do_scan:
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
                            succeeded += 1
                    except Exception as exc:
                        failed += 1
                        errors.append({"target_id": tid, "error": str(exc)})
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

                self.last_run_at = datetime.now(timezone.utc)
                self.last_summary = {
                    "started_at": started.isoformat(),
                    "finished_at": self.last_run_at.isoformat(),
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
                                        (
                                            (VulnerabilityFinding.is_kev.is_(True))
                                            | (VulnerabilityFinding.severity.in_(["CRITICAL", "HIGH"]))
                                        ),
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
                self.is_running = False


periodic_scheduler = PeriodicScanScheduler()
