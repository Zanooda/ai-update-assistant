"""Pluggable pre-upgrade backup and snapshot framework."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.vault import CredentialVault
from app.models.models import BackupRecord, Target


@dataclass
class BackupOutcome:
    ok: bool
    provider: str
    snapshot_ref: str
    artifact_path: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    rollback_instructions: str = ""
    error: str | None = None


@dataclass
class RestoreOutcome:
    ok: bool
    message: str
    details: dict[str, Any] = field(default_factory=dict)


class BaseBackupProvider(ABC):
    provider_name: str = ""

    @abstractmethod
    def can_handle(self, target: Target) -> bool:
        """Return True if this provider applies to the given target."""

    @abstractmethod
    async def create_backup(
        self,
        target: Target,
        db: AsyncSession,
        vault: CredentialVault,
        *,
        tag: str,
        note: str = "",
    ) -> BackupOutcome:
        """Create a pre-upgrade snapshot or backup artifact."""

    @abstractmethod
    async def restore_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        """Restore a previously recorded backup or snapshot."""

    async def delete_backup(
        self,
        target: Target,
        record: BackupRecord,
        db: AsyncSession,
        vault: CredentialVault,
    ) -> RestoreOutcome:
        """Delete a previously created backup or snapshot from its remote/local storage."""
        return RestoreOutcome(ok=True, message=f"Removed backup record for provider {self.provider_name}")


class BackupRegistry:
    _providers: dict[str, BaseBackupProvider] = {}

    @classmethod
    def register(cls, provider: BaseBackupProvider) -> BaseBackupProvider:
        if not provider.provider_name:
            raise ValueError("Backup provider must define provider_name")
        cls._providers[provider.provider_name] = provider
        return provider

    @classmethod
    def get(cls, name: str) -> BaseBackupProvider:
        p = cls._providers.get(name)
        if not p:
            raise ValueError(f"Unknown backup provider: {name}")
        return p

    @classmethod
    def applicable_providers(cls, target: Target, requested: list[str] | None = None) -> list[BaseBackupProvider]:
        if requested:
            result = []
            for name in requested:
                prov = cls._providers.get(name)
                if prov and prov.can_handle(target):
                    result.append(prov)
            return result
        return [p for p in cls._providers.values() if p.can_handle(target)]

    @classmethod
    def all_names(cls) -> list[str]:
        return sorted(cls._providers.keys())


async def execute_backups(
    target: Target,
    db: AsyncSession,
    vault: CredentialVault,
    *,
    upgrade_job_id: str | None = None,
    requested_providers: list[str] | None = None,
    note: str = "",
) -> list[BackupRecord]:
    """Run all applicable (or requested) backup providers and persist BackupRecord rows."""
    providers = BackupRegistry.applicable_providers(target, requested_providers or None)
    tag = f"ua-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    records: list[BackupRecord] = []

    for prov in providers:
        try:
            outcome = await prov.create_backup(target, db, vault, tag=tag, note=note)
        except Exception as exc:
            outcome = BackupOutcome(
                ok=False,
                provider=prov.provider_name,
                snapshot_ref=tag,
                error=str(exc),
            )

        rec = BackupRecord(
            target_id=target.id,
            upgrade_job_id=upgrade_job_id,
            provider=prov.provider_name,
            status="created" if outcome.ok else "failed",
            snapshot_ref=outcome.snapshot_ref,
            artifact_path=outcome.artifact_path,
            metadata_json=outcome.metadata,
            rollback_instructions=outcome.rollback_instructions,
            error_message=outcome.error,
        )
        db.add(rec)
        records.append(rec)

    await db.commit()
    for rec in records:
        await db.refresh(rec)
    return records
