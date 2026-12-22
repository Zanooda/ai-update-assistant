"""SQLAlchemy ORM models for Update Assistant."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="admin", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Credential(Base):
    __tablename__ = "credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True, nullable=False)
    kind: Mapped[str] = mapped_column(
        String(48),
        index=True,
        nullable=False,
    )  # ssh, kubeconfig, docker_tls, hypervisor_proxmox, hypervisor_hetzner, ai_provider
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    encrypted_payload: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    jumphost_credential_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("credentials.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    jumphost: Mapped["Credential | None"] = relationship(
        "Credential",
        remote_side="Credential.id",
        foreign_keys=[jumphost_credential_id],
    )


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True, nullable=False)
    target_type: Mapped[str] = mapped_column(
        String(48), index=True, nullable=False
    )  # linux_ssh, docker_host, kubernetes
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    credential_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    jumphost_credential_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    connection_config_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    # Optional linked Hypervisor / Cloud VM for pre-upgrade VM snapshots
    hypervisor_credential_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    hypervisor_config_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    autonomy_mode: Mapped[str] = mapped_column(
        String(32), default="plan_approval", nullable=False
    )  # plan_approval, autonomous, interactive
    allow_auto_reboot: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    auto_remediate_policy_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    tags_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    health_probes_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)

    status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    os_info_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    software_items: Mapped[list["SoftwareItem"]] = relationship(
        "SoftwareItem", back_populates="target", cascade="all, delete-orphan"
    )
    scan_runs: Mapped[list["ScanRun"]] = relationship(
        "ScanRun", back_populates="target", cascade="all, delete-orphan"
    )
    vulnerabilities: Mapped[list["VulnerabilityFinding"]] = relationship(
        "VulnerabilityFinding", back_populates="target", cascade="all, delete-orphan"
    )
    backups: Mapped[list["BackupRecord"]] = relationship(
        "BackupRecord", back_populates="target", cascade="all, delete-orphan"
    )
    upgrade_jobs: Mapped[list["UpgradeJob"]] = relationship(
        "UpgradeJob", back_populates="target", cascade="all, delete-orphan"
    )


class SoftwareItem(Base):
    __tablename__ = "software_items"
    __table_args__ = (
        Index("ix_software_target_source_name", "target_id", "source_type", "name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    version: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    available_version: Mapped[str | None] = mapped_column(String(160), nullable=True)
    ecosystem: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    source_type: Mapped[str] = mapped_column(
        String(48), default="os_package", nullable=False
    )  # os_package, app_dependency, running_process, docker_container, docker_compose, helm_release, k8s_workload, systemd_service
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    target: Mapped["Target"] = relationship("Target", back_populates="software_items")


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    scanner_engines_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="running", nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unknown_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    target: Mapped["Target"] = relationship("Target", back_populates="scan_runs")


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"
    __table_args__ = (
        Index("ix_vuln_target_cve_pkg", "target_id", "cve_id", "package_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    software_item_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("software_items.id", ondelete="SET NULL"), nullable=True
    )
    scan_run_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scan_runs.id", ondelete="SET NULL"), nullable=True
    )
    cve_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    aliases_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    installed_version: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    fixed_version: Mapped[str | None] = mapped_column(String(160), nullable=True)
    ecosystem: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, default="UNKNOWN", nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    references_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    source_engine: Mapped[str] = mapped_column(String(32), default="osv", nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), index=True, default="open", nullable=False
    )  # open, resolved, ignored
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    target: Mapped["Target"] = relationship("Target", back_populates="vulnerabilities")


class VulnCache(Base):
    """TTL cache for external vulnerability advisories (e.g. OSV.dev)."""

    __tablename__ = "vuln_cache"

    cache_key: Mapped[str] = mapped_column(String(255), primary_key=True)
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class BackupRecord(Base):
    __tablename__ = "backup_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    upgrade_job_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("upgrade_jobs.id", ondelete="SET NULL"), index=True, nullable=True
    )
    provider: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="created", nullable=False)
    snapshot_ref: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    artifact_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    rollback_instructions: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    restored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    target: Mapped["Target"] = relationship("Target", back_populates="backups")


class UpgradeJob(Base):
    __tablename__ = "upgrade_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    autonomy_mode: Mapped[str] = mapped_column(String(32), default="plan_approval", nullable=False)
    status: Mapped[str] = mapped_column(
        String(40), index=True, default="queued", nullable=False
    )
    # queued, planning, awaiting_plan_approval, backing_up, upgrading,
    # awaiting_approval, troubleshooting, verifying, rolling_back,
    # completed, failed, cancelled, rolled_back
    selected_cves_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    selected_finding_ids_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    user_instructions: Mapped[str] = mapped_column(Text, default="", nullable=False)
    require_backup: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    backup_providers_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    plan_markdown: Mapped[str] = mapped_column(Text, default="", nullable=False)
    plan_steps_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    pending_action_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    diff_summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    wave_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    target: Mapped["Target"] = relationship("Target", back_populates="upgrade_jobs")
    events: Mapped[list["UpgradeEvent"]] = relationship(
        "UpgradeEvent",
        back_populates="job",
        cascade="all, delete-orphan",
        order_by="UpgradeEvent.seq",
    )


class UpgradeEvent(Base):
    __tablename__ = "upgrade_events"
    __table_args__ = (Index("ix_upgrade_events_job_seq", "job_id", "seq"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("upgrade_jobs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    job: Mapped["UpgradeJob"] = relationship("UpgradeJob", back_populates="events")


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(120), primary_key=True)
    value_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )
