"""Pydantic DTOs for API request validation and responses."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

CredentialKind = Literal[
    "ssh",
    "kubeconfig",
    "docker_tls",
    "hypervisor_proxmox",
    "hypervisor_hetzner",
    "ai_provider",
]

TargetType = Literal["linux_ssh", "docker_host", "kubernetes"]
AutonomyMode = Literal["plan_approval", "autonomous", "interactive", "semi_autonomous"]


# --- Auth ---

class AuthStatusResponse(BaseModel):
    needs_setup: bool
    app_name: str


class SetupAdminRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    role: str
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


# --- Credentials ---

class CredentialCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    kind: CredentialKind
    description: str = ""
    secret_payload: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    jumphost_credential_id: str | None = None


class CredentialUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = None
    secret_payload: dict[str, Any] | None = None
    metadata: dict[str, Any] | None = None
    jumphost_credential_id: str | None = None
    clear_jumphost: bool = False


class CredentialResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    kind: str
    description: str
    metadata_json: dict[str, Any]
    jumphost_credential_id: str | None
    jumphost_chain: list[dict[str, Any]] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


# --- Targets ---

class AutoRemediatePolicy(BaseModel):
    enabled: bool = False
    autonomy_mode: AutonomyMode = "plan_approval"
    min_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "ALL"] = "HIGH"
    kev_only: bool = False
    require_backup: bool = False
    user_instructions: str = ""


class TargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    target_type: TargetType
    description: str = ""
    credential_id: str | None = None
    jumphost_credential_id: str | None = None
    connection_config: dict[str, Any] = Field(default_factory=dict)
    hypervisor_credential_id: str | None = None
    hypervisor_config: dict[str, Any] = Field(default_factory=dict)
    autonomy_mode: AutonomyMode = "plan_approval"
    allow_auto_reboot: bool = False
    auto_remediate_policy: AutoRemediatePolicy | None = None
    tags: list[str] = Field(default_factory=list)
    health_probes: list[dict[str, Any]] = Field(default_factory=list)


class TargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = None
    credential_id: str | None = None
    jumphost_credential_id: str | None = None
    clear_jumphost: bool = False
    connection_config: dict[str, Any] | None = None
    hypervisor_credential_id: str | None = None
    clear_hypervisor: bool = False
    hypervisor_config: dict[str, Any] | None = None
    autonomy_mode: AutonomyMode | None = None
    allow_auto_reboot: bool | None = None
    auto_remediate_policy: AutoRemediatePolicy | None = None
    tags: list[str] | None = None
    health_probes: list[dict[str, Any]] | None = None


class TargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    target_type: str
    description: str
    credential_id: str | None
    jumphost_credential_id: str | None
    connection_config_json: dict[str, Any]
    hypervisor_credential_id: str | None
    hypervisor_config_json: dict[str, Any]
    autonomy_mode: str
    allow_auto_reboot: bool = False
    auto_remediate_policy_json: dict[str, Any] = Field(default_factory=dict)
    tags_json: list[str]
    health_probes_json: list[dict[str, Any]] = Field(default_factory=list)
    status: str
    last_error: str | None
    os_info_json: dict[str, Any]
    last_seen_at: datetime | None
    last_scan_at: datetime | None
    created_at: datetime
    updated_at: datetime
    software_count: int = 0
    vuln_counts: dict[str, int] = Field(default_factory=dict)
    fixable_vuln_counts: dict[str, int] = Field(default_factory=dict)
    vuln_finding_counts: dict[str, int] = Field(default_factory=dict)
    jumphost_chain: list[dict[str, Any]] = Field(default_factory=list)


class HopDiagnostic(BaseModel):
    name: str
    host: str
    port: int
    ok: bool
    latency_ms: float | None = None
    error: str | None = None


class ConnectionTestResponse(BaseModel):
    ok: bool
    message: str
    latency_ms: float | None = None
    hops: list[HopDiagnostic] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


# --- Software & CVEs ---

class SoftwareItemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    name: str
    version: str
    available_version: str | None
    ecosystem: str
    source_type: str
    metadata_json: dict[str, Any]
    discovered_at: datetime


class ScanRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    scanner_engines_json: list[str]
    status: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    unknown_count: int
    started_at: datetime
    finished_at: datetime | None
    error_message: str | None


class VulnerabilityResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    target_name: str | None = None
    software_item_id: str | None
    scan_run_id: str | None
    cve_id: str
    aliases_json: list[str]
    package_name: str
    installed_version: str
    fixed_version: str | None
    ecosystem: str
    severity: str
    cvss_score: float | None
    is_kev: bool = False
    epss_score: float | None = None
    summary: str
    references_json: list[str]
    source_engine: str
    status: str
    first_seen_at: datetime
    resolved_at: datetime | None
    k8s_namespace: str | None = None
    k8s_pod: str | None = None
    k8s_workload: str | None = None
    k8s_workloads: list[dict[str, str]] = Field(default_factory=list)


class VulnerabilityStatusUpdate(BaseModel):
    status: Literal["open", "resolved", "ignored"]


# --- Backups ---

class BackupTriggerRequest(BaseModel):
    providers: list[str] = Field(default_factory=list)
    note: str = ""


class BackupRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    target_name: str | None = None
    upgrade_job_id: str | None
    provider: str
    status: str
    snapshot_ref: str
    artifact_path: str | None
    metadata_json: dict[str, Any]
    rollback_instructions: str
    error_message: str | None
    created_at: datetime
    restored_at: datetime | None


# --- AI Upgrade Jobs ---

class UpgradeJobCreate(BaseModel):
    target_id: str
    cve_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    autonomy_mode: AutonomyMode | None = None
    require_backup: bool = False
    backup_providers: list[str] = Field(default_factory=list)
    user_instructions: str = ""


class UpgradeJobResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    target_name: str | None = None
    autonomy_mode: str
    status: str
    selected_cves_json: list[str]
    selected_finding_ids_json: list[str] = Field(default_factory=list)
    user_instructions: str
    require_backup: bool
    backup_providers_json: list[str]
    plan_markdown: str
    plan_steps_json: list[dict[str, Any]]
    pending_action_json: dict[str, Any] | None
    diff_summary_json: dict[str, Any] = Field(default_factory=dict)
    wave_id: str | None = None
    summary: str
    error_message: str | None
    started_at: datetime
    finished_at: datetime | None


class UpgradeEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    job_id: str
    seq: int
    event_type: str
    payload_json: dict[str, Any]
    created_at: datetime


class ApprovalDecisionRequest(BaseModel):
    approved: bool
    edited_command: str | None = None
    feedback: str = ""


class JobChatMessageRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)


class JobControlRequest(BaseModel):
    action: Literal["pause", "resume", "abort", "rollback"]
    backup_id: str | None = None


class JobResumeRequest(BaseModel):
    instructions: str = ""


class RollingWaveCreate(BaseModel):
    cve_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    target_ids: list[str] = Field(default_factory=list)
    autonomy_mode: AutonomyMode = "plan_approval"
    require_backup: bool = False
    user_instructions: str = ""


class ImportTargetsRequest(BaseModel):
    format: Literal["ssh_config", "ansible"]
    content: str = Field(min_length=1)
    default_credential_id: str | None = None
    target_type: TargetType = "linux_ssh"
    autonomy_mode: AutonomyMode = "plan_approval"


# --- Settings ---

class AISettingsPayload(BaseModel):
    base_url: str = "https://api.openai.com/v1"
    api_key: str | None = None  # Omit or empty to keep existing encrypted key
    model: str = "gpt-4o"
    temperature: float = 0.1
    max_iterations: int = 0
    credential_id: str | None = None


class ScannerSettingsPayload(BaseModel):
    osv_enabled: bool = True
    trivy_enabled: bool = True
    trivy_server_url: str = ""


class ScheduleSettingsPayload(BaseModel):
    enabled: bool = True
    interval_minutes: int = Field(default=60, ge=5, le=10080)
    collect_inventory: bool = True
    scan_cves: bool = True


class TelegramSettingsPayload(BaseModel):
    enabled: bool = False
    bot_token: str | None = None  # Omit/empty to preserve existing encrypted token
    allowed_chat_ids: list[str] = Field(default_factory=list)
    notify_new_cves: bool = True
    notify_job_events: bool = True


class MattermostSettingsPayload(BaseModel):
    enabled: bool = False
    mode: Literal["webhook", "bot"] = "webhook"
    server_url: str = ""
    channel_id: str = ""
    webhook_url: str | None = None  # Omit/empty to preserve existing encrypted value
    bot_token: str | None = None  # Omit/empty to preserve existing encrypted value
    notify_new_cves: bool = True
    notify_job_events: bool = True

    @field_validator("server_url", "webhook_url")
    @classmethod
    def _http_url(cls, value: str | None) -> str | None:
        if value is None:
            return value
        stripped = value.strip()
        if stripped and not stripped.lower().startswith(("http://", "https://")):
            raise ValueError("Must start with http:// or https://")
        return stripped


class AppSettingsResponse(BaseModel):
    ai: dict[str, Any]
    scanner: dict[str, Any]
    schedule: dict[str, Any] = Field(default_factory=dict)
    schedule_status: dict[str, Any] = Field(default_factory=dict)
    telegram: dict[str, Any] = Field(default_factory=dict)
    mattermost: dict[str, Any] = Field(default_factory=dict)
    default_autonomy_mode: AutonomyMode = "plan_approval"
    trivy_detected: bool = False
    trivy_version: str | None = None


class AppSettingsUpdate(BaseModel):
    ai: AISettingsPayload | None = None
    scanner: ScannerSettingsPayload | None = None
    schedule: ScheduleSettingsPayload | None = None
    telegram: TelegramSettingsPayload | None = None
    mattermost: MattermostSettingsPayload | None = None
    default_autonomy_mode: AutonomyMode | None = None


class AppBackupExportRequest(BaseModel):
    passphrase: str = Field(min_length=8, max_length=256)


class AppBackupRestoreRequest(BaseModel):
    passphrase: str = Field(min_length=1, max_length=256)
    mode: Literal["merge", "replace"] = "merge"
    backup: dict[str, Any]


class DashboardSummaryResponse(BaseModel):
    targets_total: int
    targets_online: int
    targets_offline: int
    software_total: int
    vulns_open: dict[str, int]
    vulns_fixable: dict[str, int] = Field(default_factory=dict)
    vuln_finding_counts: dict[str, int] = Field(default_factory=dict)
    active_jobs: int
    backups_total: int
    recent_jobs: list[UpgradeJobResponse]
    recent_scans: list[ScanRunResponse]
