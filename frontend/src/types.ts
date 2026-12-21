export type CredentialKind =
  | 'ssh'
  | 'kubeconfig'
  | 'docker_tls'
  | 'hypervisor_proxmox'
  | 'hypervisor_hetzner'
  | 'ai_provider';

export type TargetType = 'linux_ssh' | 'docker_host' | 'kubernetes';
export type AutonomyMode = 'plan_approval' | 'autonomous' | 'interactive' | 'semi_autonomous';
export type AutoRemediateSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'ALL';

export interface AutoRemediatePolicy {
  enabled: boolean;
  autonomy_mode: AutonomyMode;
  min_severity: AutoRemediateSeverity;
  kev_only: boolean;
  require_backup: boolean;
  user_instructions: string;
}

export interface User {
  id: string;
  username: string;
  role: string;
  created_at: string;
}

export interface JumphostNode {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
}

export interface Credential {
  id: string;
  name: string;
  kind: CredentialKind;
  description: string;
  metadata_json: Record<string, any>;
  jumphost_credential_id: string | null;
  jumphost_chain: JumphostNode[];
  created_at: string;
  updated_at: string;
}

export interface Target {
  id: string;
  name: string;
  target_type: TargetType;
  description: string;
  credential_id: string | null;
  jumphost_credential_id: string | null;
  connection_config_json: Record<string, any>;
  hypervisor_credential_id: string | null;
  hypervisor_config_json: Record<string, any>;
  autonomy_mode: AutonomyMode;
  allow_auto_reboot?: boolean;
  auto_remediate_policy_json?: Partial<AutoRemediatePolicy>;
  tags_json: string[];
  health_probes_json?: {
    name: string;
    type: 'http' | 'command';
    url?: string;
    expected_status?: number;
    contains?: string;
    command?: string;
  }[];
  status: string;
  last_error: string | null;
  os_info_json: Record<string, any>;
  last_seen_at: string | null;
  last_scan_at: string | null;
  created_at: string;
  updated_at: string;
  software_count: number;
  vuln_counts: Record<string, number>;
  fixable_vuln_counts?: Record<string, number>;
  vuln_finding_counts?: {
    open_findings?: number;
    fixable_findings?: number;
    unfixed_findings?: number;
    affected_items?: number;
    affected_fixable_items?: number;
  };
  jumphost_chain: JumphostNode[];
}

export interface HopDiagnostic {
  name: string;
  host: string;
  port: number;
  ok: boolean;
  latency_ms: number | null;
  error: string | null;
}

export interface ConnectionTestResponse {
  ok: boolean;
  message: string;
  latency_ms: number | null;
  hops: HopDiagnostic[];
  details: Record<string, any>;
}

export interface SoftwareItem {
  id: string;
  target_id: string;
  name: string;
  version: string;
  available_version: string | null;
  ecosystem: string;
  source_type: string;
  metadata_json: Record<string, any>;
  discovered_at: string;
}

export interface ScanRun {
  id: string;
  target_id: string;
  scanner_engines_json: string[];
  status: string;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  unknown_count: number;
  started_at: string;
  finished_at: string | null;
  error_message: string | null;
}

export interface K8sWorkloadRef {
  namespace: string;
  pod: string;
  workload: string;
  kind: string;
}

export interface Vulnerability {
  id: string;
  target_id: string;
  target_name?: string | null;
  software_item_id: string | null;
  scan_run_id: string | null;
  cve_id: string;
  aliases_json: string[];
  package_name: string;
  installed_version: string;
  fixed_version: string | null;
  ecosystem: string;
  severity: string;
  cvss_score: number | null;
  is_kev?: boolean;
  epss_score?: number | null;
  summary: string;
  references_json: string[];
  source_engine: string;
  status: string;
  first_seen_at: string;
  resolved_at: string | null;
  k8s_namespace?: string | null;
  k8s_pod?: string | null;
  k8s_workload?: string | null;
  k8s_workloads?: K8sWorkloadRef[];
}

export interface BackupRecord {
  id: string;
  target_id: string;
  target_name?: string | null;
  upgrade_job_id: string | null;
  provider: string;
  status: string;
  snapshot_ref: string;
  artifact_path: string | null;
  metadata_json: Record<string, any>;
  rollback_instructions: string;
  error_message: string | null;
  created_at: string;
  restored_at: string | null;
}

export interface UpgradeJob {
  id: string;
  target_id: string;
  target_name?: string | null;
  autonomy_mode: AutonomyMode;
  status: string;
  selected_cves_json: string[];
  selected_finding_ids_json?: string[];
  user_instructions: string;
  require_backup: boolean;
  backup_providers_json: string[];
  plan_markdown: string;
  plan_steps_json: Record<string, any>[];
  pending_action_json: Record<string, any> | null;
  diff_summary_json?: {
    upgraded_packages?: { name: string; from: string; to: string }[];
    removed_packages?: { name: string; version: string }[];
    added_packages?: { name: string; version: string }[];
    resolved_cves?: string[];
    file_diffs?: { path: string; diff: string }[];
  };
  wave_id?: string | null;
  summary: string;
  error_message: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface UpgradeEvent {
  id: string;
  job_id: string;
  seq: number;
  event_type: string;
  payload_json: Record<string, any>;
  created_at: string;
}

export interface MattermostConfig {
  enabled: boolean;
  mode: 'webhook' | 'bot';
  server_url: string;
  channel_id: string;
  notify_new_cves: boolean;
  notify_job_events: boolean;
  webhook_url_masked: string | null;
  has_webhook_url: boolean;
  bot_token_masked: string | null;
  has_token: boolean;
}

export interface MattermostSettingsPayload {
  enabled: boolean;
  mode: 'webhook' | 'bot';
  server_url: string;
  channel_id: string;
  webhook_url?: string;
  bot_token?: string;
  notify_new_cves: boolean;
  notify_job_events: boolean;
}

export interface AppSettings {
  ai: {
    base_url: string;
    model: string;
    temperature: number;
    max_iterations: number;
    api_key_masked: string | null;
  };
  scanner: {
    osv_enabled: boolean;
    trivy_enabled: boolean;
    trivy_server_url: string;
  };
  schedule: {
    enabled: boolean;
    interval_minutes: number;
    collect_inventory: boolean;
    scan_cves: boolean;
  };
  schedule_status: SweepStatus;
  telegram?: {
    enabled: boolean;
    allowed_chat_ids: string[];
    notify_new_cves: boolean;
    notify_job_events: boolean;
    bot_token_masked: string | null;
    has_token: boolean;
    status?: {
      connected: boolean;
      bot_username: string | null;
      last_error: string | null;
    };
  };
  mattermost?: MattermostConfig;
  default_autonomy_mode: AutonomyMode;
  trivy_detected: boolean;
  trivy_version: string | null;
}

export interface DashboardSummary {
  targets_total: number;
  targets_online: number;
  targets_offline: number;
  software_total: number;
  vulns_open: Record<string, number>;
  vulns_fixable?: Record<string, number>;
  vuln_finding_counts?: {
    open_findings?: number;
    fixable_findings?: number;
    unfixed_findings?: number;
    affected_items?: number;
    affected_fixable_items?: number;
  };
  active_jobs: number;
  backups_total: number;
  recent_jobs: UpgradeJob[];
  recent_scans: ScanRun[];
}

export interface TrendPoint {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  targets: number;
}

export type SweepMode = 'schedule' | 'all' | 'inventory' | 'scan';

export interface SweepProgress {
  trigger: string;
  collect_inventory: boolean | null;
  scan_cves: boolean | null;
  started_at: string;
  finished_at: string | null;
  targets_total: number;
  targets_done: number;
  steps_total: number;
  steps_done: number;
  succeeded: number;
  failed: number;
  current_target_id: string | null;
  current_target_name: string | null;
  current_phase: 'preparing' | 'inventory' | 'scan' | 'finishing' | 'done';
  errors: { target_id: string; target_name?: string; error: string }[];
}

export interface SweepStatus {
  is_running: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  last_summary: Record<string, any>;
  progress?: SweepProgress | null;
}
