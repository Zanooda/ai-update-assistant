import type {
  TrendPoint,
  AppSettings,
  AutonomyMode,
  BackupRecord,
  ConnectionTestResponse,
  Credential,
  DashboardSummary,
  MattermostSettingsPayload,
  ScanRun,
  SoftwareItem,
  SweepMode,
  SweepStatus,
  Target,
  UpgradeEvent,
  UpgradeJob,
  User,
  Vulnerability,
} from '../types';

const TOKEN_KEY = 'ua_jwt_token';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function requestWithHeaders<T>(path: string, init: RequestInit = {}): Promise<{ data: T; headers: Headers }> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) {
    setToken(null);
    window.dispatchEvent(new Event('ua:unauthorized'));
  }
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) {
        msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
      }
    } catch {
      // ignore non-json
    }
    throw new Error(msg);
  }
  if (res.status === 204) {
    return { data: undefined as T, headers: res.headers };
  }
  return { data: (await res.json()) as T, headers: res.headers };
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const { data } = await requestWithHeaders<T>(path, init);
  return data;
}

export const api = {
  // Auth
  authStatus: () => request<{ needs_setup: boolean; app_name: string }>('/api/auth/status'),
  setupAdmin: (username: string, password: string) =>
    request<{ access_token: string; user: User }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  login: (username: string, password: string) =>
    request<{ access_token: string; user: User }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  me: () => request<User>('/api/auth/me'),
  changePassword: (current_password: string, new_password: string) =>
    request<{ ok: boolean; message: string }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password }),
    }),

  // Dashboard
  dashboard: () => request<DashboardSummary>('/api/dashboard'),
  dashboardTrend: (days = 30) => request<TrendPoint[]>(`/api/dashboard/trend?days=${days}`),

  // Credentials
  listCredentials: (kind?: string) =>
    request<Credential[]>(kind ? `/api/credentials?kind=${encodeURIComponent(kind)}` : '/api/credentials'),
  createCredential: (payload: Record<string, any>) =>
    request<Credential>('/api/credentials', { method: 'POST', body: JSON.stringify(payload) }),
  updateCredential: (id: string, payload: Record<string, any>) =>
    request<Credential>(`/api/credentials/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteCredential: (id: string) =>
    request<void>(`/api/credentials/${id}`, { method: 'DELETE' }),
  testCredential: (id: string) =>
    request<ConnectionTestResponse>(`/api/credentials/${id}/test`, { method: 'POST' }),

  // Targets
  listTargets: () => request<Target[]>('/api/targets'),
  getTarget: (id: string) => request<Target>(`/api/targets/${id}`),
  createTarget: (payload: Record<string, any>) =>
    request<Target>('/api/targets', { method: 'POST', body: JSON.stringify(payload) }),
  updateTarget: (id: string, payload: Record<string, any>) =>
    request<Target>(`/api/targets/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteTarget: (id: string) => request<void>(`/api/targets/${id}`, { method: 'DELETE' }),
  testTarget: (id: string) =>
    request<ConnectionTestResponse>(`/api/targets/${id}/test`, { method: 'POST' }),
  collectInventory: (id: string) =>
    request<Target>(`/api/targets/${id}/inventory`, { method: 'POST' }),
  scanTarget: (id: string) => request<ScanRun>(`/api/targets/${id}/scan`, { method: 'POST' }),
  listTargetSoftware: (id: string, search?: string, sourceType?: string, obsoleteOnly = false) => {
    const params = new URLSearchParams();
    if (search) params.set('search', search);
    if (sourceType) params.set('source_type', sourceType);
    if (obsoleteOnly) params.set('obsolete_only', 'true');
    const qs = params.toString();
    return request<SoftwareItem[]>(`/api/targets/${id}/software${qs ? `?${qs}` : ''}`);
  },
  listTargetVulns: (
    id: string,
    params: { status?: string; severity?: string; fixableOnly?: boolean; kevOnly?: boolean; search?: string } = {}
  ) => {
    const qs = new URLSearchParams();
    qs.set('status_filter', params.status || 'open');
    if (params.severity) qs.set('severity', params.severity);
    if (params.fixableOnly) qs.set('fixable_only', 'true');
    if (params.kevOnly) qs.set('kev_only', 'true');
    if (params.search) qs.set('search', params.search);
    return request<Vulnerability[]>(`/api/targets/${id}/vulnerabilities?${qs.toString()}`);
  },
  importTargets: (payload: {
    format: 'ssh_config' | 'ansible';
    content: string;
    default_credential_id?: string | null;
    target_type?: string;
    autonomy_mode?: AutonomyMode;
  }) =>
    request<{ created: string[]; skipped: string[]; created_count: number; skipped_count: number }>(
      '/api/targets/import',
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  // Fleet Vulnerabilities
  listVulns: (params: { status?: string; severity?: string; search?: string; targetId?: string; fixableOnly?: boolean; kevOnly?: boolean; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.status) qs.set('status_filter', params.status);
    if (params.severity) qs.set('severity', params.severity);
    if (params.search) qs.set('search', params.search);
    if (params.targetId) qs.set('target_id', params.targetId);
    if (params.fixableOnly) qs.set('fixable_only', 'true');
    if (params.kevOnly) qs.set('kev_only', 'true');
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    const s = qs.toString();
    return request<Vulnerability[]>(`/api/vulnerabilities${s ? `?${s}` : ''}`);
  },
  listVulnsPage: async (
    params: { status?: string; severity?: string; search?: string; targetId?: string; fixableOnly?: boolean; kevOnly?: boolean; limit?: number; offset?: number } = {}
  ): Promise<{
    items: Vulnerability[];
    total: number;
    uniqueCves: number;
    severityCounts: Record<string, number>;
  }> => {
    const qs = new URLSearchParams();
    if (params.status) qs.set('status_filter', params.status);
    if (params.severity) qs.set('severity', params.severity);
    if (params.search) qs.set('search', params.search);
    if (params.targetId) qs.set('target_id', params.targetId);
    if (params.fixableOnly) qs.set('fixable_only', 'true');
    if (params.kevOnly) qs.set('kev_only', 'true');
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    const s = qs.toString();
    const { data, headers } = await requestWithHeaders<Vulnerability[]>(`/api/vulnerabilities${s ? `?${s}` : ''}`);
    const rawTotal = headers.get('X-Total-Count');
    const rawUnique = headers.get('X-Unique-Cves');
    const rawSev = headers.get('X-Severity-Counts');
    let severityCounts: Record<string, number> = {};
    if (rawSev) {
      try {
        severityCounts = JSON.parse(rawSev);
      } catch {
        severityCounts = {};
      }
    }
    return {
      items: data,
      total: rawTotal !== null && !Number.isNaN(Number(rawTotal)) ? Number(rawTotal) : data.length,
      uniqueCves:
        rawUnique !== null && !Number.isNaN(Number(rawUnique))
          ? Number(rawUnique)
          : new Set(data.map((v) => v.cve_id)).size,
      severityCounts,
    };
  },
  updateVulnStatus: (id: string, status: 'open' | 'resolved' | 'ignored') =>
    request<Vulnerability>(`/api/vulnerabilities/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  // Backups
  listBackupProviders: () => request<string[]>('/api/backups/providers'),
  listBackups: (params: { targetId?: string; provider?: string; status?: string; search?: string } = {}) => {
    const qs = new URLSearchParams();
    if (params.targetId) qs.set('target_id', params.targetId);
    if (params.provider) qs.set('provider', params.provider);
    if (params.status && params.status !== 'all') qs.set('status_filter', params.status);
    if (params.search) qs.set('search', params.search);
    const s = qs.toString();
    return request<BackupRecord[]>(`/api/backups${s ? `?${s}` : ''}`);
  },
  listTargetBackups: (targetId: string) => request<BackupRecord[]>(`/api/targets/${targetId}/backups`),
  triggerBackup: (targetId: string, providers: string[] = [], note = '', background = false) =>
    request<BackupRecord[]>(`/api/targets/${targetId}/backups${background ? '?background=true' : ''}`, {
      method: 'POST',
      body: JSON.stringify({ providers, note }),
    }),
  backupRunning: (targetId: string) =>
    request<{ running: boolean }>(`/api/targets/${targetId}/backups/running`),
  restoreBackup: (backupId: string) =>
    request<{ ok: boolean; message: string }>(`/api/backups/${backupId}/restore`, { method: 'POST' }),
  deleteBackup: (backupId: string, force = false) =>
    request<{ ok: boolean; remote_deleted: boolean; message: string }>(
      `/api/backups/${backupId}${force ? '?force=true' : ''}`,
      { method: 'DELETE' }
    ),

  // AI Upgrade Jobs
  listJobs: (targetId?: string) =>
    request<UpgradeJob[]>(targetId ? `/api/jobs?target_id=${encodeURIComponent(targetId)}` : '/api/jobs'),
  listJobsPage: async (
    params: { targetId?: string; status?: string; search?: string; limit?: number; offset?: number } = {}
  ): Promise<{ items: UpgradeJob[]; total: number }> => {
    const qs = new URLSearchParams();
    if (params.targetId) qs.set('target_id', params.targetId);
    if (params.status && params.status !== 'all') qs.set('status_filter', params.status);
    if (params.search) qs.set('search', params.search);
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    const s = qs.toString();
    const { data, headers } = await requestWithHeaders<UpgradeJob[]>(`/api/jobs${s ? `?${s}` : ''}`);
    const rawTotal = headers.get('X-Total-Count');
    const total = rawTotal !== null && !Number.isNaN(Number(rawTotal)) ? Number(rawTotal) : data.length;
    return { items: data, total };
  },
  deleteJob: (jobId: string) =>
    request<{ ok: boolean; deleted: number; id: string }>(`/api/jobs/${jobId}`, { method: 'DELETE' }),
  deleteFinishedJobs: (
    params: { status?: 'completed' | 'failed' | 'cancelled' | 'rolled_back' | 'finished'; targetId?: string } = {}
  ) => {
    const qs = new URLSearchParams();
    qs.set('status_filter', params.status || 'completed');
    if (params.targetId) qs.set('target_id', params.targetId);
    return request<{ ok: boolean; deleted: number }>(`/api/jobs?${qs.toString()}`, { method: 'DELETE' });
  },
  getJob: (jobId: string) => request<UpgradeJob>(`/api/jobs/${jobId}`),
  getJobEvents: (jobId: string) => request<UpgradeEvent[]>(`/api/jobs/${jobId}/events`),
  getJobBackups: (jobId: string) => request<BackupRecord[]>(`/api/jobs/${jobId}/backups`),
  createJob: (payload: {
    target_id: string;
    cve_ids?: string[];
    finding_ids?: string[];
    autonomy_mode?: AutonomyMode;
    require_backup?: boolean;
    backup_providers?: string[];
    user_instructions?: string;
  }) => request<UpgradeJob>('/api/jobs', { method: 'POST', body: JSON.stringify(payload) }),
  approveJob: (jobId: string, approved: boolean, editedCommand?: string, feedback = '') =>
    request<{ ok: boolean }>(`/api/jobs/${jobId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ approved, edited_command: editedCommand || null, feedback }),
    }),
  sendJobMessage: (jobId: string, message: string) =>
    request<{ ok: boolean }>(`/api/jobs/${jobId}/message`, {
      method: 'POST',
      body: JSON.stringify({ message }),
    }),
  controlJob: (jobId: string, action: 'pause' | 'resume' | 'abort' | 'rollback', backupId?: string) =>
    request<{ ok: boolean }>(`/api/jobs/${jobId}/control`, {
      method: 'POST',
      body: JSON.stringify({ action, backup_id: backupId || null }),
    }),
  resumeJob: (jobId: string, instructions = '') =>
    request<UpgradeJob>(`/api/jobs/${jobId}/resume`, {
      method: 'POST',
      body: JSON.stringify({ instructions }),
    }),
  createRollingWave: (payload: {
    cve_ids: string[];
    finding_ids?: string[];
    target_ids?: string[];
    autonomy_mode?: AutonomyMode;
    require_backup?: boolean;
    user_instructions?: string;
  }) => request<UpgradeJob[]>('/api/jobs/rolling', { method: 'POST', body: JSON.stringify(payload) }),

  // Settings
  getSettings: () => request<AppSettings>('/api/settings'),
  updateSettings: (payload: {
    mattermost?: MattermostSettingsPayload;
    [key: string]: unknown;
  }) =>
    request<AppSettings>('/api/settings', { method: 'PUT', body: JSON.stringify(payload) }),
  testAI: () => request<{ ok: boolean; message: string; reply?: string }>('/api/settings/test-ai', { method: 'POST' }),
  testTelegram: () =>
    request<{ ok: boolean; message: string; bot_username?: string }>('/api/settings/test-telegram', { method: 'POST' }),
  testMattermost: () =>
    request<{ ok: boolean; message: string }>('/api/settings/test-mattermost', { method: 'POST' }),
  runFleetSweep: (mode: SweepMode = 'schedule') =>
    request<{ ok: boolean; started: boolean; message: string }>(`/api/settings/run-sweep?mode=${mode}`, {
      method: 'POST',
    }),
  getSweepStatus: () => request<SweepStatus>('/api/settings/sweep-status'),
  getDbStats: () =>
    request<{
      db_size_bytes: number;
      db_size_mb: number;
      open_findings: number;
      resolved_findings: number;
      ignored_findings: number;
      vuln_cache_rows: number;
      scan_runs: number;
      finished_jobs: number;
    }>('/api/settings/db-stats'),
  pruneDb: (payload: {
    resolved_retention_days?: number;
    scan_retention_days?: number;
    clear_all_cache?: boolean;
    vacuum?: boolean;
  } = {}) =>
    request<{
      ok: boolean;
      deleted_resolved_findings: number;
      deleted_cache_rows: number;
      deleted_scan_runs: number;
      vacuumed: boolean;
      size_before_mb: number;
      size_after_mb: number;
      reclaimed_mb: number;
    }>('/api/settings/prune-db', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  exportAppBackup: (passphrase: string) =>
    request<Record<string, any>>('/api/settings/backup/export', {
      method: 'POST',
      body: JSON.stringify({ passphrase }),
    }),
  restoreAppBackup: (payload: { passphrase: string; mode: 'merge' | 'replace'; backup: Record<string, any> }) =>
    request<{
      ok: boolean;
      mode: string;
      restored: { credentials: number; targets: number; settings: number };
      message: string;
    }>('/api/settings/backup/restore', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};

export function createJobWebSocket(jobId: string): WebSocket {
  const token = getToken() || '';
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${proto}//${window.location.host}/ws/jobs/${jobId}?token=${encodeURIComponent(token)}`;
  return new WebSocket(url);
}
