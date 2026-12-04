import { describe, expect, it, vi } from 'vitest';
import { getToken, setToken } from './api/client';
import { sortTargets, sortVulnerabilities } from './components/SortableHeader';
import { applyVisualTheme, readVisualTheme } from './components/theme';
import type { Target, Vulnerability } from './types';

describe('API token helpers', () => {
  it('stores and clears JWT token safely', () => {
    const store = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    });

    expect(getToken()).toBeNull();
    setToken('jwt-abc-123');
    expect(getToken()).toBe('jwt-abc-123');
    setToken(null);
    expect(getToken()).toBeNull();
  });
});

describe('sortVulnerabilities', () => {
  const mk = (overrides: Partial<Vulnerability>): Vulnerability => ({
    id: '1',
    target_id: 't1',
    software_item_id: null,
    scan_run_id: null,
    cve_id: 'CVE-2026-1000',
    aliases_json: [],
    package_name: 'pkg',
    installed_version: '1.0',
    fixed_version: null,
    ecosystem: 'Debian',
    severity: 'MEDIUM',
    cvss_score: null,
    summary: '',
    references_json: [],
    source_engine: 'osv',
    status: 'open',
    first_seen_at: '2026-01-01T00:00:00Z',
    resolved_at: null,
    ...overrides,
  });

  it('sorts CVEs naturally by CVE ID asc and desc', () => {
    const list = [
      mk({ id: 'a', cve_id: 'CVE-2026-10000' }),
      mk({ id: 'b', cve_id: 'CVE-2025-999' }),
      mk({ id: 'c', cve_id: 'CVE-2026-9999' }),
    ];
    expect(sortVulnerabilities(list, 'cve_id', 'asc').map((v) => v.cve_id)).toEqual([
      'CVE-2025-999',
      'CVE-2026-9999',
      'CVE-2026-10000',
    ]);
    expect(sortVulnerabilities(list, 'cve_id', 'desc').map((v) => v.cve_id)).toEqual([
      'CVE-2026-10000',
      'CVE-2026-9999',
      'CVE-2025-999',
    ]);
  });

  it('sorts by severity rank and kubernetes namespace/pod', () => {
    const list = [
      mk({ id: 'a', cve_id: 'CVE-2026-1', severity: 'LOW', k8s_namespace: 'zeta', k8s_pod: 'pod-2' }),
      mk({ id: 'b', cve_id: 'CVE-2026-2', severity: 'CRITICAL', k8s_namespace: 'alpha', k8s_pod: 'pod-1' }),
      mk({ id: 'c', cve_id: 'CVE-2026-3', severity: 'HIGH', k8s_namespace: 'alpha', k8s_pod: 'pod-10' }),
    ];
    expect(sortVulnerabilities(list, 'severity', 'desc').map((v) => v.severity)).toEqual([
      'CRITICAL',
      'HIGH',
      'LOW',
    ]);
    expect(sortVulnerabilities(list, 'k8s', 'asc').map((v) => `${v.k8s_namespace}/${v.k8s_pod}`)).toEqual([
      'alpha/pod-1',
      'alpha/pod-10',
      'zeta/pod-2',
    ]);
  });
});

describe('sortTargets', () => {
  const mkTarget = (overrides: Partial<Target>): Target => ({
    id: 't1',
    name: 'host-1',
    target_type: 'linux_ssh',
    description: '',
    credential_id: null,
    jumphost_credential_id: null,
    connection_config_json: {},
    hypervisor_credential_id: null,
    hypervisor_config_json: {},
    autonomy_mode: 'plan_approval',
    tags_json: [],
    health_probes_json: [],
    status: 'online',
    last_error: null,
    os_info_json: {},
    last_seen_at: null,
    last_scan_at: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    software_count: 0,
    vuln_counts: {},
    fixable_vuln_counts: {},
    jumphost_chain: [],
    ...overrides,
  });

  it('sorts targets naturally by name and by fixable/unfixed CVEs with severity tie-breaking', () => {
    const list = [
      mkTarget({
        id: 'a',
        name: 'web-10',
        software_count: 100,
        vuln_counts: { CRITICAL: 0, HIGH: 2, MEDIUM: 8 },
        fixable_vuln_counts: { HIGH: 2 },
      }),
      mkTarget({
        id: 'b',
        name: 'web-2',
        software_count: 350,
        vuln_counts: { CRITICAL: 2, HIGH: 0, MEDIUM: 1 },
        fixable_vuln_counts: { CRITICAL: 2 },
      }),
      mkTarget({
        id: 'c',
        name: 'db-1',
        software_count: 50,
        vuln_counts: { CRITICAL: 1, HIGH: 4, MEDIUM: 0 },
        fixable_vuln_counts: { CRITICAL: 1, HIGH: 4 },
      }),
    ];

    expect(sortTargets(list, 'name', 'asc').map((t) => t.name)).toEqual(['db-1', 'web-2', 'web-10']);
    expect(sortTargets(list, 'name', 'desc').map((t) => t.name)).toEqual(['web-10', 'web-2', 'db-1']);
    // Fixable desc: db-1 (5) > web-2 (2, 2 CRIT) > web-10 (2, 2 HIGH)
    expect(sortTargets(list, 'fixable', 'desc').map((t) => t.name)).toEqual(['db-1', 'web-2', 'web-10']);
    // Unfixed desc: web-10 (8) > web-2 (1) > db-1 (0)
    expect(sortTargets(list, 'unfixed', 'desc').map((t) => t.name)).toEqual(['web-10', 'web-2', 'db-1']);
    // Total CVEs desc: web-10 (10) > db-1 (5) > web-2 (3)
    expect(sortTargets(list, 'total_cves', 'desc').map((t) => t.name)).toEqual(['web-10', 'db-1', 'web-2']);
    // PKGs desc: web-2 (350) > web-10 (100) > db-1 (50)
    expect(sortTargets(list, 'software_count', 'desc').map((t) => t.name)).toEqual(['web-2', 'web-10', 'db-1']);
  });
});

describe('visual theme helpers', () => {
  it('defaults to modern and switches cleanly to classic via localStorage and data-theme', () => {
    const store = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    });
    const attrs = new Map<string, string>();
    vi.stubGlobal('document', {
      documentElement: {
        setAttribute: (k: string, v: string) => attrs.set(k, v),
        removeAttribute: (k: string) => attrs.delete(k),
        getAttribute: (k: string) => attrs.get(k) ?? null,
      },
    });

    expect(readVisualTheme()).toBe('modern');
    applyVisualTheme('classic');
    expect(attrs.get('data-theme')).toBe('classic');

    store.set('ua-visual-theme', 'classic');
    expect(readVisualTheme()).toBe('classic');

    applyVisualTheme('modern');
    expect(attrs.has('data-theme')).toBe(false);
  });
});
