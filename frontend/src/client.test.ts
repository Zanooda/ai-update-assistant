import { describe, expect, it, vi } from 'vitest';
import { getToken, setToken } from './api/client';
import { sortVulnerabilities } from './components/SortableHeader';
import type { Vulnerability } from './types';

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
