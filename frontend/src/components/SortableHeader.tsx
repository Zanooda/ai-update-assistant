import type { MouseEvent } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { ColumnResizeHandle } from './ResizableTable';
import type { Target, Vulnerability } from '../types';

export type SortDir = 'asc' | 'desc';
export type TargetSortKey = 'name' | 'software_count' | 'fixable' | 'unfixed' | 'total_cves';
export type VulnSortKey =
  | 'cve_id'
  | 'severity'
  | 'target_name'
  | 'k8s'
  | 'package_name'
  | 'fix_status'
  | 'status'
  | 'source_engine';

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  UNKNOWN: 0,
};

const natCmp = (a: string, b: string) =>
  a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });

export function sortVulnerabilities(
  items: Vulnerability[],
  sortKey: VulnSortKey | null,
  sortDir: SortDir
): Vulnerability[] {
  if (!sortKey) return items;
  const mul = sortDir === 'asc' ? 1 : -1;
  return [...items].sort((a, b) => {
    let cmp = 0;
    switch (sortKey) {
      case 'cve_id':
        cmp = natCmp(a.cve_id || '', b.cve_id || '');
        break;
      case 'severity':
        cmp = (SEVERITY_ORDER[a.severity?.toUpperCase()] ?? 0) - (SEVERITY_ORDER[b.severity?.toUpperCase()] ?? 0);
        break;
      case 'target_name':
        cmp = natCmp(a.target_name || a.target_id || '', b.target_name || b.target_id || '');
        break;
      case 'k8s':
        cmp = natCmp(
          `${a.k8s_namespace || ''}/${a.k8s_pod || ''}`,
          `${b.k8s_namespace || ''}/${b.k8s_pod || ''}`
        );
        break;
      case 'package_name':
        cmp = natCmp(a.package_name || '', b.package_name || '');
        break;
      case 'fix_status': {
        const aFix = a.fixed_version ? 1 : 0;
        const bFix = b.fixed_version ? 1 : 0;
        cmp = aFix - bFix;
        if (cmp === 0) {
          cmp = natCmp(
            a.fixed_version || a.installed_version || '',
            b.fixed_version || b.installed_version || ''
          );
        }
        break;
      }
      case 'status':
        cmp = natCmp(a.status || '', b.status || '');
        break;
      case 'source_engine':
        cmp = natCmp(a.source_engine || '', b.source_engine || '');
        break;
    }
    if (cmp === 0) {
      cmp = natCmp(a.cve_id || '', b.cve_id || '');
    }
    return cmp * mul;
  });
}

function sumCounts(counts?: Record<string, number>): number {
  return Object.values(counts || {}).reduce((acc, n) => acc + (n || 0), 0);
}

function compareSevBuckets(
  aCounts: Record<string, number>,
  bCounts: Record<string, number>,
  aMinus?: Record<string, number>,
  bMinus?: Record<string, number>
): number {
  for (const sev of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const) {
    const av = Math.max(0, (aCounts[sev] || 0) - (aMinus?.[sev] || 0));
    const bv = Math.max(0, (bCounts[sev] || 0) - (bMinus?.[sev] || 0));
    if (av !== bv) return av - bv;
  }
  return 0;
}

export function sortTargets(
  items: Target[],
  sortKey: TargetSortKey | null,
  sortDir: SortDir
): Target[] {
  if (!sortKey) return items;
  const mul = sortDir === 'asc' ? 1 : -1;
  return [...items].sort((a, b) => {
    let cmp = 0;
    const aOpen = sumCounts(a.vuln_counts);
    const bOpen = sumCounts(b.vuln_counts);
    const aFix = sumCounts(a.fixable_vuln_counts);
    const bFix = sumCounts(b.fixable_vuln_counts);
    const aUnfix = Math.max(0, aOpen - aFix);
    const bUnfix = Math.max(0, bOpen - bFix);

    switch (sortKey) {
      case 'name':
        cmp = natCmp(a.name || '', b.name || '');
        break;
      case 'software_count':
        cmp = (a.software_count || 0) - (b.software_count || 0);
        break;
      case 'fixable':
        cmp = aFix - bFix;
        if (cmp === 0) {
          cmp = compareSevBuckets(a.fixable_vuln_counts || {}, b.fixable_vuln_counts || {});
        }
        if (cmp === 0) cmp = aOpen - bOpen;
        break;
      case 'unfixed':
        cmp = aUnfix - bUnfix;
        if (cmp === 0) {
          cmp = compareSevBuckets(
            a.vuln_counts || {},
            b.vuln_counts || {},
            a.fixable_vuln_counts,
            b.fixable_vuln_counts
          );
        }
        break;
      case 'total_cves':
        cmp = aOpen - bOpen;
        if (cmp === 0) cmp = aFix - bFix;
        if (cmp === 0) cmp = compareSevBuckets(a.vuln_counts || {}, b.vuln_counts || {});
        break;
    }
    if (cmp === 0) {
      // Tie-break alphabetically by name regardless of sort direction
      return natCmp(a.name || '', b.name || '');
    }
    return cmp * mul;
  });
}

export function SortableTh<K extends string>({
  label,
  sortKey,
  activeKey,
  activeDir,
  onSort,
  width,
  onResizeStart,
  onResetWidth,
  className = 'p-3',
}: {
  label: string;
  sortKey: K;
  activeKey: K | null;
  activeDir: SortDir;
  onSort: (key: K) => void;
  width?: number;
  onResizeStart?: (e: MouseEvent) => void;
  onResetWidth?: () => void;
  className?: string;
}) {
  const isActive = activeKey === sortKey;
  return (
    <th
      style={width ? { width } : undefined}
      className={`relative ${className}`}
      aria-sort={isActive ? (activeDir === 'asc' ? 'ascending' : 'descending') : 'none'}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className={`inline-flex items-center gap-1 font-semibold select-none transition-colors cursor-pointer max-w-full overflow-hidden ${
          isActive ? 'text-blue-700' : 'text-slate-600 hover:text-slate-900'
        }`}
        title={`Sort by ${label}`}
      >
        <span className="truncate">{label}</span>
        {isActive ? (
          activeDir === 'asc' ? (
            <ArrowUp className="w-3.5 h-3.5 text-blue-600 shrink-0" />
          ) : (
            <ArrowDown className="w-3.5 h-3.5 text-blue-600 shrink-0" />
          )
        ) : (
          <ArrowUpDown className="w-3 h-3 text-slate-400 shrink-0" />
        )}
      </button>
      {onResizeStart && <ColumnResizeHandle onMouseDown={onResizeStart} onDoubleClick={onResetWidth} />}
    </th>
  );
}
