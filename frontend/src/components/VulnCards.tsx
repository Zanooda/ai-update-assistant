import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { Vulnerability } from '../types';
import { SeverityBadge } from './Badges';
import type { SortDir, VulnSortKey } from './SortableHeader';

/** Compact, touch-friendly sort control used instead of sortable table headers on phones. */
export function MobileSortBar({
  options,
  sortKey,
  sortDir,
  onChange,
  leading,
}: {
  options: { key: VulnSortKey; label: string }[];
  sortKey: VulnSortKey | null;
  sortDir: SortDir;
  onChange: (key: VulnSortKey | null, dir: SortDir) => void;
  leading?: ReactNode;
}) {
  return (
    <div className="flex items-center gap-2 text-xs">
      {leading}
      <select
        aria-label="Sort by"
        value={sortKey ? `${sortKey}:${sortDir}` : ''}
        onChange={(e) => {
          const [k, d] = e.target.value.split(':');
          onChange((k || null) as VulnSortKey | null, (d as SortDir) || 'asc');
        }}
        className="ml-auto min-w-0 px-3 py-2 rounded-lg bg-surface border border-slate-300 text-slate-900"
      >
        <option value="">Default order</option>
        {options.flatMap((o) => [
          <option key={`${o.key}:desc`} value={`${o.key}:desc`}>
            {o.label} ↓
          </option>,
          <option key={`${o.key}:asc`} value={`${o.key}:asc`}>
            {o.label} ↑
          </option>,
        ])}
      </select>
    </div>
  );
}

function FixStatus({ v }: { v: Vulnerability }) {
  return v.fixed_version ? (
    <span className="inline-flex flex-wrap items-center gap-x-1.5 font-mono break-all">
      <span className="text-rose-700">{v.installed_version}</span>
      <span className="text-slate-400">→</span>
      <span className="text-emerald-700 font-semibold">{v.fixed_version}</span>
    </span>
  ) : (
    <span className="inline-flex flex-wrap items-center gap-2">
      <span className="font-mono text-slate-600 break-all">{v.installed_version}</span>
      <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-100 text-slate-600 border border-slate-200">
        No fix available
      </span>
    </span>
  );
}

export function VulnCard({
  v,
  selected,
  onToggle,
  showTarget,
  footer,
}: {
  v: Vulnerability;
  selected?: boolean;
  onToggle?: () => void;
  showTarget?: boolean;
  footer?: ReactNode;
}) {
  const href = v.references_json[0] || `https://osv.dev/vulnerability/${v.cve_id}`;
  const extra = (v.k8s_workloads?.length || 0) - 1;
  return (
    <li className={`p-3.5 text-xs transition-colors ${selected ? 'bg-blue-50/60' : 'bg-surface'}`}>
      <div className="flex items-start gap-3">
        {onToggle && (
          <label className="-m-2 p-2 shrink-0 cursor-pointer">
            <input type="checkbox" checked={!!selected} onChange={onToggle} aria-label={`Select ${v.cve_id}`} />
          </label>
        )}
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex items-start justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5 min-w-0">
              <a
                href={href}
                target="_blank"
                rel="noreferrer"
                className="font-mono font-semibold text-blue-700 underline decoration-blue-300 break-all"
              >
                {v.cve_id}
              </a>
              {v.is_kev && (
                <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-red-600 text-white">KEV</span>
              )}
              {typeof v.epss_score === 'number' && v.epss_score >= 0.05 && (
                <span className="px-1.5 py-0.5 rounded text-[10px] bg-amber-50 text-amber-800 border border-amber-200">
                  EPSS {(v.epss_score * 100).toFixed(0)}%
                </span>
              )}
            </div>
            <div className="shrink-0">
              <SeverityBadge severity={v.severity} />
            </div>
          </div>

          {showTarget && (
            <Link to={`/targets/${v.target_id}`} className="block font-medium text-slate-900">
              {v.target_name || v.target_id.slice(0, 8)}
            </Link>
          )}

          {(v.k8s_namespace || v.k8s_pod) && (
            <div className="flex flex-wrap items-center gap-1.5">
              {v.k8s_namespace && (
                <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 font-mono text-[10px] font-semibold">
                  {v.k8s_namespace}
                </span>
              )}
              {v.k8s_pod && <span className="font-mono text-slate-700 break-all">{v.k8s_pod}</span>}
              {extra > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 border border-slate-200 text-[10px]">
                  +{extra}
                </span>
              )}
            </div>
          )}

          <div className="font-mono text-slate-900 break-all">{v.package_name}</div>
          <FixStatus v={v} />
          {v.summary && <p className="text-slate-600 line-clamp-2">{v.summary}</p>}
          {footer}
        </div>
      </div>
    </li>
  );
}
