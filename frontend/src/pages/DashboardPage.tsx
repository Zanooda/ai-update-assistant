import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  Bot,
  DatabaseBackup,
  HardDrive,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/Badges';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type { DashboardSummary } from '../types';

export function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = async (silent = false) => {
    if (!silent) {
      setLoading(true);
      setError('');
    }
    try {
      setSummary(await api.dashboard());
      setError('');
    } catch (err: any) {
      if (!silent) setError(err.message);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load(false);
  }, []);

  useAutoRefresh(() => load(true), 8000);

  if (loading && !summary) {
    return <div className="text-slate-500 text-sm">Loading fleet dashboard...</div>;
  }

  if (error) {
    return <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm">{error}</div>;
  }

  if (!summary) return null;

  const totalOpenCves = Object.values(summary.vulns_open).reduce((a, b) => a + b, 0);
  const fixableMap = summary.vulns_fixable || {};
  const totalFixableCves = Object.values(fixableMap).reduce((a, b) => a + b, 0);
  const fc = summary.vuln_finding_counts || {};
  const cveCardTooltip = [
    `Unique open CVEs across fleet: ${totalOpenCves.toLocaleString()} (${totalFixableCves.toLocaleString()} fixable, ${Math.max(0, totalOpenCves - totalFixableCves).toLocaleString()} unfixed)`,
    fc.open_findings
      ? `Total finding instances: ${fc.open_findings.toLocaleString()} (${(fc.fixable_findings || 0).toLocaleString()} fixable, ${(fc.unfixed_findings || 0).toLocaleString()} unfixed)`
      : '',
    fc.affected_items ? `Affected packages/images: ${fc.affected_items.toLocaleString()}` : '',
  ]
    .filter(Boolean)
    .join('\n');

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900 tracking-tight">Fleet Security Overview</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Monitor software inventory, CVEs, snapshots, and AI-assisted patch runs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => load(false)}
            className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-xs font-medium text-slate-700 flex items-center gap-1.5 border border-slate-300"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <Link
            to="/targets"
            className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-xs font-semibold text-white"
          >
            + Add System
          </Link>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-xs">
          <div className="flex items-center justify-between text-slate-500 text-xs mb-1.5">
            <span>Managed Targets</span>
            <Server className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-2xl font-bold text-slate-900">{summary.targets_total}</div>
          <div className="text-xs text-slate-500 mt-1">
            <span className="text-emerald-700 font-medium">{summary.targets_online} online</span> ·{' '}
            <span className="text-red-600 font-medium">{summary.targets_offline} offline</span>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-xs" title={cveCardTooltip}>
          <div className="flex items-center justify-between text-slate-500 text-xs mb-1.5">
            <span>Unique Open CVEs</span>
            <ShieldAlert className="w-4 h-4 text-rose-600" />
          </div>
          <div className="flex items-baseline gap-2">
            <div className="text-2xl font-bold text-slate-900">{totalFixableCves}</div>
            <span className="text-xs font-semibold text-emerald-700">fixable</span>
            <span className="text-xs text-slate-400">/ {totalOpenCves} unique</span>
          </div>
          <div className="flex gap-2 mt-1 text-[11px] font-mono font-medium">
            <span className="text-red-700">C:{fixableMap.CRITICAL || 0}</span>
            <span className="text-orange-700">H:{fixableMap.HIGH || 0}</span>
            <span className="text-amber-700">M:{fixableMap.MEDIUM || 0}</span>
            <span className="text-slate-400">({Math.max(0, totalOpenCves - totalFixableCves)} unfixed)</span>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-xs">
          <div className="flex items-center justify-between text-slate-500 text-xs mb-1.5">
            <span>Inventoried Software</span>
            <HardDrive className="w-4 h-4 text-sky-600" />
          </div>
          <div className="text-2xl font-bold text-slate-900">{summary.software_total}</div>
          <div className="text-xs text-slate-500 mt-1">Packages, containers, Helm charts</div>
        </div>

        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-xs">
          <div className="flex items-center justify-between text-slate-500 text-xs mb-1.5">
            <span>Active Jobs & Backups</span>
            <Bot className="w-4 h-4 text-blue-600" />
          </div>
          <div className="text-2xl font-bold text-slate-900">{summary.active_jobs}</div>
          <div className="text-xs text-slate-500 mt-1 flex items-center gap-1.5">
            <DatabaseBackup className="w-3.5 h-3.5 text-teal-600" />
            {summary.backups_total} backups recorded
          </div>
        </div>
      </div>

      {/* Recent AI Upgrade Jobs & Scans */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl bg-white border border-slate-200 shadow-xs overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Bot className="w-4 h-4 text-blue-600" />
              Recent AI Upgrade Runs
            </h2>
            <Link to="/jobs" className="text-xs text-blue-600 hover:text-blue-700 font-medium">
              View all →
            </Link>
          </div>
          <div className="divide-y divide-slate-200">
            {summary.recent_jobs.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No AI upgrade runs yet. Select a target and scan CVEs to launch your first upgrade.
              </div>
            ) : (
              summary.recent_jobs.map((job) => (
                <Link
                  key={job.id}
                  to={`/jobs/${job.id}`}
                  className="block px-5 py-3.5 hover:bg-slate-50 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-medium text-sm text-slate-900 truncate">
                      {job.target_name || job.target_id.slice(0, 8)}
                    </div>
                    <StatusBadge status={job.status} />
                  </div>
                  <div className="flex items-center justify-between mt-1 text-xs text-slate-500">
                    <span>
                      Mode: <span className="text-slate-700 font-medium">{job.autonomy_mode}</span> ·{' '}
                      {job.selected_cves_json.length || 'All'} CVE(s)
                    </span>
                    <span>{new Date(job.started_at).toLocaleString()}</span>
                  </div>
                </Link>
              ))
            )}
          </div>
        </div>

        <div className="rounded-xl bg-white border border-slate-200 shadow-xs overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-600" />
              Recent CVE Scans
            </h2>
            <Link to="/vulnerabilities" className="text-xs text-blue-600 hover:text-blue-700 font-medium">
              CVE Explorer →
            </Link>
          </div>
          <div className="divide-y divide-slate-200">
            {summary.recent_scans.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No scans executed yet.
              </div>
            ) : (
              summary.recent_scans.map((scan) => (
                <Link
                  key={scan.id}
                  to={`/targets/${scan.target_id}`}
                  className="block px-5 py-3.5 hover:bg-slate-50 transition-colors"
                >
                  <div className="flex items-center justify-between">
                    <div className="text-xs font-mono text-slate-700">
                      Engines: {scan.scanner_engines_json.join(', ') || 'osv'}
                    </div>
                    <StatusBadge status={scan.status} />
                  </div>
                  <div className="flex items-center justify-between mt-1.5 text-xs">
                    <div className="flex gap-2.5 font-mono font-medium">
                      <span className="text-red-700">C:{scan.critical_count}</span>
                      <span className="text-orange-700">H:{scan.high_count}</span>
                      <span className="text-amber-700">M:{scan.medium_count}</span>
                      <span className="text-sky-700">L:{scan.low_count}</span>
                    </div>
                    <span className="text-slate-500">{new Date(scan.started_at).toLocaleString()}</span>
                  </div>
                </Link>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
