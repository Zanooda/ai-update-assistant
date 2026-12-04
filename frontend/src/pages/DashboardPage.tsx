import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Bot,
  CircleCheck,
  CircleAlert,
  DatabaseBackup,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/Badges';
import { ExposureBars, SeverityBar, SeverityLegend, SeverityTrendChart, SEVERITIES } from '../components/Charts';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type { DashboardSummary, Target, TrendPoint } from '../types';

const fmt = new Intl.NumberFormat();
const RANGES = [7, 30, 90] as const;

function relTime(iso: string) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  if (s < 60) return rtf.format(-Math.round(s), 'second');
  if (s < 3600) return rtf.format(-Math.round(s / 60), 'minute');
  if (s < 86400) return rtf.format(-Math.round(s / 3600), 'hour');
  return rtf.format(-Math.round(s / 86400), 'day');
}

function Card({ title, action, children, className = '' }: { title?: React.ReactNode; action?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <section className={`rounded-2xl bg-surface border border-slate-200 shadow-card ${className}`}>
      {(title || action) && (
        <header className="flex items-center justify-between gap-3 px-5 pt-4 pb-3">
          <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

function StatTile({ icon: Icon, label, value, children, to }: { icon: typeof Server; label: string; value: React.ReactNode; children?: React.ReactNode; to?: string }) {
  const body = (
    <div className="h-full p-4 rounded-2xl bg-surface border border-slate-200 shadow-card transition-colors hover:border-slate-300">
      <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
        <span className="w-7 h-7 rounded-lg bg-slate-100 flex items-center justify-center">
          <Icon className="w-3.5 h-3.5 text-slate-600" />
        </span>
        {label}
      </div>
      <div className="mt-3 text-[28px] leading-none font-semibold tracking-tight text-slate-900 font-mono">{value}</div>
      {children && <div className="mt-2 text-xs text-slate-500">{children}</div>}
    </div>
  );
  return to ? <Link to={to} className="block h-full">{body}</Link> : body;
}

export function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [trend, setTrend] = useState<TrendPoint[]>([]);
  const [range, setRange] = useState<(typeof RANGES)[number]>(30);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);

  const load = async (silent = false) => {
    if (!silent) {
      setLoading(true);
      setError('');
    }
    try {
      const [s, t, tr] = await Promise.all([api.dashboard(), api.listTargets(), api.dashboardTrend(range)]);
      setSummary(s);
      setTargets(t);
      setTrend(tr);
      setUpdatedAt(new Date());
      setError('');
    } catch (err: any) {
      if (!silent) setError(err.message);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load(!!summary);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [range]);

  useAutoRefresh(() => load(true), 15000);

  const exposure = useMemo(
    () =>
      targets
        .map((t) => {
          const open = Object.values(t.vuln_counts || {}).reduce((a, b) => a + b, 0);
          const fixable = Object.values(t.fixable_vuln_counts || {}).reduce((a, b) => a + b, 0);
          return { id: t.id, name: t.name, fixable, unfixed: Math.max(0, open - fixable) };
        })
        .sort((a, b) => b.fixable - a.fixable || b.fixable + b.unfixed - (a.fixable + a.unfixed)),
    [targets]
  );
  const targetName = useMemo(() => Object.fromEntries(targets.map((t) => [t.id, t.name])), [targets]);

  if (loading && !summary) {
    return (
      <div className="space-y-4" aria-busy>
        <div className="h-8 w-64 rounded-lg bg-slate-100 animate-pulse" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-28 rounded-2xl bg-slate-100 animate-pulse" />
          ))}
        </div>
        <div className="h-72 rounded-2xl bg-slate-100 animate-pulse" />
      </div>
    );
  }

  if (error && !summary) {
    return (
      <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm flex items-center justify-between gap-3">
        <span>{error}</span>
        <button onClick={() => load(false)} className="px-3 py-1.5 rounded-lg border border-red-300 text-xs font-medium">
          Retry
        </button>
      </div>
    );
  }
  if (!summary) return null;

  const totalOpen = Object.values(summary.vulns_open).reduce((a, b) => a + b, 0);
  const fixable = summary.vulns_fixable || {};
  const totalFixable = Object.values(fixable).reduce((a, b) => a + b, 0);
  const fc = summary.vuln_finding_counts || {};
  const critHighFixable = (fixable.CRITICAL || 0) + (fixable.HIGH || 0);
  // Start the chart at the first day with scan data so a young installation still fills the plot.
  const firstIdx = trend.findIndex((d) => d.targets > 0);
  const shown = firstIdx < 0 ? [] : trend.slice(Math.min(firstIdx, Math.max(0, trend.length - 2)));
  const last = shown[shown.length - 1];
  const first = shown[0];
  const lastTotal = last ? last.critical + last.high + last.medium + last.low : 0;
  const firstTotal = first ? first.critical + first.high + first.medium + first.low : 0;
  const delta = lastTotal - firstTotal;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-medium text-slate-500">
            {updatedAt ? `Updated ${updatedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : 'Fleet'}
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Fleet overview</h1>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => load(false)}
            aria-label="Refresh"
            className="h-9 w-9 sm:w-auto sm:px-3 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 inline-flex items-center justify-center gap-1.5 border border-slate-200 shadow-card"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">Refresh</span>
          </button>
          <Link
            to="/targets"
            className="h-9 px-3.5 rounded-lg bg-brand hover:brightness-110 text-xs font-semibold text-white inline-flex items-center gap-1.5 shadow-card"
          >
            <Plus className="w-3.5 h-3.5" />
            Add system
          </Link>
        </div>
      </div>

      {/* Hero + tiles */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <Link
          to="/vulnerabilities"
          className="col-span-2 group relative overflow-hidden rounded-2xl border border-slate-200 bg-surface shadow-card p-5 hover:border-slate-300 transition-colors"
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
                <span className="w-7 h-7 rounded-lg bg-brand-soft flex items-center justify-center">
                  <Wrench className="w-3.5 h-3.5 text-brand" />
                </span>
                Fixable CVEs
              </div>
              <div className="mt-3 flex items-baseline gap-2">
                <span className="text-5xl leading-none font-semibold tracking-tight text-slate-900 font-mono">{fmt.format(totalFixable)}</span>
                <span className="text-sm text-slate-500">of {fmt.format(totalOpen)} open</span>
              </div>
            </div>
            {totalFixable === 0 ? (
              <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-full px-2.5 py-1">
                <ShieldCheck className="w-3.5 h-3.5" /> All patched
              </span>
            ) : critHighFixable > 0 ? (
              <span className="inline-flex items-center gap-1 text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded-full px-2.5 py-1">
                <CircleAlert className="w-3.5 h-3.5" /> {fmt.format(critHighFixable)} critical/high
              </span>
            ) : null}
          </div>
          <SeverityBar counts={fixable} className="mt-5" />
          <div className="mt-3 grid grid-cols-4 gap-2">
            {SEVERITIES.map((s) => (
              <div key={s.key} className="min-w-0">
                <div className="flex items-center gap-1.5 text-[11px] text-slate-500">
                  <span className="w-2 h-2 rounded-[2px]" style={{ background: s.color }} />
                  {s.label}
                </div>
                <div className="font-mono text-sm font-semibold text-slate-900">{fmt.format(fixable[s.key.toUpperCase()] || 0)}</div>
              </div>
            ))}
          </div>
          <div className="mt-4 text-xs text-slate-500 flex items-center gap-1 group-hover:text-brand transition-colors">
            {fc.open_findings ? `${fmt.format(fc.open_findings)} findings across ${fmt.format(fc.affected_items || 0)} packages and images` : 'Open the CVE Explorer'}
            <ArrowRight className="w-3.5 h-3.5 transition-transform group-hover:translate-x-0.5" />
          </div>
        </Link>

        <StatTile icon={Server} label="Systems" value={summary.targets_total} to="/targets">
          <span className="inline-flex items-center gap-1 text-emerald-700">
            <CircleCheck className="w-3.5 h-3.5" /> {summary.targets_online} online
          </span>
          {summary.targets_offline > 0 && (
            <span className="ml-2 inline-flex items-center gap-1 text-red-700">
              <CircleAlert className="w-3.5 h-3.5" /> {summary.targets_offline} offline
            </span>
          )}
        </StatTile>

        <div className="grid grid-rows-2 gap-3">
          <Link to="/jobs" className="flex items-center justify-between gap-3 p-4 rounded-2xl bg-surface border border-slate-200 shadow-card hover:border-slate-300 transition-colors">
            <span className="flex items-center gap-2 text-xs font-medium text-slate-500">
              <span className="w-7 h-7 rounded-lg bg-slate-100 flex items-center justify-center">
                <Bot className="w-3.5 h-3.5 text-slate-600" />
              </span>
              Active AI jobs
            </span>
            <span className="font-mono text-xl font-semibold text-slate-900">{summary.active_jobs}</span>
          </Link>
          <Link to="/backups" className="flex items-center justify-between gap-3 p-4 rounded-2xl bg-surface border border-slate-200 shadow-card hover:border-slate-300 transition-colors">
            <span className="flex items-center gap-2 text-xs font-medium text-slate-500">
              <span className="w-7 h-7 rounded-lg bg-slate-100 flex items-center justify-center">
                <DatabaseBackup className="w-3.5 h-3.5 text-slate-600" />
              </span>
              Backups
            </span>
            <span className="font-mono text-xl font-semibold text-slate-900">{summary.backups_total}</span>
          </Link>
        </div>
      </div>

      {/* Trend + exposure */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Card
          className="xl:col-span-2"
          title={
            <span className="flex flex-wrap items-baseline gap-x-2">
              Open findings
              {first && last && shown.length > 1 && (
                <span className={`text-xs font-normal ${delta > 0 ? 'text-red-700' : delta < 0 ? 'text-emerald-700' : 'text-slate-500'}`}>
                  {delta === 0 ? 'unchanged' : `${delta > 0 ? '+' : '−'}${fmt.format(Math.abs(delta))}`} {shown.length < range ? `since ${new Date(`${first.date}T12:00:00`).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}` : `over ${range} days`}
                </span>
              )}
            </span>
          }
          action={
            <div role="radiogroup" aria-label="Time range" className="inline-flex p-0.5 rounded-lg bg-slate-100 text-xs">
              {RANGES.map((r) => (
                <button
                  key={r}
                  role="radio"
                  aria-checked={range === r}
                  onClick={() => setRange(r)}
                  className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                    range === r ? 'bg-surface text-slate-900 shadow-card' : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  {r}d
                </button>
              ))}
            </div>
          }
        >
          <div className="px-5 pb-4">
            <SeverityLegend className="mb-3" />
            {shown.length > 0 ? (
              <SeverityTrendChart data={shown} />
            ) : (
              <div className="h-60 flex items-center justify-center text-xs text-slate-500">No completed scans in this range yet.</div>
            )}
          </div>
        </Card>

        <Card title="Exposure by system" action={<Link to="/targets" className="text-xs text-brand font-medium">All systems</Link>}>
          <div className="px-5 pb-5">
            {exposure.length ? <ExposureBars rows={exposure} /> : <div className="text-xs text-slate-500">No systems yet.</div>}
          </div>
        </Card>
      </div>

      {/* Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Card title="Recent AI runs" action={<Link to="/jobs" className="text-xs text-brand font-medium">View all</Link>}>
          <ul className="px-2 pb-2">
            {summary.recent_jobs.length === 0 ? (
              <li className="px-3 py-6 text-center text-xs text-slate-500">
                No AI runs yet. Scan a system, then launch a remediation from its CVE list.
              </li>
            ) : (
              summary.recent_jobs.map((job) => (
                <li key={job.id}>
                  <Link to={`/jobs/${job.id}`} className="flex items-center gap-3 px-3 py-2.5 rounded-xl hover:bg-slate-50 transition-colors">
                    <span className="w-8 h-8 rounded-lg bg-slate-100 flex items-center justify-center shrink-0">
                      <Bot className="w-4 h-4 text-slate-600" />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium text-slate-900 truncate">{job.target_name || job.target_id.slice(0, 8)}</span>
                      <span className="block text-xs text-slate-500 truncate">
                        {job.selected_cves_json.length || 'All'} CVE(s) · {job.autonomy_mode.replace(/_/g, ' ')}
                      </span>
                    </span>
                    <span className="flex flex-col items-end gap-1 shrink-0">
                      <StatusBadge status={job.status} />
                      <span className="text-[11px] text-slate-500">{relTime(job.started_at)}</span>
                    </span>
                  </Link>
                </li>
              ))
            )}
          </ul>
        </Card>

        <Card title="Recent scans" action={<Link to="/vulnerabilities" className="text-xs text-brand font-medium">CVE Explorer</Link>}>
          <ul className="px-2 pb-2">
            {summary.recent_scans.length === 0 ? (
              <li className="px-3 py-6 text-center text-xs text-slate-500">No scans yet.</li>
            ) : (
              summary.recent_scans.map((scan) => {
                const total = scan.critical_count + scan.high_count + scan.medium_count + scan.low_count;
                return (
                  <li key={scan.id}>
                    <Link to={`/targets/${scan.target_id}`} className="flex items-center gap-3 px-3 py-2.5 rounded-xl hover:bg-slate-50 transition-colors">
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-2">
                          <span className="text-sm font-medium text-slate-900 truncate">{targetName[scan.target_id] || scan.target_id.slice(0, 8)}</span>
                          <span className="text-[11px] text-slate-500">{scan.scanner_engines_json.join(' + ') || 'osv'}</span>
                        </span>
                        <SeverityBar
                          className="mt-1.5 !h-1.5 max-w-56"
                          counts={{ CRITICAL: scan.critical_count, HIGH: scan.high_count, MEDIUM: scan.medium_count, LOW: scan.low_count }}
                        />
                      </span>
                      <span className="flex flex-col items-end gap-1 shrink-0">
                        <span className="font-mono text-xs text-slate-700">{fmt.format(total)}</span>
                        <span className="text-[11px] text-slate-500">{relTime(scan.started_at)}</span>
                      </span>
                    </Link>
                  </li>
                );
              })
            )}
          </ul>
        </Card>
      </div>
    </div>
  );
}
