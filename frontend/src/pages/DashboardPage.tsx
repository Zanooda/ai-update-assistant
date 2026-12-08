import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Plus, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/Badges';
import { ExposureBars, SeverityBar, SeverityLegend, SeverityTrendChart, SEVERITIES } from '../components/Charts';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type { DashboardSummary, Target, TrendPoint } from '../types';

const fmt = new Intl.NumberFormat();
const RANGES = [7, 30, 90] as const;

function relTime(iso: string) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto', style: 'short' });
  if (s < 60) return rtf.format(-Math.round(s), 'second');
  if (s < 3600) return rtf.format(-Math.round(s / 60), 'minute');
  if (s < 86400) return rtf.format(-Math.round(s / 3600), 'hour');
  return rtf.format(-Math.round(s / 86400), 'day');
}

/** Plain section: a title row on a hairline, no card chrome. */
function Section({ title, meta, action, children, className = '' }: {
  title: string;
  meta?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={`bg-surface border border-line rounded-lg ${className}`}>
      <header className="flex items-center justify-between gap-3 px-4 h-11 border-b border-line">
        <h2 className="text-[13px] font-semibold text-slate-900 flex items-baseline gap-2 min-w-0">
          {title}
          {meta && <span className="text-xs font-normal text-slate-500 truncate">{meta}</span>}
        </h2>
        {action}
      </header>
      {children}
    </section>
  );
}

/** One cell of the summary strip. */
function Metric({ label, value, sub, to, tone, className = '' }: { label: string; value: React.ReactNode; sub?: React.ReactNode; to?: string; tone?: 'accent' | 'bad'; className?: string }) {
  const body = (
    <div className="px-4 py-3 h-full">
      <div className="text-xs text-slate-500">{label}</div>
      <div
        className={`mt-1 font-mono text-2xl leading-tight font-medium ${
          tone === 'accent' ? 'text-brand' : tone === 'bad' ? 'text-red-700' : 'text-slate-900'
        }`}
      >
        {value}
      </div>
      {sub && <div className="mt-0.5 text-xs text-slate-500">{sub}</div>}
    </div>
  );
  return to ? (
    <Link to={to} className={`block bg-surface hover:bg-slate-50 transition-colors ${className}`}>
      {body}
    </Link>
  ) : (
    <div className={`bg-surface ${className}`}>{body}</div>
  );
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
          const vc = t.vuln_counts || {};
          const fx = t.fixable_vuln_counts || {};
          const open = Object.values(vc).reduce((a, b) => a + b, 0);
          const fixable = Object.values(fx).reduce((a, b) => a + b, 0);
          return {
            id: t.id,
            name: t.name,
            fixable,
            unfixed: Math.max(0, open - fixable),
            critical: vc.CRITICAL || 0,
            high: vc.HIGH || 0,
            medium: vc.MEDIUM || 0,
            low: vc.LOW || 0,
          };
        })
        .sort((a, b) => b.fixable - a.fixable || b.fixable + b.unfixed - (a.fixable + a.unfixed)),
    [targets]
  );
  const targetName = useMemo(() => Object.fromEntries(targets.map((t) => [t.id, t.name])), [targets]);

  if (loading && !summary) {
    return (
      <div className="space-y-3" aria-busy>
        <div className="h-7 w-48 rounded bg-slate-100 animate-pulse" />
        <div className="h-20 rounded-lg bg-slate-100 animate-pulse" />
        <div className="h-72 rounded-lg bg-slate-100 animate-pulse" />
      </div>
    );
  }
  if (error && !summary) {
    return (
      <div className="px-4 py-3 rounded-lg border border-red-200 bg-red-50 text-red-700 text-sm flex items-center justify-between gap-3">
        <span>{error}</span>
        <button onClick={() => load(false)} className="px-3 py-1.5 rounded-md border border-red-300 text-xs font-medium">
          Retry
        </button>
      </div>
    );
  }
  if (!summary) return null;

  const openMap = summary.vulns_open || {};
  const totalOpen = Object.values(openMap).reduce((a, b) => a + b, 0);
  const fixable = summary.vulns_fixable || {};
  const totalFixable = Object.values(fixable).reduce((a, b) => a + b, 0);
  const critHighFixable = (fixable.CRITICAL || 0) + (fixable.HIGH || 0);
  const fc = summary.vuln_finding_counts || {};
  const openFindings = fc.open_findings ?? totalOpen;
  const fixableFindings = fc.fixable_findings ?? totalFixable;

  // Start the chart at the first day with scan data so a young installation still fills the plot.
  const firstIdx = trend.findIndex((d) => d.targets > 0);
  const shown = firstIdx < 0 ? [] : trend.slice(Math.min(firstIdx, Math.max(0, trend.length - 2)));
  const last = shown[shown.length - 1];
  const first = shown[0];
  const sum = (d?: TrendPoint) => (d ? d.critical + d.high + d.medium + d.low : 0);
  const delta = sum(last) - sum(first);
  const since =
    first && shown.length < range
      ? `since ${new Date(`${first.date}T12:00:00`).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}`
      : `last ${range} days`;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-3 min-w-0">
          <h1 className="text-xl font-semibold text-slate-900">Overview</h1>
          {updatedAt && (
            <span className="text-xs text-slate-500 font-mono">
              {updatedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => load(false)}
            aria-label="Reload"
            title="Reload"
            className="h-8 w-8 rounded-md border border-line bg-surface text-slate-600 hover:text-slate-900 inline-flex items-center justify-center"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
          </button>
          <Link to="/targets" className="h-8 px-3 rounded-md btn-primary text-xs font-medium inline-flex items-center gap-1.5">
            <Plus className="w-3.5 h-3.5" strokeWidth={2} />
            Add system
          </Link>
        </div>
      </div>

      {/* Summary strip */}
      <div className="rounded-lg border border-line bg-line grid grid-cols-2 md:grid-cols-5 gap-px overflow-hidden">
        <Metric
          label="Fixable CVEs"
          value={fmt.format(totalFixable)}
          tone={totalFixable > 0 ? 'accent' : undefined}
          sub={totalFixable === 0 ? 'nothing to patch' : `${fmt.format(critHighFixable)} critical or high`}
          to="/vulnerabilities"
          className="col-span-2 md:col-span-1"
        />
        <Metric
          label="Open CVEs"
          value={fmt.format(totalOpen)}
          sub={
            totalOpen === 0
              ? 'all clear'
              : `${fmt.format(totalFixable)} fixable · ${fmt.format(Math.max(0, totalOpen - totalFixable))} no fix yet`
          }
          to="/vulnerabilities"
        />
        <Metric
          label="Systems"
          value={
            <>
              {summary.targets_online}
              <span className="text-slate-400">/{summary.targets_total}</span>
            </>
          }
          tone={summary.targets_offline > 0 ? 'bad' : undefined}
          sub={summary.targets_offline > 0 ? `${summary.targets_offline} offline` : 'all online'}
          to="/targets"
        />
        <Metric label="AI jobs running" value={summary.active_jobs} to="/jobs" />
        <Metric label="Backups" value={summary.backups_total} to="/backups" />
      </div>

      {/* Open & Fixable CVE breakdown by severity */}
      {totalOpen > 0 && (
        <div className="bg-surface border border-line rounded-lg px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2 text-xs text-slate-500">
            <span className="font-medium text-slate-700">Open CVEs by severity</span>
            <span className="font-mono flex flex-wrap items-center gap-x-3 gap-y-0.5">
              <span>
                <strong className={totalFixable > 0 ? 'text-brand' : 'text-slate-700'}>
                  {fmt.format(totalFixable)}
                </strong>
                {' / '}
                {fmt.format(totalOpen)} unique fixable
              </span>
              {openFindings > totalOpen && (
                <span className="text-slate-400">
                  ({fmt.format(fixableFindings)} / {fmt.format(openFindings)} findings fixable)
                </span>
              )}
            </span>
          </div>
          <SeverityBar counts={openMap} />
          <div className="mt-2.5 flex flex-wrap gap-x-5 gap-y-1.5 text-xs">
            {SEVERITIES.map((s) => {
              const key = s.key.toUpperCase();
              const openVal = openMap[key] || 0;
              const fixVal = fixable[key] || 0;
              return (
                <span key={s.key} className="inline-flex items-center gap-1.5 text-slate-600">
                  <span className="w-2 h-2 rounded-sm shrink-0" style={{ background: s.color }} />
                  <span>{s.label}</span>
                  <span className="font-mono font-medium text-slate-900">{fmt.format(openVal)}</span>
                  <span className={`font-mono text-[11px] ${fixVal > 0 ? 'text-brand font-medium' : 'text-slate-400'}`}>
                    ({fmt.format(fixVal)} fixable)
                  </span>
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/* Trend + exposure */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Section
          className="xl:col-span-2"
          title="Open findings"
          meta={
            <span className="inline-flex flex-wrap items-center gap-x-2">
              {openFindings > 0 && (
                <span className="font-mono">
                  <span className={fixableFindings > 0 ? 'text-brand font-medium' : 'text-slate-600'}>
                    {fmt.format(fixableFindings)}
                  </span>
                  /{fmt.format(openFindings)} fixable
                </span>
              )}
              {first && last && shown.length > 1 && (
                <span>
                  {openFindings > 0 ? '· ' : ''}
                  <span className={delta > 0 ? 'text-red-700' : delta < 0 ? 'text-brand' : ''}>
                    {delta === 0 ? '±0' : `${delta > 0 ? '+' : '−'}${fmt.format(Math.abs(delta))}`}
                  </span>{' '}
                  {since}
                </span>
              )}
            </span>
          }
          action={
            <div role="radiogroup" aria-label="Time range" className="inline-flex text-xs font-mono">
              {RANGES.map((r) => (
                <button
                  key={r}
                  role="radio"
                  aria-checked={range === r}
                  onClick={() => setRange(r)}
                  className={`px-2 py-1 rounded transition-colors ${
                    range === r ? 'text-slate-900 bg-slate-100' : 'text-slate-500 hover:text-slate-900'
                  }`}
                >
                  {r}d
                </button>
              ))}
            </div>
          }
        >
          <div className="px-4 pt-3 pb-3">
            <SeverityLegend className="mb-2" />
            {shown.length > 0 ? (
              <SeverityTrendChart data={shown} />
            ) : (
              <div className="h-60 flex items-center justify-center text-xs text-slate-500">No completed scans in this range.</div>
            )}
          </div>
        </Section>

        <Section title="By system" action={<Link to="/targets" className="text-xs text-slate-500 hover:text-slate-900">All</Link>}>
          <div className="px-4 py-3">
            {exposure.length ? <ExposureBars rows={exposure} /> : <div className="text-xs text-slate-500">No systems yet.</div>}
          </div>
        </Section>
      </div>

      {/* Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Section title="AI runs" action={<Link to="/jobs" className="text-xs text-slate-500 hover:text-slate-900">All runs</Link>}>
          <ul className="divide-y divide-line">
            {summary.recent_jobs.length === 0 ? (
              <li className="px-4 py-6 text-xs text-slate-500">No runs yet. Scan a system, then remediate from its CVE list.</li>
            ) : (
              summary.recent_jobs.map((job) => (
                <li key={job.id}>
                  <Link to={`/jobs/${job.id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-slate-50 transition-colors">
                    <span className="min-w-0 flex-1">
                      <span className="block text-[13px] text-slate-900 truncate">{job.target_name || job.target_id.slice(0, 8)}</span>
                      <span className="block text-xs text-slate-500 truncate">
                        {job.selected_cves_json.length || 'all'} CVEs · {job.autonomy_mode.replace(/_/g, ' ')}
                      </span>
                    </span>
                    <StatusBadge status={job.status} />
                    <span className="w-16 text-right text-xs text-slate-500 font-mono shrink-0">{relTime(job.started_at)}</span>
                  </Link>
                </li>
              ))
            )}
          </ul>
        </Section>

        <Section title="Latest scans" action={<Link to="/vulnerabilities" className="text-xs text-slate-500 hover:text-slate-900">CVE Explorer</Link>}>
          <ul className="divide-y divide-line">
            {summary.recent_scans.length === 0 ? (
              <li className="px-4 py-6 text-xs text-slate-500">No scans yet.</li>
            ) : (
              summary.recent_scans.map((scan) => {
                const total = scan.critical_count + scan.high_count + scan.medium_count + scan.low_count;
                return (
                  <li key={scan.id}>
                    <Link to={`/targets/${scan.target_id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-slate-50 transition-colors">
                      <span className="w-24 shrink-0 text-[13px] text-slate-900 truncate">
                        {targetName[scan.target_id] || scan.target_id.slice(0, 8)}
                      </span>
                      <SeverityBar
                        className="flex-1 !h-1.5"
                        counts={{ CRITICAL: scan.critical_count, HIGH: scan.high_count, MEDIUM: scan.medium_count, LOW: scan.low_count }}
                      />
                      <span className="w-14 text-right font-mono text-xs text-slate-700 shrink-0">{fmt.format(total)}</span>
                      <span className="w-16 text-right text-xs text-slate-500 font-mono shrink-0">{relTime(scan.started_at)}</span>
                    </Link>
                  </li>
                );
              })
            )}
          </ul>
        </Section>
      </div>
    </div>
  );
}
