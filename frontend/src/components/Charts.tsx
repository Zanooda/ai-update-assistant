import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import type { TrendPoint } from '../types';

/* Severity uses the fixed status palette (never reused as series colors); every use carries a
   text label as well, so meaning never rests on color alone. */
export const SEVERITIES = [
  { key: 'critical', label: 'Critical', color: 'var(--color-sev-critical)' },
  { key: 'high', label: 'High', color: 'var(--color-sev-high)' },
  { key: 'medium', label: 'Medium', color: 'var(--color-sev-medium)' },
  { key: 'low', label: 'Low', color: 'var(--color-sev-low)' },
] as const;
type SevKey = (typeof SEVERITIES)[number]['key'];

const fmt = new Intl.NumberFormat();
const fmtDate = (iso: string, opts: Intl.DateTimeFormatOptions) =>
  new Date(`${iso}T12:00:00`).toLocaleDateString(undefined, opts);

function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [w, setW] = useState(0);
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver(([e]) => setW(e.contentRect.width));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

export function SeverityLegend({ className = '' }: { className?: string }) {
  return (
    <div className={`flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 ${className}`}>
      {SEVERITIES.map((s) => (
        <span key={s.key} className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-[3px]" style={{ background: s.color }} aria-hidden />
          {s.label}
        </span>
      ))}
    </div>
  );
}

/** Segmented bar for a single breakdown (e.g. fixable CVEs by severity). */
export function SeverityBar({ counts, className = '' }: { counts: Record<string, number>; className?: string }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts[s.key.toUpperCase()] || 0), 0);
  if (total === 0) return <div className={`h-2.5 rounded-full bg-slate-100 ${className}`} />;
  return (
    <div className={`flex h-2.5 gap-[2px] rounded-full overflow-hidden ${className}`} role="img"
      aria-label={SEVERITIES.map((s) => `${s.label} ${counts[s.key.toUpperCase()] || 0}`).join(', ')}>
      {SEVERITIES.map((s) => {
        const v = counts[s.key.toUpperCase()] || 0;
        return v > 0 ? (
          <div key={s.key} title={`${s.label}: ${fmt.format(v)}`} style={{ flexGrow: v, background: s.color }} className="min-w-[3px]" />
        ) : null;
      })}
    </div>
  );
}

/** Stacked area of open findings by severity over time, with crosshair tooltip. */
export function SeverityTrendChart({ data, height = 240 }: { data: TrendPoint[]; height?: number }) {
  const [wrapRef, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const pad = { top: 12, right: 12, bottom: 26, left: 44 };
  const iw = Math.max(0, width - pad.left - pad.right);
  const ih = height - pad.top - pad.bottom;

  const { stacks, maxY, ticks } = useMemo(() => {
    // Critical sits on the baseline so the most important layer is always anchored.
    const order: SevKey[] = ['critical', 'high', 'medium', 'low'];
    const stacks = order.map((k, li) =>
      data.map((d) => {
        const below = order.slice(0, li).reduce((a, kk) => a + d[kk], 0);
        return [below, below + d[k]] as const;
      })
    );
    const raw = Math.max(1, ...data.map((d) => d.critical + d.high + d.medium + d.low));
    const step = niceStep(raw / 4);
    const maxY = Math.ceil(raw / step) * step;
    const ticks = Array.from({ length: Math.round(maxY / step) + 1 }, (_, i) => i * step);
    return { stacks, maxY, ticks };
  }, [data]);

  const x = (i: number) => pad.left + (data.length <= 1 ? iw / 2 : (i / (data.length - 1)) * iw);
  const y = (v: number) => pad.top + ih - (v / maxY) * ih;

  const areaPath = (layer: readonly (readonly [number, number])[]) => {
    if (!layer.length) return '';
    const top = layer.map(([, t], i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(t).toFixed(1)}`).join('');
    const bottom = layer
      .map(([b], i) => [i, b] as const)
      .reverse()
      .map(([i, b]) => `L${x(i).toFixed(1)},${y(b).toFixed(1)}`)
      .join('');
    return `${top}${bottom}Z`;
  };
  const linePath = (layer: readonly (readonly [number, number])[]) =>
    layer.map(([, t], i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(t).toFixed(1)}`).join('');

  const labelEvery = Math.max(1, Math.ceil(data.length / Math.max(2, Math.floor(iw / 72))));
  const onMove = (e: React.PointerEvent<SVGRectElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const rel = (e.clientX - rect.left) / Math.max(1, rect.width);
    setHover(Math.max(0, Math.min(data.length - 1, Math.round(rel * (data.length - 1)))));
  };
  const hp = hover != null ? data[hover] : null;
  const hTotal = hp ? hp.critical + hp.high + hp.medium + hp.low : 0;

  return (
    <div ref={wrapRef} className="relative w-full select-none" style={{ height }}>
      {width > 0 && data.length > 0 && (
        <svg width={width} height={height} role="img"
          aria-label={`Open findings over ${data.length} days; latest ${fmt.format(
            data[data.length - 1].critical + data[data.length - 1].high + data[data.length - 1].medium + data[data.length - 1].low
          )}`}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={pad.left} x2={width - pad.right} y1={y(t)} y2={y(t)} stroke="var(--color-slate-200)" strokeWidth={1}
                strokeDasharray={t === 0 ? undefined : '2 4'} />
              <text x={pad.left - 8} y={y(t)} dy="0.32em" textAnchor="end" className="fill-slate-500 text-[10px] font-mono">
                {fmt.format(t)}
              </text>
            </g>
          ))}
          {stacks.map((layer, li) => (
            <path key={li} d={areaPath(layer)} fill={SEVERITIES[li].color} fillOpacity={0.88} />
          ))}
          {/* 2px surface seam between layers */}
          {stacks.slice(0, -1).map((layer, li) => (
            <path key={`s${li}`} d={linePath(layer)} fill="none" stroke="var(--ua-surface)" strokeWidth={2} />
          ))}
          {data.map((d, i) =>
            i % labelEvery === 0 || i === data.length - 1 ? (
              <text key={d.date} x={x(i)} y={height - 8} textAnchor={i === 0 ? 'start' : i === data.length - 1 ? 'end' : 'middle'}
                className="fill-slate-500 text-[10px]">
                {fmtDate(d.date, { day: 'numeric', month: 'short' })}
              </text>
            ) : null
          )}
          {hover != null && (
            <line x1={x(hover)} x2={x(hover)} y1={pad.top} y2={pad.top + ih} stroke="var(--color-slate-500)" strokeWidth={1} />
          )}
          <rect x={pad.left} y={pad.top} width={iw} height={ih} fill="transparent"
            onPointerMove={onMove} onPointerDown={onMove} onPointerLeave={() => setHover(null)} />
        </svg>
      )}
      {hp && (
        <div
          className="pointer-events-none absolute top-1 z-10 min-w-40 rounded-lg border border-line bg-surface-raised px-3 py-2 text-xs shadow-pop"
          style={{
            left: Math.min(Math.max(x(hover!) + 12, 0), Math.max(0, width - 176)),
          }}
        >
          <div className="font-medium text-slate-900 mb-1">
            {fmtDate(hp.date, { weekday: 'short', day: 'numeric', month: 'short' })}
          </div>
          {SEVERITIES.map((s) => (
            <div key={s.key} className="flex items-center justify-between gap-4 text-slate-600">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-[2px]" style={{ background: s.color }} />
                {s.label}
              </span>
              <span className="font-mono text-slate-900">{fmt.format(hp[s.key])}</span>
            </div>
          ))}
          <div className="mt-1 pt-1 border-t border-line flex justify-between text-slate-600">
            <span>Total</span>
            <span className="font-mono font-semibold text-slate-900">{fmt.format(hTotal)}</span>
          </div>
        </div>
      )}
    </div>
  );
}

function niceStep(raw: number) {
  const p = Math.pow(10, Math.floor(Math.log10(Math.max(raw, 1))));
  const n = raw / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}

export interface ExposureRow {
  id: string;
  name: string;
  fixable: number;
  unfixed: number;
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
}

/** Per-system horizontal stacked bars: fixable (brand) vs. no fix yet (neutral), with severity counts. */
export function ExposureBars({ rows }: { rows: ExposureRow[] }) {
  const max = Math.max(1, ...rows.map((r) => r.fixable + r.unfixed));
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-4 text-xs text-slate-600">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-[3px] bg-brand" aria-hidden /> Fixable
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-[3px] bg-slate-300" aria-hidden /> No fix yet
        </span>
      </div>
      <ul className="space-y-2.5">
        {rows.map((r) => {
          const total = r.fixable + r.unfixed;
          const crit = r.critical || 0;
          const high = r.high || 0;
          const med = r.medium || 0;
          const low = r.low || 0;
          return (
            <li key={r.id}>
              <Link
                to={`/targets/${r.id}`}
                className="group block rounded-lg -mx-2 px-2 py-1 hover:bg-slate-50 transition-colors"
                title={`${r.name}: ${fmt.format(r.fixable)} fixable / ${fmt.format(total)} open (C:${crit} H:${high} M:${med} L:${low})`}
              >
                <div className="flex items-baseline justify-between gap-2 text-xs mb-1">
                  <span className="font-medium text-slate-800 truncate group-hover:text-brand">{r.name}</span>
                  <span className="font-mono text-slate-500 shrink-0">
                    {r.fixable > 0 && <span className="text-slate-900 font-semibold">{fmt.format(r.fixable)}</span>}
                    {r.fixable > 0 && ' / '}
                    {fmt.format(total)}
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-100 overflow-hidden">
                  <div className="flex h-full gap-[2px] origin-left animate-[ua-grow_600ms_var(--ease-out-soft)_both]" style={{ width: `${(total / max) * 100}%` }}>
                    {r.fixable > 0 && <div className="h-full bg-brand rounded-l-full" style={{ flexGrow: r.fixable }} />}
                    {r.unfixed > 0 && <div className="h-full bg-slate-300 rounded-r-full" style={{ flexGrow: r.unfixed }} />}
                  </div>
                </div>
              </Link>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
