import { ArrowRight, ShieldAlert, Server, Container, Boxes } from 'lucide-react';
import type { JumphostNode } from '../types';

const SEV_DOT: Record<string, string> = {
  CRITICAL: 'var(--color-sev-critical)',
  HIGH: 'var(--color-sev-high)',
  MEDIUM: 'var(--color-sev-medium)',
  LOW: 'var(--color-sev-low)',
};

/** Severity: status-palette dot + text label (never color alone). */
export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || 'UNKNOWN').toUpperCase();
  const strong = s === 'CRITICAL' || s === 'HIGH';
  return (
    <span className={`inline-flex items-center gap-1.5 text-[11px] font-mono uppercase tracking-wide ${strong ? 'text-slate-900' : 'text-slate-500'}`}>
      <span className="w-2 h-2 rounded-sm shrink-0" style={{ background: SEV_DOT[s] || 'var(--color-slate-400)' }} aria-hidden />
      {s.toLowerCase()}
    </span>
  );
}

type Tone = 'good' | 'bad' | 'warn' | 'busy' | 'info' | 'muted';
const DOT: Record<Tone, string> = {
  good: 'bg-emerald-600',
  bad: 'bg-red-600',
  warn: 'bg-amber-500',
  busy: 'bg-sky-600',
  info: 'bg-sky-600',
  muted: 'bg-slate-400',
};
const TEXT: Record<Tone, string> = {
  good: 'text-slate-700',
  bad: 'text-red-700',
  warn: 'text-amber-800',
  busy: 'text-slate-700',
  info: 'text-slate-700',
  muted: 'text-slate-500',
};
const STATUS_TONE: Record<string, Tone> = {
  online: 'good', completed: 'good', created: 'good', resolved: 'good',
  offline: 'bad', failed: 'bad', open: 'bad',
  awaiting_approval: 'warn', awaiting_plan_approval: 'warn', troubleshooting: 'warn',
  upgrading: 'busy', planning: 'busy', backing_up: 'busy', queued: 'busy', running: 'busy', verifying: 'info',
  rolled_back: 'muted', rolling_back: 'warn', cancelled: 'muted', ignored: 'muted',
};
const PULSE = new Set(['awaiting_approval', 'awaiting_plan_approval', 'troubleshooting', 'upgrading', 'planning', 'backing_up', 'running']);

export function StatusBadge({ status }: { status: string }) {
  const tone = STATUS_TONE[status] || 'muted';
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap ${TEXT[tone]}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${DOT[tone]} ${PULSE.has(status) ? 'animate-pulse' : ''}`} aria-hidden />
      {status.replace(/_/g, ' ')}
    </span>
  );
}

export function RiskBadge({ risk }: { risk: string }) {
  if (risk !== 'BLOCKED') return null;
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono border bg-red-100 text-red-800 border-red-300">
      <ShieldAlert className="w-3 h-3" />
      {risk}
    </span>
  );
}

export function TargetTypeIcon({ type, className = 'w-4 h-4' }: { type: string; className?: string }) {
  if (type === 'docker_host') return <Container className={`${className} text-slate-500`} strokeWidth={1.75} />;
  if (type === 'kubernetes') return <Boxes className={`${className} text-slate-500`} strokeWidth={1.75} />;
  return <Server className={`${className} text-slate-500`} strokeWidth={1.75} />;
}

export function JumphostChainPill({ chain, targetLabel }: { chain: JumphostNode[]; targetLabel?: string }) {
  if (!chain || chain.length === 0) {
    return <span className="text-xs text-slate-400">Direct</span>;
  }
  return (
    <div className="inline-flex flex-wrap items-center gap-1 text-xs bg-slate-100 border border-line rounded-md px-2 py-0.5 text-slate-700">
      {chain.map((hop, idx) => (
        <span key={hop.id} className="inline-flex items-center gap-1">
          <span className="text-teal-700 font-medium">{hop.name}</span>
          {(idx < chain.length - 1 || targetLabel) && <ArrowRight className="w-3 h-3 text-slate-400" />}
        </span>
      ))}
      {targetLabel && <span className="text-slate-900 font-medium">{targetLabel}</span>}
    </div>
  );
}
