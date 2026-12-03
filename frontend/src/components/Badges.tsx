import { ArrowRight, ShieldAlert, Server, Container, Boxes } from 'lucide-react';
import type { JumphostNode } from '../types';

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || 'UNKNOWN').toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: 'bg-red-50 text-red-700 border-red-200',
    HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
    MEDIUM: 'bg-amber-50 text-amber-800 border-amber-200',
    LOW: 'bg-sky-50 text-sky-700 border-sky-200',
    UNKNOWN: 'bg-slate-100 text-slate-600 border-slate-200',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${styles[s] || styles.UNKNOWN}`}
    >
      {s}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, string> = {
    online: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    completed: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    created: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    resolved: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    offline: 'bg-red-50 text-red-700 border-red-200',
    failed: 'bg-red-50 text-red-700 border-red-200',
    awaiting_approval: 'bg-amber-50 text-amber-800 border-amber-300 animate-pulse',
    awaiting_plan_approval: 'bg-amber-50 text-amber-800 border-amber-300 animate-pulse',
    troubleshooting: 'bg-orange-50 text-orange-800 border-orange-300 animate-pulse',
    upgrading: 'bg-blue-50 text-blue-700 border-blue-200',
    planning: 'bg-blue-50 text-blue-700 border-blue-200',
    backing_up: 'bg-teal-50 text-teal-700 border-teal-200',
    verifying: 'bg-sky-50 text-sky-700 border-sky-200',
    rolled_back: 'bg-slate-100 text-slate-700 border-slate-300',
    cancelled: 'bg-slate-100 text-slate-500 border-slate-200',
    open: 'bg-rose-50 text-rose-700 border-rose-200',
    ignored: 'bg-slate-100 text-slate-500 border-slate-200',
  };
  const cls = map[status] || 'bg-slate-100 text-slate-700 border-slate-200';
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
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
  if (type === 'docker_host') return <Container className={`${className} text-sky-600`} />;
  if (type === 'kubernetes') return <Boxes className={`${className} text-blue-600`} />;
  return <Server className={`${className} text-emerald-600`} />;
}

export function JumphostChainPill({ chain, targetLabel }: { chain: JumphostNode[]; targetLabel?: string }) {
  if (!chain || chain.length === 0) {
    return <span className="text-xs text-slate-400">Direct</span>;
  }
  return (
    <div className="inline-flex flex-wrap items-center gap-1 text-xs bg-slate-100 border border-slate-200 rounded-md px-2 py-0.5 text-slate-700">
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
