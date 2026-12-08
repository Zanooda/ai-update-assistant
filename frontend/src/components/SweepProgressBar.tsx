import { useCallback, useEffect, useRef, useState } from 'react';
import { CheckCircle2, Loader2, TriangleAlert, X } from 'lucide-react';
import { api } from '../api/client';
import type { SweepProgress, SweepStatus } from '../types';

/** Fired by pages right after they start a sweep, so the bar polls at once. */
export const SWEEP_STARTED_EVENT = 'ua:sweep-started';
/** Fired whenever a host finished a step or the sweep ended; pages reload their data on it. */
export const SWEEP_PROGRESS_EVENT = 'ua:sweep-progress';

const POLL_RUNNING_MS = 1500;
const POLL_IDLE_MS = 15000;
const DONE_VISIBLE_MS = 8000;

function sweepLabel(p: SweepProgress): string {
  const inv = p.collect_inventory;
  const scan = p.scan_cves;
  const what = inv && scan ? 'Inventory & CVE scan' : inv ? 'Inventory' : scan ? 'CVE scan' : 'Fleet sweep';
  return p.trigger === 'scheduled' ? `Scheduled ${what.charAt(0).toLowerCase()}${what.slice(1)}` : what;
}

function phaseLabel(p: SweepProgress): string {
  switch (p.current_phase) {
    case 'preparing':
      return 'Preparing…';
    case 'inventory':
      return `${p.current_target_name} · collecting inventory`;
    case 'scan':
      return `${p.current_target_name} · scanning CVEs`;
    case 'finishing':
      return 'Finishing…';
    default:
      return '';
  }
}

/**
 * Thin global progress bar for fleet-wide inventory / CVE sweeps (manual or scheduled).
 * Polls the lightweight sweep status, fast while a sweep runs and slowly otherwise.
 */
export function SweepProgressBar() {
  const [status, setStatus] = useState<SweepStatus | null>(null);
  const [finished, setFinished] = useState<SweepProgress | null>(null);
  const wasRunning = useRef(false);
  const lastSteps = useRef(-1);
  const timer = useRef<number | undefined>(undefined);

  const poll = useCallback(async () => {
    window.clearTimeout(timer.current);
    let running = wasRunning.current;
    try {
      const s = await api.getSweepStatus();
      running = s.is_running;
      setStatus(s);
      const p = s.progress;
      if (running && p) {
        setFinished(null);
        if (p.steps_done !== lastSteps.current) {
          if (lastSteps.current >= 0) window.dispatchEvent(new Event(SWEEP_PROGRESS_EVENT));
          lastSteps.current = p.steps_done;
        }
      } else if (wasRunning.current && p) {
        // Observed the end of a sweep in this tab: show the result and let pages reload.
        setFinished(p);
        window.dispatchEvent(new Event(SWEEP_PROGRESS_EVENT));
      }
      if (!running) lastSteps.current = -1;
      wasRunning.current = running;
    } catch {
      // Ignore transient errors; try again on the next tick.
    }
    timer.current = window.setTimeout(() => void poll(), running ? POLL_RUNNING_MS : POLL_IDLE_MS);
  }, []);

  useEffect(() => {
    void poll();
    const onStarted = () => void poll();
    window.addEventListener(SWEEP_STARTED_EVENT, onStarted);
    return () => {
      window.clearTimeout(timer.current);
      window.removeEventListener(SWEEP_STARTED_EVENT, onStarted);
    };
  }, [poll]);

  // A clean result fades out on its own; failures stay until dismissed.
  useEffect(() => {
    if (!finished || finished.failed > 0) return;
    const t = window.setTimeout(() => setFinished(null), DONE_VISIBLE_MS);
    return () => window.clearTimeout(t);
  }, [finished]);

  const running = status?.is_running ? status.progress : null;
  const p = running ?? finished;
  if (!p) return null;

  const total = p.steps_total;
  const ratio = running ? (total > 0 ? p.steps_done / total : 0) : 1;
  const pct = Math.round(ratio * 100);
  const indeterminate = !!running && total === 0;
  const failedNames = p.errors.map((e) => e.target_name || e.target_id).join(', ');

  return (
    <div
      className="sticky z-30 top-[calc(3.5rem+env(safe-area-inset-top))] lg:top-0 bg-surface/95 backdrop-blur border-b border-line animate-[ua-fade_160ms_ease-out_both]"
      role="status"
      aria-live="polite"
    >
      <div
        className="relative h-1 overflow-hidden bg-slate-100"
        role="progressbar"
        aria-label={sweepLabel(p)}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={indeterminate ? undefined : pct}
      >
        {indeterminate ? (
          <div className="absolute inset-y-0 w-1/3 bg-brand animate-[ua-indeterminate_1.2s_ease-in-out_infinite]" />
        ) : (
          <div
            className={`absolute inset-0 origin-left transition-transform duration-500 ease-out ${
              !running && p.failed > 0 ? 'bg-amber-500' : !running ? 'bg-emerald-500' : 'bg-brand'
            }`}
            style={{ transform: `scaleX(${ratio})` }}
          />
        )}
      </div>
      <div className="w-full max-w-[1680px] mx-auto px-[max(1rem,env(safe-area-inset-left))] sm:px-6 lg:px-8 py-1.5 flex items-center gap-2 text-xs text-slate-600 min-w-0">
        {running ? (
          <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin text-brand" />
        ) : p.failed > 0 ? (
          <TriangleAlert className="w-3.5 h-3.5 shrink-0 text-amber-600" />
        ) : (
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-600" />
        )}
        <span className="font-medium text-slate-900 shrink-0">{sweepLabel(p)}</span>
        {running ? (
          <>
            <span className="shrink-0 tabular-nums">
              {p.targets_done}/{p.targets_total} hosts
            </span>
            <span className="truncate text-slate-500">{phaseLabel(p)}</span>
            <span className="ml-auto shrink-0 tabular-nums text-slate-500">{indeterminate ? '' : `${pct}%`}</span>
          </>
        ) : (
          <>
            <span className="truncate">
              done · {p.succeeded} ok
              {p.failed > 0 && (
                <>
                  , <span className="text-amber-700">{p.failed} failed</span>
                  <span className="text-slate-500"> ({failedNames})</span>
                </>
              )}
            </span>
            <button
              onClick={() => setFinished(null)}
              aria-label="Dismiss"
              className="ml-auto shrink-0 p-2 -my-1.5 -mr-1.5 lg:p-1 lg:-my-0.5 lg:-mr-0.5 rounded-md text-slate-400 hover:text-slate-900 hover:bg-slate-100"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </>
        )}
      </div>
    </div>
  );
}
