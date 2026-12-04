import { useEffect, useRef } from 'react';

interface UseAutoRefreshOptions {
  /** Pause polling when false (e.g. while a modal is open). Defaults to true. */
  enabled?: boolean;
  /** Minimum ms between focus/visibility refreshes to avoid duplicate bursts. Defaults to 2000. */
  minGapMs?: number;
}

/**
 * Periodically invokes `callback` in the background without triggering overlapping requests.
 * Automatically pauses while the browser tab is hidden and triggers an immediate refresh
 * when the user returns to the tab or focuses the window.
 */
export function useAutoRefresh(
  callback: () => void | Promise<void>,
  intervalMs: number,
  options: UseAutoRefreshOptions = {}
): void {
  const { enabled = true, minGapMs = 2000 } = options;
  const cbRef = useRef(callback);
  cbRef.current = callback;

  const inFlightRef = useRef(false);
  const lastRunRef = useRef(Date.now());

  useEffect(() => {
    if (!enabled || intervalMs <= 0) return;

    const trigger = async (forceGapCheck = false) => {
      if (typeof document !== 'undefined' && document.hidden) return;
      if (inFlightRef.current) return;
      const now = Date.now();
      if (forceGapCheck && now - lastRunRef.current < minGapMs) return;

      inFlightRef.current = true;
      lastRunRef.current = now;
      try {
        await cbRef.current();
      } catch {
        // Silent background refresh; pages handle explicit errors in their own loaders
      } finally {
        inFlightRef.current = false;
      }
    };

    const timer = window.setInterval(() => {
      void trigger(false);
    }, intervalMs);

    const onVisibility = () => {
      if (!document.hidden) {
        void trigger(true);
      }
    };
    const onFocus = () => {
      void trigger(true);
    };

    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('focus', onFocus);

    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('focus', onFocus);
    };
  }, [enabled, intervalMs, minGapMs]);
}
