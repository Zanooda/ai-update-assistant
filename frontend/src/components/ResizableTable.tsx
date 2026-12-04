import { useCallback, useEffect, useState, type MouseEvent, type ReactNode } from 'react';

export function useColumnWidths<K extends string>(
  storageKey: string,
  defaults: Record<K, number>,
  minWidth = 64
) {
  const [widths, setWidths] = useState<Record<K, number>>(() => {
    try {
      const raw = localStorage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          const merged = { ...defaults };
          for (const key of Object.keys(defaults) as K[]) {
            const val = Number(parsed[key]);
            if (Number.isFinite(val) && val >= minWidth && val <= 1600) {
              merged[key] = Math.round(val);
            }
          }
          return merged;
        }
      }
    } catch {
      // ignore storage errors
    }
    return { ...defaults };
  });

  useEffect(() => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(widths));
    } catch {
      // ignore storage errors
    }
  }, [storageKey, widths]);

  const startResize = useCallback(
    (colKey: K, e: MouseEvent) => {
      e.preventDefault();
      e.stopPropagation();

      const th = (e.currentTarget as HTMLElement).closest('th');
      const startW = th ? th.getBoundingClientRect().width : widths[colKey] ?? defaults[colKey];
      const startX = e.clientX;

      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = 'col-resize';
      document.body.style.userSelect = 'none';

      const onMove = (moveEvt: globalThis.MouseEvent) => {
        const delta = moveEvt.clientX - startX;
        const nextW = Math.max(minWidth, Math.min(1400, Math.round(startW + delta)));
        setWidths((prev) => (prev[colKey] === nextW ? prev : { ...prev, [colKey]: nextW }));
      };

      const onUp = () => {
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };

      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    },
    [defaults, minWidth, widths]
  );

  const resetColumnWidth = useCallback(
    (colKey: K) => {
      setWidths((prev) => ({ ...prev, [colKey]: defaults[colKey] }));
    },
    [defaults]
  );

  return { widths, startResize, resetColumnWidth };
}

export function ColumnResizeHandle({
  onMouseDown,
  onDoubleClick,
}: {
  onMouseDown: (e: MouseEvent) => void;
  onDoubleClick?: (e: MouseEvent) => void;
}) {
  return (
    <div
      role="separator"
      aria-orientation="vertical"
      onMouseDown={onMouseDown}
      onDoubleClick={(e) => {
        e.preventDefault();
        e.stopPropagation();
        onDoubleClick?.(e);
      }}
      onClick={(e) => e.stopPropagation()}
      title="Drag to resize column (double-click to reset)"
      className="absolute top-0 right-0 bottom-0 w-2 cursor-col-resize select-none group flex items-center justify-end pr-[1px] z-10"
    >
      <span className="w-[2px] h-4 rounded-full bg-slate-200 group-hover:bg-slate-500 group-active:bg-slate-700 transition-colors" />
    </div>
  );
}

export function ResizableTh({
  children,
  width,
  onResizeStart,
  onResetWidth,
  className = 'p-3',
}: {
  children: ReactNode;
  width?: number;
  onResizeStart?: (e: MouseEvent) => void;
  onResetWidth?: () => void;
  className?: string;
}) {
  return (
    <th style={width ? { width } : undefined} className={`relative ${className}`}>
      {children}
      {onResizeStart && <ColumnResizeHandle onMouseDown={onResizeStart} onDoubleClick={onResetWidth} />}
    </th>
  );
}
