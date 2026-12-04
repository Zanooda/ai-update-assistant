import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bot, ChevronLeft, ChevronRight, Clock, RefreshCw, Search, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/Badges';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type { UpgradeJob } from '../types';

const TERMINAL_STATUSES = new Set(['completed', 'failed', 'cancelled', 'rolled_back']);

const STATUS_FILTERS: { value: string; label: string }[] = [
  { value: 'all', label: 'All statuses' },
  { value: 'active', label: 'Active' },
  { value: 'completed', label: 'Completed' },
  { value: 'failed', label: 'Failed' },
  { value: 'cancelled', label: 'Cancelled' },
  { value: 'rolled_back', label: 'Rolled back' },
];

export function UpgradeJobsPage() {
  const [jobs, setJobs] = useState<UpgradeJob[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState('all');
  const [searchInput, setSearchInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [clearingCompleted, setClearingCompleted] = useState(false);

  // Debounce search query
  useEffect(() => {
    const t = setTimeout(() => {
      setSearchQuery(searchInput.trim());
      setPage(1);
    }, 250);
    return () => clearTimeout(t);
  }, [searchInput]);

  const loadJobs = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
      setError(null);
    }
    try {
      const offset = (page - 1) * pageSize;
      const res = await api.listJobsPage({
        status: statusFilter,
        search: searchQuery || undefined,
        limit: pageSize,
        offset,
      });
      // If we deleted items on the last page and it became empty, step back a page cleanly
      if (res.items.length === 0 && res.total > 0 && page > 1) {
        const maxPage = Math.max(1, Math.ceil(res.total / pageSize));
        setPage(Math.min(page - 1, maxPage));
        return;
      }
      setJobs(res.items);
      setTotal(res.total);
    } catch (err: any) {
      if (!silent) setError(err?.message || 'Failed to load upgrade runs');
    } finally {
      if (!silent) setLoading(false);
    }
  }, [page, pageSize, statusFilter, searchQuery]);

  useEffect(() => {
    loadJobs(false);
  }, [loadJobs]);

  useAutoRefresh(() => loadJobs(true), 5000, { enabled: !deletingId && !clearingCompleted });

  const handleDeleteJob = async (job: UpgradeJob) => {
    const label = `${job.target_name || job.target_id.slice(0, 8)} (#${job.id.slice(0, 8)})`;
    if (
      !confirm(
        `Delete upgrade run ${label}?\n\nThis removes the run history and console logs. Any pre-upgrade backups/snapshots are preserved.`
      )
    ) {
      return;
    }
    setDeletingId(job.id);
    setError(null);
    setNotice(null);
    try {
      await api.deleteJob(job.id);
      setNotice(`Deleted upgrade run ${label}.`);
      await loadJobs();
    } catch (err: any) {
      setError(err?.message || 'Failed to delete upgrade run');
    } finally {
      setDeletingId(null);
    }
  };

  const handleDeleteCompleted = async () => {
    if (
      !confirm(
        'Delete ALL completed upgrade runs?\n\nThis removes their run history and event logs. Active, failed, and cancelled runs are kept, and all pre-upgrade backups/snapshots are preserved.'
      )
    ) {
      return;
    }
    setClearingCompleted(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.deleteFinishedJobs({ status: 'completed' });
      setNotice(
        res.deleted > 0
          ? `Deleted ${res.deleted} completed upgrade run${res.deleted === 1 ? '' : 's'}.`
          : 'No completed upgrade runs to delete.'
      );
      await loadJobs();
    } catch (err: any) {
      setError(err?.message || 'Failed to delete completed upgrade runs');
    } finally {
      setClearingCompleted(false);
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const startIdx = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const endIdx = Math.min(total, (page - 1) * pageSize + jobs.length);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">
              AI Upgrade & Remediation Runs
            </h1>
            <span className="text-xs font-medium px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 border border-slate-200">
              {total} total
            </span>
          </div>
          <p className="text-sm text-slate-500 mt-0.5">
            Open any run to watch live terminal output, approve commands, chat interactively with the AI, or trigger rollback.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => loadJobs()}
            disabled={loading}
            className="px-3 py-2 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 border border-slate-300 flex items-center gap-1.5 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
          <button
            type="button"
            onClick={handleDeleteCompleted}
            disabled={clearingCompleted}
            className="px-3 py-2 rounded-lg bg-red-50 hover:bg-red-100 text-xs font-semibold text-red-700 border border-red-200 flex items-center gap-1.5 disabled:opacity-50"
            title="Delete all completed upgrade runs (preserves pre-upgrade backups)"
          >
            <Trash2 className="w-3.5 h-3.5" />
            {clearingCompleted ? 'Deleting...' : 'Delete Completed'}
          </button>
        </div>
      </div>

      {/* Filters & Page Size */}
      <div className="flex flex-wrap items-center gap-3 p-3.5 rounded-xl bg-surface border border-slate-200 shadow-card">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search by target, job ID, summary, or error..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-50 border border-slate-200 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:bg-surface focus:border-blue-500"
          />
        </div>

        <select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          aria-label="Filter by status"
          className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-medium text-slate-700 focus:outline-none focus:border-blue-500"
        >
          {STATUS_FILTERS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          value={pageSize}
          onChange={(e) => {
            setPageSize(Number(e.target.value));
            setPage(1);
          }}
          aria-label="Runs per page"
          className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-medium text-slate-700 focus:outline-none focus:border-blue-500"
        >
          <option value={10}>10 / page</option>
          <option value={20}>20 / page</option>
          <option value={50}>50 / page</option>
        </select>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">{error}</div>
      )}
      {notice && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">{notice}</div>
      )}

      <div className="space-y-3">
        {loading ? (
          <div className="text-sm text-slate-500">Loading upgrade jobs...</div>
        ) : jobs.length === 0 ? (
          <div className="p-10 rounded-xl bg-surface border border-slate-200 text-center text-sm text-slate-500">
            {statusFilter !== 'all' || searchQuery
              ? 'No upgrade runs match the current filters.'
              : 'No AI upgrade jobs started yet. Open a target or the CVE Explorer to launch an upgrade.'}
          </div>
        ) : (
          jobs.map((j) => {
            const canDelete = TERMINAL_STATUSES.has(j.status);
            return (
              <div
                key={j.id}
                className="p-4 sm:p-5 rounded-xl bg-surface border border-slate-200 shadow-card hover:border-blue-400 transition-colors"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <Link to={`/jobs/${j.id}`} className="flex items-center gap-3 min-w-0 flex-1 group">
                    <div className="w-9 h-9 shrink-0 rounded-lg bg-blue-50 border border-blue-200 flex items-center justify-center">
                      <Bot className="w-4 h-4 text-blue-600" />
                    </div>
                    <div className="min-w-0">
                      <div className="font-semibold text-sm text-slate-900 group-hover:text-blue-700 transition-colors truncate">
                        {j.target_name || j.target_id.slice(0, 8)}{' '}
                        <span className="text-xs font-mono text-slate-500">#{j.id.slice(0, 8)}</span>
                      </div>
                      <div className="text-xs text-slate-500">
                        Autonomy: <span className="text-slate-700 font-medium">{j.autonomy_mode}</span> · Backup:{' '}
                        {j.require_backup ? 'Enabled' : 'Skipped'} ·{' '}
                        {j.selected_cves_json.length === 1 && j.selected_cves_json[0] === '__OBSOLETE_CLEANUP__'
                          ? 'Scope: Obsolete package cleanup'
                          : `CVEs: ${j.selected_cves_json.length || 'All open'}`}
                      </div>
                    </div>
                  </Link>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <StatusBadge status={j.status} />
                    <span className="text-xs text-slate-500 flex items-center gap-1">
                      <Clock className="w-3.5 h-3.5" />
                      {new Date(j.started_at).toLocaleString()}
                    </span>
                    {canDelete && (
                      <button
                        type="button"
                        onClick={() => handleDeleteJob(j)}
                        disabled={deletingId === j.id}
                        title="Delete this upgrade run (preserves backups)"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 hover:bg-red-50 border border-transparent hover:border-red-200 transition-colors disabled:opacity-50"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                </div>

                {j.error_message && (
                  <Link
                    to={`/jobs/${j.id}`}
                    className="block mt-3 text-xs text-red-700 bg-red-50 px-3 py-2 rounded-lg border border-red-200 truncate"
                  >
                    {j.error_message}
                  </Link>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Pagination Footer */}
      {total > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200">
          <div className="text-xs text-slate-500">
            Showing <span className="font-medium text-slate-700">{startIdx}</span>–
            <span className="font-medium text-slate-700">{endIdx}</span> of{' '}
            <span className="font-medium text-slate-700">{total}</span> run{total === 1 ? '' : 's'}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1 || loading}
              className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 border border-slate-300 flex items-center gap-1 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Previous
            </button>
            <span className="text-xs font-medium text-slate-600 px-2">
              Page {page} of {totalPages}
            </span>
            <button
              type="button"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages || loading}
              className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 border border-slate-300 flex items-center gap-1 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
