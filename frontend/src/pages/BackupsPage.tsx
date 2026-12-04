import { Fragment, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ChevronDown,
  ChevronRight,
  DatabaseBackup,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
} from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/Badges';
import { ResizableTh, useColumnWidths } from '../components/ResizableTable';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type { BackupRecord, Target } from '../types';

export function BackupsPage() {
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [providers, setProviders] = useState<string[]>([]);
  const [targetFilter, setTargetFilter] = useState('');
  const [providerFilter, setProviderFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState('');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const [snapTargetId, setSnapTargetId] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const {
    widths: colW,
    startResize: resizeCol,
    resetColumnWidth: resetCol,
  } = useColumnWidths('ua_col_widths_backups_v1', {
    target: 200,
    provider: 130,
    ref: 380,
    status: 110,
    created: 170,
    actions: 190,
  });

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const data = await api.listBackups({
        targetId: targetFilter || undefined,
        provider: providerFilter || undefined,
        status: statusFilter,
        search: search.trim() || undefined,
      });
      setBackups(data);
      setSelectedIds((prev) => {
        const valid = new Set(data.map((b) => b.id));
        const next = new Set<string>();
        prev.forEach((id) => {
          if (valid.has(id)) next.add(id);
        });
        return next;
      });
    } catch (err: any) {
      if (!silent) setError(err.message);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    api.listTargets().then(setTargets).catch(() => {});
    api.listBackupProviders().then(setProviders).catch(() => {});
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      load(false);
    }, 150);
    return () => clearTimeout(timer);
  }, [targetFilter, providerFilter, statusFilter, search]);

  useAutoRefresh(() => load(true), 10000, { enabled: !busyId });

  const allSelected = backups.length > 0 && backups.every((b) => selectedIds.has(b.id));

  const toggleAll = () => {
    if (allSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(backups.map((b) => b.id)));
    }
  };

  const toggleRow = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleTriggerSnapshot = async () => {
    if (!snapTargetId) return;
    setBusyId('trigger');
    setError('');
    setNotice('');
    try {
      await api.triggerBackup(snapTargetId, [], 'Manual snapshot via Backup Browser', true);
      const tName = targets.find((t) => t.id === snapTargetId)?.name || snapTargetId.slice(0, 8);
      setNotice(`Snapshot started in the background for "${tName}". It will appear automatically once complete.`);
      setSnapTargetId('');
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusyId('');
    }
  };

  const handleRestore = async (b: BackupRecord) => {
    if (!confirm(`Restore "${b.snapshot_ref}" (${b.provider}) on ${b.target_name || b.target_id.slice(0, 8)}?`)) return;
    setBusyId(`restore:${b.id}`);
    setError('');
    setNotice('');
    try {
      const res = await api.restoreBackup(b.id);
      setNotice(res.message || 'Restore triggered.');
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusyId('');
    }
  };

  const handleDelete = async (b: BackupRecord) => {
    if (!confirm(`Delete backup "${b.snapshot_ref}" (${b.provider}) and remove it from the list?`)) return;
    setBusyId(`delete:${b.id}`);
    setError('');
    setNotice('');
    try {
      const res = await api.deleteBackup(b.id);
      setNotice(res.message || 'Backup deleted.');
      await load();
    } catch (err: any) {
      if (confirm(`Remote deletion failed:\n${err.message}\n\nForce-remove this record from the list anyway?`)) {
        try {
          const res = await api.deleteBackup(b.id, true);
          setNotice(res.message || 'Backup record removed.');
          await load();
        } catch (err2: any) {
          setError(err2.message);
        }
      } else {
        setError(err.message);
      }
    } finally {
      setBusyId('');
    }
  };

  const handleBulkDelete = async () => {
    const chosen = backups.filter((b) => selectedIds.has(b.id));
    if (chosen.length === 0) return;
    if (!confirm(`Delete ${chosen.length} selected backup(s)/snapshot(s) and remove them from the list?`)) return;
    setBusyId('bulk-delete');
    setError('');
    setNotice('');
    let deleted = 0;
    const failures: string[] = [];
    for (const b of chosen) {
      try {
        await api.deleteBackup(b.id);
        deleted++;
      } catch (err: any) {
        failures.push(`${b.snapshot_ref}: ${err.message}`);
      }
    }
    if (failures.length > 0) {
      setError(`Deleted ${deleted}/${chosen.length}. Failed:\n${failures.slice(0, 5).join('\n')}`);
    } else {
      setNotice(`Deleted ${deleted} backup(s)/snapshot(s).`);
    }
    setSelectedIds(new Set());
    await load();
    setBusyId('');
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Backups & Snapshots</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Browse, restore, and delete pre-upgrade or manual snapshots across Proxmox, Hetzner, KubeVirt, Linux, Docker, and Kubernetes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5">
            <select
              value={snapTargetId}
              onChange={(e) => setSnapTargetId(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
            >
              <option value="">Snapshot target...</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            <button
              onClick={handleTriggerSnapshot}
              disabled={!snapTargetId || busyId !== ''}
              className="px-3 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-xs font-semibold text-white inline-flex items-center gap-1.5"
            >
              <DatabaseBackup className="w-3.5 h-3.5" />
              {busyId === 'trigger' ? 'Starting...' : 'Snapshot'}
            </button>
          </div>

          {selectedIds.size > 0 && (
            <button
              onClick={handleBulkDelete}
              disabled={busyId !== ''}
              className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 disabled:opacity-50 text-xs font-semibold text-white inline-flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Delete Selected ({selectedIds.size})
            </button>
          )}

          <button
            onClick={() => load(false)}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-300 inline-flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700 whitespace-pre-wrap">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 flex items-center justify-between gap-2">
          <span>{notice}</span>
          <button onClick={() => setNotice('')} className="text-emerald-700 hover:text-emerald-950 font-semibold">
            Dismiss
          </button>
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[220px] max-w-md">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search snapshot ref, target, path, notes..."
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
          />
        </div>
        <select
          value={targetFilter}
          onChange={(e) => setTargetFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
        >
          <option value="">All Targets</option>
          {targets.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>
        <select
          value={providerFilter}
          onChange={(e) => setProviderFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
        >
          <option value="">All Providers</option>
          {providers.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
        >
          <option value="all">All Statuses</option>
          <option value="created">Created</option>
          <option value="restored">Restored</option>
          <option value="failed">Failed</option>
        </select>
      </div>

      {/* Backups Table */}
      <div className="rounded-xl bg-surface border border-slate-200 shadow-card overflow-x-auto">
        <table
          className="text-left text-xs table-fixed"
          style={{
            width: 40 + colW.target + colW.provider + colW.ref + colW.status + colW.created + colW.actions,
            minWidth: '100%',
          }}
        >
          <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
            <tr>
              <th className="px-3 py-2.5" style={{ width: 40 }}>
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={toggleAll}
                  disabled={backups.length === 0}
                  title="Select all listed backups"
                />
              </th>
              <ResizableTh
                width={colW.target}
                onResizeStart={(e) => resizeCol('target', e)}
                onResetWidth={() => resetCol('target')}
                className="px-3 py-2.5"
              >
                Target / Job
              </ResizableTh>
              <ResizableTh
                width={colW.provider}
                onResizeStart={(e) => resizeCol('provider', e)}
                onResetWidth={() => resetCol('provider')}
                className="px-3 py-2.5"
              >
                Provider
              </ResizableTh>
              <ResizableTh
                width={colW.ref}
                onResizeStart={(e) => resizeCol('ref', e)}
                onResetWidth={() => resetCol('ref')}
                className="px-3 py-2.5"
              >
                Snapshot Reference
              </ResizableTh>
              <ResizableTh
                width={colW.status}
                onResizeStart={(e) => resizeCol('status', e)}
                onResetWidth={() => resetCol('status')}
                className="px-3 py-2.5"
              >
                Status
              </ResizableTh>
              <ResizableTh
                width={colW.created}
                onResizeStart={(e) => resizeCol('created', e)}
                onResetWidth={() => resetCol('created')}
                className="px-3 py-2.5"
              >
                Created
              </ResizableTh>
              <ResizableTh
                width={colW.actions}
                onResizeStart={(e) => resizeCol('actions', e)}
                onResetWidth={() => resetCol('actions')}
                className="px-3 py-2.5 text-right"
              >
                Actions
              </ResizableTh>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {loading ? (
              <tr>
                <td colSpan={7} className="p-8 text-center text-slate-500">
                  Loading backups & snapshots...
                </td>
              </tr>
            ) : backups.length === 0 ? (
              <tr>
                <td colSpan={7} className="p-8 text-center text-slate-500">
                  No backups or snapshots found matching your filters.
                </td>
              </tr>
            ) : (
              backups.map((b) => {
                const isExpanded = expandedIds.has(b.id);
                const hasDetails = Boolean(b.rollback_instructions || b.error_message || b.artifact_path);
                return (
                  <Fragment key={b.id}>
                    <tr className="hover:bg-slate-50/80 transition-colors">
                      <td className="px-3 py-2.5">
                        <input
                          type="checkbox"
                          checked={selectedIds.has(b.id)}
                          onChange={() => toggleRow(b.id)}
                        />
                      </td>
                      <td className="px-3 py-2.5 overflow-hidden">
                        <Link
                          to={`/targets/${b.target_id}`}
                          className="font-semibold text-slate-900 hover:text-blue-700 block truncate"
                        >
                          {b.target_name || b.target_id.slice(0, 8)}
                        </Link>
                        {b.upgrade_job_id && (
                          <Link
                            to={`/jobs/${b.upgrade_job_id}`}
                            className="text-[11px] font-mono text-blue-600 hover:text-blue-800 inline-block mt-0.5"
                          >
                            Job #{b.upgrade_job_id.slice(0, 8)}
                          </Link>
                        )}
                      </td>
                      <td className="px-3 py-2.5 overflow-hidden">
                        <span className="px-2 py-0.5 rounded bg-teal-50 text-teal-800 border border-teal-200 font-mono text-[11px] font-semibold">
                          {b.provider}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 overflow-hidden">
                        <button
                          type="button"
                          onClick={() => hasDetails && toggleExpand(b.id)}
                          className={`inline-flex items-center gap-1 max-w-full text-left font-mono text-slate-800 ${
                            hasDetails ? 'hover:text-blue-700 cursor-pointer' : 'cursor-default'
                          }`}
                          title={b.snapshot_ref}
                        >
                          {hasDetails &&
                            (isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                            ))}
                          <span className="truncate">{b.snapshot_ref}</span>
                        </button>
                        {b.error_message && !isExpanded && (
                          <div className="text-[11px] text-red-600 truncate mt-0.5">{b.error_message}</div>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusBadge status={b.status} />
                      </td>
                      <td className="px-3 py-2.5 text-slate-600 whitespace-nowrap">
                        <div>{new Date(b.created_at).toLocaleString()}</div>
                        {b.restored_at && (
                          <div className="text-[10px] text-emerald-700">
                            Restored {new Date(b.restored_at).toLocaleString()}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {b.status === 'created' && (
                            <button
                              onClick={() => handleRestore(b)}
                              disabled={busyId !== ''}
                              className="px-2 py-1 rounded-md bg-amber-50 hover:bg-amber-100 text-[11px] font-medium text-amber-900 border border-amber-300 inline-flex items-center gap-1 disabled:opacity-50"
                            >
                              <RotateCcw className="w-3 h-3" />
                              {busyId === `restore:${b.id}` ? '...' : 'Restore'}
                            </button>
                          )}
                          <button
                            onClick={() => handleDelete(b)}
                            disabled={busyId !== ''}
                            className="px-2 py-1 rounded-md bg-surface hover:bg-red-50 text-[11px] font-medium text-red-700 border border-red-200 inline-flex items-center gap-1 disabled:opacity-50"
                          >
                            <Trash2 className="w-3 h-3" />
                            {busyId === `delete:${b.id}` ? '...' : 'Delete'}
                          </button>
                        </div>
                      </td>
                    </tr>

                    {isExpanded && hasDetails && (
                      <tr>
                        <td colSpan={7} className="px-4 py-3 bg-slate-50/70 space-y-1.5 text-xs">
                          {b.artifact_path && (
                            <div className="font-mono text-[11px] text-slate-600">
                              <span className="font-sans font-semibold text-slate-700">Artifact path: </span>
                              {b.artifact_path}
                            </div>
                          )}
                          {b.rollback_instructions && (
                            <pre className="text-[11px] text-slate-700 bg-surface border border-slate-200 p-2.5 rounded-lg whitespace-pre-wrap">
                              {b.rollback_instructions}
                            </pre>
                          )}
                          {b.error_message && (
                            <div className="text-xs text-red-700 bg-red-50 border border-red-200 p-2 rounded-lg">
                              {b.error_message}
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
