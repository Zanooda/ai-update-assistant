import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ChevronLeft, ChevronRight, Search, Wrench } from 'lucide-react';
import { api } from '../api/client';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import { ResizableTh, useColumnWidths } from '../components/ResizableTable';
import { SortableTh, sortVulnerabilities, type SortDir, type VulnSortKey } from '../components/SortableHeader';
import { VulnCard, MobileSortBar } from '../components/VulnCards';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type { AutonomyMode, Target, Vulnerability } from '../types';

export function VulnerabilitiesPage() {
  const navigate = useNavigate();
  const [vulns, setVulns] = useState<Vulnerability[]>([]);
  const [totalRows, setTotalRows] = useState(0);
  const [uniqueCvesTotal, setUniqueCvesTotal] = useState(0);
  const [severityCounts, setSeverityCounts] = useState<Record<string, number>>({});
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(100);
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetFilter, setTargetFilter] = useState('');
  const [severity, setSeverity] = useState('');
  const [statusFilter, setStatusFilter] = useState('open');
  const [search, setSearch] = useState('');
  const [fixableOnly, setFixableOnly] = useState(true);
  const [kevOnly, setKevOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [sortKey, setSortKey] = useState<VulnSortKey | null>(null);
  const [sortDir, setSortDir] = useState<SortDir>('asc');

  const handleSort = (key: VulnSortKey) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir(key === 'severity' || key === 'fix_status' ? 'desc' : 'asc');
    }
  };

  const sortedVulns = useMemo(
    () => sortVulnerabilities(vulns, sortKey, sortDir),
    [vulns, sortKey, sortDir]
  );

  const {
    widths: colW,
    startResize: resizeCol,
    resetColumnWidth: resetCol,
  } = useColumnWidths('ua_col_widths_fleet_cves_v1', {
    cve_id: 210,
    severity: 110,
    target_name: 220,
    package_name: 280,
    fix_status: 220,
    status: 100,
    actions: 220,
  });

  // Launch AI Remediation modal
  const [showRemediateModal, setShowRemediateModal] = useState(false);
  const [autonomyMode, setAutonomyMode] = useState<AutonomyMode>('plan_approval');
  const [requireBackup, setRequireBackup] = useState(false);
  const [instructions, setInstructions] = useState('');
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState('');

  const load = async (silent = false, targetPage = page) => {
    if (!silent) setLoading(true);
    try {
      const res = await api.listVulnsPage({
        status: statusFilter,
        severity: severity || undefined,
        search: search.trim() || undefined,
        targetId: targetFilter || undefined,
        fixableOnly,
        kevOnly,
        limit: pageSize,
        offset: (targetPage - 1) * pageSize,
      });
      if (res.items.length === 0 && res.total > 0 && targetPage > 1) {
        const nextPage = Math.max(1, Math.ceil(res.total / pageSize));
        setPage(nextPage);
        return;
      }
      setVulns(res.items);
      setTotalRows(res.total);
      setUniqueCvesTotal(res.uniqueCves);
      setSeverityCounts(res.severityCounts);
      setSelectedIds((prev) => {
        if (prev.size === 0) return prev;
        const valid = new Set(res.items.map((v) => v.id));
        const next = new Set<string>();
        prev.forEach((id) => {
          if (valid.has(id)) next.add(id);
        });
        return next;
      });
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    api.listTargets().then(setTargets).catch(() => {});
  }, []);

  useEffect(() => {
    setPage(1);
  }, [severity, statusFilter, targetFilter, fixableOnly, kevOnly, search, pageSize]);

  useEffect(() => {
    const timer = setTimeout(() => {
      load(false, page);
    }, 200);
    return () => clearTimeout(timer);
  }, [severity, statusFilter, targetFilter, fixableOnly, kevOnly, search, page, pageSize]);

  useAutoRefresh(() => load(true, page), 15000, { enabled: !showRemediateModal && !launching });

  const openFilteredVulns = useMemo(() => vulns.filter((v) => v.status === 'open'), [vulns]);
  const selectedOpenVulns = useMemo(
    () => openFilteredVulns.filter((v) => selectedIds.has(v.id)),
    [openFilteredVulns, selectedIds]
  );

  // Effective remediation scope: checked rows if any, otherwise all currently filtered open rows
  const scopedVulns = selectedOpenVulns.length > 0 ? selectedOpenVulns : openFilteredVulns;
  const scopedCveIds = useMemo(
    () => Array.from(new Set(scopedVulns.map((v) => v.cve_id))),
    [scopedVulns]
  );

  const scopedByTarget = useMemo(() => {
    const map = new Map<
      string,
      { targetId: string; targetName: string; cves: Set<string>; findingIds: Set<string>; packages: Set<string> }
    >();
    for (const v of scopedVulns) {
      let entry = map.get(v.target_id);
      if (!entry) {
        entry = {
          targetId: v.target_id,
          targetName: v.target_name || v.target_id.slice(0, 8),
          cves: new Set(),
          findingIds: new Set(),
          packages: new Set(),
        };
        map.set(v.target_id, entry);
      }
      entry.cves.add(v.cve_id);
      entry.findingIds.add(v.id);
      entry.packages.add(v.package_name);
    }
    return Array.from(map.values());
  }, [scopedVulns]);

  const activeFilterTags: string[] = [];
  if (targetFilter) {
    const tName = targets.find((t) => t.id === targetFilter)?.name || targetFilter.slice(0, 8);
    activeFilterTags.push(`Target: ${tName}`);
  }
  if (fixableOnly) activeFilterTags.push('Fixable only');
  if (kevOnly) activeFilterTags.push('KEV only');
  if (severity) activeFilterTags.push(`Severity: ${severity}`);
  if (search.trim()) activeFilterTags.push(`Search: "${search.trim()}"`);
  const hasExplicitFilter = Boolean(targetFilter || severity || kevOnly || search.trim());

  const allOpenSelected =
    openFilteredVulns.length > 0 && openFilteredVulns.every((v) => selectedIds.has(v.id));

  const toggleRow = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allOpenSelected) {
        openFilteredVulns.forEach((v) => next.delete(v.id));
      } else {
        openFilteredVulns.forEach((v) => next.add(v.id));
      }
      return next;
    });
  };

  const handleLaunchScopedRemediation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (scopedByTarget.length === 0 || scopedCveIds.length === 0) return;
    setLaunching(true);
    setError('');
    try {
      if (scopedByTarget.length === 1) {
        const only = scopedByTarget[0];
        const job = await api.createJob({
          target_id: only.targetId,
          cve_ids: Array.from(only.cves),
          finding_ids: Array.from(only.findingIds),
          autonomy_mode: autonomyMode,
          require_backup: requireBackup,
          user_instructions: instructions,
        });
        navigate(`/jobs/${job.id}`);
      } else {
        const jobs = await api.createRollingWave({
          target_ids: scopedByTarget.map((t) => t.targetId),
          cve_ids: scopedCveIds,
          finding_ids: scopedVulns.map((v) => v.id),
          autonomy_mode: autonomyMode,
          require_backup: requireBackup,
          user_instructions: instructions,
        });
        if (jobs.length > 0) {
          navigate(`/jobs/${jobs[0].id}`);
        }
      }
    } catch (err: any) {
      setError(err.message);
      setLaunching(false);
    }
  };

  const handleQuickRemediate = async (v: Vulnerability) => {
    const job = await api.createJob({
      target_id: v.target_id,
      cve_ids: [v.cve_id],
      finding_ids: [v.id],
      autonomy_mode: 'plan_approval',
      require_backup: false,
    });
    navigate(`/jobs/${job.id}`);
  };

  const handleRollingWave = async (cveId: string) => {
    if (!confirm(`Start a rolling patch wave for ${cveId} across all affected targets (1 host at a time)?`)) return;
    const jobs = await api.createRollingWave({
      cve_ids: [cveId],
      autonomy_mode: 'plan_approval',
      require_backup: false,
    });
    if (jobs.length > 0) {
      navigate(`/jobs/${jobs[0].id}`);
    }
  };

  const toggleIgnore = async (v: Vulnerability) => {
    const next = v.status === 'ignored' ? 'open' : 'ignored';
    await api.updateVulnStatus(v.id, next);
    await load();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Fleet CVE Explorer</h1>
          <p className="text-sm text-slate-500 mt-0.5">
            All vulnerabilities discovered via OSV.dev and Trivy across your Linux, Docker, and Kubernetes targets.
          </p>
        </div>
        <button
          onClick={() => {
            setError('');
            setShowRemediateModal(true);
          }}
          disabled={scopedCveIds.length === 0}
          className="w-full sm:w-auto min-h-11 sm:min-h-0 px-3.5 py-2 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white flex items-center justify-center gap-1.5"
        >
          <Wrench className="w-3.5 h-3.5" />
          AI Remediate (
          {selectedOpenVulns.length > 0
            ? `${scopedCveIds.length} selected`
            : hasExplicitFilter
              ? `${scopedCveIds.length} filtered`
              : fixableOnly
                ? `${scopedCveIds.length} fixable`
                : `${scopedCveIds.length} open`}
          )
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-auto sm:flex-1 sm:min-w-[220px] sm:max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && load()}
            placeholder="Search CVE ID, package, image, namespace, pod..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
          />
        </div>
        <select
          value={targetFilter}
          onChange={(e) => setTargetFilter(e.target.value)}
          className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
        >
          <option value="">All Targets</option>
          {targets.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
        >
          <option value="open">Open</option>
          <option value="resolved">Resolved</option>
          <option value="ignored">Ignored</option>
          <option value="all">All</option>
        </select>
        <label className="flex items-center gap-2 text-xs text-slate-700 px-3 py-2 rounded-lg bg-surface border border-slate-300">
          <input
            type="checkbox"
            checked={fixableOnly}
            onChange={(e) => setFixableOnly(e.target.checked)}
          />
          Fixable only
        </label>
        <label className="flex items-center gap-2 text-xs text-red-700 font-medium px-3 py-2 rounded-lg bg-red-50/70 border border-red-200">
          <input
            type="checkbox"
            checked={kevOnly}
            onChange={(e) => setKevOnly(e.target.checked)}
          />
          CISA KEV only
        </label>
        <button
          onClick={() => load(false)}
          className="px-3.5 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300"
        >
          Apply
        </button>
      </div>

      {/* Accurate fleet-wide summary bar (deduplicated across all pages, not truncated) */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 rounded-lg bg-surface border border-line text-xs">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className="text-slate-700">
            <strong className="font-mono text-slate-900">{uniqueCvesTotal.toLocaleString()}</strong> unique CVE
            {uniqueCvesTotal === 1 ? '' : 's'}{' '}
            <span className="text-slate-500">({totalRows.toLocaleString()} findings)</span>
          </span>
          <span className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            {(
              [
                { key: 'CRITICAL', label: 'Critical', color: 'var(--color-sev-critical)' },
                { key: 'HIGH', label: 'High', color: 'var(--color-sev-high)' },
                { key: 'MEDIUM', label: 'Medium', color: 'var(--color-sev-medium)' },
                { key: 'LOW', label: 'Low', color: 'var(--color-sev-low)' },
              ] as const
            ).map((s) => {
              const count = severityCounts[s.key] || 0;
              const active = severity === s.key;
              return (
                <button
                  key={s.key}
                  type="button"
                  onClick={() => setSeverity(active ? '' : s.key)}
                  className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border transition-colors ${
                    active
                      ? 'bg-slate-100 border-slate-400 text-slate-900 font-semibold'
                      : 'border-transparent hover:bg-slate-50 text-slate-600'
                  }`}
                  title={`Filter by ${s.label} (${count.toLocaleString()} unique CVEs)`}
                >
                  <span className="w-2 h-2 rounded-xs shrink-0" style={{ background: s.color }} />
                  <span className="font-sans">{s.label}</span>
                  <span className="text-slate-900">{count.toLocaleString()}</span>
                </button>
              );
            })}
          </span>
        </div>

        <select
          value={pageSize}
          onChange={(e) => setPageSize(Number(e.target.value))}
          aria-label="Findings per page"
          className="px-2.5 py-1 rounded-md bg-surface border border-slate-300 text-xs text-slate-700"
        >
          <option value={50}>50 / page</option>
          <option value={100}>100 / page</option>
          <option value={250}>250 / page</option>
        </select>
      </div>

      {/* Phones: card list */}
      <div className="md:hidden space-y-2">
        <MobileSortBar
          options={[
            { key: 'severity', label: 'Severity' },
            { key: 'cve_id', label: 'CVE' },
            { key: 'target_name', label: 'Target' },
            { key: 'package_name', label: 'Package' },
            { key: 'fix_status', label: 'Fix status' },
          ]}
          sortKey={sortKey}
          sortDir={sortDir}
          onChange={(k, d) => {
            setSortKey(k);
            setSortDir(d);
          }}
          leading={
            <label className="flex items-center gap-2 px-3 py-2 rounded-lg bg-surface border border-slate-300 text-slate-700">
              <input
                type="checkbox"
                checked={allOpenSelected}
                onChange={toggleSelectAll}
                disabled={openFilteredVulns.length === 0}
              />
              All ({openFilteredVulns.length})
            </label>
          }
        />
        {loading ? (
          <div className="p-6 rounded-xl bg-surface border border-line text-center text-xs text-slate-500">Loading vulnerabilities...</div>
        ) : sortedVulns.length === 0 ? (
          <div className="p-6 rounded-xl bg-surface border border-line text-center text-xs text-slate-500">No matching CVEs found.</div>
        ) : (
          <ul className="rounded-xl border border-line shadow-card divide-y divide-slate-200 overflow-hidden">
            {sortedVulns.map((v) => (
              <VulnCard
                key={v.id}
                v={v}
                showTarget
                selected={selectedIds.has(v.id)}
                onToggle={v.status === 'open' ? () => toggleRow(v.id) : undefined}
                footer={
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    {v.status !== 'open' && <StatusBadge status={v.status} />}
                    <button
                      onClick={() => toggleIgnore(v)}
                      className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-[11px] text-slate-700"
                    >
                      {v.status === 'ignored' ? 'Reopen' : 'Ignore'}
                    </button>
                    {v.status === 'open' && (
                      <>
                        <button
                          onClick={() => handleRollingWave(v.cve_id)}
                          className="px-3 py-2 rounded-lg bg-surface border border-blue-300 text-[11px] font-medium text-blue-700"
                        >
                          Roll Fleet
                        </button>
                        <button
                          onClick={() => handleQuickRemediate(v)}
                          className="px-3 py-2 rounded-lg btn-primary text-[11px] font-semibold text-white inline-flex items-center gap-1"
                        >
                          <Wrench className="w-3 h-3" />
                          Fix with AI
                        </button>
                      </>
                    )}
                  </div>
                }
              />
            ))}
          </ul>
        )}
      </div>

      <div className="hidden md:block rounded-xl bg-surface border border-line shadow-card overflow-x-auto">
        <table
          className="text-left text-xs table-fixed"
          style={{
            width:
              40 +
              colW.cve_id +
              colW.severity +
              colW.target_name +
              colW.package_name +
              colW.fix_status +
              colW.status +
              colW.actions,
            minWidth: '100%',
          }}
        >
          <thead className="bg-slate-50 text-slate-600 border-b border-line">
            <tr>
              <th className="p-3" style={{ width: 40 }}>
                <input
                  type="checkbox"
                  checked={allOpenSelected}
                  onChange={toggleSelectAll}
                  disabled={openFilteredVulns.length === 0}
                  title="Select all matching open CVEs"
                />
              </th>
              <SortableTh
                label="CVE / Advisory"
                sortKey="cve_id"
                activeKey={sortKey}
                activeDir={sortDir}
                onSort={handleSort}
                width={colW.cve_id}
                onResizeStart={(e) => resizeCol('cve_id', e)}
                onResetWidth={() => resetCol('cve_id')}
              />
              <SortableTh
                label="Severity"
                sortKey="severity"
                activeKey={sortKey}
                activeDir={sortDir}
                onSort={handleSort}
                width={colW.severity}
                onResizeStart={(e) => resizeCol('severity', e)}
                onResetWidth={() => resetCol('severity')}
              />
              <SortableTh
                label="Target"
                sortKey="target_name"
                activeKey={sortKey}
                activeDir={sortDir}
                onSort={handleSort}
                width={colW.target_name}
                onResizeStart={(e) => resizeCol('target_name', e)}
                onResetWidth={() => resetCol('target_name')}
              />
              <SortableTh
                label="Package / Image"
                sortKey="package_name"
                activeKey={sortKey}
                activeDir={sortDir}
                onSort={handleSort}
                width={colW.package_name}
                onResizeStart={(e) => resizeCol('package_name', e)}
                onResetWidth={() => resetCol('package_name')}
              />
              <SortableTh
                label="Fix Status"
                sortKey="fix_status"
                activeKey={sortKey}
                activeDir={sortDir}
                onSort={handleSort}
                width={colW.fix_status}
                onResizeStart={(e) => resizeCol('fix_status', e)}
                onResetWidth={() => resetCol('fix_status')}
              />
              <SortableTh
                label="Status"
                sortKey="status"
                activeKey={sortKey}
                activeDir={sortDir}
                onSort={handleSort}
                width={colW.status}
                onResizeStart={(e) => resizeCol('status', e)}
                onResetWidth={() => resetCol('status')}
              />
              <ResizableTh
                width={colW.actions}
                onResizeStart={(e) => resizeCol('actions', e)}
                onResetWidth={() => resetCol('actions')}
                className="p-3 text-right"
              >
                Actions
              </ResizableTh>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {loading ? (
              <tr>
                <td colSpan={8} className="p-8 text-center text-slate-500">
                  Loading vulnerabilities...
                </td>
              </tr>
            ) : sortedVulns.length === 0 ? (
              <tr>
                <td colSpan={8} className="p-8 text-center text-slate-500">
                  No matching CVEs found.
                </td>
              </tr>
            ) : (
              sortedVulns.map((v) => (
                <tr key={v.id} className="hover:bg-slate-50">
                  <td className="p-3">
                    {v.status === 'open' && (
                      <input
                        type="checkbox"
                        checked={selectedIds.has(v.id)}
                        onChange={() => toggleRow(v.id)}
                      />
                    )}
                  </td>
                  <td className="p-3 font-mono font-semibold truncate" title={v.cve_id}>
                    <div className="inline-flex items-center gap-1.5 max-w-full overflow-hidden">
                      <a
                        href={v.references_json[0] || `https://osv.dev/vulnerability/${v.cve_id}`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-blue-700 hover:text-blue-900 underline decoration-blue-300 truncate"
                      >
                        {v.cve_id}
                      </a>
                      {v.is_kev && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-sans font-bold bg-red-600 text-white shrink-0" title="CISA Known Exploited Vulnerability">
                          KEV
                        </span>
                      )}
                      {typeof v.epss_score === 'number' && v.epss_score >= 0.05 && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-sans bg-amber-50 text-amber-800 border border-amber-200 shrink-0" title="EPSS exploit probability">
                          EPSS {(v.epss_score * 100).toFixed(0)}%
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="p-3 overflow-hidden">
                    <SeverityBadge severity={v.severity} />
                  </td>
                  <td className="p-3 overflow-hidden">
                    <Link to={`/targets/${v.target_id}`} className="text-slate-900 hover:text-blue-700 font-medium block truncate">
                      {v.target_name || v.target_id.slice(0, 8)}
                    </Link>
                    {(v.k8s_namespace || v.k8s_pod) && (
                      <div
                        className="mt-1 flex items-center gap-1 overflow-hidden"
                        title={
                          (v.k8s_workloads || []).length > 0
                            ? (v.k8s_workloads || [])
                                .map((w) => `${w.namespace}/${w.pod}${w.workload ? ` (${w.workload})` : ''}`)
                                .join('\n')
                            : undefined
                        }
                      >
                        {v.k8s_namespace && (
                          <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 font-mono text-[10px] font-semibold shrink-0">
                            {v.k8s_namespace}
                          </span>
                        )}
                        {v.k8s_pod && (
                          <span className="font-mono text-[11px] text-slate-600 truncate">{v.k8s_pod}</span>
                        )}
                        {(v.k8s_workloads?.length || 0) > 1 && (
                          <span className="px-1 py-0.5 rounded bg-slate-100 text-slate-600 border border-line text-[10px] shrink-0">
                            +{(v.k8s_workloads?.length || 1) - 1}
                          </span>
                        )}
                      </div>
                    )}
                  </td>
                  <td className="p-3 font-mono text-slate-900 truncate" title={v.package_name}>{v.package_name}</td>
                  <td
                    className="p-3 font-mono truncate"
                    title={v.fixed_version ? `${v.installed_version} → ${v.fixed_version}` : v.installed_version}
                  >
                    {v.fixed_version ? (
                      <span className="inline-flex items-center gap-1.5">
                        <span className="text-rose-700">{v.installed_version}</span>
                        <span className="text-slate-400">→</span>
                        <span className="text-emerald-700 font-semibold">{v.fixed_version}</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-2">
                        <span className="text-slate-600">{v.installed_version}</span>
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-sans bg-slate-100 text-slate-600 border border-line">
                          No fix available
                        </span>
                      </span>
                    )}
                  </td>
                  <td className="p-3">
                    <StatusBadge status={v.status} />
                  </td>
                  <td className="p-3 text-right whitespace-nowrap space-x-2">
                    <button
                      onClick={() => toggleIgnore(v)}
                      className="px-2 py-1 rounded bg-surface hover:bg-slate-100 border border-slate-300 text-[11px] text-slate-700"
                    >
                      {v.status === 'ignored' ? 'Reopen' : 'Ignore'}
                    </button>
                    {v.status === 'open' && (
                      <>
                        <button
                          onClick={() => handleRollingWave(v.cve_id)}
                          title="Patch this CVE across all affected targets sequentially"
                          className="px-2 py-1 rounded bg-surface hover:bg-blue-50 border border-blue-300 text-[11px] font-medium text-blue-700"
                        >
                          Roll Fleet
                        </button>
                        <button
                          onClick={() => handleQuickRemediate(v)}
                          className="px-2.5 py-1 rounded btn-primary text-[11px] font-semibold text-white inline-flex items-center gap-1"
                        >
                          <Wrench className="w-3 h-3" />
                          Fix with AI
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      {totalRows > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-line">
          <div className="text-xs text-slate-500">
            Showing <span className="font-mono font-medium text-slate-700">{((page - 1) * pageSize + 1).toLocaleString()}</span>–
            <span className="font-mono font-medium text-slate-700">
              {Math.min(totalRows, (page - 1) * pageSize + vulns.length).toLocaleString()}
            </span>{' '}
            of <span className="font-mono font-medium text-slate-700">{totalRows.toLocaleString()}</span> findings (
            <span className="font-mono font-medium text-slate-700">{uniqueCvesTotal.toLocaleString()}</span> unique CVEs)
          </div>
          {totalRows > pageSize && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1 || loading}
                className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 border border-slate-300 flex items-center gap-1 disabled:opacity-40"
              >
                <ChevronLeft className="w-3.5 h-3.5" /> Previous
              </button>
              <span className="text-xs font-medium text-slate-600 px-2">
                Page {page} of {Math.max(1, Math.ceil(totalRows / pageSize))}
              </span>
              <button
                type="button"
                onClick={() => setPage((p) => Math.min(Math.ceil(totalRows / pageSize), p + 1))}
                disabled={page >= Math.ceil(totalRows / pageSize) || loading}
                className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 border border-slate-300 flex items-center gap-1 disabled:opacity-40"
              >
                Next <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>
      )}

      {/* Launch Scoped AI Remediation Modal */}
      {showRemediateModal && (
        <div className="fixed inset-0 z-50 bg-black/50 lg:bg-black/40 lg:backdrop-blur-xs flex items-end sm:items-center justify-center sm:p-4 sm:pb-24 lg:pb-4 overflow-y-auto">
          <div className="w-full max-w-lg bg-surface border border-line rounded-t-2xl sm:rounded-2xl p-5 sm:p-6 pb-[max(1.25rem,env(safe-area-inset-bottom))] sm:pb-6 shadow-xl max-h-[92dvh] sm:max-h-none overflow-y-auto sm:overflow-visible sm:my-8">
            <h2 className="text-lg font-bold text-slate-900 mb-1 flex items-center gap-2">
              <Wrench className="w-5 h-5 text-blue-600" />
              Launch Filtered AI Remediation
            </h2>
            <p className="text-xs text-slate-500 mb-3">
              {selectedOpenVulns.length > 0
                ? `Remediation scoped to ${scopedCveIds.length} manually selected CVE(s).`
                : `Remediation scoped strictly to your active CVE filter (${scopedCveIds.length} CVE(s)).`}
            </p>

            <div className="mb-4 p-3 rounded-lg bg-slate-50 border border-line space-y-2 text-[11px] text-slate-700">
              {activeFilterTags.length > 0 && selectedOpenVulns.length === 0 && (
                <div className="flex flex-wrap items-center gap-1">
                  <span className="text-slate-500">Active filter:</span>
                  {activeFilterTags.map((tag) => (
                    <span
                      key={tag}
                      className="px-1.5 py-0.5 rounded bg-blue-50 text-blue-800 border border-blue-200 font-medium"
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              )}
              <div className="space-y-1">
                <div className="font-semibold text-slate-800">
                  Affected Targets ({scopedByTarget.length})
                  {scopedByTarget.length > 1 && (
                    <span className="font-normal text-slate-500"> · Runs sequentially as a rolling wave (1 host at a time)</span>
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {scopedByTarget.map((t) => (
                    <span
                      key={t.targetId}
                      className="px-2 py-0.5 rounded bg-surface border border-line text-slate-800"
                    >
                      <strong>{t.targetName}</strong>: {t.cves.size} CVE(s)
                    </span>
                  ))}
                </div>
              </div>
            </div>

            {error && (
              <div className="mb-3 p-2.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">{error}</div>
            )}

            <form onSubmit={handleLaunchScopedRemediation} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Execution Autonomy Mode</label>
                <select
                  value={autonomyMode}
                  onChange={(e) => setAutonomyMode(e.target.value as AutonomyMode)}
                  className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900"
                >
                  <option value="plan_approval">Approve Plan Only (default — auto-runs non-destructive steps)</option>
                  <option value="autonomous">Fully Autonomous (runs end-to-end without plan pause)</option>
                  <option value="interactive">Step-by-Step (approve every command)</option>
                </select>
              </div>

              <label className="flex items-center gap-2.5 text-xs text-slate-700 p-3 rounded-lg bg-slate-50 border border-line">
                <input
                  type="checkbox"
                  checked={requireBackup}
                  onChange={(e) => setRequireBackup(e.target.checked)}
                />
                <span>
                  <strong>Create pre-upgrade snapshot/backup</strong> (optional — off by default)
                </span>
              </label>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Additional Instructions for AI (optional)</label>
                <textarea
                  rows={3}
                  value={instructions}
                  onChange={(e) => setInstructions(e.target.value)}
                  placeholder="e.g. Upgrade only affected packages without rebooting..."
                  className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
                />
              </div>

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowRemediateModal(false)}
                  className="px-4 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={launching || scopedCveIds.length === 0}
                  className="px-4 py-2 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white"
                >
                  {launching
                    ? 'Starting...'
                    : scopedByTarget.length > 1
                      ? `Start Rolling Wave (${scopedByTarget.length} targets)`
                      : 'Start AI Upgrade'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
