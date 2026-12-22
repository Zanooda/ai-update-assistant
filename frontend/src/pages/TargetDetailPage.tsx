import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  Bot,
  ChevronLeft,
  ChevronRight,
  DatabaseBackup,
  PackageSearch,
  RotateCcw,
  ShieldAlert,
  Trash2,
  Wrench,
} from 'lucide-react';
import { api } from '../api/client';
import { JumphostChainPill, SeverityBadge, StatusBadge, TargetTypeIcon } from '../components/Badges';
import { ResizableTh, useColumnWidths } from '../components/ResizableTable';
import { SortableTh, sortVulnerabilities, type SortDir, type VulnSortKey } from '../components/SortableHeader';
import { VulnCard, MobileSortBar } from '../components/VulnCards';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type {
  AutonomyMode,
  AutoRemediateSeverity,
  BackupRecord,
  SoftwareItem,
  Target,
  UpgradeJob,
  Vulnerability,
} from '../types';

export function TargetDetailPage() {
  const { targetId } = useParams<{ targetId: string }>();
  const navigate = useNavigate();
  const [target, setTarget] = useState<Target | null>(null);
  const [software, setSoftware] = useState<SoftwareItem[]>([]);
  const [vulns, setVulns] = useState<Vulnerability[]>([]);
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [jobs, setJobs] = useState<UpgradeJob[]>([]);
  const [jobsTotal, setJobsTotal] = useState(0);
  const [jobsPage, setJobsPage] = useState(1);
  const jobsPageSize = 10;
  const [deletingJobId, setDeletingJobId] = useState<string | null>(null);
  const [clearingCompletedJobs, setClearingCompletedJobs] = useState(false);
  const [tab, setTab] = useState<'cves' | 'software' | 'backups' | 'probes' | 'jobs'>('cves');
  const [swSearch, setSwSearch] = useState('');
  const [swObsoleteOnly, setSwObsoleteOnly] = useState(false);
  const [cveFixableOnly, setCveFixableOnly] = useState(true);
  const [cveKevOnly, setCveKevOnly] = useState(false);
  const [cveSeverity, setCveSeverity] = useState('');
  const [cveSearch, setCveSearch] = useState('');
  const [cveSortKey, setCveSortKey] = useState<VulnSortKey | null>(null);
  const [cveSortDir, setCveSortDir] = useState<SortDir>('asc');
  const [selectedFindingIds, setSelectedFindingIds] = useState<Set<string>>(new Set());

  const handleCveSort = (key: VulnSortKey) => {
    if (cveSortKey === key) {
      setCveSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setCveSortKey(key);
      setCveSortDir(key === 'severity' || key === 'fix_status' ? 'desc' : 'asc');
    }
  };

  const sortedVulns = useMemo(
    () => sortVulnerabilities(vulns, cveSortKey, cveSortDir),
    [vulns, cveSortKey, cveSortDir]
  );

  const {
    widths: cveColW,
    startResize: resizeCveCol,
    resetColumnWidth: resetCveCol,
  } = useColumnWidths('ua_col_widths_target_cves_v1', {
    cve_id: 210,
    severity: 110,
    k8s: 230,
    package_name: 280,
    fix_status: 220,
    source_engine: 90,
    summary: 340,
  });

  const {
    widths: swColW,
    startResize: resizeSwCol,
    resetColumnWidth: resetSwCol,
  } = useColumnWidths('ua_col_widths_target_sw_v1', {
    name: 380,
    type: 140,
    ecosystem: 140,
    installed: 200,
    available: 200,
  });
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Custom health probe form
  const [probeName, setProbeName] = useState('');
  const [probeType, setProbeType] = useState<'http' | 'command'>('http');
  const [probeUrl, setProbeUrl] = useState('https://');
  const [probeExpectedStatus, setProbeExpectedStatus] = useState('200');
  const [probeCommand, setProbeCommand] = useState('');

  // Launch AI Upgrade modal
  const [showUpgradeModal, setShowUpgradeModal] = useState(false);
  const [upgradeScope, setUpgradeScope] = useState<'selected' | 'filtered' | 'all' | 'obsolete'>('filtered');
  const [autonomyMode, setAutonomyMode] = useState<AutonomyMode>('plan_approval');
  const [requireBackup, setRequireBackup] = useState(false);
  const [instructions, setInstructions] = useState('');

  // Auto-Remediation Policy modal
  const [showPolicyModal, setShowPolicyModal] = useState(false);
  const [polEnabled, setPolEnabled] = useState(false);
  const [polMode, setPolMode] = useState<AutonomyMode>('plan_approval');
  const [polMinSev, setPolMinSev] = useState<AutoRemediateSeverity>('HIGH');
  const [polKevOnly, setPolKevOnly] = useState(false);
  const [polBackup, setPolBackup] = useState(false);
  const [polInstructions, setPolInstructions] = useState('');

  const loadVulns = async (
    fixable = cveFixableOnly,
    kev = cveKevOnly,
    sev = cveSeverity,
    search = cveSearch
  ) => {
    if (!targetId) return;
    const v = await api.listTargetVulns(targetId, {
      status: 'open',
      fixableOnly: fixable,
      kevOnly: kev,
      severity: sev || undefined,
      search: search.trim() || undefined,
    });
    setVulns(v);
  };

  const loadTargetJobs = async (pageNum = jobsPage) => {
    if (!targetId) return;
    const res = await api.listJobsPage({
      targetId,
      limit: jobsPageSize,
      offset: (pageNum - 1) * jobsPageSize,
    });
    if (res.items.length === 0 && res.total > 0 && pageNum > 1) {
      const nextPage = Math.max(1, Math.ceil(res.total / jobsPageSize));
      setJobsPage(nextPage);
      return;
    }
    setJobs(res.items);
    setJobsTotal(res.total);
  };

  const loadAll = async (silent = false) => {
    if (!targetId) return;
    try {
      const [t, sw, v, b, jPage] = await Promise.all([
        api.getTarget(targetId),
        api.listTargetSoftware(targetId),
        api.listTargetVulns(targetId, {
          status: 'open',
          fixableOnly: cveFixableOnly,
          kevOnly: cveKevOnly,
          severity: cveSeverity || undefined,
          search: cveSearch.trim() || undefined,
        }),
        api.listTargetBackups(targetId),
        api.listJobsPage({ targetId, limit: jobsPageSize, offset: (jobsPage - 1) * jobsPageSize }),
      ]);
      setTarget(t);
      if (!silent) {
        setAutonomyMode(
          t.autonomy_mode === 'interactive' || t.autonomy_mode === 'semi_autonomous' ? 'plan_approval' : t.autonomy_mode
        );
      }
      setSoftware(sw);
      setVulns(v);
      setBackups(b);
      setJobs(jPage.items);
      setJobsTotal(jPage.total);
    } catch (err: any) {
      if (!silent) setError(err.message);
    }
  };

  useEffect(() => {
    setJobsPage(1);
    loadAll(false);
  }, [targetId]);

  useEffect(() => {
    if (!targetId) return;
    loadTargetJobs(jobsPage).catch(() => {});
  }, [jobsPage]);

  useAutoRefresh(() => loadAll(true), 10000, {
    enabled: Boolean(targetId) && !showUpgradeModal && !showPolicyModal && !busy,
  });

  useEffect(() => {
    if (!targetId) return;
    const timer = setTimeout(() => {
      loadVulns(cveFixableOnly, cveKevOnly, cveSeverity, cveSearch).catch(() => {});
    }, 200);
    return () => clearTimeout(timer);
  }, [targetId, cveFixableOnly, cveKevOnly, cveSeverity, cveSearch]);

  const filteredFindingIds = vulns.map((v) => v.id);
  const filteredCveIds = Array.from(new Set(vulns.map((v) => v.cve_id)));
  const filteredPackages = Array.from(new Set(vulns.map((v) => v.package_name)));
  const selectedVulnRows = vulns.filter((v) => selectedFindingIds.has(v.id));
  const selectedUniqueCveIds = Array.from(new Set(selectedVulnRows.map((v) => v.cve_id)));
  const selectedPackages = Array.from(new Set(selectedVulnRows.map((v) => v.package_name)));
  const activeFilterTags: string[] = [];
  if (cveFixableOnly) activeFilterTags.push('Fixable only');
  if (cveKevOnly) activeFilterTags.push('KEV only');
  if (cveSeverity) activeFilterTags.push(`Severity: ${cveSeverity}`);
  if (cveSearch.trim()) activeFilterTags.push(`Search: "${cveSearch.trim()}"`);
  const hasExplicitFilter = cveKevOnly || Boolean(cveSeverity) || Boolean(cveSearch.trim());
  const hasAnyCveFilter = activeFilterTags.length > 0;
  const allFilteredSelected =
    filteredFindingIds.length > 0 && filteredFindingIds.every((id) => selectedFindingIds.has(id));

  const toggleSelectAllFiltered = () => {
    setSelectedFindingIds((prev) => {
      const next = new Set(prev);
      if (allFilteredSelected) {
        filteredFindingIds.forEach((id) => next.delete(id));
      } else {
        filteredFindingIds.forEach((id) => next.add(id));
      }
      return next;
    });
  };

  const openUpgradeModal = (forcedScope?: 'selected' | 'filtered' | 'all' | 'obsolete') => {
    if (forcedScope) {
      setUpgradeScope(forcedScope);
    } else if (selectedFindingIds.size > 0) {
      setUpgradeScope('selected');
    } else if (hasAnyCveFilter) {
      setUpgradeScope('filtered');
    } else {
      setUpgradeScope('all');
    }
    if (forcedScope !== 'obsolete') {
      setInstructions('');
    }
    setShowUpgradeModal(true);
  };

  const toggleFinding = (findingId: string) => {
    setSelectedFindingIds((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) next.delete(findingId);
      else next.add(findingId);
      return next;
    });
  };

  const runInventory = async () => {
    if (!targetId) return;
    setBusy('inventory');
    setError('');
    try {
      await api.collectInventory(targetId);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy('');
    }
  };

  const runScan = async () => {
    if (!targetId) return;
    setBusy('scan');
    setError('');
    setNotice('');
    try {
      const run = await api.scanTarget(targetId);
      await loadAll();
      const total = run.critical_count + run.high_count + run.medium_count + run.low_count + run.unknown_count;
      const engines = (run.scanner_engines_json || []).join(', ') || 'none';
      setNotice(
        `CVE scan completed (engines: ${engines}) — ${total} open finding(s): ${run.critical_count} Critical, ${run.high_count} High, ${run.medium_count} Medium, ${run.low_count} Low.`
      );
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy('');
    }
  };

  const runBackup = async () => {
    if (!targetId) return;
    setBusy('backup');
    setError('');
    try {
      await api.triggerBackup(targetId, [], 'Manual pre-maintenance snapshot', true);
      // Runs in the background (VM snapshots can exceed the proxy timeout); poll until it is done.
      for (let i = 0; i < 360; i++) {
        await new Promise((r) => setTimeout(r, 5000));
        const { running } = await api.backupRunning(targetId);
        if (!running) break;
      }
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy('');
    }
  };

  const handleRestore = async (backupId: string) => {
    if (!confirm('Restore this snapshot/backup on the target system?')) return;
    setBusy(`restore:${backupId}`);
    try {
      const res = await api.restoreBackup(backupId);
      alert(res.message);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy('');
    }
  };

  const handleDeleteBackup = async (b: BackupRecord) => {
    if (!confirm(`Delete backup "${b.snapshot_ref}" (${b.provider}) and remove it from the list?`)) return;
    setBusy(`delete-backup:${b.id}`);
    setError('');
    setNotice('');
    try {
      const res = await api.deleteBackup(b.id);
      setNotice(res.message || 'Backup deleted.');
      await loadAll();
    } catch (err: any) {
      if (confirm(`Remote deletion failed:\n${err.message}\n\nForce-remove this record from the list anyway?`)) {
        try {
          const res = await api.deleteBackup(b.id, true);
          setNotice(res.message || 'Backup record removed.');
          await loadAll();
        } catch (err2: any) {
          setError(err2.message);
        }
      } else {
        setError(err.message);
      }
    } finally {
      setBusy('');
    }
  };

  const launchAIUpgrade = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetId) return;
    const scopeFindingIds =
      upgradeScope === 'selected'
        ? Array.from(selectedFindingIds)
        : upgradeScope === 'filtered'
          ? filteredFindingIds
          : [];
    const scopeCveIds =
      upgradeScope === 'obsolete'
        ? ['__OBSOLETE_CLEANUP__']
        : upgradeScope === 'selected'
          ? selectedUniqueCveIds
          : upgradeScope === 'filtered'
            ? filteredCveIds
            : [];
    if (upgradeScope === 'filtered' && scopeCveIds.length === 0) {
      setError('No CVEs match the current filter. Adjust the filter or switch scope to "All open CVEs / Custom".');
      return;
    }
    setBusy('launch');
    try {
      const job = await api.createJob({
        target_id: targetId,
        cve_ids: scopeCveIds,
        finding_ids: scopeFindingIds,
        autonomy_mode: autonomyMode,
        require_backup: requireBackup,
        user_instructions: instructions,
      });
      navigate(`/jobs/${job.id}`);
    } catch (err: any) {
      setError(err.message);
      setBusy('');
    }
  };

  if (!target) {
    return <div className="text-sm text-slate-500">{error || 'Loading target details...'}</div>;
  }

  const handleAddProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetId) return;
    const nextProbe =
      probeType === 'http'
        ? { name: probeName.trim() || probeUrl, type: 'http' as const, url: probeUrl.trim(), expected_status: Number(probeExpectedStatus) || 200 }
        : { name: probeName.trim() || probeCommand, type: 'command' as const, command: probeCommand.trim() };
    const updatedProbes = [...(target.health_probes_json || []), nextProbe];
    await api.updateTarget(targetId, { health_probes: updatedProbes });
    setProbeName('');
    setProbeCommand('');
    await loadAll();
  };

  const handleDeleteProbe = async (idx: number) => {
    if (!targetId) return;
    const updatedProbes = (target.health_probes_json || []).filter((_, i) => i !== idx);
    await api.updateTarget(targetId, { health_probes: updatedProbes });
    await loadAll();
  };

  const openPolicyModal = () => {
    const ap = target.auto_remediate_policy_json || {};
    setPolEnabled(Boolean(ap.enabled));
    setPolMode((ap.autonomy_mode as AutonomyMode) || target.autonomy_mode || 'plan_approval');
    setPolMinSev((ap.min_severity as AutoRemediateSeverity) || 'HIGH');
    setPolKevOnly(Boolean(ap.kev_only));
    setPolBackup(Boolean(ap.require_backup));
    setPolInstructions(ap.user_instructions || '');
    setShowPolicyModal(true);
  };

  const saveAutoRemediatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetId) return;
    setBusy('policy');
    setError('');
    try {
      await api.updateTarget(targetId, {
        auto_remediate_policy: {
          enabled: polEnabled,
          autonomy_mode: polMode,
          min_severity: polMinSev,
          kev_only: polKevOnly,
          require_backup: polBackup,
          user_instructions: polInstructions.trim(),
        },
      });
      setShowPolicyModal(false);
      await loadAll();
      setNotice(
        polEnabled
          ? `Auto-remediation enabled (${polMode}, ≥${polMinSev}${polKevOnly ? ', KEV only' : ''}).`
          : 'Auto-remediation disabled for this target.'
      );
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy('');
    }
  };

  const filteredSoftware = software.filter((s) => {
    if (swObsoleteOnly && !s.metadata_json?.obsolete) return false;
    if (swSearch) {
      const q = swSearch.toLowerCase();
      const meta = s.metadata_json || {};
      const ns = String(meta.namespace || '').toLowerCase();
      const wl = String(meta.workload_name || '').toLowerCase();
      const pods = Array.isArray(meta.pod_names) ? meta.pod_names.join(' ').toLowerCase() : '';
      const artifactPath = String(meta.artifact_path || '').toLowerCase();
      const executable = String(meta.executable || '').toLowerCase();
      const runtime = String(meta.runtime || '').toLowerCase();
      const users = Array.isArray(meta.users) ? meta.users.join(' ').toLowerCase() : '';
      const pids = Array.isArray(meta.pids) ? meta.pids.join(' ') : '';
      const commands = Array.isArray(meta.commands) ? meta.commands.join(' ').toLowerCase() : '';
      const runningPids = Array.isArray(meta.running_pids) ? meta.running_pids.join(' ') : '';
      const runningUsers = Array.isArray(meta.running_users) ? meta.running_users.join(' ').toLowerCase() : '';
      const haystack = [
        s.name.toLowerCase(),
        ns,
        wl,
        pods,
        artifactPath,
        executable,
        runtime,
        users,
        pids,
        runningUsers,
        runningPids,
        commands,
      ].join('\n');
      if (!haystack.includes(q)) {
        return false;
      }
    }
    return true;
  });
  const obsoletePackages = software.filter((s) => s.metadata_json?.obsolete);
  const obsoleteCount = obsoletePackages.length;
  const showK8sCveCol = target.target_type === 'kubernetes' || vulns.some((v) => v.k8s_namespace || v.k8s_pod);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <Link to="/targets" className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-slate-900 mb-2">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Systems
          </Link>
          <div className="flex items-center gap-3 flex-wrap">
            <TargetTypeIcon type={target.target_type} className="w-6 h-6" />
            <h1 className="text-xl sm:text-2xl font-bold text-slate-900 break-all">{target.name}</h1>
            <StatusBadge status={target.status} />
            <button
              onClick={openPolicyModal}
              className={`text-xs px-2.5 py-1 rounded-full border font-medium transition-colors ${
                target.auto_remediate_policy_json?.enabled
                  ? 'bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border-emerald-200'
                  : 'bg-slate-50 hover:bg-slate-100 text-slate-600 border-line'
              }`}
              title="Configure automatic CVE remediation policy for this target"
            >
              {target.auto_remediate_policy_json?.enabled
                ? `Auto-Patch: ${target.auto_remediate_policy_json.autonomy_mode || 'plan_approval'} · ≥${target.auto_remediate_policy_json.min_severity || 'HIGH'}${target.auto_remediate_policy_json.kev_only ? ' · KEV' : ''}`
                : 'Auto-Patch: Off (Configure)'}
            </button>
            {target.target_type !== 'kubernetes' && (
              <button
                type="button"
                disabled={busy === 'toggle-reboot'}
                onClick={async () => {
                  if (!targetId) return;
                  const next = !target.allow_auto_reboot;
                  setBusy('toggle-reboot');
                  setError('');
                  try {
                    const updated = await api.updateTarget(targetId, { allow_auto_reboot: next });
                    setTarget(updated);
                    setNotice(
                      next
                        ? 'Pre-approved reboots enabled for this host.'
                        : 'Pre-approved reboots disabled — AI will ask before rebooting.'
                    );
                  } catch (err: any) {
                    setError(err.message);
                  } finally {
                    setBusy('');
                  }
                }}
                className={`text-xs px-2.5 py-1 rounded-full border font-medium transition-colors disabled:opacity-50 ${
                  target.allow_auto_reboot
                    ? 'bg-sky-50 hover:bg-sky-100 text-sky-800 border-sky-200'
                    : 'bg-slate-50 hover:bg-slate-100 text-slate-600 border-line'
                }`}
                title="Click to toggle whether the AI may reboot this host automatically when updates require a reboot"
              >
                {target.allow_auto_reboot ? 'Auto-Reboot: Pre-approved' : 'Auto-Reboot: Ask first'}
              </button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3 mt-1.5 text-xs text-slate-500">
            <span>{target.os_info_json.pretty_name || target.target_type}</span>
            <JumphostChainPill chain={target.jumphost_chain} targetLabel={target.name} />
          </div>
        </div>

        <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full sm:w-auto">
          <button
            onClick={runInventory}
            disabled={busy !== ''}
            className="px-3 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-300 flex items-center justify-center gap-1.5 min-h-11 sm:min-h-0"
          >
            <PackageSearch className="w-3.5 h-3.5" />
            {busy === 'inventory' ? 'Collecting...' : 'Collect Inventory'}
          </button>
          <button
            onClick={runScan}
            disabled={busy !== ''}
            className="px-3 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-300 flex items-center justify-center gap-1.5 min-h-11 sm:min-h-0"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            {busy === 'scan' ? 'Scanning...' : 'Scan CVEs'}
          </button>
          <button
            onClick={runBackup}
            disabled={busy !== ''}
            className="col-span-2 sm:col-span-1 px-3 py-2 rounded-lg bg-teal-50 hover:bg-teal-100 text-xs font-medium text-teal-800 border border-teal-200 flex items-center justify-center gap-1.5 min-h-11 sm:min-h-0"
          >
            <DatabaseBackup className="w-3.5 h-3.5" />
            {busy === 'backup' ? 'Snapshotting...' : 'Snapshot Now'}
          </button>
          <button
            onClick={() => openUpgradeModal()}
            className="col-span-2 sm:col-span-1 px-3.5 py-2 rounded-lg btn-primary text-xs font-semibold text-white flex items-center justify-center gap-1.5 min-h-11 sm:min-h-0"
          >
            <Wrench className="w-3.5 h-3.5" />
            AI Remediate (
            {selectedFindingIds.size > 0
              ? `${selectedFindingIds.size} selected`
              : hasExplicitFilter
                ? `${filteredCveIds.length} filtered`
                : cveFixableOnly
                  ? `${filteredCveIds.length} fixable`
                  : filteredCveIds.length > 0
                    ? `${filteredCveIds.length} open`
                    : 'All / Custom'}
            )
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">{error}</div>
      )}
      {notice && (
        <div className="p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 flex items-center justify-between gap-2">
          <span>{notice}</span>
          <button onClick={() => setNotice('')} className="text-emerald-700 hover:text-emerald-950 font-semibold">
            Dismiss
          </button>
        </div>
      )}

      {(target.os_info_json.reboot_required || (target.os_info_json.stale_services || []).length > 0) && (
        <div className="p-4 rounded-xl bg-amber-50 border border-amber-300 text-xs text-amber-950 space-y-1">
          {target.os_info_json.reboot_required && (
            <div>
              <strong>Reboot required:</strong>{' '}
              {(target.os_info_json.reboot_required_pkgs || []).join(', ') || 'Kernel or core libraries updated on disk.'}
            </div>
          )}
          {(target.os_info_json.stale_services || []).length > 0 && (
            <div>
              <strong>Services running outdated libraries in memory:</strong>{' '}
              <span className="font-mono">{(target.os_info_json.stale_services || []).join(', ')}</span>
            </div>
          )}
        </div>
      )}

      {/* Tabs */}
      <div className="flex gap-1 border-b border-line overflow-x-auto scrollbar-none -mx-4 px-4 sm:mx-0 sm:px-0 sm:flex-wrap">
        {[
          { id: 'cves', label: `Open CVEs (${vulns.length})` },
          { id: 'software', label: `Software Inventory (${software.length})` },
          { id: 'backups', label: `Snapshots & Backups (${backups.length})` },
          { id: 'probes', label: `Health Probes (${(target.health_probes_json || []).length})` },
          { id: 'jobs', label: `AI Upgrade Jobs (${jobsTotal})` },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id as any)}
            className={`shrink-0 whitespace-nowrap px-4 py-3 sm:py-2.5 text-xs font-semibold border-b-2 transition-colors ${
              tab === t.id
                ? 'border-blue-600 text-blue-700'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {tab === 'cves' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="inline-flex rounded-lg bg-surface border border-line p-0.5 text-xs">
              <button
                onClick={() => setCveFixableOnly(true)}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors ${
                  cveFixableOnly
                    ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                    : 'text-slate-600 hover:text-slate-900 border border-transparent'
                }`}
              >
                Fixable only
              </button>
              <button
                onClick={() => setCveFixableOnly(false)}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors ${
                  !cveFixableOnly
                    ? 'bg-ink text-white border border-ink'
                    : 'text-slate-600 hover:text-slate-900 border border-transparent'
                }`}
              >
                All (incl. unfixed)
              </button>
            </div>
            <label className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-50/70 border border-red-200 text-xs font-medium text-red-700">
              <input
                type="checkbox"
                checked={cveKevOnly}
                onChange={(e) => setCveKevOnly(e.target.checked)}
              />
              KEV only
            </label>
            <select
              value={cveSeverity}
              onChange={(e) => setCveSeverity(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="UNKNOWN">UNKNOWN</option>
            </select>
            <input
              value={cveSearch}
              onChange={(e) => setCveSearch(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadVulns(cveFixableOnly, cveKevOnly, cveSeverity, cveSearch)}
              placeholder={showK8sCveCol ? 'Search CVE, package, namespace, or pod...' : 'Search CVE or package...'}
              className="order-first sm:order-none w-full sm:w-auto sm:flex-1 sm:min-w-[200px] sm:max-w-sm px-3 py-2 sm:py-1.5 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
            />
            <button
              onClick={() => loadVulns(cveFixableOnly, cveKevOnly, cveSeverity, cveSearch)}
              className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300"
            >
              Filter
            </button>
          </div>

          {/* Phones: card list */}
          <div className="md:hidden space-y-2">
            <MobileSortBar
              options={[
                { key: 'severity', label: 'Severity' },
                { key: 'cve_id', label: 'CVE' },
                ...(showK8sCveCol ? [{ key: 'k8s' as const, label: 'Namespace / Pod' }] : []),
                { key: 'package_name', label: 'Package' },
                { key: 'fix_status', label: 'Fix status' },
              ]}
              sortKey={cveSortKey}
              sortDir={cveSortDir}
              onChange={(k, d) => {
                setCveSortKey(k);
                setCveSortDir(d);
              }}
              leading={
                <label className="flex items-center gap-2 px-3 py-2 rounded-lg bg-surface border border-slate-300 text-slate-700">
                  <input
                    type="checkbox"
                    checked={allFilteredSelected}
                    onChange={toggleSelectAllFiltered}
                    disabled={filteredCveIds.length === 0}
                  />
                  All ({filteredCveIds.length})
                </label>
              }
            />
            {sortedVulns.length === 0 ? (
              <div className="p-6 rounded-xl bg-surface border border-line text-center text-xs text-slate-500">
                {cveFixableOnly
                  ? 'No fixable CVEs found. Switch to "All (incl. unfixed)" to view advisories without a patch yet.'
                  : 'No open CVEs found. Run Collect Inventory followed by Scan CVEs.'}
              </div>
            ) : (
              <ul className="rounded-xl border border-line shadow-card divide-y divide-slate-200 overflow-hidden">
                {sortedVulns.map((v) => (
                  <VulnCard key={v.id} v={v} selected={selectedFindingIds.has(v.id)} onToggle={() => toggleFinding(v.id)} />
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
                  cveColW.cve_id +
                  cveColW.severity +
                  (showK8sCveCol ? cveColW.k8s : 0) +
                  cveColW.package_name +
                  cveColW.fix_status +
                  cveColW.source_engine +
                  cveColW.summary,
                minWidth: '100%',
              }}
            >
              <thead className="bg-slate-50 text-slate-600 border-b border-line">
                <tr>
                  <th className="p-3" style={{ width: 40 }}>
                    <input
                      type="checkbox"
                      checked={allFilteredSelected}
                      onChange={toggleSelectAllFiltered}
                      disabled={filteredCveIds.length === 0}
                      title="Select all matching CVEs"
                    />
                  </th>
                  <SortableTh
                    label="CVE / Advisory"
                    sortKey="cve_id"
                    activeKey={cveSortKey}
                    activeDir={cveSortDir}
                    onSort={handleCveSort}
                    width={cveColW.cve_id}
                    onResizeStart={(e) => resizeCveCol('cve_id', e)}
                    onResetWidth={() => resetCveCol('cve_id')}
                  />
                  <SortableTh
                    label="Severity"
                    sortKey="severity"
                    activeKey={cveSortKey}
                    activeDir={cveSortDir}
                    onSort={handleCveSort}
                    width={cveColW.severity}
                    onResizeStart={(e) => resizeCveCol('severity', e)}
                    onResetWidth={() => resetCveCol('severity')}
                  />
                  {showK8sCveCol && (
                    <SortableTh
                      label="Namespace / Pod"
                      sortKey="k8s"
                      activeKey={cveSortKey}
                      activeDir={cveSortDir}
                      onSort={handleCveSort}
                      width={cveColW.k8s}
                      onResizeStart={(e) => resizeCveCol('k8s', e)}
                      onResetWidth={() => resetCveCol('k8s')}
                    />
                  )}
                  <SortableTh
                    label="Package / Image"
                    sortKey="package_name"
                    activeKey={cveSortKey}
                    activeDir={cveSortDir}
                    onSort={handleCveSort}
                    width={cveColW.package_name}
                    onResizeStart={(e) => resizeCveCol('package_name', e)}
                    onResetWidth={() => resetCveCol('package_name')}
                  />
                  <SortableTh
                    label="Fix Status"
                    sortKey="fix_status"
                    activeKey={cveSortKey}
                    activeDir={cveSortDir}
                    onSort={handleCveSort}
                    width={cveColW.fix_status}
                    onResizeStart={(e) => resizeCveCol('fix_status', e)}
                    onResetWidth={() => resetCveCol('fix_status')}
                  />
                  <SortableTh
                    label="Engine"
                    sortKey="source_engine"
                    activeKey={cveSortKey}
                    activeDir={cveSortDir}
                    onSort={handleCveSort}
                    width={cveColW.source_engine}
                    onResizeStart={(e) => resizeCveCol('source_engine', e)}
                    onResetWidth={() => resetCveCol('source_engine')}
                  />
                  <ResizableTh
                    width={cveColW.summary}
                    onResizeStart={(e) => resizeCveCol('summary', e)}
                    onResetWidth={() => resetCveCol('summary')}
                  >
                    Summary
                  </ResizableTh>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {sortedVulns.length === 0 ? (
                  <tr>
                    <td colSpan={showK8sCveCol ? 8 : 7} className="p-8 text-center text-slate-500">
                      {cveFixableOnly
                        ? 'No fixable CVEs found. Toggle "All (incl. unfixed)" to view advisories without a distro patch yet.'
                        : 'No open CVEs found. Run Collect Inventory followed by Scan CVEs.'}
                    </td>
                  </tr>
                ) : (
                  sortedVulns.map((v) => {
                    const href = v.references_json[0] || `https://osv.dev/vulnerability/${v.cve_id}`;
                    const k8sList = v.k8s_workloads || [];
                    const k8sTooltip =
                      k8sList.length > 0
                        ? k8sList
                            .map((w) => `${w.namespace}/${w.pod}${w.workload ? ` (${w.workload})` : ''}`)
                            .join('\n')
                        : undefined;
                    return (
                      <tr key={v.id} className="hover:bg-slate-50">
                        <td className="p-3">
                          <input
                            type="checkbox"
                            checked={selectedFindingIds.has(v.id)}
                            onChange={() => toggleFinding(v.id)}
                          />
                        </td>
                        <td className="p-3 font-mono font-semibold whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <a
                              href={href}
                              target="_blank"
                              rel="noreferrer"
                              className="text-blue-700 hover:text-blue-900 underline decoration-blue-300"
                            >
                              {v.cve_id}
                            </a>
                            {v.is_kev && (
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-sans font-bold bg-red-600 text-white" title="CISA Known Exploited Vulnerability">
                                KEV
                              </span>
                            )}
                            {typeof v.epss_score === 'number' && v.epss_score >= 0.05 && (
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-sans bg-amber-50 text-amber-800 border border-amber-200">
                                EPSS {(v.epss_score * 100).toFixed(0)}%
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="p-3">
                          <SeverityBadge severity={v.severity} />
                        </td>
                        {showK8sCveCol && (
                          <td className="p-3 truncate" title={k8sTooltip}>
                            {v.k8s_namespace || v.k8s_pod ? (
                              <div className="inline-flex items-center gap-1.5 max-w-full overflow-hidden">
                                {v.k8s_namespace && (
                                  <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 font-mono text-[10px] font-semibold shrink-0">
                                    {v.k8s_namespace}
                                  </span>
                                )}
                                {v.k8s_pod && (
                                  <span className="font-mono text-slate-800 truncate">{v.k8s_pod}</span>
                                )}
                                {k8sList.length > 1 && (
                                  <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 border border-line text-[10px] font-sans shrink-0">
                                    +{k8sList.length - 1}
                                  </span>
                                )}
                              </div>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                        )}
                        <td className="p-3 font-mono text-slate-900 truncate" title={v.package_name}>
                          {v.package_name}
                        </td>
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
                        <td className="p-3 uppercase text-[10px] text-slate-500">{v.source_engine}</td>
                        <td className="p-3 text-slate-600 max-w-md truncate" title={v.summary}>
                          {v.summary || '—'}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'software' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              value={swSearch}
              onChange={(e) => setSwSearch(e.target.value)}
              placeholder="Filter packages, containers, Helm charts, lockfiles, running processes..."
              className="w-full max-w-md px-3.5 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
            />
            {obsoleteCount > 0 && (
              <>
                <label className="flex items-center gap-2 text-xs text-slate-700 px-3 py-2 rounded-lg bg-surface border border-slate-300">
                  <input
                    type="checkbox"
                    checked={swObsoleteOnly}
                    onChange={(e) => setSwObsoleteOnly(e.target.checked)}
                  />
                  Obsolete / leftover only ({obsoleteCount})
                </label>
                <button
                  onClick={() => {
                    setInstructions('Safely review and clean up obsolete/leftover local packages (e.g. old kernels or EOL libraries no longer needed by running services) without removing any actively required software.');
                    openUpgradeModal('obsolete');
                  }}
                  className="px-3 py-2 rounded-lg bg-amber-50 hover:bg-amber-100 text-xs font-medium text-amber-900 border border-amber-300"
                >
                  Clean up obsolete with AI
                </button>
              </>
            )}
          </div>
          <div className="rounded-xl bg-surface border border-line shadow-card overflow-x-auto">
            <table
              className="text-left text-xs table-fixed"
              style={{
                width: swColW.name + swColW.type + swColW.ecosystem + swColW.installed + swColW.available,
                minWidth: '100%',
              }}
            >
              <thead className="bg-slate-50 text-slate-600 border-b border-line">
                <tr>
                  <ResizableTh
                    width={swColW.name}
                    onResizeStart={(e) => resizeSwCol('name', e)}
                    onResetWidth={() => resetSwCol('name')}
                  >
                    Name
                  </ResizableTh>
                  <ResizableTh
                    width={swColW.type}
                    onResizeStart={(e) => resizeSwCol('type', e)}
                    onResetWidth={() => resetSwCol('type')}
                  >
                    Type
                  </ResizableTh>
                  <ResizableTh
                    width={swColW.ecosystem}
                    onResizeStart={(e) => resizeSwCol('ecosystem', e)}
                    onResetWidth={() => resetSwCol('ecosystem')}
                  >
                    Ecosystem
                  </ResizableTh>
                  <ResizableTh
                    width={swColW.installed}
                    onResizeStart={(e) => resizeSwCol('installed', e)}
                    onResetWidth={() => resetSwCol('installed')}
                  >
                    Installed Version
                  </ResizableTh>
                  <ResizableTh
                    width={swColW.available}
                    onResizeStart={(e) => resizeSwCol('available', e)}
                    onResetWidth={() => resetSwCol('available')}
                  >
                    Available Update
                  </ResizableTh>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredSoftware.slice(0, 250).map((s) => {
                  const swMeta = s.metadata_json || {};
                  const swNs = swMeta.namespace;
                  const swPods: string[] = Array.isArray(swMeta.pod_names) ? swMeta.pod_names : [];
                  const swPodLabel = swPods[0] || swMeta.workload_name || '';
                  const swRunningPids: number[] = Array.isArray(swMeta.running_pids) ? swMeta.running_pids : [];
                  const swRunningUsers: string[] = Array.isArray(swMeta.running_users) ? swMeta.running_users : [];
                  const swRunningTitle = swMeta.running
                    ? `Running${swRunningPids.length > 0 ? ` — PIDs: ${swRunningPids.join(', ')}` : ''}${swRunningUsers.length > 0 ? ` — Users: ${swRunningUsers.join(', ')}` : ''}`
                    : '';
                  const swProcPids: number[] = Array.isArray(swMeta.pids) ? swMeta.pids : [];
                  const swProcUsers: string[] = Array.isArray(swMeta.users) ? swMeta.users : [];
                  const swProcCommands: string[] = Array.isArray(swMeta.commands)
                    ? swMeta.commands.map(String)
                    : [];
                  const swArtifactPath = String(swMeta.artifact_path || '');
                  const swExecutable = String(swMeta.executable || '');
                  const swProcDetail = swArtifactPath || swExecutable || swProcCommands[0] || '';
                  const swProcTitle = [
                    swArtifactPath ? `Path: ${swArtifactPath}` : '',
                    swExecutable ? `Executable: ${swExecutable}` : '',
                    swProcCommands.length > 0 ? `Commands:\n${swProcCommands.join('\n')}` : '',
                    swProcUsers.length > 0 ? `Users: ${swProcUsers.join(', ')}` : '',
                  ]
                    .filter(Boolean)
                    .join('\n');
                  return (
                    <tr key={s.id} className="hover:bg-slate-50">
                      <td className="p-3 font-mono text-slate-900 overflow-hidden" title={s.name}>
                        <div className="truncate">
                          {s.name}
                          {swMeta.obsolete && (
                            <span className="ml-2 px-1.5 py-0.5 rounded text-[10px] font-sans bg-amber-50 text-amber-800 border border-amber-200">
                              obsolete
                            </span>
                          )}
                          {swMeta.running && (
                            <span
                              className="ml-2 px-1.5 py-0.5 rounded text-[10px] font-sans bg-emerald-50 text-emerald-800 border border-emerald-200"
                              title={swRunningTitle}
                            >
                              running
                            </span>
                          )}
                        </div>
                        {s.source_type === 'running_process' && (
                          <div
                            className="mt-1 flex items-center gap-1.5 text-[10px] overflow-hidden"
                            title={swProcTitle || undefined}
                          >
                            {swProcPids.slice(0, 2).map((pid) => (
                              <span
                                key={pid}
                                className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200 font-semibold shrink-0"
                              >
                                PID {pid}
                              </span>
                            ))}
                            {swProcPids.length > 2 && (
                              <span className="px-1 py-0.5 rounded bg-slate-100 text-slate-600 border border-line font-sans shrink-0">
                                +{swProcPids.length - 2}
                              </span>
                            )}
                            {swProcDetail && <span className="text-slate-600 truncate">{swProcDetail}</span>}
                          </div>
                        )}
                        {s.source_type === 'k8s_workload' && (swNs || swPodLabel) && (
                          <div className="mt-1 flex items-center gap-1.5 text-[10px] overflow-hidden" title={swPods.length > 0 ? swPods.join('\n') : undefined}>
                            {swNs && (
                              <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 font-semibold shrink-0">
                                {swNs}
                              </span>
                            )}
                            {swPodLabel && <span className="text-slate-600 truncate">{swPodLabel}</span>}
                            {swPods.length > 1 && (
                              <span className="px-1 py-0.5 rounded bg-slate-100 text-slate-600 border border-line font-sans shrink-0">
                                +{swPods.length - 1}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="p-3 text-slate-600 truncate">{s.source_type}</td>
                      <td className="p-3 text-slate-600 truncate">{s.ecosystem}</td>
                      <td className="p-3 font-mono text-slate-700 truncate" title={s.version}>{s.version}</td>
                      <td className="p-3 font-mono text-emerald-700 font-medium truncate" title={s.available_version || ''}>{s.available_version || '—'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'probes' && (
        <div className="space-y-4">
          <form onSubmit={handleAddProbe} className="p-4 rounded-xl bg-surface border border-line shadow-card space-y-3">
            <div className="text-xs font-semibold text-slate-900">Add Custom Post-Upgrade Health Probe</div>
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
              <input
                value={probeName}
                onChange={(e) => setProbeName(e.target.value)}
                placeholder="Probe name (e.g. Web Homepage)"
                className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
              />
              <select
                value={probeType}
                onChange={(e) => setProbeType(e.target.value as 'http' | 'command')}
                className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
              >
                <option value="http">HTTP Endpoint Check</option>
                <option value="command">Shell Command Check (exit 0)</option>
              </select>
              {probeType === 'http' ? (
                <>
                  <input
                    required
                    value={probeUrl}
                    onChange={(e) => setProbeUrl(e.target.value)}
                    placeholder="https://my-app.local/health"
                    className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-mono text-slate-900"
                  />
                  <div className="flex gap-2">
                    <input
                      value={probeExpectedStatus}
                      onChange={(e) => setProbeExpectedStatus(e.target.value)}
                      placeholder="200"
                      className="w-20 px-2.5 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-mono text-slate-900"
                    />
                    <button
                      type="submit"
                      className="flex-1 px-3 py-2 rounded-lg btn-primary text-xs font-semibold text-white"
                    >
                      Add
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <input
                    required
                    value={probeCommand}
                    onChange={(e) => setProbeCommand(e.target.value)}
                    placeholder="nginx -t && curl -sf http://127.0.0.1/"
                    className="sm:col-span-2 px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-mono text-slate-900"
                  />
                  <button
                    type="submit"
                    className="px-3 py-2 rounded-lg btn-primary text-xs font-semibold text-white"
                  >
                    Add Probe
                  </button>
                </>
              )}
            </div>
          </form>

          <div className="space-y-2">
            {(target.health_probes_json || []).length === 0 ? (
              <div className="p-8 rounded-xl bg-surface border border-line text-center text-xs text-slate-500">
                No custom probes configured yet. Add an HTTP or command probe to automatically validate application health after upgrades.
              </div>
            ) : (
              (target.health_probes_json || []).map((p, idx) => (
                <div key={idx} className="p-3.5 rounded-xl bg-surface border border-line flex items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="font-semibold text-slate-900">{p.name}</div>
                    <div className="font-mono text-slate-600 mt-0.5">
                      {p.type === 'http' ? `HTTP GET ${p.url} (expect ${p.expected_status || 200})` : `$ ${p.command}`}
                    </div>
                  </div>
                  <button
                    onClick={() => handleDeleteProbe(idx)}
                    className="px-2.5 py-1 rounded bg-surface hover:bg-red-50 text-red-600 border border-line"
                  >
                    Remove
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {tab === 'backups' && (
        <div className="space-y-3">
          {backups.length === 0 ? (
            <div className="p-8 rounded-xl bg-surface border border-line text-center text-xs text-slate-500">
              No snapshots or backups recorded for this target yet.
            </div>
          ) : (
            backups.map((b) => (
              <div key={b.id} className="p-4 rounded-xl bg-surface border border-line shadow-card flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-teal-800">{b.provider}</span>
                    <StatusBadge status={b.status} />
                    <span className="text-xs text-slate-500">{new Date(b.created_at).toLocaleString()}</span>
                  </div>
                  <div className="text-xs font-mono text-slate-800">Ref: {b.snapshot_ref}</div>
                  {b.rollback_instructions && (
                    <pre className="text-[11px] text-slate-700 bg-slate-50 border border-line p-2 rounded mt-1 whitespace-pre-wrap">
                      {b.rollback_instructions}
                    </pre>
                  )}
                  {b.error_message && <div className="text-xs text-red-600">{b.error_message}</div>}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {b.status === 'created' && (
                    <button
                      onClick={() => handleRestore(b.id)}
                      disabled={busy !== ''}
                      className="px-3 py-1.5 rounded-lg bg-amber-50 hover:bg-amber-100 text-xs font-medium text-amber-900 border border-amber-300 flex items-center gap-1.5"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      Restore
                    </button>
                  )}
                  <button
                    onClick={() => handleDeleteBackup(b)}
                    disabled={busy !== ''}
                    title="Delete snapshot/backup and remove from list"
                    className="px-3 py-1.5 rounded-lg bg-surface hover:bg-red-50 text-xs font-medium text-red-700 border border-red-200 flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    {busy === `delete-backup:${b.id}` ? 'Deleting...' : 'Delete'}
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {tab === 'jobs' && (
        <div className="space-y-3">
          {jobsTotal > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-slate-500">
                Showing {Math.min(jobsTotal, (jobsPage - 1) * jobsPageSize + 1)}–
                {Math.min(jobsTotal, (jobsPage - 1) * jobsPageSize + jobs.length)} of {jobsTotal} run
                {jobsTotal === 1 ? '' : 's'}
              </div>
              <button
                type="button"
                disabled={clearingCompletedJobs}
                onClick={async () => {
                  if (
                    !targetId ||
                    !confirm(
                      'Delete ALL completed upgrade runs for this target?\n\nPre-upgrade backups/snapshots are preserved.'
                    )
                  ) {
                    return;
                  }
                  setClearingCompletedJobs(true);
                  try {
                    const res = await api.deleteFinishedJobs({ status: 'completed', targetId });
                    setNotice(
                      res.deleted > 0
                        ? `Deleted ${res.deleted} completed upgrade run${res.deleted === 1 ? '' : 's'}.`
                        : 'No completed upgrade runs to delete for this target.'
                    );
                    await loadTargetJobs(jobsPage);
                  } catch (err: any) {
                    setError(err?.message || 'Failed to delete completed upgrade runs');
                  } finally {
                    setClearingCompletedJobs(false);
                  }
                }}
                className="px-2.5 py-1.5 rounded-lg bg-red-50 hover:bg-red-100 text-xs font-semibold text-red-700 border border-red-200 flex items-center gap-1.5 disabled:opacity-50"
              >
                <Trash2 className="w-3.5 h-3.5" />
                {clearingCompletedJobs ? 'Deleting...' : 'Delete Completed'}
              </button>
            </div>
          )}

          {jobs.length === 0 ? (
            <div className="p-8 rounded-xl bg-surface border border-line text-center text-xs text-slate-500">
              No AI upgrade jobs run on this target yet.
            </div>
          ) : (
            jobs.map((j) => {
              const canDelete = ['completed', 'failed', 'cancelled', 'rolled_back'].includes(j.status);
              return (
                <div
                  key={j.id}
                  className="p-4 rounded-xl bg-surface border border-line hover:border-blue-400 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <Link
                      to={`/jobs/${j.id}`}
                      className="flex items-center gap-2 text-sm font-medium text-slate-900 hover:text-blue-700 min-w-0 flex-1"
                    >
                      <Bot className="w-4 h-4 text-blue-600 shrink-0" />
                      <span className="truncate">
                        Job {j.id.slice(0, 8)} · {j.autonomy_mode}
                      </span>
                    </Link>
                    <div className="flex items-center gap-2">
                      <StatusBadge status={j.status} />
                      {canDelete && (
                        <button
                          type="button"
                          disabled={deletingJobId === j.id}
                          title="Delete this upgrade run (preserves backups)"
                          onClick={async () => {
                            if (
                              !confirm(
                                `Delete upgrade run #${j.id.slice(0, 8)}?\n\nPre-upgrade backups/snapshots are preserved.`
                              )
                            ) {
                              return;
                            }
                            setDeletingJobId(j.id);
                            try {
                              await api.deleteJob(j.id);
                              await loadTargetJobs(jobsPage);
                            } catch (err: any) {
                              setError(err?.message || 'Failed to delete upgrade run');
                            } finally {
                              setDeletingJobId(null);
                            }
                          }}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 hover:bg-red-50 border border-transparent hover:border-red-200 transition-colors disabled:opacity-50"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                  <Link
                    to={`/jobs/${j.id}`}
                    className="text-xs text-slate-500 mt-1 flex items-center justify-between gap-2"
                  >
                    <span className="truncate">
                      {j.selected_cves_json.length === 1 && j.selected_cves_json[0] === '__OBSOLETE_CLEANUP__'
                        ? 'Scope: Obsolete package cleanup'
                        : `Targeting ${j.selected_cves_json.length || 'all open'} CVE(s)`}
                      {j.error_message && <span className="text-red-600 ml-2">· {j.error_message}</span>}
                    </span>
                    <span className="shrink-0">{new Date(j.started_at).toLocaleString()}</span>
                  </Link>
                </div>
              );
            })
          )}

          {jobsTotal > jobsPageSize && (
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setJobsPage((p) => Math.max(1, p - 1))}
                disabled={jobsPage <= 1}
                className="px-2.5 py-1.5 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 border border-slate-300 flex items-center gap-1 disabled:opacity-40"
              >
                <ChevronLeft className="w-3.5 h-3.5" /> Previous
              </button>
              <span className="text-xs text-slate-600 px-1.5">
                Page {jobsPage} of {Math.max(1, Math.ceil(jobsTotal / jobsPageSize))}
              </span>
              <button
                type="button"
                onClick={() => setJobsPage((p) => Math.min(Math.ceil(jobsTotal / jobsPageSize), p + 1))}
                disabled={jobsPage >= Math.ceil(jobsTotal / jobsPageSize)}
                className="px-2.5 py-1.5 rounded-lg bg-surface hover:bg-slate-50 text-xs font-medium text-slate-700 border border-slate-300 flex items-center gap-1 disabled:opacity-40"
              >
                Next <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>
      )}

      {/* Launch AI Upgrade Modal */}
      {showUpgradeModal && (
        <div className="fixed inset-0 z-50 bg-black/50 lg:bg-black/40 lg:backdrop-blur-xs flex items-end sm:items-center justify-center sm:p-4 sm:pb-24 lg:pb-4 overflow-y-auto">
          <div className="w-full max-w-lg bg-surface border border-line rounded-t-2xl sm:rounded-2xl p-5 sm:p-6 pb-[max(1.25rem,env(safe-area-inset-bottom))] sm:pb-6 shadow-xl max-h-[92dvh] sm:max-h-none overflow-y-auto sm:overflow-visible sm:my-8">
            <h2 className="text-lg font-bold text-slate-900 mb-1 flex items-center gap-2">
              <Wrench className="w-5 h-5 text-blue-600" />
              {upgradeScope === 'obsolete' ? 'Clean Up Obsolete Packages with AI' : 'Launch AI Upgrade & Remediation'}
            </h2>
            <p className="text-xs text-slate-500 mb-3">
              Target: <span className="text-slate-900 font-semibold">{target.name}</span>
            </p>
            <div className="mb-4 p-3 rounded-lg bg-slate-50 border border-line space-y-2">
              <div className="text-xs font-semibold text-slate-800">
                {upgradeScope === 'obsolete' ? 'Cleanup Scope' : 'Remediation Scope'}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {obsoleteCount > 0 && (
                  <button
                    type="button"
                    onClick={() => setUpgradeScope('obsolete')}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium border transition-colors ${
                      upgradeScope === 'obsolete'
                        ? 'bg-amber-600 text-white border-amber-600'
                        : 'bg-surface text-amber-800 border-amber-300 hover:bg-amber-50'
                    }`}
                  >
                    Obsolete Packages Only ({obsoleteCount})
                  </button>
                )}
                {selectedFindingIds.size > 0 && (
                  <button
                    type="button"
                    onClick={() => setUpgradeScope('selected')}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium border transition-colors ${
                      upgradeScope === 'selected'
                        ? 'btn-primary text-white border-blue-600'
                        : 'bg-surface text-slate-700 border-slate-300 hover:bg-slate-100'
                    }`}
                  >
                    Selected Findings ({selectedFindingIds.size})
                  </button>
                )}
                {hasAnyCveFilter && (
                  <button
                    type="button"
                    onClick={() => setUpgradeScope('filtered')}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium border transition-colors ${
                      upgradeScope === 'filtered'
                        ? 'btn-primary text-white border-blue-600'
                        : 'bg-surface text-slate-700 border-slate-300 hover:bg-slate-100'
                    }`}
                  >
                    Filtered CVEs ({filteredCveIds.length})
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setUpgradeScope('all')}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium border transition-colors ${
                    upgradeScope === 'all'
                      ? 'bg-ink text-white border-ink'
                      : 'bg-surface text-slate-700 border-slate-300 hover:bg-slate-100'
                  }`}
                >
                  All open CVEs / Custom
                </button>
              </div>
              {upgradeScope === 'obsolete' && (
                <div className="text-[11px] text-slate-600 space-y-1 pt-1">
                  <div>
                    Focused strictly on reviewing and safely removing <strong>{obsoleteCount}</strong> obsolete/leftover
                    package(s) — will <strong>not</strong> remediate unrelated CVEs.
                  </div>
                  {obsoletePackages.length > 0 && (
                    <div className="font-mono text-slate-700">
                      {obsoletePackages.slice(0, 8).map((p) => p.name).join(', ')}
                      {obsoletePackages.length > 8 ? ` +${obsoletePackages.length - 8} more` : ''}
                    </div>
                  )}
                </div>
              )}
              {upgradeScope === 'filtered' && (
                <div className="text-[11px] text-slate-600 space-y-1.5 pt-1">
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
                  {filteredCveIds.length > 0 ? (
                    <div>
                      Will remediate <strong>{filteredCveIds.length}</strong> CVE(s) across{' '}
                      <strong>{filteredPackages.length}</strong> package(s):{' '}
                      <span className="font-mono text-slate-700">
                        {filteredPackages.slice(0, 6).join(', ')}
                        {filteredPackages.length > 6 ? ` +${filteredPackages.length - 6} more` : ''}
                      </span>
                    </div>
                  ) : (
                    <div className="text-amber-800 bg-amber-50 border border-amber-200 rounded px-2 py-1">
                      No CVEs match this filter. Adjust the filter or switch to "All open CVEs / Custom".
                    </div>
                  )}
                </div>
              )}
              {upgradeScope === 'selected' && (
                <div className="text-[11px] text-slate-600 space-y-1 pt-1">
                  <div>
                    Strictly scoped to <strong>{selectedFindingIds.size}</strong> selected finding(s) (
                    <strong>{selectedUniqueCveIds.length || selectedFindingIds.size}</strong> unique CVE(s)) across{' '}
                    <strong>{selectedPackages.length}</strong> package(s)/workload(s):
                  </div>
                  {selectedPackages.length > 0 && (
                    <div className="font-mono text-slate-700">
                      {selectedPackages.slice(0, 6).join(', ')}
                      {selectedPackages.length > 6 ? ` +${selectedPackages.length - 6} more` : ''}
                    </div>
                  )}
                </div>
              )}
              {upgradeScope === 'all' && (
                <div className="text-[11px] text-slate-600 pt-1">
                  Will consider all open CVEs on this target (or follow your custom instructions below).
                </div>
              )}
            </div>
            <form onSubmit={launchAIUpgrade} className="space-y-4">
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
                  <strong>Create pre-upgrade snapshot/backup</strong> (optional — off by default; blocks mutations if enabled and backup fails)
                </span>
              </label>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Additional Instructions for AI (optional)</label>
                <textarea
                  rows={3}
                  value={instructions}
                  onChange={(e) => setInstructions(e.target.value)}
                  placeholder="e.g. Avoid rebooting kernel during business hours; upgrade nginx Helm release with zero downtime..."
                  className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
                />
              </div>

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowUpgradeModal(false)}
                  className="px-4 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy === 'launch' || (upgradeScope === 'filtered' && filteredCveIds.length === 0)}
                  className="px-4 py-2 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white"
                >
                  {busy === 'launch' ? 'Starting...' : 'Start AI Upgrade'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Auto-Remediation Policy Modal */}
      {showPolicyModal && (
        <div className="fixed inset-0 z-50 bg-black/50 lg:bg-black/40 lg:backdrop-blur-xs flex items-end sm:items-center justify-center sm:p-4 sm:pb-24 lg:pb-4 overflow-y-auto">
          <div className="w-full max-w-lg bg-surface border border-line rounded-t-2xl sm:rounded-2xl p-5 sm:p-6 pb-[max(1.25rem,env(safe-area-inset-bottom))] sm:pb-6 shadow-xl max-h-[92dvh] sm:max-h-none overflow-y-auto sm:overflow-visible sm:my-8">
            <h2 className="text-lg font-bold text-slate-900 mb-1">
              Auto-Remediation Policy — {target.name}
            </h2>
            <p className="text-xs text-slate-500 mb-4">
              Automatically trigger an AI upgrade job when a scheduled or manual CVE scan discovers fixable CVEs on this target.
            </p>
            <form onSubmit={saveAutoRemediatePolicy} className="space-y-4">
              <label className="flex items-start gap-2.5 text-xs text-slate-800 p-3 rounded-lg bg-emerald-50/60 border border-emerald-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={polEnabled}
                  onChange={(e) => setPolEnabled(e.target.checked)}
                  className="mt-0.5"
                />
                <span>
                  <strong className="text-emerald-950">Enable automatic remediation for fixable CVEs</strong>
                  <span className="block text-[11px] text-slate-600 mt-0.5">
                    Never overlaps with an already running upgrade job, and skips identical failed CVE sets during a 6h cooldown.
                  </span>
                </span>
              </label>

              {polEnabled && (
                <div className="space-y-3.5">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Execution Approval Policy</label>
                    <select
                      value={polMode}
                      onChange={(e) => setPolMode(e.target.value as AutonomyMode)}
                      className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900"
                    >
                      <option value="plan_approval">Approve Plan First (notifies via Web &amp; Telegram)</option>
                      <option value="autonomous">Fully Auto-Approved (runs end-to-end automatically)</option>
                      <option value="interactive">Step-by-Step (approve every command)</option>
                    </select>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Minimum Fixable Severity</label>
                    <select
                      value={polMinSev}
                      onChange={(e) => setPolMinSev(e.target.value as AutoRemediateSeverity)}
                      className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900"
                    >
                      <option value="CRITICAL">CRITICAL only</option>
                      <option value="HIGH">HIGH &amp; CRITICAL</option>
                      <option value="MEDIUM">MEDIUM &amp; above</option>
                      <option value="LOW">LOW &amp; above</option>
                      <option value="ALL">All fixable CVEs</option>
                    </select>
                  </div>

                  <div className="space-y-2 text-xs text-slate-700">
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={polKevOnly}
                        onChange={(e) => setPolKevOnly(e.target.checked)}
                      />
                      <span>Trigger only for CISA KEV (actively exploited) CVEs</span>
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={polBackup}
                        onChange={(e) => setPolBackup(e.target.checked)}
                      />
                      <span>Require pre-upgrade snapshot/backup (off by default)</span>
                    </label>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Standing Instructions (optional)
                    </label>
                    <textarea
                      rows={2}
                      value={polInstructions}
                      onChange={(e) => setPolInstructions(e.target.value)}
                      placeholder="e.g. Avoid rebooting during business hours; preserve existing config files."
                      className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
                    />
                  </div>
                </div>
              )}

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowPolicyModal(false)}
                  className="px-4 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy === 'policy'}
                  className="px-4 py-2 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white"
                >
                  {busy === 'policy' ? 'Saving...' : 'Save Policy'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
