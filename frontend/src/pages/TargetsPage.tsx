import { Fragment, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  PackageSearch,
  Pencil,
  Plus,
  ScanSearch,
  ShieldAlert,
  Trash2,
  Wifi,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { JumphostChainPill, StatusBadge, TargetTypeIcon } from '../components/Badges';
import { ResizableTh, useColumnWidths } from '../components/ResizableTable';
import { SortableTh, sortTargets, type SortDir, type TargetSortKey } from '../components/SortableHeader';
import { SWEEP_PROGRESS_EVENT, SWEEP_STARTED_EVENT } from '../components/SweepProgressBar';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type {
  AutonomyMode,
  AutoRemediateSeverity,
  ConnectionTestResponse,
  Credential,
  SweepMode,
  Target,
  TargetType,
} from '../types';

export function TargetsPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [creds, setCreds] = useState<Credential[]>([]);
  const [showModal, setShowModal] = useState(false);
  const [editingTarget, setEditingTarget] = useState<Target | null>(null);
  const [showImportModal, setShowImportModal] = useState(false);
  const [importFormat, setImportFormat] = useState<'ssh_config' | 'ansible'>('ssh_config');
  const [importContent, setImportContent] = useState('');
  const [importCredId, setImportCredId] = useState('');
  const [importMsg, setImportMsg] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ConnectionTestResponse>>({});
  const [error, setError] = useState('');
  const [sweepRunning, setSweepRunning] = useState(false);
  const [sweepStarting, setSweepStarting] = useState<SweepMode | null>(null);

  // Sort state (persisted per browser)
  const [sortKey, setSortKey] = useState<TargetSortKey>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem('ua_targets_sort_v1') || 'null');
      if (saved && ['name', 'software_count', 'fixable', 'unfixed', 'total_cves'].includes(saved.key)) {
        return saved.key as TargetSortKey;
      }
    } catch {
      // ignore storage errors
    }
    return 'name';
  });
  const [sortDir, setSortDir] = useState<SortDir>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem('ua_targets_sort_v1') || 'null');
      if (saved && (saved.dir === 'asc' || saved.dir === 'desc')) {
        return saved.dir as SortDir;
      }
    } catch {
      // ignore storage errors
    }
    return 'asc';
  });

  const handleSort = (key: TargetSortKey) => {
    const nextDir: SortDir = sortKey === key ? (sortDir === 'asc' ? 'desc' : 'asc') : key === 'name' ? 'asc' : 'desc';
    setSortKey(key);
    setSortDir(nextDir);
    try {
      localStorage.setItem('ua_targets_sort_v1', JSON.stringify({ key, dir: nextDir }));
    } catch {
      // ignore storage errors
    }
  };

  const sortedTargets = useMemo(() => sortTargets(targets, sortKey, sortDir), [targets, sortKey, sortDir]);

  // Form state
  const [name, setName] = useState('');
  const [targetType, setTargetType] = useState<TargetType>('linux_ssh');
  const [description, setDescription] = useState('');
  const [credentialId, setCredentialId] = useState('');
  const [jumphostId, setJumphostId] = useState('');
  const [host, setHost] = useState('');
  const [port, setPort] = useState('22');
  const [username, setUsername] = useState('');
  const [k8sMode, setK8sMode] = useState('direct');
  const [bastionKubePath, setBastionKubePath] = useState('');
  const [autonomyMode, setAutonomyMode] = useState<AutonomyMode>('plan_approval');
  const [allowAutoReboot, setAllowAutoReboot] = useState(false);
  const [tags, setTags] = useState('');

  // Auto-remediation policy state
  const [autoRemEnabled, setAutoRemEnabled] = useState(false);
  const [autoRemMode, setAutoRemMode] = useState<AutonomyMode>('plan_approval');
  const [autoRemMinSev, setAutoRemMinSev] = useState<AutoRemediateSeverity>('HIGH');
  const [autoRemKevOnly, setAutoRemKevOnly] = useState(false);
  const [autoRemBackup, setAutoRemBackup] = useState(false);
  const [autoRemInstructions, setAutoRemInstructions] = useState('');

  // Optional Hypervisor VM link
  const [hyperCredId, setHyperCredId] = useState('');
  const [pveNode, setPveNode] = useState('pve');
  const [pveVmid, setPveVmid] = useState('');
  const [pveVmType, setPveVmType] = useState('qemu');
  const [hetznerServerId, setHetznerServerId] = useState('');
  const [kvNamespace, setKvNamespace] = useState('');
  const [kvVmName, setKvVmName] = useState('');

  const load = async (silent = false) => {
    try {
      const [t, c, sw] = await Promise.all([
        api.listTargets(),
        api.listCredentials(),
        api.getSweepStatus().catch(() => null),
      ]);
      setTargets(t);
      setCreds(c);
      if (sw) setSweepRunning(sw.is_running);
    } catch (err: any) {
      if (!silent) setError(err.message);
    }
  };

  useEffect(() => {
    load(false);
  }, []);

  useAutoRefresh(() => load(true), 10000, { enabled: !showModal && !showImportModal && busyId === null });

  // Refresh the table whenever the fleet sweep finishes a host (or the whole run).
  useEffect(() => {
    const onProgress = () => void load(true);
    window.addEventListener(SWEEP_PROGRESS_EVENT, onProgress);
    return () => window.removeEventListener(SWEEP_PROGRESS_EVENT, onProgress);
  }, []);

  const startSweep = async (mode: SweepMode) => {
    setSweepStarting(mode);
    setError('');
    try {
      const res = await api.runFleetSweep(mode);
      if (!res.started) setError(res.message);
      setSweepRunning(true);
      window.dispatchEvent(new Event(SWEEP_STARTED_EVENT));
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSweepStarting(null);
    }
  };

  const sshCreds = creds.filter((c) => c.kind === 'ssh');
  const hyperCreds = creds.filter((c) => c.kind === 'hypervisor_proxmox' || c.kind === 'hypervisor_hetzner' || c.kind === 'kubeconfig');
  const selectedHyperCred = hyperCreds.find((c) => c.id === hyperCredId);

  const primaryCredChoices =
    targetType === 'kubernetes'
      ? creds.filter((c) => c.kind === 'kubeconfig' || c.kind === 'ssh')
      : sshCreds;

  const openCreateModal = () => {
    setEditingTarget(null);
    setName('');
    setTargetType('linux_ssh');
    setDescription('');
    setCredentialId('');
    setJumphostId('');
    setHost('');
    setPort('22');
    setUsername('');
    setK8sMode('direct');
    setBastionKubePath('');
    setAutonomyMode('plan_approval');
    setAllowAutoReboot(false);
    setTags('');
    setAutoRemEnabled(false);
    setAutoRemMode('plan_approval');
    setAutoRemMinSev('HIGH');
    setAutoRemKevOnly(false);
    setAutoRemBackup(false);
    setAutoRemInstructions('');
    setHyperCredId('');
    setPveNode('pve');
    setPveVmid('');
    setPveVmType('qemu');
    setHetznerServerId('');
    setShowModal(true);
  };

  const openEditModal = (t: Target) => {
    setEditingTarget(t);
    setName(t.name);
    setTargetType(t.target_type);
    setDescription(t.description || '');
    setCredentialId(t.credential_id || '');
    setJumphostId(t.jumphost_credential_id || '');
    setHost(t.connection_config_json?.host || '');
    setPort(String(t.connection_config_json?.port || 22));
    setUsername(t.connection_config_json?.username || '');
    setK8sMode(t.connection_config_json?.k8s_mode || 'direct');
    setBastionKubePath(t.connection_config_json?.bastion_kubeconfig_path || '');
    setAutonomyMode(t.autonomy_mode);
    setAllowAutoReboot(Boolean(t.allow_auto_reboot));
    setTags((t.tags_json || []).join(', '));
    const ap = t.auto_remediate_policy_json || {};
    setAutoRemEnabled(Boolean(ap.enabled));
    setAutoRemMode((ap.autonomy_mode as AutonomyMode) || t.autonomy_mode || 'plan_approval');
    setAutoRemMinSev((ap.min_severity as AutoRemediateSeverity) || 'HIGH');
    setAutoRemKevOnly(Boolean(ap.kev_only));
    setAutoRemBackup(Boolean(ap.require_backup));
    setAutoRemInstructions(ap.user_instructions || '');
    setHyperCredId(t.hypervisor_credential_id || '');
    setPveNode(t.hypervisor_config_json?.node || 'pve');
    setPveVmid(t.hypervisor_config_json?.vmid || '');
    setPveVmType(t.hypervisor_config_json?.vm_type || 'qemu');
    setHetznerServerId(t.hypervisor_config_json?.server_id || '');
    setKvNamespace(t.hypervisor_config_json?.namespace || '');
    setKvVmName(t.hypervisor_config_json?.vm_name || '');
    setShowModal(true);
  };

  const handleSaveTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    // Keep settings the form does not manage (e.g. velero_fs_backup); only the fields below are rewritten.
    const formConnKeys = ['host', 'port', 'username', 'k8s_mode', 'bastion_kubeconfig_path'];
    const connection_config: Record<string, any> = Object.fromEntries(
      Object.entries(editingTarget?.connection_config_json || {}).filter(([k]) => !formConnKeys.includes(k))
    );
    if (targetType === 'linux_ssh' || targetType === 'docker_host') {
      if (host.trim()) connection_config.host = host.trim();
      if (port.trim()) connection_config.port = Number(port) || 22;
      if (username.trim()) connection_config.username = username.trim();
    } else if (targetType === 'kubernetes') {
      connection_config.k8s_mode = k8sMode;
      if (bastionKubePath.trim()) connection_config.bastion_kubeconfig_path = bastionKubePath.trim();
      if (host.trim()) connection_config.host = host.trim();
    }

    let hypervisor_config: Record<string, any> = {};
    if (selectedHyperCred?.kind === 'hypervisor_proxmox') {
      hypervisor_config = { provider: 'proxmox', node: pveNode, vmid: pveVmid, vm_type: pveVmType };
    } else if (selectedHyperCred?.kind === 'hypervisor_hetzner') {
      hypervisor_config = { provider: 'hetzner', server_id: hetznerServerId };
    } else if (selectedHyperCred?.kind === 'kubeconfig') {
      hypervisor_config = { provider: 'kubevirt', namespace: kvNamespace.trim(), vm_name: kvVmName.trim() };
    }
    // Keep extra provider settings (e.g. timeout_sec) when the provider stays the same.
    const prevHyper = editingTarget?.hypervisor_config_json || {};
    if (hypervisor_config.provider && prevHyper.provider === hypervisor_config.provider) {
      hypervisor_config = { ...prevHyper, ...hypervisor_config };
    }

    const parsedTags = tags
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean);

    const auto_remediate_policy = {
      enabled: autoRemEnabled,
      autonomy_mode: autoRemMode,
      min_severity: autoRemMinSev,
      kev_only: autoRemKevOnly,
      require_backup: autoRemBackup,
      user_instructions: autoRemInstructions.trim(),
    };

    try {
      if (editingTarget) {
        await api.updateTarget(editingTarget.id, {
          name: name.trim(),
          description: description.trim(),
          credential_id: credentialId || null,
          jumphost_credential_id: jumphostId || null,
          clear_jumphost: !jumphostId,
          connection_config,
          hypervisor_credential_id: hyperCredId || null,
          clear_hypervisor: !hyperCredId,
          hypervisor_config,
          autonomy_mode: autonomyMode,
          allow_auto_reboot: targetType !== 'kubernetes' && allowAutoReboot,
          auto_remediate_policy,
          tags: parsedTags,
        });
      } else {
        await api.createTarget({
          name: name.trim(),
          target_type: targetType,
          description: description.trim(),
          credential_id: credentialId || null,
          jumphost_credential_id: jumphostId || null,
          connection_config,
          hypervisor_credential_id: hyperCredId || null,
          hypervisor_config,
          autonomy_mode: autonomyMode,
          allow_auto_reboot: targetType !== 'kubernetes' && allowAutoReboot,
          auto_remediate_policy,
          tags: parsedTags,
        });
      }
      setShowModal(false);
      setEditingTarget(null);
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleAction = async (id: string, action: 'test' | 'inventory' | 'scan') => {
    setBusyId(`${id}:${action}`);
    setError('');
    try {
      if (action === 'test') {
        const res = await api.testTarget(id);
        setTestResults((p) => ({ ...p, [id]: res }));
      } else if (action === 'inventory') {
        await api.collectInventory(id);
      } else {
        await api.scanTarget(id);
      }
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Remove this target and its inventory/CVE history?')) return;
    setBusyId(`${id}:delete`);
    try {
      await api.deleteTarget(id);
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setImportMsg('');
    try {
      const res = await api.importTargets({
        format: importFormat,
        content: importContent,
        default_credential_id: importCredId || null,
        autonomy_mode: 'plan_approval',
      });
      setImportMsg(`Imported ${res.created_count} target(s)${res.skipped_count ? ` (${res.skipped_count} skipped as duplicates)` : ''}.`);
      setImportContent('');
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const {
    widths: colW,
    startResize: resizeCol,
    resetColumnWidth: resetCol,
  } = useColumnWidths('ua_col_widths_targets_v1', {
    system: 420,
    pkgs: 75,
    fixable: 230,
    unfixed: 190,
    actions: 310,
  });

  const typeLabel = (t: TargetType) =>
    t === 'kubernetes' ? 'Kubernetes' : t === 'docker_host' ? 'Docker Host' : 'Linux SSH';

  const inputCls =
    'w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900 focus:outline-none focus:border-blue-600';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Systems & Targets</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Linux hosts, Docker hosts, and Kubernetes/Helm clusters — direct or via SSH jumphosts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {targets.length > 0 && (
            <div
              role="group"
              aria-label="Run on all targets"
              className="inline-flex rounded-lg border border-slate-300 bg-surface overflow-hidden divide-x divide-slate-300"
            >
              {(
                [
                  { mode: 'inventory', label: 'Inventory all', title: 'Re-collect the software inventory of every target', Icon: PackageSearch },
                  { mode: 'scan', label: 'Scan all', title: 'Run a CVE scan on every target', Icon: ShieldAlert },
                  { mode: 'all', label: 'Inventory + scan all', title: 'Re-collect inventory, then CVE-scan every target', Icon: ScanSearch },
                ] as const
              ).map(({ mode, label, title, Icon }) => (
                <button
                  key={mode}
                  onClick={() => startSweep(mode)}
                  disabled={sweepRunning || sweepStarting !== null}
                  title={sweepRunning ? 'A fleet sweep is already running' : title}
                  className="px-3 py-1.5 min-h-11 sm:min-h-0 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-45 disabled:cursor-not-allowed flex items-center gap-1.5"
                >
                  <Icon className={`w-3.5 h-3.5 ${sweepStarting === mode ? 'animate-spin' : ''}`} />
                  {label}
                </button>
              ))}
            </div>
          )}
          <button
            onClick={() => {
              setImportMsg('');
              setShowImportModal(true);
            }}
            className="px-3 py-1.5 min-h-11 sm:min-h-0 rounded-lg bg-surface hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-300"
          >
            Import SSH / Ansible
          </button>
          <button
            onClick={openCreateModal}
            className="px-3.5 py-1.5 min-h-11 sm:min-h-0 rounded-lg btn-primary text-xs font-semibold text-white flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" />
            Add Target
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">{error}</div>
      )}

      {targets.length === 0 ? (
        <div className="p-8 rounded-xl bg-surface border border-line text-center text-sm text-slate-500">
          No targets configured yet. Click <span className="text-slate-900 font-semibold">Add Target</span> to connect your first server, Docker host, or Kubernetes cluster.
        </div>
      ) : (
        <>
        {/* Phones and the unfolded Duo: sort bar + one card per system */}
        <div className="md:hidden flex items-center gap-1.5 overflow-x-auto pb-1">
          <span className="text-[11px] text-slate-500 shrink-0 mr-0.5">Sort:</span>
          {(
            [
              { key: 'name', label: 'Name' },
              { key: 'fixable', label: 'Fixable CVEs' },
              { key: 'unfixed', label: 'Unfixed CVEs' },
              { key: 'total_cves', label: 'Total CVEs' },
              { key: 'software_count', label: 'PKGs' },
            ] as const
          ).map((opt) => {
            const active = sortKey === opt.key;
            return (
              <button
                key={opt.key}
                type="button"
                onClick={() => handleSort(opt.key)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border inline-flex items-center gap-1 shrink-0 transition-colors ${
                  active
                    ? 'bg-blue-50 text-blue-700 border-blue-300'
                    : 'bg-surface text-slate-600 border-line hover:bg-slate-50'
                }`}
              >
                {opt.label}
                {active && (sortDir === 'asc' ? <ArrowUp className="w-3 h-3" /> : <ArrowDown className="w-3 h-3" />)}
              </button>
            );
          })}
        </div>

        <ul className="md:hidden space-y-3">
          {sortedTargets.map((t) => {
            const tr = testResults[t.id];
            const openTotal = Object.values(t.vuln_counts || {}).reduce((a, b) => a + b, 0);
            const fx = t.fixable_vuln_counts || {};
            const fixableTotal = Object.values(fx).reduce((a, b) => a + b, 0);
            const unfixedTotal = Math.max(0, openTotal - fixableTotal);
            const sev = (counts: Record<string, number>, minus?: Record<string, number>) =>
              (['CRITICAL', 'HIGH', 'MEDIUM'] as const).map((k) => Math.max(0, (counts[k] || 0) - (minus?.[k] || 0)));
            const [fC, fH, fM] = sev(fx);
            const [uC, uH, uM] = sev(t.vuln_counts || {}, fx);
            const busy = (a: string) => busyId === `${t.id}:${a}`;
            const btn =
              'min-h-11 px-3 rounded-lg text-xs font-medium border inline-flex items-center justify-center gap-1.5 transition-colors disabled:opacity-50';
            return (
              <li key={t.id} className="rounded-xl bg-surface border border-line shadow-card overflow-hidden">
                <Link to={`/targets/${t.id}`} className="block p-4 active:bg-slate-50 transition-colors">
                  <div className="flex items-start gap-3">
                    <div className="w-6 h-10 flex items-center justify-center shrink-0">
                      <TargetTypeIcon type={t.target_type} className="w-5 h-5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-semibold text-base text-slate-900 break-all">{t.name}</span>
                        <StatusBadge status={t.status} />
                        {t.auto_remediate_policy_json?.enabled && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200 font-medium">
                            Auto-Patch ≥{t.auto_remediate_policy_json.min_severity || 'HIGH'}
                          </span>
                        )}
                        {t.allow_auto_reboot && (
                          <span
                            className="text-[10px] px-1.5 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 font-medium"
                            title="AI is pre-authorized to reboot this host when required (e.g. kernel updates)"
                          >
                            Auto-Reboot
                          </span>
                        )}
                        {t.os_info_json.reboot_required && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-300 font-medium">
                            Reboot
                          </span>
                        )}
                        {Number(t.os_info_json.obsolete_count || 0) > 0 && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 border border-line">
                            {t.os_info_json.obsolete_count} obsolete
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 text-xs text-slate-500 flex flex-wrap items-center gap-x-2">
                        <span>{t.os_info_json.pretty_name || t.connection_config_json.host || 'Not inventoried yet'}</span>
                        {t.hypervisor_credential_id && (
                          <span className="text-teal-700 font-medium">Snap: {t.hypervisor_config_json.provider}</span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="mt-3 grid grid-cols-3 gap-2 text-center">
                    <div className="rounded-lg bg-slate-50 border border-line py-2">
                      <div className="font-mono text-base font-semibold text-slate-800">{t.software_count}</div>
                      <div className="text-[11px] text-slate-500">Packages</div>
                    </div>
                    <div
                      className={`rounded-lg border py-2 ${
                        fixableTotal > 0 ? 'bg-emerald-50/70 border-emerald-200' : 'bg-slate-50 border-line'
                      }`}
                    >
                      <div className={`font-mono text-base font-semibold ${fixableTotal > 0 ? 'text-emerald-800' : 'text-slate-400'}`}>
                        {fixableTotal}
                      </div>
                      <div className="text-[11px] text-slate-500">Fixable</div>
                      {fixableTotal > 0 && (
                        <div className="mt-0.5 font-mono text-[10px] space-x-1">
                          <span className={fC ? 'text-red-700' : 'text-slate-400'}>C{fC}</span>
                          <span className={fH ? 'text-orange-700' : 'text-slate-400'}>H{fH}</span>
                          <span className={fM ? 'text-amber-700' : 'text-slate-400'}>M{fM}</span>
                        </div>
                      )}
                    </div>
                    <div className="rounded-lg bg-slate-50 border border-line py-2">
                      <div className="font-mono text-base font-semibold text-slate-600">{unfixedTotal}</div>
                      <div className="text-[11px] text-slate-500">No fix yet</div>
                      {unfixedTotal > 0 && (
                        <div className="mt-0.5 font-mono text-[10px] text-slate-500 space-x-1">
                          <span>C{uC}</span>
                          <span>H{uH}</span>
                          <span>M{uM}</span>
                        </div>
                      )}
                    </div>
                  </div>
                </Link>

                <div className="px-4 pb-4 grid grid-cols-[1fr_1fr_1fr_auto_auto] gap-2">
                  <button
                    onClick={() => handleAction(t.id, 'test')}
                    disabled={busyId !== null}
                    className={`${btn} bg-surface text-slate-700 border-slate-300 active:bg-slate-100`}
                  >
                    <Wifi className="w-3.5 h-3.5" />
                    {busy('test') ? '…' : 'Test'}
                  </button>
                  <button
                    onClick={() => handleAction(t.id, 'inventory')}
                    disabled={busyId !== null}
                    className={`${btn} bg-surface text-slate-700 border-slate-300 active:bg-slate-100`}
                  >
                    <PackageSearch className="w-3.5 h-3.5" />
                    {busy('inventory') ? '…' : 'Inventory'}
                  </button>
                  <button
                    onClick={() => handleAction(t.id, 'scan')}
                    disabled={busyId !== null}
                    className={`${btn} bg-blue-50 text-blue-700 border-blue-200 active:bg-blue-100`}
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    {busy('scan') ? '…' : 'Scan'}
                  </button>
                  <button
                    onClick={() => openEditModal(t)}
                    aria-label={`Edit ${t.name}`}
                    className={`${btn} w-11 px-0 bg-surface text-slate-500 border-slate-300 active:bg-slate-100`}
                  >
                    <Pencil className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => handleDelete(t.id)}
                    disabled={busy('delete')}
                    aria-label={`Delete ${t.name}`}
                    className={`${btn} w-11 px-0 bg-surface text-slate-400 border-slate-300 active:bg-red-50 active:text-red-600`}
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>

                {tr && (
                  <div
                    className={`mx-4 mb-4 px-3 py-2 rounded-lg text-xs border ${
                      tr.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-red-50 border-red-200 text-red-700'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-medium">
                      {tr.ok ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                      {tr.message} {tr.latency_ms ? `(${tr.latency_ms}ms)` : ''}
                    </div>
                  </div>
                )}
              </li>
            );
          })}
        </ul>

        <div className="hidden md:block rounded-xl bg-surface border border-line shadow-card overflow-x-auto">
          <table
            className="text-left text-xs table-fixed"
            style={{
              width: colW.system + colW.pkgs + colW.fixable + colW.unfixed + colW.actions,
              minWidth: '100%',
            }}
          >
            <thead className="bg-slate-50 text-slate-600 border-b border-line">
              <tr>
                <SortableTh
                  label="System"
                  sortKey="name"
                  activeKey={sortKey}
                  activeDir={sortDir}
                  onSort={handleSort}
                  width={colW.system}
                  onResizeStart={(e) => resizeCol('system', e)}
                  onResetWidth={() => resetCol('system')}
                  className="px-3 py-2.5"
                />
                <SortableTh
                  label="PKGs"
                  sortKey="software_count"
                  activeKey={sortKey}
                  activeDir={sortDir}
                  onSort={handleSort}
                  width={colW.pkgs}
                  onResizeStart={(e) => resizeCol('pkgs', e)}
                  onResetWidth={() => resetCol('pkgs')}
                  className="px-3 py-2.5 text-right"
                />
                <SortableTh
                  label="Fixable CVEs"
                  sortKey="fixable"
                  activeKey={sortKey}
                  activeDir={sortDir}
                  onSort={handleSort}
                  width={colW.fixable}
                  onResizeStart={(e) => resizeCol('fixable', e)}
                  onResetWidth={() => resetCol('fixable')}
                  className="px-3 py-2.5"
                />
                <SortableTh
                  label="Unfixed CVEs"
                  sortKey="unfixed"
                  activeKey={sortKey}
                  activeDir={sortDir}
                  onSort={handleSort}
                  width={colW.unfixed}
                  onResizeStart={(e) => resizeCol('unfixed', e)}
                  onResetWidth={() => resetCol('unfixed')}
                  className="px-3 py-2.5"
                />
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
              {sortedTargets.map((t) => {
                const tr = testResults[t.id];
                const openTotal = Object.values(t.vuln_counts || {}).reduce((a, b) => a + b, 0);
                const fx = t.fixable_vuln_counts || {};
                const fxCrit = fx.CRITICAL || 0;
                const fxHigh = fx.HIGH || 0;
                const fxMed = fx.MEDIUM || 0;
                const fxLow = fx.LOW || 0;
                const fixableTotal = Object.values(fx).reduce((a, b) => a + b, 0);

                const ufCrit = Math.max(0, (t.vuln_counts.CRITICAL || 0) - fxCrit);
                const ufHigh = Math.max(0, (t.vuln_counts.HIGH || 0) - fxHigh);
                const ufMed = Math.max(0, (t.vuln_counts.MEDIUM || 0) - fxMed);
                const ufLow = Math.max(0, (t.vuln_counts.LOW || 0) - fxLow);
                const unfixedTotal = Math.max(0, openTotal - fixableTotal);

                const fc = t.vuln_finding_counts || {};
                const fixableFindings = fc.fixable_findings ?? fixableTotal;
                const unfixedFindings = fc.unfixed_findings ?? unfixedTotal;
                const affectedFixable = fc.affected_fixable_items ?? 0;
                const affectedTotal = fc.affected_items ?? 0;
                const itemNoun = t.target_type === 'linux_ssh' ? 'package(s)' : 'image(s)/workload(s)';

                const fixableTooltip = [
                  `${fixableTotal} unique fixable CVE(s)`,
                  `Severity: ${fxCrit} Critical, ${fxHigh} High, ${fxMed} Medium, ${fxLow} Low`,
                  fixableFindings > fixableTotal
                    ? `${fixableFindings.toLocaleString()} total finding instances across ${affectedFixable} ${itemNoun}`
                    : affectedFixable > 0
                      ? `Affecting ${affectedFixable} ${itemNoun}`
                      : '',
                ]
                  .filter(Boolean)
                  .join('\n');

                const unfixedTooltip = [
                  `${unfixedTotal} unique unfixed CVE(s) (no upstream patch/image upgrade available)`,
                  `Severity: ${ufCrit} Critical, ${ufHigh} High, ${ufMed} Medium, ${ufLow} Low`,
                  unfixedFindings > unfixedTotal
                    ? `${unfixedFindings.toLocaleString()} total finding instances across ${affectedTotal} affected ${itemNoun}`
                    : '',
                ]
                  .filter(Boolean)
                  .join('\n');

                return (
                  <Fragment key={t.id}>
                    <tr className="hover:bg-slate-50/80 transition-colors">
                      <td className="px-3 py-2.5 overflow-hidden">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div
                            title={typeLabel(t.target_type)}
                            className="w-5 h-7 flex items-center justify-center shrink-0"
                          >
                            <TargetTypeIcon type={t.target_type} className="w-4 h-4" />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <Link
                                to={`/targets/${t.id}`}
                                className="font-semibold text-sm text-slate-900 hover:text-blue-700 transition-colors truncate"
                              >
                                {t.name}
                              </Link>
                              <StatusBadge status={t.status} />
                              {t.auto_remediate_policy_json?.enabled && (
                                <span
                                  className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200 font-medium"
                                  title="Automatic CVE remediation enabled"
                                >
                                  Auto-Patch ≥{t.auto_remediate_policy_json.min_severity || 'HIGH'}
                                  {t.auto_remediate_policy_json.kev_only ? ' · KEV' : ''}
                                </span>
                              )}
                              {t.allow_auto_reboot && (
                                <span
                                  className="text-[10px] px-1.5 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 font-medium"
                                  title="AI is pre-authorized to reboot this host when required (e.g. kernel updates)"
                                >
                                  Auto-Reboot
                                </span>
                              )}
                              {t.os_info_json.reboot_required && (
                                <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-300 font-medium">
                                  Reboot
                                </span>
                              )}
                              {Number(t.os_info_json.obsolete_count || 0) > 0 && (
                                <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 border border-line">
                                  {t.os_info_json.obsolete_count} obsolete
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-2 mt-0.5 text-[11px] text-slate-500 overflow-hidden">
                              <span className="truncate">
                                {t.os_info_json.pretty_name || t.connection_config_json.host || 'Not inventoried yet'}
                              </span>
                              <JumphostChainPill chain={t.jumphost_chain} targetLabel={t.name} />
                              {t.hypervisor_credential_id && (
                                <span className="text-teal-700 font-medium shrink-0">
                                  Snap: {t.hypervisor_config_json.provider}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      </td>

                      <td className="px-3 py-2.5 text-right font-mono text-slate-700 whitespace-nowrap">
                        {t.software_count}
                      </td>

                      <td className="px-3 py-2.5 overflow-hidden">
                        {fixableTotal > 0 ? (
                          <Link
                            to={`/targets/${t.id}`}
                            className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-emerald-50/70 hover:bg-emerald-100/70 border border-emerald-200 font-mono text-[11px] font-semibold transition-colors"
                            title={fixableTooltip}
                          >
                            <span className="text-emerald-800">{fixableTotal}</span>
                            <span className="text-slate-300">|</span>
                            <span className={fxCrit > 0 ? 'text-red-700' : 'text-slate-400'}>C:{fxCrit}</span>
                            <span className={fxHigh > 0 ? 'text-orange-700' : 'text-slate-400'}>H:{fxHigh}</span>
                            <span className={fxMed > 0 ? 'text-amber-700' : 'text-slate-400'}>M:{fxMed}</span>
                            {fxLow > 0 && <span className="text-sky-700">L:{fxLow}</span>}
                          </Link>
                        ) : openTotal > 0 ? (
                          <span
                            className="inline-flex items-center px-2 py-0.5 rounded-md bg-slate-100 text-slate-600 border border-line text-[11px] font-medium"
                            title={`0 unique fixable CVEs (${openTotal} unique unfixed CVE(s) currently have no upstream fix)`}
                          >
                            0 fixable
                          </span>
                        ) : t.last_scan_at ? (
                          <span className="inline-flex items-center px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200 text-[11px] font-medium">
                            Clean
                          </span>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>

                      <td className="px-3 py-2.5 overflow-hidden">
                        {unfixedTotal > 0 ? (
                          <span
                            className="inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-500 cursor-help"
                            title={unfixedTooltip}
                          >
                            <span className="font-medium text-slate-600">{unfixedTotal}</span>
                            <span className="text-slate-300">|</span>
                            <span>C:{ufCrit}</span>
                            <span>H:{ufHigh}</span>
                            <span>M:{ufMed}</span>
                          </span>
                        ) : (
                          <span className="text-slate-400 font-mono text-[11px]">0</span>
                        )}
                      </td>

                      <td className="px-3 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => handleAction(t.id, 'test')}
                            disabled={busyId !== null}
                            title="Test connection"
                            className="px-2 py-1 rounded-md bg-surface hover:bg-slate-100 text-[11px] text-slate-700 border border-slate-300 inline-flex items-center gap-1"
                          >
                            <Wifi className="w-3 h-3" />
                            {busyId === `${t.id}:test` ? '...' : 'Test'}
                          </button>
                          <button
                            onClick={() => handleAction(t.id, 'inventory')}
                            disabled={busyId !== null}
                            title="Collect software inventory"
                            className="px-2 py-1 rounded-md bg-surface hover:bg-slate-100 text-[11px] text-slate-700 border border-slate-300 inline-flex items-center gap-1"
                          >
                            <PackageSearch className="w-3 h-3" />
                            {busyId === `${t.id}:inventory` ? '...' : 'Inv'}
                          </button>
                          <button
                            onClick={() => handleAction(t.id, 'scan')}
                            disabled={busyId !== null}
                            title="Scan CVEs"
                            className="px-2 py-1 rounded-md bg-blue-50 hover:bg-blue-100 text-[11px] font-medium text-blue-700 border border-blue-200 inline-flex items-center gap-1"
                          >
                            <ShieldAlert className="w-3 h-3" />
                            {busyId === `${t.id}:scan` ? '...' : 'Scan'}
                          </button>
                          <Link
                            to={`/targets/${t.id}`}
                            className="px-2.5 py-1 rounded-md btn-primary text-[11px] font-semibold text-white"
                          >
                            Open
                          </Link>
                          <button
                            onClick={() => openEditModal(t)}
                            title="Edit target"
                            className="p-1 rounded-md text-slate-500 hover:text-blue-700 hover:bg-slate-100"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => handleDelete(t.id)}
                            disabled={busyId === `${t.id}:delete`}
                            title="Delete target"
                            className="p-1 rounded-md text-slate-400 hover:text-red-600 hover:bg-slate-100 disabled:opacity-40"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>

                    {tr && (
                      <tr>
                        <td colSpan={5} className="px-3 py-2 bg-slate-50/50">
                          <div
                            className={`px-3 py-2 rounded-lg text-xs border ${
                              tr.ok
                                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                                : 'bg-red-50 border-red-200 text-red-700'
                            }`}
                          >
                            <div className="flex items-center gap-1.5 font-medium">
                              {tr.ok ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                              {tr.message} {tr.latency_ms ? `(${tr.latency_ms}ms)` : ''}
                            </div>
                            {tr.hops.length > 0 && (
                              <div className="mt-1 space-y-0.5 text-[11px] font-mono">
                                {tr.hops.map((h, idx) => (
                                  <div key={idx}>
                                    Hop {idx + 1}: {h.name} ({h.host}:{h.port}) — {h.ok ? `${h.latency_ms}ms` : h.error}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
        </>
      )}

      {/* Import SSH Config / Ansible Modal */}
      {showImportModal && (
        <div className="fixed inset-0 z-50 bg-black/50 lg:bg-black/40 lg:backdrop-blur-xs flex items-end sm:items-center justify-center sm:p-4 sm:pb-24 lg:pb-4 overflow-y-auto">
          <div className="w-full max-w-xl bg-surface border border-line rounded-t-2xl sm:rounded-2xl p-5 sm:p-6 pb-[max(1.25rem,env(safe-area-inset-bottom))] sm:pb-6 shadow-xl max-h-[92dvh] sm:max-h-none overflow-y-auto sm:overflow-visible sm:my-8">
            <h2 className="text-lg font-bold text-slate-900 mb-1">Import Targets from SSH Config or Ansible</h2>
            <p className="text-xs text-slate-500 mb-4">
              Paste your <code>~/.ssh/config</code> (auto-matches <code>ProxyJump</code> to Vault SSH bastions) or an Ansible YAML/INI inventory.
            </p>
            <form onSubmit={handleImport} className="space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Format</label>
                  <select
                    value={importFormat}
                    onChange={(e) => setImportFormat(e.target.value as 'ssh_config' | 'ansible')}
                    className={inputCls}
                  >
                    <option value="ssh_config">OpenSSH ~/.ssh/config</option>
                    <option value="ansible">Ansible Inventory (YAML or INI)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Default SSH Credential</label>
                  <select value={importCredId} onChange={(e) => setImportCredId(e.target.value)} className={inputCls}>
                    <option value="">Assign later</option>
                    {sshCreds.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Configuration Content</label>
                <textarea
                  required
                  rows={9}
                  value={importContent}
                  onChange={(e) => setImportContent(e.target.value)}
                  placeholder={
                    importFormat === 'ssh_config'
                      ? 'Host app-01\n  HostName 10.0.1.25\n  User ubuntu\n  ProxyJump eu-bastion'
                      : '[webservers]\nweb-01 ansible_host=10.0.1.10 ansible_user=ubuntu'
                  }
                  className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-mono text-slate-900"
                />
              </div>
              {importMsg && (
                <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">
                  {importMsg}
                </div>
              )}
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowImportModal(false)}
                  className="px-4 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300"
                >
                  Close
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg btn-primary text-xs font-semibold text-white"
                >
                  Import Hosts
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add / Edit Target Modal */}
      {showModal && (
        <div className="fixed inset-0 z-50 bg-black/50 lg:bg-black/40 lg:backdrop-blur-xs flex items-end sm:items-center justify-center sm:p-4 sm:pb-24 lg:pb-4 overflow-y-auto">
          <div className="w-full max-w-2xl bg-surface border border-line rounded-t-2xl sm:rounded-2xl p-5 sm:p-6 pb-[max(1.25rem,env(safe-area-inset-bottom))] sm:pb-6 shadow-xl max-h-[92dvh] sm:max-h-none overflow-y-auto sm:overflow-visible sm:my-8">
            <h2 className="text-lg font-bold text-slate-900 mb-4">
              {editingTarget ? `Edit Target — ${editingTarget.name}` : 'Add Managed System / Target'}
            </h2>
            <form onSubmit={handleSaveTarget} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">System Name</label>
                  <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. prod-k8s-eu or db-node-01" className={inputCls} />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Connector Type</label>
                  <select
                    value={targetType}
                    disabled={Boolean(editingTarget)}
                    onChange={(e) => {
                      setTargetType(e.target.value as TargetType);
                      setCredentialId('');
                    }}
                    className={`${inputCls} disabled:bg-slate-100 disabled:text-slate-500`}
                  >
                    <option value="linux_ssh">Linux Host (SSH)</option>
                    <option value="docker_host">Docker / Compose Host (SSH)</option>
                    <option value="kubernetes">Kubernetes Cluster (Helm + Manual)</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Primary Credential</label>
                  <select value={credentialId} onChange={(e) => setCredentialId(e.target.value)} className={inputCls}>
                    <option value="">Select credential from Vault...</option>
                    {primaryCredChoices.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.kind})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    SSH Jumphost / Bastion Override (optional)
                  </label>
                  <select value={jumphostId} onChange={(e) => setJumphostId(e.target.value)} className={inputCls}>
                    <option value="">Inherit from credential / Direct</option>
                    {sshCreds.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.metadata_json.host || '?'})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {(targetType === 'linux_ssh' || targetType === 'docker_host') && (
                <div className="grid grid-cols-3 gap-2.5 p-3.5 rounded-xl bg-slate-50 border border-line">
                  <div className="col-span-2">
                    <label className="block text-xs text-slate-600 mb-1">Host / Private IP (overrides credential)</label>
                    <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="10.0.5.12 or app.internal" className={inputCls} />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">SSH Port</label>
                    <input value={port} onChange={(e) => setPort(e.target.value)} className={inputCls} />
                  </div>
                  <div className="col-span-3">
                    <label className="block text-xs text-slate-600 mb-1">SSH Username override (optional)</label>
                    <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Leave empty to use credential's username" className={inputCls} />
                  </div>
                </div>
              )}

              {targetType === 'kubernetes' && (
                <div className="space-y-3 p-3.5 rounded-xl bg-slate-50 border border-line">
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">Kubernetes Connection Mode</label>
                    <select value={k8sMode} onChange={(e) => setK8sMode(e.target.value)} className={inputCls}>
                      <option value="direct">Direct Kubeconfig (API server directly reachable)</option>
                      <option value="ssh_tunnel">SSH-Tunneled Kubeconfig (auto-forward private API via Jumphost)</option>
                      <option value="ssh_bastion_cli">Bastion CLI (run kubectl/helm directly on SSH bastion/control-plane)</option>
                    </select>
                  </div>
                  {k8sMode === 'ssh_bastion_cli' && (
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Remote KUBECONFIG path (optional)</label>
                      <input value={bastionKubePath} onChange={(e) => setBastionKubePath(e.target.value)} placeholder="/etc/rancher/k3s/k3s.yaml or ~/.kube/config" className={inputCls} />
                    </div>
                  )}
                </div>
              )}

              <div className="space-y-3 p-3.5 rounded-xl bg-slate-50 border border-line">
                <div className="text-xs font-semibold text-teal-800">
                  Pre-Upgrade VM Snapshot Integration (Optional)
                </div>
                <select value={hyperCredId} onChange={(e) => setHyperCredId(e.target.value)} className={inputCls}>
                  <option value="">None (use Host / Docker / K8s native backups)</option>
                  {hyperCreds.map((hc) => (
                    <option key={hc.id} value={hc.id}>
                      {hc.name} ({hc.kind})
                    </option>
                  ))}
                </select>

                {selectedHyperCred?.kind === 'hypervisor_proxmox' && (
                  <div className="grid grid-cols-3 gap-2.5">
                    <input value={pveNode} onChange={(e) => setPveNode(e.target.value)} placeholder="PVE Node (pve)" className={inputCls} />
                    <input value={pveVmid} onChange={(e) => setPveVmid(e.target.value)} placeholder="VMID (e.g. 104)" className={inputCls} />
                    <select value={pveVmType} onChange={(e) => setPveVmType(e.target.value)} className={inputCls}>
                      <option value="qemu">QEMU VM</option>
                      <option value="lxc">LXC Container</option>
                    </select>
                  </div>
                )}

                {selectedHyperCred?.kind === 'hypervisor_hetzner' && (
                  <input value={hetznerServerId} onChange={(e) => setHetznerServerId(e.target.value)} placeholder="Hetzner Cloud Server ID (e.g. 12345678)" className={inputCls} />
                )}

                {selectedHyperCred?.kind === 'kubeconfig' && (
                  <div className="space-y-1.5">
                    <div className="grid grid-cols-2 gap-2.5">
                      <input value={kvNamespace} onChange={(e) => setKvNamespace(e.target.value)} placeholder="VM namespace (e.g. default)" className={inputCls} />
                      <input value={kvVmName} onChange={(e) => setKvVmName(e.target.value)} placeholder="VirtualMachine name (e.g. my-vm)" className={inputCls} />
                    </div>
                    <p className="text-xs text-slate-500">KubeVirt / OpenShift Virtualization: creates a VirtualMachineSnapshot on the cluster hosting this VM.</p>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Default AI Autonomy Mode</label>
                  <select value={autonomyMode} onChange={(e) => setAutonomyMode(e.target.value as AutonomyMode)} className={inputCls}>
                    <option value="plan_approval">Approve Plan Only (default — auto-runs non-destructive steps)</option>
                    <option value="autonomous">Fully Autonomous (no plan approval; runs end-to-end)</option>
                    <option value="interactive">Step-by-Step (approve every command)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Tags (comma-separated)</label>
                  <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="prod, eu-central, dmz" className={inputCls} />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Notes for the AI agent (optional)</label>
                <textarea
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  rows={3}
                  placeholder="Standing instructions included in every AI plan and run for this target, e.g. components it must not touch or how this system is managed."
                  className={`${inputCls} resize-y`}
                />
              </div>

              {targetType !== 'kubernetes' && (
                <div className="p-3.5 rounded-xl bg-slate-50 border border-line">
                  <label className="flex items-start gap-2.5 text-xs text-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowAutoReboot}
                      onChange={(e) => setAllowAutoReboot(e.target.checked)}
                      className="mt-0.5"
                    />
                    <span>
                      <strong className="text-slate-900">Pre-approve automatic reboots</strong>
                      <span className="block text-[11px] text-slate-600 mt-0.5">
                        Allow the AI to reboot this host without asking when required (e.g. after a kernel or libc update). When unchecked, the AI will always request reboot permission first.
                      </span>
                    </span>
                  </label>
                </div>
              )}

              {/* Automatic CVE Remediation Policy */}
              <div className="space-y-3 p-3.5 rounded-xl bg-emerald-50/50 border border-emerald-200">
                <label className="flex items-start gap-2.5 text-xs text-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoRemEnabled}
                    onChange={(e) => setAutoRemEnabled(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    <strong className="text-emerald-950">Automatically remediate fixable CVEs after scans</strong>
                    <span className="block text-[11px] text-slate-600 mt-0.5">
                      Whenever a scheduled or manual CVE scan finds fixable vulnerabilities matching the policy below, automatically launch an AI remediation job.
                    </span>
                  </span>
                </label>

                {autoRemEnabled && (
                  <div className="space-y-3 pt-1 border-t border-emerald-200/80">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-xs font-medium text-slate-700 mb-1">Auto-Remediation Policy</label>
                        <select
                          value={autoRemMode}
                          onChange={(e) => setAutoRemMode(e.target.value as AutonomyMode)}
                          className={inputCls}
                        >
                          <option value="plan_approval">Approve Plan First (notifies via Web &amp; Telegram)</option>
                          <option value="autonomous">Fully Auto-Approved (runs end-to-end automatically)</option>
                          <option value="interactive">Step-by-Step (approve every command)</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-700 mb-1">Minimum Fixable Severity</label>
                        <select
                          value={autoRemMinSev}
                          onChange={(e) => setAutoRemMinSev(e.target.value as AutoRemediateSeverity)}
                          className={inputCls}
                        >
                          <option value="CRITICAL">CRITICAL only</option>
                          <option value="HIGH">HIGH &amp; CRITICAL</option>
                          <option value="MEDIUM">MEDIUM &amp; above</option>
                          <option value="LOW">LOW &amp; above</option>
                          <option value="ALL">All fixable CVEs</option>
                        </select>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700">
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={autoRemKevOnly}
                          onChange={(e) => setAutoRemKevOnly(e.target.checked)}
                        />
                        <span>CISA KEV (actively exploited) only</span>
                      </label>
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={autoRemBackup}
                          onChange={(e) => setAutoRemBackup(e.target.checked)}
                        />
                        <span>Require pre-upgrade snapshot/backup</span>
                      </label>
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1">
                        Standing Instructions for Auto-Remediation (optional)
                      </label>
                      <input
                        value={autoRemInstructions}
                        onChange={(e) => setAutoRemInstructions(e.target.value)}
                        placeholder="e.g. Never reboot automatically; keep existing config files on package updates"
                        className={inputCls}
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  className="px-4 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg btn-primary text-xs font-semibold text-white"
                >
                  Save Target
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
