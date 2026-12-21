import { useEffect, useState } from 'react';
import {
  Bot,
  Check,
  CheckCircle2,
  Clock,
  Database,
  Download,
  Lock,
  MessageCircle,
  MessageSquare,
  Monitor,
  Moon,
  Palette,
  RefreshCw,
  Save,
  Shield,
  Sun,
  Upload,
  Wifi,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { useTheme, useVisualTheme, type ThemeChoice, type VisualTheme } from '../components/theme';
import type { AppSettings, AutonomyMode } from '../types';

export function SettingsPage() {
  const { choice: colorMode, setChoice: setColorMode } = useTheme();
  const { visualTheme, setVisualTheme } = useVisualTheme();
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [baseUrl, setBaseUrl] = useState('https://api.openai.com/v1');
  const [apiKey, setApiKey] = useState('');
  const [model, setModel] = useState('gpt-4o');
  const [temperature, setTemperature] = useState('0.1');

  const [osvEnabled, setOsvEnabled] = useState(true);
  const [trivyEnabled, setTrivyEnabled] = useState(true);
  const [trivyServerUrl, setTrivyServerUrl] = useState('');
  const [schedEnabled, setSchedEnabled] = useState(true);
  const [schedInterval, setSchedInterval] = useState('60');
  const [schedInventory, setSchedInventory] = useState(true);
  const [schedScan, setSchedScan] = useState(true);

  // Telegram Bot settings
  const [tgEnabled, setTgEnabled] = useState(false);
  const [tgToken, setTgToken] = useState('');
  const [tgChatIds, setTgChatIds] = useState('');
  const [tgNotifyCves, setTgNotifyCves] = useState(true);
  const [tgNotifyJobs, setTgNotifyJobs] = useState(true);
  const [tgTest, setTgTest] = useState<{ ok: boolean; message: string } | null>(null);
  const [testingTg, setTestingTg] = useState(false);

  // Mattermost settings
  const [mmEnabled, setMmEnabled] = useState(false);
  const [mmMode, setMmMode] = useState<'webhook' | 'bot'>('webhook');
  const [mmServerUrl, setMmServerUrl] = useState('');
  const [mmChannelId, setMmChannelId] = useState('');
  const [mmWebhookUrl, setMmWebhookUrl] = useState('');
  const [mmBotToken, setMmBotToken] = useState('');
  const [mmNotifyCves, setMmNotifyCves] = useState(true);
  const [mmNotifyJobs, setMmNotifyJobs] = useState(true);
  const [mmTest, setMmTest] = useState<{ ok: boolean; message: string } | null>(null);
  const [testingMm, setTestingMm] = useState(false);

  const [defaultAutonomy, setDefaultAutonomy] = useState<AutonomyMode>('plan_approval');

  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState('');
  const [sweepMsg, setSweepMsg] = useState('');
  const [aiTest, setAiTest] = useState<{ ok: boolean; message: string; reply?: string } | null>(null);
  const [testingAi, setTestingAi] = useState(false);

  // Encrypted Backup & Restore state
  const [exportPass, setExportPass] = useState('');
  const [exportPassConfirm, setExportPassConfirm] = useState('');
  const [exporting, setExporting] = useState(false);
  const [exportMsg, setExportMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const [restoreFileName, setRestoreFileName] = useState('');
  const [restoreEnvelope, setRestoreEnvelope] = useState<Record<string, any> | null>(null);
  const [restorePass, setRestorePass] = useState('');
  const [restoreMode, setRestoreMode] = useState<'merge' | 'replace'>('merge');
  const [restoring, setRestoring] = useState(false);
  const [restoreMsg, setRestoreMsg] = useState<{ ok: boolean; text: string } | null>(null);

  // Change Password state
  const [curPassword, setCurPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPw, setChangingPw] = useState(false);
  const [pwMsg, setPwMsg] = useState<{ ok: boolean; text: string } | null>(null);

  // Database maintenance & pruning state
  const [dbStats, setDbStats] = useState<Awaited<ReturnType<typeof api.getDbStats>> | null>(null);
  const [pruneResolvedDays, setPruneResolvedDays] = useState('0');
  const [pruneClearCache, setPruneClearCache] = useState(false);
  const [pruningDb, setPruningDb] = useState(false);
  const [pruneMsg, setPruneMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const loadDbStats = () => {
    api.getDbStats().then(setDbStats).catch(() => {});
  };

  const loadSettings = () => {
    api.getSettings().then((s) => {
      setSettings(s);
      setBaseUrl(s.ai.base_url);
      setModel(s.ai.model);
      setTemperature(String(s.ai.temperature));
      setOsvEnabled(s.scanner.osv_enabled);
      setTrivyEnabled(s.scanner.trivy_enabled);
      setTrivyServerUrl(s.scanner.trivy_server_url || '');
      if (s.schedule) {
        setSchedEnabled(s.schedule.enabled);
        setSchedInterval(String(s.schedule.interval_minutes || 60));
        setSchedInventory(s.schedule.collect_inventory);
        setSchedScan(s.schedule.scan_cves);
      }
      if (s.telegram) {
        setTgEnabled(s.telegram.enabled);
        setTgChatIds((s.telegram.allowed_chat_ids || []).join(', '));
        setTgNotifyCves(s.telegram.notify_new_cves);
        setTgNotifyJobs(s.telegram.notify_job_events);
      }
      if (s.mattermost) {
        setMmEnabled(s.mattermost.enabled);
        setMmMode(s.mattermost.mode);
        setMmServerUrl(s.mattermost.server_url || '');
        setMmChannelId(s.mattermost.channel_id || '');
        setMmNotifyCves(s.mattermost.notify_new_cves);
        setMmNotifyJobs(s.mattermost.notify_job_events);
      }
      setDefaultAutonomy(s.default_autonomy_mode || 'plan_approval');
    });
  };

  useEffect(() => {
    loadSettings();
    loadDbStats();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedMsg('');
    try {
      const updated = await api.updateSettings({
        ai: {
          base_url: baseUrl,
          api_key: apiKey || undefined,
          model,
          temperature: Number(temperature) || 0.1,
          max_iterations: 0,
        },
        scanner: {
          osv_enabled: osvEnabled,
          trivy_enabled: trivyEnabled,
          trivy_server_url: trivyServerUrl,
        },
        schedule: {
          enabled: schedEnabled,
          interval_minutes: Math.max(5, Number(schedInterval) || 60),
          collect_inventory: schedInventory,
          scan_cves: schedScan,
        },
        telegram: {
          enabled: tgEnabled,
          bot_token: tgToken || undefined,
          allowed_chat_ids: tgChatIds
            .split(',')
            .map((x) => x.trim())
            .filter(Boolean),
          notify_new_cves: tgNotifyCves,
          notify_job_events: tgNotifyJobs,
        },
        mattermost: {
          enabled: mmEnabled,
          mode: mmMode,
          server_url: mmServerUrl.trim(),
          channel_id: mmChannelId.trim(),
          webhook_url: mmWebhookUrl.trim() || undefined,
          bot_token: mmBotToken.trim() || undefined,
          notify_new_cves: mmNotifyCves,
          notify_job_events: mmNotifyJobs,
        },
        default_autonomy_mode: defaultAutonomy,
      });
      setSettings(updated);
      setApiKey('');
      setTgToken('');
      setMmWebhookUrl('');
      setMmBotToken('');
      setMmTest(null);
      setSavedMsg('Settings encrypted & saved.');
    } finally {
      setSaving(false);
    }
  };

  const handleTestTelegram = async () => {
    setTestingTg(true);
    setTgTest(null);
    try {
      setTgTest(await api.testTelegram());
    } catch (err: any) {
      setTgTest({ ok: false, message: err.message });
    } finally {
      setTestingTg(false);
    }
  };

  const handleTestMattermost = async () => {
    setTestingMm(true);
    setMmTest(null);
    try {
      setMmTest(await api.testMattermost());
    } catch (err: any) {
      setMmTest({ ok: false, message: err.message });
    } finally {
      setTestingMm(false);
    }
  };

  const handleRunSweep = async () => {
    setSweepMsg('');
    const res = await api.runFleetSweep();
    setSweepMsg(res.message);
    setTimeout(loadSettings, 2000);
  };

  const handleTestAI = async () => {
    setTestingAi(true);
    setAiTest(null);
    try {
      setAiTest(await api.testAI());
    } catch (err: any) {
      setAiTest({ ok: false, message: err.message });
    } finally {
      setTestingAi(false);
    }
  };

  const handleExportBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    setExportMsg(null);
    if (exportPass.length < 8) {
      setExportMsg({ ok: false, text: 'Passphrase must be at least 8 characters.' });
      return;
    }
    if (exportPass !== exportPassConfirm) {
      setExportMsg({ ok: false, text: 'Passphrases do not match.' });
      return;
    }
    setExporting(true);
    try {
      const envelope = await api.exportAppBackup(exportPass);
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `update-assistant-backup-${stamp}.uabackup.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      const c = envelope.counts || {};
      setExportPass('');
      setExportPassConfirm('');
      setExportMsg({
        ok: true,
        text: `Encrypted backup downloaded (${c.credentials ?? 0} credentials, ${c.targets ?? 0} targets, ${c.settings ?? 0} setting groups).`,
      });
    } catch (err: any) {
      setExportMsg({ ok: false, text: err.message });
    } finally {
      setExporting(false);
    }
  };

  const handleBackupFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setRestoreMsg(null);
    const file = e.target.files?.[0];
    if (!file) {
      setRestoreFileName('');
      setRestoreEnvelope(null);
      return;
    }
    setRestoreFileName(file.name);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (parsed?.format !== 'update-assistant-backup') {
        setRestoreEnvelope(null);
        setRestoreMsg({ ok: false, text: 'Selected file is not a valid Update Assistant backup.' });
        return;
      }
      setRestoreEnvelope(parsed);
    } catch {
      setRestoreEnvelope(null);
      setRestoreMsg({ ok: false, text: 'Failed to parse JSON from selected backup file.' });
    }
  };

  const handleRestoreBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    setRestoreMsg(null);
    if (!restoreEnvelope) {
      setRestoreMsg({ ok: false, text: 'Please select a valid .uabackup.json file first.' });
      return;
    }
    if (!restorePass) {
      setRestoreMsg({ ok: false, text: 'Enter the backup passphrase to decrypt and restore.' });
      return;
    }
    if (
      restoreMode === 'replace' &&
      !confirm(
        'Replace mode will wipe all existing targets, credentials, inventory, and job history before restoring this backup. Continue?'
      )
    ) {
      return;
    }
    setRestoring(true);
    try {
      const res = await api.restoreAppBackup({
        passphrase: restorePass,
        mode: restoreMode,
        backup: restoreEnvelope,
      });
      setRestorePass('');
      setRestoreMsg({ ok: true, text: res.message });
      loadSettings();
    } catch (err: any) {
      setRestoreMsg({ ok: false, text: err.message });
    } finally {
      setRestoring(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwMsg(null);
    if (newPassword.length < 8) {
      setPwMsg({ ok: false, text: 'New password must be at least 8 characters.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwMsg({ ok: false, text: 'New passwords do not match.' });
      return;
    }
    setChangingPw(true);
    try {
      const res = await api.changePassword(curPassword, newPassword);
      setCurPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPwMsg({ ok: true, text: res.message });
    } catch (err: any) {
      setPwMsg({ ok: false, text: err.message });
    } finally {
      setChangingPw(false);
    }
  };

  const inputCls =
    'w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900 focus:outline-none focus:border-blue-600';

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Settings & AI Inference</h1>
        <p className="text-sm text-slate-500 mt-0.5">
          Configure appearance, your OpenAI-compatible inference endpoint, hybrid CVE scanners, and default AI autonomy guardrails.
        </p>
      </div>

      {/* Appearance & Visual Theme (instant, per-browser preference) */}
      <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Palette className="w-4 h-4 text-brand" />
            Appearance & Visual Theme
          </h2>
          <span className="text-[11px] text-slate-500">Applies immediately · saved per browser</span>
        </div>

        <div className="space-y-2">
          <div className="text-xs font-medium text-slate-700">Visual Theme</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {(
              [
                {
                  id: 'modern' as VisualTheme,
                  title: 'Modern (Current)',
                  desc: 'Warm stone neutrals, single forest-green accent, minimal dot badges, and IBM Plex typography.',
                  swatches: ['#f6f5f2', '#161614', '#17694a', '#d03b3b'],
                },
                {
                  id: 'classic' as VisualTheme,
                  title: 'Classic (Previous)',
                  desc: 'Cool slate surfaces, vibrant blue & emerald accents, elevated cards, and bordered pill badges.',
                  swatches: ['#f8fafc', '#2563eb', '#10b981', '#dc2626'],
                },
              ]
            ).map((opt) => {
              const active = visualTheme === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setVisualTheme(opt.id)}
                  aria-pressed={active}
                  className={`text-left p-3.5 rounded-lg border transition-colors ${
                    active
                      ? 'border-brand bg-brand-soft/40 ring-1 ring-brand/40'
                      : 'border-line bg-surface hover:border-slate-300'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-slate-900">{opt.title}</span>
                    {active && (
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-brand">
                        <Check className="w-3.5 h-3.5" /> Active
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-500 mt-1 leading-relaxed">{opt.desc}</p>
                  <div className="flex items-center gap-1.5 mt-2.5">
                    {opt.swatches.map((hex) => (
                      <span
                        key={hex}
                        className="w-4 h-4 rounded-sm border border-black/15"
                        style={{ backgroundColor: hex }}
                        aria-hidden
                      />
                    ))}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-line">
          <div>
            <div className="text-xs font-medium text-slate-700">Color Mode</div>
            <div className="text-[11px] text-slate-500">Works with both Modern and Classic themes.</div>
          </div>
          <div role="radiogroup" aria-label="Color mode" className="inline-flex rounded-lg border border-line p-0.5 bg-canvas">
            {(
              [
                { value: 'light' as ThemeChoice, label: 'Light', icon: Sun },
                { value: 'system' as ThemeChoice, label: 'System', icon: Monitor },
                { value: 'dark' as ThemeChoice, label: 'Dark', icon: Moon },
              ]
            ).map(({ value, label, icon: Icon }) => {
              const active = colorMode === value;
              return (
                <button
                  key={value}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => setColorMode(value)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
                    active ? 'bg-surface text-slate-900 shadow-xs' : 'text-slate-500 hover:text-slate-900'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  {label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        {/* AI Provider */}
        <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Bot className="w-4 h-4 text-blue-600" />
              OpenAI-Compatible Inference Endpoint
            </h2>
            <button
              type="button"
              onClick={handleTestAI}
              disabled={testingAi}
              className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center gap-1.5"
            >
              <Wifi className="w-3.5 h-3.5" />
              {testingAi ? 'Testing...' : 'Test AI Connection'}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Base URL (vLLM, Ollama, LiteLLM, OpenRouter, OpenAI)
              </label>
              <input
                required
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="http://localhost:11434/v1 or https://api.openai.com/v1"
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Model Identifier</label>
              <input
                required
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="gpt-4o / qwen2.5-coder:32b / deepseek-chat"
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                API Key {settings?.ai.api_key_masked ? `(saved: ${settings.ai.api_key_masked})` : '(optional for local)'}
              </label>
              <input
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="Leave blank to keep existing key"
                className={inputCls}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Temperature</label>
              <input
                type="number"
                step="0.05"
                min="0"
                max="1"
                value={temperature}
                onChange={(e) => setTemperature(e.target.value)}
                className={inputCls}
              />
            </div>
          </div>

          {aiTest && (
            <div
              className={`p-3 rounded-lg text-xs border flex items-center gap-2 ${
                aiTest.ok
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-red-50 border-red-200 text-red-700'
              }`}
            >
              {aiTest.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
              <span>
                {aiTest.message} {aiTest.reply ? `— Model replied: "${aiTest.reply}"` : ''}
              </span>
            </div>
          )}
        </div>

        {/* Hybrid CVE Scanners */}
        <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Shield className="w-4 h-4 text-emerald-600" />
            Hybrid CVE Scanner Configuration
          </h2>
          <label className="flex items-center gap-2.5 text-xs text-slate-700">
            <input type="checkbox" checked={osvEnabled} onChange={(e) => setOsvEnabled(e.target.checked)} />
            <span>Enable <strong>OSV.dev API</strong> (instant zero-binary package CVE scanning with TTL caching)</span>
          </label>
          <label className="flex items-center gap-2.5 text-xs text-slate-700">
            <input type="checkbox" checked={trivyEnabled} onChange={(e) => setTrivyEnabled(e.target.checked)} />
            <span>
              Enable <strong>Trivy</strong> deep container image scanner{' '}
              <span className={settings?.trivy_detected ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                ({settings?.trivy_detected ? `Detected: ${settings.trivy_version}` : 'Not detected locally — enable docker compose --profile trivy'})
              </span>
            </span>
          </label>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Optional Trivy Server URL</label>
            <input
              value={trivyServerUrl}
              onChange={(e) => setTrivyServerUrl(e.target.value)}
              placeholder="http://trivy:4954 (leave empty for local trivy CLI)"
              className={`${inputCls} font-mono`}
            />
          </div>
        </div>

        {/* Periodic Inventory & CVE Scanning */}
        <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Clock className="w-4 h-4 text-blue-600" />
              Periodic Inventory & CVE Scanning
            </h2>
            <button
              type="button"
              onClick={handleRunSweep}
              className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${settings?.schedule_status?.is_running ? 'animate-spin' : ''}`} />
              {settings?.schedule_status?.is_running ? 'Sweep Running...' : 'Run Fleet Sweep Now'}
            </button>
          </div>

          <label className="flex items-center gap-2.5 text-xs text-slate-700">
            <input type="checkbox" checked={schedEnabled} onChange={(e) => setSchedEnabled(e.target.checked)} />
            <span><strong>Enable automatic periodic sweeps</strong> across all configured systems & targets</span>
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Sweep Interval</label>
              <select
                value={schedInterval}
                onChange={(e) => setSchedInterval(e.target.value)}
                className={inputCls}
              >
                <option value="30">Every 30 minutes</option>
                <option value="60">Every 1 hour (default)</option>
                <option value="120">Every 2 hours</option>
                <option value="360">Every 6 hours</option>
                <option value="720">Every 12 hours</option>
                <option value="1440">Every 24 hours</option>
              </select>
            </div>
            <div className="flex flex-col justify-end gap-2">
              <label className="flex items-center gap-2 text-xs text-slate-700">
                <input type="checkbox" checked={schedInventory} onChange={(e) => setSchedInventory(e.target.checked)} />
                Collect fresh software inventory
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-700">
                <input type="checkbox" checked={schedScan} onChange={(e) => setSchedScan(e.target.checked)} />
                Run CVE vulnerability scan
              </label>
            </div>
          </div>

          <div className="text-[11px] text-slate-500 bg-slate-50 border border-line rounded-lg px-3 py-2 flex flex-wrap gap-x-4 gap-y-1">
            <span>
              Last sweep:{' '}
              <strong className="text-slate-700">
                {settings?.schedule_status?.last_run_at
                  ? new Date(settings.schedule_status.last_run_at).toLocaleString()
                  : 'Pending first run'}
              </strong>
            </span>
            {settings?.schedule_status?.next_run_at && (
              <span>
                Next sweep:{' '}
                <strong className="text-slate-700">
                  {new Date(settings.schedule_status.next_run_at).toLocaleString()}
                </strong>
              </span>
            )}
            {settings?.schedule_status?.last_summary?.scanned !== undefined && (
              <span>
                Last result: {settings.schedule_status.last_summary.succeeded}/
                {settings.schedule_status.last_summary.scanned} succeeded
              </span>
            )}
          </div>
          {sweepMsg && <div className="text-xs text-blue-700">{sweepMsg}</div>}
        </div>

        {/* Telegram Interactive Bot */}
        <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <MessageCircle className="w-4 h-4 text-sky-600" />
              Interactive Telegram Bot
              {settings?.telegram?.status?.connected && (
                <span className="text-[11px] px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 font-medium">
                  Connected{settings.telegram.status.bot_username ? ` (@${settings.telegram.status.bot_username})` : ''}
                </span>
              )}
            </h2>
            <button
              type="button"
              onClick={handleTestTelegram}
              disabled={testingTg}
              className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center gap-1.5"
            >
              <Wifi className="w-3.5 h-3.5" />
              {testingTg ? 'Testing...' : 'Test Telegram Bot'}
            </button>
          </div>

          <p className="text-xs text-slate-500">
            Receive CVE & upgrade alerts, check fleet status (<code>/status</code>, <code>/targets</code>, <code>/cves</code>, <code>/jobs</code>), approve plans with inline buttons, and reply directly to AI questions from Telegram. Uses long-polling (no public URL needed).
          </p>

          <label className="flex items-center gap-2.5 text-xs text-slate-700">
            <input type="checkbox" checked={tgEnabled} onChange={(e) => setTgEnabled(e.target.checked)} />
            <span><strong>Enable Telegram Bot</strong></span>
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Bot Token (from @BotFather) {settings?.telegram?.bot_token_masked ? `(saved: ${settings.telegram.bot_token_masked})` : ''}
              </label>
              <input
                type="password"
                value={tgToken}
                onChange={(e) => setTgToken(e.target.value)}
                placeholder="Leave blank to keep existing token"
                className={inputCls}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Allowed Chat IDs (comma-separated)
              </label>
              <input
                value={tgChatIds}
                onChange={(e) => setTgChatIds(e.target.value)}
                placeholder="e.g. 123456789 (send /start to your bot to get your ID)"
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-5 text-xs text-slate-700">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={tgNotifyJobs} onChange={(e) => setTgNotifyJobs(e.target.checked)} />
              Notify on Plan Approvals, AI Questions & Job Completion
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={tgNotifyCves} onChange={(e) => setTgNotifyCves(e.target.checked)} />
              Notify on new fixable CRITICAL CVEs during Sweeps
            </label>
          </div>

          {tgTest && (
            <div
              className={`p-3 rounded-lg text-xs border flex items-center gap-2 ${
                tgTest.ok
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-red-50 border-red-200 text-red-700'
              }`}
            >
              {tgTest.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
              <span>{tgTest.message}</span>
            </div>
          )}
        </div>

        {/* Mattermost Notifications */}
        <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <MessageSquare className="w-4 h-4 text-indigo-600" />
              Mattermost Notifications
            </h2>
            <button
              type="button"
              onClick={handleTestMattermost}
              disabled={testingMm}
              className="px-3 py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center gap-1.5"
            >
              <Wifi className="w-3.5 h-3.5" />
              {testingMm ? 'Testing...' : 'Test Mattermost'}
            </button>
          </div>

          <p className="text-xs text-slate-500">
            Send CVE and upgrade job alerts to a Mattermost channel through an incoming webhook or a bot account. Save settings before sending a test message.
          </p>

          <label className="flex items-center gap-2.5 text-xs text-slate-700">
            <input type="checkbox" checked={mmEnabled} onChange={(e) => setMmEnabled(e.target.checked)} />
            <span><strong>Enable Mattermost notifications</strong></span>
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Connection Mode</label>
              <select
                value={mmMode}
                onChange={(e) => setMmMode(e.target.value as 'webhook' | 'bot')}
                className={inputCls}
              >
                <option value="webhook">Incoming Webhook</option>
                <option value="bot">Bot Account</option>
              </select>
            </div>
            {mmMode === 'webhook' ? (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Webhook URL{' '}
                  {settings?.mattermost?.has_webhook_url && settings.mattermost.webhook_url_masked
                    ? `(saved: ${settings.mattermost.webhook_url_masked})`
                    : ''}
                </label>
                <input
                  type="password"
                  value={mmWebhookUrl}
                  onChange={(e) => setMmWebhookUrl(e.target.value)}
                  placeholder="Leave blank to keep existing webhook URL"
                  className={`${inputCls} font-mono`}
                />
              </div>
            ) : (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Bot Token{' '}
                    {settings?.mattermost?.has_token && settings.mattermost.bot_token_masked
                      ? `(saved: ${settings.mattermost.bot_token_masked})`
                      : ''}
                  </label>
                  <input
                    type="password"
                    value={mmBotToken}
                    onChange={(e) => setMmBotToken(e.target.value)}
                    placeholder="Leave blank to keep existing token"
                    className={`${inputCls} font-mono`}
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Server URL</label>
                  <input
                    value={mmServerUrl}
                    onChange={(e) => setMmServerUrl(e.target.value)}
                    placeholder="https://mattermost.example.com"
                    className={`${inputCls} font-mono`}
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Channel ID</label>
                  <input
                    value={mmChannelId}
                    onChange={(e) => setMmChannelId(e.target.value)}
                    placeholder="Channel ID to post notifications to"
                    className={`${inputCls} font-mono`}
                  />
                </div>
              </>
            )}
          </div>

          <div className="flex flex-wrap gap-5 text-xs text-slate-700">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={mmNotifyJobs} onChange={(e) => setMmNotifyJobs(e.target.checked)} />
              Notify on job events
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={mmNotifyCves} onChange={(e) => setMmNotifyCves(e.target.checked)} />
              Notify on new CVEs
            </label>
          </div>

          {mmTest && (
            <div
              className={`p-3 rounded-lg text-xs border flex items-center gap-2 ${
                mmTest.ok
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-red-50 border-red-200 text-red-700'
              }`}
            >
              {mmTest.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
              <span>{mmTest.message}</span>
            </div>
          )}
        </div>

        {/* Default Autonomy */}
        <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-3">
          <h2 className="text-sm font-semibold text-slate-900">Default AI Autonomy Policy</h2>
          <select
            value={defaultAutonomy}
            onChange={(e) => setDefaultAutonomy(e.target.value as AutonomyMode)}
            className={inputCls}
          >
            <option value="plan_approval">Approve Plan Only (default — auto-runs non-destructive steps; AI still asks if needed)</option>
            <option value="autonomous">Fully Autonomous — End-to-end upgrade & troubleshooting without plan pause</option>
            <option value="interactive">Step-by-Step — Approve plan & every command individually</option>
          </select>
        </div>

        <div className="flex items-center gap-3">
          <button
            type="submit"
            disabled={saving}
            className="px-5 py-2.5 rounded-lg btn-primary text-xs font-semibold text-white flex items-center gap-2"
          >
            <Save className="w-4 h-4" />
            {saving ? 'Saving...' : 'Save Settings'}
          </button>
          {savedMsg && <span className="text-xs text-emerald-700 font-medium">{savedMsg}</span>}
        </div>
      </form>

      {/* Encrypted Configuration Backup & Restore */}
      <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-5">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Lock className="w-4 h-4 text-teal-600" />
            Encrypted Configuration Backup &amp; Restore
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Export all encrypted credentials, SSH jumphost chains, targets, health probes, auto-remediation policies, AI settings, and Telegram bot config into a portable AES-256-GCM encrypted file protected by your backup passphrase. Can be restored onto any fresh instance even with a different <code>VAULT_MASTER_KEY</code>.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* Export */}
          <form
            onSubmit={handleExportBackup}
            className="p-4 rounded-xl bg-slate-50 border border-line space-y-3 flex flex-col justify-between"
          >
            <div className="space-y-3">
              <div className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                <Download className="w-3.5 h-3.5 text-blue-600" />
                Export Encrypted Backup
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">Backup Passphrase (min 8 chars)</label>
                <input
                  type="password"
                  value={exportPass}
                  onChange={(e) => setExportPass(e.target.value)}
                  placeholder="Enter a strong passphrase..."
                  className={inputCls}
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">Confirm Passphrase</label>
                <input
                  type="password"
                  value={exportPassConfirm}
                  onChange={(e) => setExportPassConfirm(e.target.value)}
                  placeholder="Repeat passphrase..."
                  className={inputCls}
                />
              </div>
              {exportMsg && (
                <div
                  className={`p-2.5 rounded-lg text-xs border flex items-center gap-1.5 ${
                    exportMsg.ok
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                      : 'bg-red-50 border-red-200 text-red-700'
                  }`}
                >
                  {exportMsg.ok ? <CheckCircle2 className="w-3.5 h-3.5 shrink-0" /> : <XCircle className="w-3.5 h-3.5 shrink-0" />}
                  <span>{exportMsg.text}</span>
                </div>
              )}
            </div>
            <button
              type="submit"
              disabled={exporting || exportPass.length < 8}
              className="w-full px-4 py-2 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white flex items-center justify-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              {exporting ? 'Encrypting & Exporting...' : 'Download Encrypted Backup'}
            </button>
          </form>

          {/* Restore */}
          <form
            onSubmit={handleRestoreBackup}
            className="p-4 rounded-xl bg-slate-50 border border-line space-y-3 flex flex-col justify-between"
          >
            <div className="space-y-3">
              <div className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                <Upload className="w-3.5 h-3.5 text-teal-600" />
                Restore from Backup File
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">Backup File (.uabackup.json)</label>
                <input
                  type="file"
                  accept=".json,.uabackup.json,application/json"
                  onChange={handleBackupFileSelected}
                  className="block w-full text-xs text-slate-700 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-slate-300 file:text-xs file:font-medium file:bg-surface file:text-slate-700 hover:file:bg-slate-100"
                />
                {restoreEnvelope && (
                  <div className="mt-1.5 text-[11px] text-teal-800 bg-teal-50 border border-teal-200 rounded px-2 py-1">
                    <strong>{restoreFileName}</strong> ·{' '}
                    {restoreEnvelope.counts?.credentials ?? 0} credentials · {restoreEnvelope.counts?.targets ?? 0} targets ·{' '}
                    {restoreEnvelope.counts?.settings ?? 0} settings
                    {restoreEnvelope.created_at && (
                      <span className="text-teal-700"> ({new Date(restoreEnvelope.created_at).toLocaleString()})</span>
                    )}
                  </div>
                )}
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">Restore Mode</label>
                <select
                  value={restoreMode}
                  onChange={(e) => setRestoreMode(e.target.value as 'merge' | 'replace')}
                  className={inputCls}
                >
                  <option value="merge">Merge with existing (safe — upserts by ID/name)</option>
                  <option value="replace">Replace all (wipes existing targets, credentials &amp; history)</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">Backup Passphrase</label>
                <input
                  type="password"
                  value={restorePass}
                  onChange={(e) => setRestorePass(e.target.value)}
                  placeholder="Passphrase used when creating backup..."
                  className={inputCls}
                />
              </div>
              {restoreMsg && (
                <div
                  className={`p-2.5 rounded-lg text-xs border flex items-center gap-1.5 ${
                    restoreMsg.ok
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                      : 'bg-red-50 border-red-200 text-red-700'
                  }`}
                >
                  {restoreMsg.ok ? <CheckCircle2 className="w-3.5 h-3.5 shrink-0" /> : <XCircle className="w-3.5 h-3.5 shrink-0" />}
                  <span>{restoreMsg.text}</span>
                </div>
              )}
            </div>
            <button
              type="submit"
              disabled={restoring || !restoreEnvelope || !restorePass}
              className="w-full px-4 py-2 rounded-lg bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-xs font-semibold text-white flex items-center justify-center gap-1.5"
            >
              <Upload className="w-3.5 h-3.5" />
              {restoring ? 'Decrypting & Restoring...' : 'Restore Backup'}
            </button>
          </form>
        </div>
      </div>

      {/* Account Security — Change Password */}
      <form
        onSubmit={handleChangePassword}
        className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4"
      >
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Shield className="w-4 h-4 text-blue-600" />
            Account Security — Change Password
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Update your local admin login password (Argon2id hashed).
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Current Password</label>
            <input
              type="password"
              required
              value={curPassword}
              onChange={(e) => setCurPassword(e.target.value)}
              placeholder="Current password"
              className={inputCls}
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">New Password (min 8 chars)</label>
            <input
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="New strong password"
              className={inputCls}
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Confirm New Password</label>
            <input
              type="password"
              required
              minLength={8}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Repeat new password"
              className={inputCls}
            />
          </div>
        </div>

        {pwMsg && (
          <div
            className={`p-3 rounded-lg text-xs border flex items-center gap-2 ${
              pwMsg.ok
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                : 'bg-red-50 border-red-200 text-red-700'
            }`}
          >
            {pwMsg.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
            <span>{pwMsg.text}</span>
          </div>
        )}

        <div>
          <button
            type="submit"
            disabled={changingPw || !curPassword || newPassword.length < 8}
            className="px-4 py-2 rounded-lg bg-ink hover:bg-ink-soft disabled:opacity-50 text-xs font-semibold text-white"
          >
            {changingPw ? 'Updating Password...' : 'Update Password'}
          </button>
        </div>
      </form>

      {/* Database Maintenance & Pruning */}
      <div className="p-6 rounded-xl bg-surface border border-line shadow-card space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Database className="w-4 h-4 text-brand" />
            Database Maintenance &amp; Pruning
          </h2>
          {dbStats && (
            <span className="text-xs font-mono px-2.5 py-0.5 rounded-full bg-slate-100 text-slate-700 border border-line">
              DB size: {dbStats.db_size_mb.toFixed(1)} MB
            </span>
          )}
        </div>
        <p className="text-xs text-slate-500">
          Automatic daily pruning removes resolved findings older than 14 days, expired/bloated OSV cache entries, and scans older than 95 days, then compacts SQLite. You can also run a manual cleanup here.
        </p>

        {dbStats && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
            <div className="p-2.5 rounded-lg bg-slate-50 border border-line">
              <div className="text-slate-500">Open findings</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">{dbStats.open_findings.toLocaleString()}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-50 border border-line">
              <div className="text-slate-500">Resolved findings</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">{dbStats.resolved_findings.toLocaleString()}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-50 border border-line">
              <div className="text-slate-500">OSV cache entries</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">{dbStats.vuln_cache_rows.toLocaleString()}</div>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-50 border border-line">
              <div className="text-slate-500">Scan runs</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">{dbStats.scan_runs.toLocaleString()}</div>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={pruneResolvedDays}
            onChange={(e) => setPruneResolvedDays(e.target.value)}
            aria-label="Resolved findings retention"
            className="px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
          >
            <option value="0">Delete ALL resolved findings</option>
            <option value="7">Delete resolved older than 7 days</option>
            <option value="14">Delete resolved older than 14 days</option>
            <option value="30">Delete resolved older than 30 days</option>
          </select>

          <label className="flex items-center gap-2 text-xs text-slate-700 px-3 py-2 rounded-lg bg-surface border border-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={pruneClearCache}
              onChange={(e) => setPruneClearCache(e.target.checked)}
            />
            Clear entire OSV cache
          </label>

          <button
            type="button"
            disabled={pruningDb}
            onClick={async () => {
              setPruningDb(true);
              setPruneMsg(null);
              try {
                const res = await api.pruneDb({
                  resolved_retention_days: Number(pruneResolvedDays),
                  clear_all_cache: pruneClearCache,
                  vacuum: true,
                });
                setPruneMsg({
                  ok: true,
                  text: `Pruned ${res.deleted_resolved_findings.toLocaleString()} resolved findings, ${res.deleted_cache_rows.toLocaleString()} cache entries, and ${res.deleted_scan_runs.toLocaleString()} old scans. DB: ${res.size_before_mb} MB → ${res.size_after_mb} MB (reclaimed ${res.reclaimed_mb} MB).`,
                });
                loadDbStats();
              } catch (err: any) {
                setPruneMsg({ ok: false, text: err?.message || 'Database prune failed' });
              } finally {
                setPruningDb(false);
              }
            }}
            className="px-4 py-2 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white"
          >
            {pruningDb ? 'Pruning & Compacting...' : 'Prune & Compact Database'}
          </button>
        </div>

        {pruneMsg && (
          <div
            className={`p-3 rounded-lg text-xs border flex items-center gap-2 ${
              pruneMsg.ok
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                : 'bg-red-50 border-red-200 text-red-700'
            }`}
          >
            {pruneMsg.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
            <span>{pruneMsg.text}</span>
          </div>
        )}
      </div>
    </div>
  );
}
