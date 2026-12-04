import { useEffect, useState } from 'react';
import { Bot, CheckCircle2, Clock, MessageCircle, RefreshCw, Save, Shield, Wifi, XCircle } from 'lucide-react';
import { api } from '../api/client';
import type { AppSettings, AutonomyMode } from '../types';

export function SettingsPage() {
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

  const [defaultAutonomy, setDefaultAutonomy] = useState<AutonomyMode>('plan_approval');

  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState('');
  const [sweepMsg, setSweepMsg] = useState('');
  const [aiTest, setAiTest] = useState<{ ok: boolean; message: string; reply?: string } | null>(null);
  const [testingAi, setTestingAi] = useState(false);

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
      setDefaultAutonomy(s.default_autonomy_mode || 'plan_approval');
    });
  };

  useEffect(() => {
    loadSettings();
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
        default_autonomy_mode: defaultAutonomy,
      });
      setSettings(updated);
      setApiKey('');
      setTgToken('');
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

  const inputCls =
    'w-full px-3 py-2 rounded-lg bg-white border border-slate-300 text-sm text-slate-900 focus:outline-none focus:border-blue-600';

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Settings & AI Inference</h1>
        <p className="text-sm text-slate-500 mt-0.5">
          Configure your OpenAI-compatible inference endpoint, hybrid CVE scanners, and default AI autonomy guardrails.
        </p>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        {/* AI Provider */}
        <div className="p-6 rounded-xl bg-white border border-slate-200 shadow-xs space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Bot className="w-4 h-4 text-blue-600" />
              OpenAI-Compatible Inference Endpoint
            </h2>
            <button
              type="button"
              onClick={handleTestAI}
              disabled={testingAi}
              className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center gap-1.5"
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
        <div className="p-6 rounded-xl bg-white border border-slate-200 shadow-xs space-y-4">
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
        <div className="p-6 rounded-xl bg-white border border-slate-200 shadow-xs space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Clock className="w-4 h-4 text-blue-600" />
              Periodic Inventory & CVE Scanning
            </h2>
            <button
              type="button"
              onClick={handleRunSweep}
              className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center gap-1.5"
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

          <div className="text-[11px] text-slate-500 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 flex flex-wrap gap-x-4 gap-y-1">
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
        <div className="p-6 rounded-xl bg-white border border-slate-200 shadow-xs space-y-4">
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
              className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center gap-1.5"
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

        {/* Default Autonomy */}
        <div className="p-6 rounded-xl bg-white border border-slate-200 shadow-xs space-y-3">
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
            className="px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-xs font-semibold text-white flex items-center gap-2"
          >
            <Save className="w-4 h-4" />
            {saving ? 'Saving...' : 'Save Settings'}
          </button>
          {savedMsg && <span className="text-xs text-emerald-700 font-medium">{savedMsg}</span>}
        </div>
      </form>
    </div>
  );
}
