import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  Bot,
  Check,
  DatabaseBackup,
  Pause,
  Play,
  RotateCcw,
  Send,
  Square,
  Terminal,
  Trash2,
  User,
  X,
} from 'lucide-react';
import { api, createJobWebSocket } from '../api/client';
import { RiskBadge, StatusBadge } from '../components/Badges';
import { MarkdownRenderer } from '../components/MarkdownRenderer';
import { useAutoRefresh } from '../hooks/useAutoRefresh';
import type { BackupRecord, UpgradeEvent, UpgradeJob } from '../types';

const PHASES = ['planning', 'backing_up', 'upgrading', 'verifying', 'completed'];

export function UpgradeConsolePage() {
  const { jobId } = useParams<{ jobId: string }>();
  const navigate = useNavigate();
  const [job, setJob] = useState<UpgradeJob | null>(null);
  const [events, setEvents] = useState<UpgradeEvent[]>([]);
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [liveStreams, setLiveStreams] = useState<Record<string, string>>({});
  const [editedCommand, setEditedCommand] = useState('');
  const [rejectFeedback, setRejectFeedback] = useState('');
  const [selectedOptions, setSelectedOptions] = useState<Set<string>>(new Set());
  const [resumeNote, setResumeNote] = useState('');
  const [resumeError, setResumeError] = useState('');
  const [resuming, setResuming] = useState(false);
  const [deletingRun, setDeletingRun] = useState(false);
  const [submittingApproval, setSubmittingApproval] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [wsConnected, setWsConnected] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);

  const refreshJob = async () => {
    if (!jobId) return;
    const [j, b] = await Promise.all([api.getJob(jobId), api.getJobBackups(jobId)]);
    setJob(j);
    setBackups(b);
    if (j.pending_action_json?.command) {
      setEditedCommand(j.pending_action_json.command);
    }
  };

  useEffect(() => {
    if (!jobId) return;
    let disposed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let reconnectDelay = 1500;

    refreshJob().catch(() => {});

    const connect = () => {
      if (disposed) return;
      ws = createJobWebSocket(jobId);
      ws.onopen = () => {
        if (disposed) return;
        setWsConnected(true);
        reconnectDelay = 1500;
        refreshJob().catch(() => {});
      };
      ws.onclose = () => {
        if (disposed) return;
        setWsConnected(false);
        reconnectTimer = window.setTimeout(() => {
          reconnectDelay = Math.min(reconnectDelay * 1.5, 10000);
          connect();
        }, reconnectDelay);
      };
      ws.onerror = () => {
        ws?.close();
      };
      ws.onmessage = (msg) => {
        try {
          const data = JSON.parse(msg.data);
          if (data.kind === 'replay') {
            setEvents(data.events || []);
          } else if (data.kind === 'event' && data.event) {
            setEvents((prev) => {
              if (prev.some((e) => e.id === data.event.id)) return prev;
              return [...prev, data.event];
            });
            if (['status_change', 'approval_request', 'backup', 'plan', 'diff_summary'].includes(data.event.event_type)) {
              refreshJob().catch(() => {});
            }
          } else if (data.kind === 'stream_chunk') {
            setLiveStreams((prev) => ({
              ...prev,
              [data.call_id]: (prev[data.call_id] || '') + data.chunk,
            }));
          }
        } catch {
          // ignore malformed frames
        }
      };
    };

    connect();

    const ping = window.setInterval(() => {
      if (ws && ws.readyState === WebSocket.OPEN) ws.send('ping');
    }, 20000);

    return () => {
      disposed = true;
      window.clearInterval(ping);
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [jobId]);

  // Fallback silent sync if WebSocket is disconnected or while a job is still active
  const isTerminalJob = Boolean(job && ['completed', 'failed', 'cancelled', 'rolled_back'].includes(job.status));
  useAutoRefresh(
    async () => {
      if (!jobId) return;
      const [j, b, evs] = await Promise.all([api.getJob(jobId), api.getJobBackups(jobId), api.getJobEvents(jobId)]);
      setJob(j);
      setBackups(b);
      setEvents(evs);
    },
    wsConnected ? 15000 : 4000,
    { enabled: Boolean(jobId) && (!isTerminalJob || !wsConnected) }
  );

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [events.length]);

  useEffect(() => {
    setSelectedOptions(new Set());
  }, [job?.pending_action_json?.call_id]);

  const toggleMultiOption = (opt: string) => {
    setSelectedOptions((prev) => {
      const next = new Set(prev);
      if (next.has(opt)) next.delete(opt);
      else next.add(opt);
      return next;
    });
  };

  const handleApprove = async (approved: boolean) => {
    if (!jobId || submittingApproval) return;
    setSubmittingApproval(true);
    try {
      await api.approveJob(
        jobId,
        approved,
        approved && job?.pending_action_json?.kind === 'command_approval' ? editedCommand : undefined,
        rejectFeedback
      );
      setRejectFeedback('');
      // Optimistically clear the pending banner immediately so the button responds instantaneously
      setJob((prev) => (prev ? { ...prev, pending_action_json: null } : prev));
      setTimeout(() => {
        refreshJob().catch(() => {});
      }, 250);
    } finally {
      setSubmittingApproval(false);
    }
  };

  const handleChat = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!jobId || !chatInput.trim()) return;
    const text = chatInput.trim();
    setChatInput('');
    await api.sendJobMessage(jobId, text);
  };

  const handleControl = async (action: 'pause' | 'resume' | 'abort' | 'rollback', backupId?: string) => {
    if (!jobId) return;
    if (action === 'abort' && !confirm('Abort this active AI upgrade job immediately?')) return;
    if (action === 'rollback' && !confirm('Trigger rollback to the selected pre-upgrade backup?')) return;
    await api.controlJob(jobId, action, backupId);
    await refreshJob();
  };

  const handleResumeStoppedJob = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!jobId || resuming) return;
    const note = resumeNote.trim();
    if (job?.status === 'completed' && !note) {
      setResumeError('Please add a note explaining what was missed or needs follow-up.');
      return;
    }
    setResumeError('');
    setResuming(true);
    try {
      await api.resumeJob(jobId, note);
      setResumeNote('');
      await refreshJob();
    } catch (err: any) {
      setResumeError(err?.message || 'Failed to reopen upgrade job.');
    } finally {
      setResuming(false);
    }
  };

  const handleDeleteRun = async () => {
    if (!jobId || !job) return;
    if (
      !confirm(
        `Delete upgrade run #${job.id.slice(0, 8)}?\n\nThis removes the run history and console logs. Any pre-upgrade backups/snapshots are preserved.`
      )
    ) {
      return;
    }
    setDeletingRun(true);
    try {
      await api.deleteJob(jobId);
      navigate('/jobs');
    } catch (err: any) {
      alert(err?.message || 'Failed to delete upgrade run');
    } finally {
      setDeletingRun(false);
    }
  };

  if (!job) return <div className="text-sm text-slate-500">Connecting to AI upgrade workbench...</div>;

  const isTerminal = ['completed', 'failed', 'cancelled', 'rolled_back'].includes(job.status);
  const pending = job.pending_action_json;

  return (
    <div className="space-y-5">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <Link to="/jobs" className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-slate-900 mb-1.5">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to AI Upgrades
          </Link>
          <div className="flex items-center gap-3 flex-wrap">
            <h1 className="text-lg sm:text-xl font-bold text-slate-900 flex items-center gap-2">
              <Bot className="w-5 h-5 text-blue-600" />
              {job.target_name || job.target_id.slice(0, 8)}
            </h1>
            <StatusBadge status={job.status} />
            <span className="text-xs px-2 py-0.5 rounded bg-surface text-slate-700 border border-slate-300">
              Mode: {job.autonomy_mode}
            </span>
            <span className={`text-[11px] flex items-center gap-1 ${wsConnected ? 'text-emerald-700' : 'text-slate-500'}`}>
              <span className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-emerald-500' : 'bg-slate-400'}`} />
              {wsConnected ? 'Live stream' : 'Reconnecting'}
            </span>
          </div>
        </div>

        {!isTerminal ? (
          <div className="grid grid-cols-3 sm:flex items-center gap-2 w-full sm:w-auto">
            <button
              onClick={() => handleControl('pause')}
              className="px-3 py-2.5 sm:py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center justify-center gap-1.5"
            >
              <Pause className="w-3.5 h-3.5" /> Pause
            </button>
            <button
              onClick={() => handleControl('resume')}
              className="px-3 py-2.5 sm:py-1.5 rounded-lg bg-surface hover:bg-slate-100 text-xs text-slate-700 border border-slate-300 flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Resume
            </button>
            <button
              onClick={() => handleControl('abort')}
              className="px-3 py-2.5 sm:py-1.5 rounded-lg bg-red-50 hover:bg-red-100 text-xs font-semibold text-red-700 border border-red-200 flex items-center justify-center gap-1.5"
            >
              <Square className="w-3.5 h-3.5" /> Abort
            </button>
          </div>
        ) : (
          <button
            type="button"
            onClick={handleDeleteRun}
            disabled={deletingRun}
            className="px-3 py-2 sm:py-1.5 rounded-lg bg-red-50 hover:bg-red-100 text-xs font-semibold text-red-700 border border-red-200 flex items-center justify-center gap-1.5 disabled:opacity-50"
            title="Delete this finished upgrade run (preserves backups)"
          >
            <Trash2 className="w-3.5 h-3.5" />
            {deletingRun ? 'Deleting...' : 'Delete Run'}
          </button>
        )}
      </div>

      {/* Phase Stepper */}
      <div className="grid grid-cols-5 gap-1 sm:gap-2">
        {PHASES.map((p, idx) => {
          const active =
            job.status === p ||
            (p === 'planning' && job.status === 'awaiting_plan_approval') ||
            (p === 'upgrading' && ['awaiting_approval', 'troubleshooting'].includes(job.status));
          const done = PHASES.indexOf(job.status) > idx || job.status === 'completed';
          const skippedBackup = p === 'backing_up' && !job.require_backup;
          return (
            <div
              key={p}
              className={`px-1 sm:px-3 py-2 rounded-lg text-[10px] sm:text-xs leading-tight font-medium text-center border break-words ${
                active
                  ? 'bg-blue-50 border-blue-400 text-blue-800'
                  : skippedBackup
                  ? 'bg-slate-100 border-line text-slate-400 line-through'
                  : done
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-surface border-line text-slate-500'
              }`}
            >
              {idx + 1}. {p.replace('_', ' ')}
            </div>
          );
        })}
      </div>

      {/* Resume Banner for Failed / Cancelled / Interrupted Jobs */}
      {(job.status === 'failed' || job.status === 'cancelled') && (
        <form
          onSubmit={handleResumeStoppedJob}
          className="p-4 rounded-xl bg-blue-50 border border-blue-200 flex flex-wrap items-center gap-3"
        >
          <div className="text-xs text-blue-950 font-medium">
            Job stopped ({job.status}). Resume from the saved transcript to finish cleanly:
          </div>
          <input
            value={resumeNote}
            onChange={(e) => setResumeNote(e.target.value)}
            placeholder="Optional guidance when resuming (e.g. finish upgrading remaining packages & clean up)..."
            className="flex-1 min-w-[220px] px-3 py-1.5 rounded-lg bg-surface border border-blue-300 text-xs text-slate-900"
          />
          <button
            type="submit"
            disabled={resuming}
            className="px-4 py-1.5 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            {resuming ? 'Resuming...' : 'Resume Job'}
          </button>
        </form>
      )}

      {/* Rendered Markdown Outcome Card when Job is Finished */}
      {isTerminal && (job.summary || job.error_message) && (
        <div
          className={`p-5 rounded-xl border shadow-card space-y-2.5 ${
            job.status === 'completed'
              ? 'bg-surface border-emerald-300'
              : job.status === 'failed'
                ? 'bg-red-50/40 border-red-300'
                : 'bg-surface border-slate-300'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Check className={`w-4 h-4 ${job.status === 'completed' ? 'text-emerald-600' : 'text-slate-600'}`} />
              Upgrade Outcome
            </div>
            <StatusBadge status={job.status} />
          </div>
          {job.error_message && (
            <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 font-mono whitespace-pre-wrap">
              {job.error_message}
            </div>
          )}
          {job.summary && <MarkdownRenderer content={job.summary} />}
        </div>
      )}

      {/* Reopen Completed Upgrade with a Follow-up Note */}
      {job.status === 'completed' && (
        <form
          onSubmit={handleResumeStoppedJob}
          className="p-4 rounded-xl bg-blue-50/70 border border-blue-200 space-y-2.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-blue-950 flex items-center gap-1.5">
                <RotateCcw className="w-3.5 h-3.5 text-blue-600" />
                Reopen Completed Upgrade
              </div>
              <p className="text-[11px] text-slate-600 mt-0.5">
                Spotted something the AI missed or assumed incorrectly? Add a note and it will re-verify live state and continue this run.
              </p>
            </div>
          </div>
          <textarea
            rows={2}
            value={resumeNote}
            onChange={(e) => {
              setResumeNote(e.target.value);
              if (resumeError) setResumeError('');
            }}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && resumeNote.trim() && !resuming) {
                e.preventDefault();
                handleResumeStoppedJob();
              }
            }}
            placeholder="e.g. You assumed nginx reloaded, but it is still running the old binary — please restart it and verify..."
            className="w-full px-3 py-2 rounded-lg bg-surface border border-blue-300 text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-400"
          />
          {resumeError && (
            <div className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg px-2.5 py-1.5">
              {resumeError}
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] text-slate-500">Tip: Press Ctrl+Enter to reopen immediately.</span>
            <button
              type="submit"
              disabled={resuming || !resumeNote.trim()}
              className="px-4 py-1.5 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-1.5"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              {resuming ? 'Reopening...' : 'Reopen & Continue'}
            </button>
          </div>
        </form>
      )}

      {/* Before / After Diff Summary Card */}
      {job.diff_summary_json &&
        ((job.diff_summary_json.upgraded_packages || []).length > 0 ||
          (job.diff_summary_json.resolved_cves || []).length > 0 ||
          (job.diff_summary_json.file_diffs || []).length > 0) && (
          <div className="p-4 rounded-xl bg-surface border border-line shadow-card space-y-3 text-xs">
            <div className="font-semibold text-slate-900">
              Post-Upgrade Summary Diff — {(job.diff_summary_json.upgraded_packages || []).length} package(s) upgraded ·{' '}
              {(job.diff_summary_json.resolved_cves || []).length} CVE(s) resolved ·{' '}
              {(job.diff_summary_json.file_diffs || []).length} config file(s) modified
            </div>
            {(job.diff_summary_json.upgraded_packages || []).length > 0 && (
              <div className="max-h-36 overflow-y-auto bg-slate-50 border border-line rounded-lg p-2.5 font-mono text-[11px] space-y-0.5">
                {(job.diff_summary_json.upgraded_packages || []).slice(0, 40).map((u, idx) => (
                  <div key={idx}>
                    <span className="text-slate-800">{u.name}</span>:{' '}
                    <span className="text-rose-700">{u.from}</span> →{' '}
                    <span className="text-emerald-700 font-semibold">{u.to}</span>
                  </div>
                ))}
              </div>
            )}
            {(job.diff_summary_json.file_diffs || []).map((fd, idx) => (
              <details key={idx} className="bg-slate-50 border border-line rounded-lg p-2">
                <summary className="cursor-pointer font-mono text-slate-800 font-medium">{fd.path}</summary>
                <pre className="mt-2 font-mono text-[11px] text-slate-700 whitespace-pre-wrap overflow-x-auto">{fd.diff}</pre>
              </details>
            ))}
          </div>
        )}

      {/* Pending Approval Banner */}
      {pending && !isTerminal && (
        <div className="p-5 rounded-xl bg-amber-50 border-2 border-amber-400 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-amber-950 font-semibold text-sm flex-wrap">
              <AlertTriangle className="w-5 h-5 text-amber-600" />
              {pending.title || 'Operator Approval Required'}
              {pending.kind === 'agent_question' && pending.question_type === 'multi_select' && (
                <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-blue-100 text-blue-800 border border-blue-200">
                  Multiple Choice
                </span>
              )}
              {pending.kind === 'agent_question' && pending.question_type === 'single_select' && Array.isArray(pending.options) && pending.options.length > 0 && (
                <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-amber-100 text-amber-900 border border-amber-300">
                  Single Choice
                </span>
              )}
            </div>
            {pending.risk && <RiskBadge risk={pending.risk} />}
          </div>
          {pending.description && (
            <MarkdownRenderer content={String(pending.description)} className="text-amber-950" />
          )}
          {pending.reason && <p className="text-xs text-slate-700">AI Rationale: {pending.reason}</p>}

          {pending.kind === 'command_approval' && (
            <div>
              <label className="block text-[11px] font-medium text-amber-900 mb-1">Command (editable before approving):</label>
              <input
                value={editedCommand}
                onChange={(e) => setEditedCommand(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-surface border border-amber-400 font-mono text-xs text-slate-900"
              />
            </div>
          )}

          {pending.kind === 'file_write_approval' && (
            <pre className="p-3 rounded-lg bg-surface border border-line text-[11px] font-mono text-slate-800 max-h-48 overflow-auto">
              # {pending.path}
              {'\n'}
              {pending.content_preview}
            </pre>
          )}

          {pending.kind === 'agent_question' ? (
            <div className="space-y-3 pt-1">
              {Array.isArray(pending.options) && pending.options.length > 0 && pending.question_type === 'multi_select' ? (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {pending.options.map((opt: string, idx: number) => {
                      const checked = selectedOptions.has(opt);
                      return (
                        <label
                          key={idx}
                          className={`flex items-center gap-2.5 px-3 py-2 rounded-lg border text-xs font-medium cursor-pointer transition-colors ${
                            checked
                              ? 'bg-blue-50 border-blue-500 text-blue-950'
                              : 'bg-surface border-slate-300 text-slate-800 hover:border-blue-300'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleMultiOption(opt)}
                          />
                          <span>{opt}</span>
                        </label>
                      );
                    })}
                  </div>
                  <div className="flex flex-wrap items-center gap-2.5">
                    {pending.allow_custom !== false && (
                      <input
                        value={rejectFeedback}
                        onChange={(e) => setRejectFeedback(e.target.value)}
                        placeholder="Optional additional note or custom instruction..."
                        className="flex-1 min-w-[220px] px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
                      />
                    )}
                    <button
                      type="button"
                      disabled={selectedOptions.size === 0 && !rejectFeedback.trim()}
                      onClick={async () => {
                        if (!jobId) return;
                        const chosen = (pending.options as string[]).filter((o) => selectedOptions.has(o));
                        const parts: string[] = [];
                        if (chosen.length > 0) parts.push(`Selected: ${chosen.join(', ')}`);
                        if (rejectFeedback.trim()) parts.push(rejectFeedback.trim());
                        await api.approveJob(jobId, true, undefined, parts.join('\n'));
                        setSelectedOptions(new Set());
                        setRejectFeedback('');
                        await refreshJob();
                      }}
                      className="px-4 py-2 rounded-lg btn-primary disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-1.5"
                    >
                      <Check className="w-3.5 h-3.5" />
                      Submit Selected ({selectedOptions.size})
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  {Array.isArray(pending.options) && pending.options.length > 0 && (
                    <div className="flex flex-wrap gap-2">
                      {pending.options.map((opt: string, idx: number) => (
                        <button
                          key={idx}
                          type="button"
                          onClick={async () => {
                            if (!jobId) return;
                            await api.approveJob(jobId, true, undefined, opt);
                            await refreshJob();
                          }}
                          className="px-3 py-1.5 rounded-lg bg-surface hover:bg-blue-50 text-xs font-medium text-slate-800 border border-slate-300 hover:border-blue-400 transition-colors"
                        >
                          {opt}
                        </button>
                      ))}
                    </div>
                  )}
                  {(pending.allow_custom !== false || !Array.isArray(pending.options) || pending.options.length === 0) && (
                    <div className="flex flex-wrap items-center gap-2.5">
                      <input
                        value={rejectFeedback}
                        onChange={(e) => setRejectFeedback(e.target.value)}
                        onKeyDown={async (e) => {
                          if (e.key === 'Enter' && rejectFeedback.trim() && jobId) {
                            await api.approveJob(jobId, true, undefined, rejectFeedback.trim());
                            setRejectFeedback('');
                            await refreshJob();
                          }
                        }}
                        placeholder="Type your answer or instructions for the AI..."
                        className="flex-1 min-w-[220px] px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900"
                      />
                      <button
                        onClick={async () => {
                          if (!jobId) return;
                          await api.approveJob(jobId, true, undefined, rejectFeedback.trim() || 'Proceed');
                          setRejectFeedback('');
                          await refreshJob();
                        }}
                        className="px-4 py-2 rounded-lg btn-primary text-xs font-semibold text-white flex items-center gap-1.5"
                      >
                        <Send className="w-3.5 h-3.5" />
                        Send Reply
                      </button>
                    </div>
                  )}
                </>
              )}
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <button
                onClick={() => handleApprove(true)}
                disabled={submittingApproval}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-1.5"
              >
                <Check className="w-4 h-4" />
                {submittingApproval
                  ? 'Approving...'
                  : pending.kind === 'plan_approval'
                    ? 'Approve Plan & Run'
                    : 'Approve & Execute'}
              </button>
              <input
                value={rejectFeedback}
                onChange={(e) => setRejectFeedback(e.target.value)}
                disabled={submittingApproval}
                placeholder="Optional feedback or alternative instruction if rejecting..."
                className="flex-1 min-w-[200px] px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900 disabled:opacity-50"
              />
              <button
                onClick={() => handleApprove(false)}
                disabled={submittingApproval}
                className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-700 disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-1.5"
              >
                <X className="w-4 h-4" />
                {pending.kind === 'plan_approval' ? 'Cancel Plan' : 'Reject'}
              </button>
            </div>
          )}
        </div>
      )}

      {/* Split Workbench */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Live Timeline & Terminal (2 cols) */}
        <div className="lg:col-span-2 rounded-xl bg-surface border border-line shadow-card flex flex-col h-[70dvh] lg:h-[max(640px,calc(100dvh-13rem))] min-h-[420px]">
          <div className="px-4 py-3 border-b border-line flex items-center gap-2 text-xs font-semibold text-slate-800">
            <Terminal className="w-4 h-4 text-slate-600" />
            Live Execution Timeline & Terminal Output
          </div>
          <div className="flex-1 overflow-y-auto p-4 space-y-3 text-xs bg-slate-50/50">
            {events.map((ev) => {
              const p = ev.payload_json || {};
              if (ev.event_type === 'plan') {
                return (
                  <div key={ev.id} className="p-4 rounded-xl bg-blue-50/70 border border-blue-200">
                    <div className="font-semibold text-blue-900 mb-2">AI Upgrade Plan</div>
                    <MarkdownRenderer content={String(p.plan_markdown || '')} />
                  </div>
                );
              }
              if (ev.event_type === 'backup') {
                return (
                  <div key={ev.id} className="p-3.5 rounded-xl bg-teal-50/70 border border-teal-200 space-y-1.5">
                    <div className="font-semibold text-teal-900 flex items-center gap-1.5">
                      <DatabaseBackup className="w-4 h-4" /> Pre-Upgrade Snapshot / Backup Event
                    </div>
                    {p.skipped && (
                      <div className="text-xs text-slate-600">{p.message || 'Pre-upgrade backup skipped.'}</div>
                    )}
                    {(p.backups || []).map((b: any, i: number) => (
                      <div key={i} className="font-mono text-[11px] text-slate-800">
                        [{b.status}] {b.provider} → {b.snapshot_ref || b.ref} {b.error ? `(ERR: ${b.error})` : ''}
                      </div>
                    ))}
                    {p.restore && (
                      <div className="font-mono text-[11px] text-amber-900">
                        Rollback {p.ok ? 'succeeded' : 'failed'}: {p.message}
                      </div>
                    )}
                  </div>
                );
              }
              if (ev.event_type === 'tool_call') {
                const live = liveStreams[p.call_id];
                return (
                  <div key={ev.id} className="p-3.5 rounded-xl bg-surface border border-line space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900">
                        $ {p.command || `${p.tool}(${p.path || ''})`}
                      </span>
                      {p.risk && <RiskBadge risk={p.risk} />}
                    </div>
                    {p.reason && <div className="text-slate-600">{p.reason}</div>}
                    {live && (
                      <pre className="p-2.5 rounded bg-slate-100 border border-line text-slate-900 font-mono text-[11px] whitespace-pre-wrap max-h-48 overflow-auto">
                        {live}
                      </pre>
                    )}
                  </div>
                );
              }
              if (ev.event_type === 'tool_output') {
                const text = [p.stdout, p.stderr, p.output, p.error, p.summary].filter(Boolean).join('\n');
                const isErr = (p.exit_code && p.exit_code !== 0) || p.blocked || p.rejected || p.ok === false;
                return (
                  <div
                    key={ev.id}
                    className={`p-3 rounded-lg font-mono text-[11px] border ${
                      isErr
                        ? 'bg-red-50 border-red-200 text-red-800'
                        : 'bg-slate-100/80 border-line text-slate-800'
                    }`}
                  >
                    <div className="text-[10px] text-slate-500 mb-1">
                      {p.exit_code !== undefined ? `exit=${p.exit_code} (${p.duration_ms}ms)` : 'tool output'}
                    </div>
                    <pre className="whitespace-pre-wrap max-h-56 overflow-auto">{text || '(no output)'}</pre>
                  </div>
                );
              }
              if (ev.event_type === 'assistant_message') {
                return (
                  <div key={ev.id} className="p-3.5 rounded-xl bg-surface border border-line flex gap-2.5">
                    <Bot className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
                    <div className="min-w-0 flex-1">
                      <MarkdownRenderer content={String(p.content || '')} />
                    </div>
                  </div>
                );
              }
              if (ev.event_type === 'user_message') {
                return (
                  <div key={ev.id} className="p-3.5 rounded-xl bg-blue-50 border border-blue-200 flex gap-2.5">
                    <User className="w-4 h-4 text-blue-700 shrink-0 mt-0.5" />
                    <div className="min-w-0 flex-1 space-y-1">
                      {p.reopen && (
                        <span className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wide px-1.5 py-0.5 rounded bg-blue-100 text-blue-800 border border-blue-200">
                          <RotateCcw className="w-2.5 h-2.5" />
                          Reopened upgrade
                        </span>
                      )}
                      <div className="whitespace-pre-wrap text-blue-950">{p.content}</div>
                    </div>
                  </div>
                );
              }
              if (ev.event_type === 'error') {
                return (
                  <div key={ev.id} className="p-3 rounded-lg bg-red-50 border border-red-200 text-red-700">
                    {p.message}
                  </div>
                );
              }
              if (ev.event_type === 'approval_request') {
                // Plan approval is already shown via the formatted plan card + active approval banner.
                if (p.kind === 'plan_approval') {
                  return null;
                }
                // Hide while this exact request is already shown in the active approval banner above.
                if (
                  pending &&
                  !isTerminal &&
                  pending.kind === p.kind &&
                  ((p.call_id && pending.call_id === p.call_id) ||
                    (!p.call_id && pending.description === p.description))
                ) {
                  return null;
                }
                if (p.kind === 'agent_question' && p.description) {
                  return (
                    <div key={ev.id} className="p-3.5 rounded-xl bg-amber-50/70 border border-amber-200 space-y-1.5">
                      <div className="font-semibold text-amber-900 text-xs">
                        {p.title || 'AI Question'}
                      </div>
                      <MarkdownRenderer content={String(p.description)} className="text-amber-950" />
                    </div>
                  );
                }
                return (
                  <div key={ev.id} className="text-[11px] text-slate-500 flex items-center gap-2">
                    <span className="uppercase font-mono">approval</span>
                    <span>{p.title || p.command || p.path || 'Operator approval requested'}</span>
                  </div>
                );
              }
              if (ev.event_type === 'approval_response') {
                const verb = p.approved ? 'Approved' : 'Rejected';
                const via = p.source ? ` (${p.source})` : '';
                const details = [p.feedback, p.edited_command ? `edited: ${p.edited_command}` : '']
                  .filter(Boolean)
                  .join(' · ');
                return (
                  <div key={ev.id} className="text-[11px] text-slate-600 flex items-center gap-2">
                    <span
                      className={`uppercase font-mono font-medium ${
                        p.approved ? 'text-emerald-700' : 'text-red-700'
                      }`}
                    >
                      {verb}
                    </span>
                    <span>
                      Operator {verb.toLowerCase()}
                      {via}
                      {details ? ` — ${details}` : ''}
                    </span>
                  </div>
                );
              }
              if (ev.event_type === 'diff_summary') {
                // Already rendered in the formatted Post-Upgrade Summary Diff card above.
                return null;
              }
              if (ev.event_type === 'verification') {
                return (
                  <div key={ev.id} className="text-[11px] text-emerald-800 bg-emerald-50/70 border border-emerald-200 rounded-lg px-3 py-2">
                    Post-upgrade verification scan complete —{' '}
                    <strong>{p.resolved_cves_count ?? 0}</strong> CVE(s) resolved · Remaining open:{' '}
                    <span className="font-mono">
                      C:{p.critical ?? 0} H:{p.high ?? 0} M:{p.medium ?? 0} L:{p.low ?? 0}
                    </span>
                  </div>
                );
              }
              if (
                ev.event_type === 'status_change' &&
                ['completed', 'failed', 'cancelled', 'rolled_back'].includes(String(p.status || ''))
              ) {
                return (
                  <div key={ev.id} className="text-[11px] text-slate-500 flex items-center gap-2">
                    <span className="uppercase font-mono">status_change</span>
                    <span>Job finished ({p.status}) — see Upgrade Outcome above.</span>
                  </div>
                );
              }
              return (
                <div key={ev.id} className="text-[11px] text-slate-500 flex items-center gap-2">
                  <span className="uppercase font-mono">{ev.event_type}</span>
                  <span>{p.message || p.status || JSON.stringify(p)}</span>
                </div>
              );
            })}
            <div ref={bottomRef} />
          </div>
        </div>

        {/* Right Sidebar: Interactive Chat + Pre-Upgrade Backups */}
        <div className="space-y-5 flex flex-col">
          {/* Interactive Steering Chat */}
          <div className="rounded-xl bg-surface border border-line shadow-card p-4 flex flex-col gap-3">
            <div className="text-xs font-semibold text-slate-900 flex items-center gap-2">
              <Bot className="w-4 h-4 text-blue-600" />
              Interactive AI Guidance
            </div>
            <p className="text-[11px] text-slate-500">
              Send hints, config preferences, or troubleshooting directions to steer the AI agent in real time.
            </p>
            <form onSubmit={handleChat} className="flex gap-2">
              <input
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                disabled={isTerminal}
                placeholder={
                  job.status === 'completed'
                    ? 'Job completed — use Reopen above to follow up'
                    : isTerminal
                      ? 'Job finished'
                      : 'e.g. Check /etc/nginx/conf.d and keep old config...'
                }
                className="flex-1 px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs text-slate-900 disabled:bg-slate-100 disabled:text-slate-400"
              />
              <button
                type="submit"
                disabled={isTerminal || !chatInput.trim()}
                className="px-3 py-2 rounded-lg btn-primary disabled:opacity-40 text-white"
              >
                <Send className="w-3.5 h-3.5" />
              </button>
            </form>
          </div>

          {/* Pre-Upgrade Backups Card with 1-Click Rollback */}
          <div className="rounded-xl bg-surface border border-line shadow-card p-4 space-y-3 flex-1">
            <div className="text-xs font-semibold text-teal-800 flex items-center gap-2">
              <DatabaseBackup className="w-4 h-4" />
              Pre-Upgrade Snapshots ({backups.length})
            </div>
            {backups.length === 0 ? (
              <div className="text-xs text-slate-500">
                {job.require_backup
                  ? 'No backups recorded for this job yet.'
                  : 'Pre-upgrade backup disabled for this job.'}
              </div>
            ) : (
              <div className="space-y-2.5">
                {backups.map((b) => (
                  <div key={b.id} className="p-3 rounded-lg bg-slate-50 border border-line space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-teal-800">{b.provider}</span>
                      <StatusBadge status={b.status} />
                    </div>
                    <div className="font-mono text-[11px] text-slate-700 break-all">{b.snapshot_ref}</div>
                    <div className="flex items-center gap-1.5 mt-1">
                      {b.status === 'created' && (
                        <button
                          onClick={() => handleControl('rollback', b.id)}
                          className="flex-1 py-1.5 px-2.5 rounded-md bg-amber-50 hover:bg-amber-100 text-[11px] font-semibold text-amber-900 border border-amber-300 flex items-center justify-center gap-1.5"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          Rollback
                        </button>
                      )}
                      <button
                        onClick={async () => {
                          if (!confirm(`Delete backup "${b.snapshot_ref}" (${b.provider}) and remove it from the list?`)) return;
                          try {
                            await api.deleteBackup(b.id);
                            setBackups((prev) => prev.filter((x) => x.id !== b.id));
                          } catch (err: any) {
                            if (confirm(`Remote deletion failed:\n${err.message}\n\nForce-remove this record from the list anyway?`)) {
                              await api.deleteBackup(b.id, true);
                              setBackups((prev) => prev.filter((x) => x.id !== b.id));
                            }
                          }
                        }}
                        title="Delete snapshot/backup"
                        className="py-1.5 px-2.5 rounded-md bg-surface hover:bg-red-50 text-[11px] font-medium text-red-700 border border-red-200 flex items-center justify-center gap-1"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        Delete
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
