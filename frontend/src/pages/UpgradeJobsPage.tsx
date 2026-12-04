import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bot, Clock } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/Badges';
import type { UpgradeJob } from '../types';

export function UpgradeJobsPage() {
  const [jobs, setJobs] = useState<UpgradeJob[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .listJobs()
      .then(setJobs)
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-bold text-slate-900 tracking-tight">AI Upgrade & Remediation Runs</h1>
        <p className="text-sm text-slate-500 mt-0.5">
          Open any run to watch live terminal output, approve commands, chat interactively with the AI, or trigger rollback.
        </p>
      </div>

      <div className="space-y-3">
        {loading ? (
          <div className="text-sm text-slate-500">Loading upgrade jobs...</div>
        ) : jobs.length === 0 ? (
          <div className="p-10 rounded-xl bg-white border border-slate-200 text-center text-sm text-slate-500">
            No AI upgrade jobs started yet. Open a target or the CVE Explorer to launch an upgrade.
          </div>
        ) : (
          jobs.map((j) => (
            <Link
              key={j.id}
              to={`/jobs/${j.id}`}
              className="block p-4 sm:p-5 rounded-xl bg-white border border-slate-200 shadow-xs hover:border-blue-400 transition-colors"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-9 h-9 shrink-0 rounded-lg bg-blue-50 border border-blue-200 flex items-center justify-center">
                    <Bot className="w-4 h-4 text-blue-600" />
                  </div>
                  <div>
                    <div className="font-semibold text-sm text-slate-900">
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
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <StatusBadge status={j.status} />
                  <span className="text-xs text-slate-500 flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5" />
                    {new Date(j.started_at).toLocaleString()}
                  </span>
                </div>
              </div>
              {j.error_message && (
                <div className="mt-3 text-xs text-red-700 bg-red-50 px-3 py-2 rounded-lg border border-red-200 truncate">
                  {j.error_message}
                </div>
              )}
            </Link>
          ))
        )}
      </div>
    </div>
  );
}
