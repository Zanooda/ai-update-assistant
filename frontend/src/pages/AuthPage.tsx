import { useState } from 'react';
import { Activity, Lock, ShieldCheck } from 'lucide-react';
import { api, setToken } from '../api/client';
import type { User } from '../types';

interface AuthPageProps {
  needsSetup: boolean;
  onAuthenticated: (user: User) => void;
}

export function AuthPage({ needsSetup, onAuthenticated }: AuthPageProps) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = needsSetup
        ? await api.setupAdmin(username, password)
        : await api.login(username, password);
      setToken(res.access_token);
      onAuthenticated(res.user);
    } catch (err: any) {
      setError(err.message || 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-dvh bg-ink flex items-center justify-center p-4 bg-[radial-gradient(60rem_40rem_at_20%_-10%,rgb(57_135_229/0.28),transparent),radial-gradient(40rem_30rem_at_110%_110%,rgb(57_135_229/0.14),transparent)]">
      <div className="animate-rise w-full max-w-md bg-surface border border-slate-200 rounded-2xl p-8 shadow-pop">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-[#3987e5] to-[#1c5cab] shadow-[0_6px_18px_-6px_rgb(57_135_229/0.8)] flex items-center justify-center">
            <Activity className="w-6 h-6 text-white" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-900">Update Assistant</h1>
            <p className="text-xs text-slate-500">
              {needsSetup ? 'Initial Admin Account Setup' : 'Sign in to Fleet Operations Console'}
            </p>
          </div>
        </div>

        {needsSetup && (
          <div className="mb-5 p-3.5 rounded-lg bg-blue-50 border border-blue-200 text-xs text-blue-900 flex gap-2.5">
            <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-blue-600" />
            <span>
              Create your local administrator account. All infrastructure credentials will be encrypted at rest using AES-256-GCM.
            </span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1.5">Username</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              minLength={3}
              className="w-full px-3.5 py-2.5 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900 focus:outline-none focus:border-blue-600"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1.5">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              minLength={needsSetup ? 8 : 1}
              placeholder={needsSetup ? 'At least 8 characters' : '••••••••'}
              className="w-full px-3.5 py-2.5 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900 focus:outline-none focus:border-blue-600"
            />
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-sm font-semibold text-white flex items-center justify-center gap-2 transition-colors"
          >
            <Lock className="w-4 h-4" />
            {loading ? 'Please wait...' : needsSetup ? 'Create Admin & Launch' : 'Sign In'}
          </button>
        </form>
      </div>
    </div>
  );
}
