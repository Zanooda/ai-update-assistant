import { NavLink, Outlet } from 'react-router-dom';
import {
  Activity,
  Bot,
  DatabaseBackup,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Server,
  Settings,
  ShieldAlert,
} from 'lucide-react';
import type { User } from '../types';

interface LayoutProps {
  user: User;
  onLogout: () => void;
}

const navItems = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/targets', label: 'Systems & Targets', icon: Server },
  { to: '/vulnerabilities', label: 'CVE Explorer', icon: ShieldAlert },
  { to: '/jobs', label: 'AI Upgrades', icon: Bot },
  { to: '/backups', label: 'Backups & Snapshots', icon: DatabaseBackup },
  { to: '/credentials', label: 'Credentials Vault', icon: KeyRound },
  { to: '/settings', label: 'Settings & AI', icon: Settings },
];

export function Layout({ user, onLogout }: LayoutProps) {
  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      <aside className="w-56 shrink-0 border-r border-slate-200 bg-white flex flex-col">
        <div className="px-4 py-3.5 border-b border-slate-200 flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-slate-900 flex items-center justify-center shrink-0">
            <Activity className="w-4 h-4 text-white" />
          </div>
          <div className="min-w-0">
            <div className="font-semibold text-sm tracking-tight text-slate-900 truncate">Update Assistant</div>
            <div className="text-[11px] text-slate-500 truncate">CVE & Patch Ops</div>
          </div>
        </div>

        <nav className="flex-1 p-2.5 space-y-0.5">
          {navItems.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-blue-50 text-blue-700 border border-blue-200'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100 border border-transparent'
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span className="truncate">{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="px-3.5 py-3 border-t border-slate-200 flex items-center justify-between">
          <div className="min-w-0">
            <div className="text-xs font-medium text-slate-800 truncate">{user.username}</div>
            <div className="text-[11px] text-slate-500 uppercase">{user.role}</div>
          </div>
          <button
            onClick={onLogout}
            title="Sign out"
            className="p-1.5 rounded-lg text-slate-500 hover:text-red-600 hover:bg-slate-100 transition-colors"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </aside>

      <main className="flex-1 min-w-0 overflow-y-auto">
        <div className="w-full max-w-[1680px] mx-auto px-4 py-4 lg:px-5 lg:py-5">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
