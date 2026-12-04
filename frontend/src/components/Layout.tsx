import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Activity,
  Bot,
  DatabaseBackup,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Server,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { User } from '../types';

interface LayoutProps {
  user: User;
  onLogout: () => void;
}

const navItems = [
  { to: '/', label: 'Dashboard', short: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/targets', label: 'Systems & Targets', short: 'Systems', icon: Server },
  { to: '/vulnerabilities', label: 'CVE Explorer', short: 'CVEs', icon: ShieldAlert },
  { to: '/jobs', label: 'AI Upgrades', short: 'Upgrades', icon: Bot },
  { to: '/backups', label: 'Backups & Snapshots', short: 'Backups', icon: DatabaseBackup },
  { to: '/credentials', label: 'Credentials Vault', short: 'Vault', icon: KeyRound },
  { to: '/settings', label: 'Settings & AI', short: 'Settings', icon: Settings },
];

// Shown in the phone bottom bar; the rest lives in the drawer.
const bottomNav = navItems.slice(0, 4);

function Brand() {
  return (
    <div className="flex items-center gap-3 min-w-0">
      <div className="w-9 h-9 shrink-0 rounded-lg bg-slate-900 flex items-center justify-center">
        <Activity className="w-5 h-5 text-white" />
      </div>
      <div className="min-w-0">
        <div className="font-semibold text-sm tracking-tight text-slate-900 truncate">Update Assistant</div>
        <div className="text-[11px] text-slate-500 truncate">CVE & Patch Ops</div>
      </div>
    </div>
  );
}

function NavList({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
      {navItems.map(({ to, label, icon: Icon, end }) => (
        <NavLink
          key={to}
          to={to}
          end={end}
          onClick={onNavigate}
          className={({ isActive }) =>
            `flex items-center gap-3 px-3 py-3 lg:py-2.5 rounded-lg text-sm font-medium transition-colors ${
              isActive
                ? 'bg-blue-50 text-blue-700 border border-blue-200'
                : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100 border border-transparent'
            }`
          }
        >
          <Icon className="w-4 h-4 shrink-0" />
          {label}
        </NavLink>
      ))}
    </nav>
  );
}

function UserFooter({ user, onLogout }: LayoutProps) {
  return (
    <div className="p-4 border-t border-slate-200 flex items-center justify-between">
      <div className="min-w-0">
        <div className="text-xs font-medium text-slate-800 truncate">{user.username}</div>
        <div className="text-[11px] text-slate-500 uppercase">{user.role}</div>
      </div>
      <button
        onClick={onLogout}
        title="Sign out"
        aria-label="Sign out"
        className="p-2.5 rounded-lg text-slate-500 hover:text-red-600 hover:bg-slate-100 transition-colors"
      >
        <LogOut className="w-4 h-4" />
      </button>
    </div>
  );
}

export function Layout({ user, onLogout }: LayoutProps) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const location = useLocation();

  // Close the drawer on navigation and with Escape.
  useEffect(() => setDrawerOpen(false), [location.pathname]);
  useEffect(() => {
    if (!drawerOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setDrawerOpen(false);
    window.addEventListener('keydown', onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.style.overflow = prev;
    };
  }, [drawerOpen]);

  return (
    <div className="min-h-dvh lg:flex bg-slate-50 text-slate-900">
      {/* Desktop sidebar */}
      <aside className="hidden lg:flex w-56 shrink-0 border-r border-slate-200 bg-white flex-col sticky top-0 h-dvh">
        <div className="px-4 py-3.5 border-b border-slate-200">
          <Brand />
        </div>
        <NavList />
        <UserFooter user={user} onLogout={onLogout} />
      </aside>

      {/* Mobile / tablet top bar */}
      <header className="lg:hidden sticky top-0 z-40 bg-white/90 backdrop-blur border-b border-slate-200 pt-[env(safe-area-inset-top)]">
        <div className="h-14 flex items-center justify-between gap-3 pl-[max(1rem,env(safe-area-inset-left))] pr-[max(0.5rem,env(safe-area-inset-right))]">
          <Brand />
          <button
            onClick={() => setDrawerOpen(true)}
            aria-label="Open menu"
            aria-expanded={drawerOpen}
            className="p-3 -m-1 rounded-lg text-slate-700 hover:bg-slate-100 active:bg-slate-200 transition-colors"
          >
            <Menu className="w-5 h-5" />
          </button>
        </div>
      </header>

      {/* Mobile / tablet drawer */}
      <div
        className={`lg:hidden fixed inset-0 z-50 transition-opacity duration-200 ${
          drawerOpen ? 'opacity-100' : 'opacity-0 pointer-events-none'
        }`}
        aria-hidden={!drawerOpen}
      >
        <div className="absolute inset-0 bg-slate-900/40 backdrop-blur-xs" onClick={() => setDrawerOpen(false)} />
        <aside
          className={`absolute right-0 top-0 h-full w-[min(20rem,85vw)] bg-white shadow-xl flex flex-col pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] pr-[env(safe-area-inset-right)] transition-transform duration-250 ease-out motion-reduce:transition-none ${
            drawerOpen ? 'translate-x-0' : 'translate-x-full'
          }`}
        >
          <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200">
            <span className="text-sm font-semibold text-slate-900">Menu</span>
            <button
              onClick={() => setDrawerOpen(false)}
              aria-label="Close menu"
              className="p-3 -m-1 rounded-lg text-slate-500 hover:bg-slate-100"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
          <NavList onNavigate={() => setDrawerOpen(false)} />
          <UserFooter user={user} onLogout={onLogout} />
        </aside>
      </div>

      <main className="flex-1 min-w-0">
        <div className="w-full max-w-[1680px] mx-auto px-[max(1rem,env(safe-area-inset-left))] py-4 sm:px-6 lg:px-5 lg:py-5 pb-[calc(5.5rem+env(safe-area-inset-bottom))] md:pb-6 lg:pb-5">
          <Outlet />
        </div>
      </main>

      {/* Phone bottom bar (tablets and the unfolded Duo use the top bar + drawer) */}
      <nav
        className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-white/95 backdrop-blur border-t border-slate-200 pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)]"
        aria-label="Primary"
      >
        <div className="grid grid-cols-4">
          {bottomNav.map(({ to, short, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `flex flex-col items-center justify-center gap-1 min-h-14 py-2 text-[11px] font-medium transition-colors ${
                  isActive ? 'text-blue-700' : 'text-slate-500 active:text-slate-900'
                }`
              }
            >
              <Icon className="w-5 h-5" />
              {short}
            </NavLink>
          ))}
        </div>
      </nav>
    </div>
  );
}
