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
  Monitor,
  Moon,
  Server,
  Settings,
  ShieldAlert,
  Sun,
  X,
} from 'lucide-react';
import type { User } from '../types';
import { SweepProgressBar } from './SweepProgressBar';
import { useIsClassic, useTheme, type ThemeChoice } from './theme';

interface LayoutProps {
  user: User;
  onLogout: () => void;
}

const navItems = [
  { to: '/', label: 'Dashboard', short: 'Overview', icon: LayoutDashboard, end: true, group: 'Overview' },
  { to: '/targets', label: 'Systems & Targets', short: 'Systems', icon: Server, group: 'Operate' },
  { to: '/vulnerabilities', label: 'CVE Explorer', short: 'CVEs', icon: ShieldAlert, group: 'Operate' },
  { to: '/jobs', label: 'AI Upgrades', short: 'Upgrades', icon: Bot, group: 'Operate' },
  { to: '/backups', label: 'Backups & Snapshots', short: 'Backups', icon: DatabaseBackup, group: 'Operate' },
  { to: '/credentials', label: 'Credentials Vault', short: 'Vault', icon: KeyRound, group: 'Admin' },
  { to: '/settings', label: 'Settings & AI', short: 'Settings', icon: Settings, group: 'Admin' },
];
const groups = ['Overview', 'Operate', 'Admin'];

// Shown in the phone bottom bar; the rest lives in the drawer.
const bottomNav = navItems.slice(0, 4);

function Brand() {
  return (
    <div className="flex items-center gap-2.5 min-w-0">
      <div className="w-7 h-7 shrink-0 rounded-md btn-primary flex items-center justify-center">
        <Activity className="w-4 h-4" strokeWidth={2.25} />
      </div>
      <div className="min-w-0 leading-tight">
        <div className="font-semibold text-sm text-slate-900 truncate">Update Assistant</div>
        <div className="text-[11px] text-slate-500 truncate">CVE & patch ops</div>
      </div>
    </div>
  );
}

function NavList({ onNavigate }: { onNavigate?: () => void }) {
  const classic = useIsClassic();
  return (
    <nav className="flex-1 min-h-0 px-2.5 py-3 space-y-4 overflow-y-auto" aria-label="Main">
      {groups.map((g, gi) => (
        <div key={g} className={gi ? 'pt-3 border-t border-line' : ''}>
          <div className="space-y-px">
            {navItems
              .filter((n) => n.group === g)
              .map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  onClick={onNavigate}
                  className={({ isActive }) =>
                    `flex items-center gap-2.5 px-2.5 py-2.5 lg:py-1.5 rounded-md text-[13px] transition-colors duration-100 ${
                      isActive
                        ? classic
                          ? 'bg-blue-50 text-blue-700 font-semibold border border-blue-200'
                          : 'bg-slate-100 text-slate-900 font-medium'
                        : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100/70'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-brand' : 'text-slate-400'}`} strokeWidth={1.75} />
                      {label}
                    </>
                  )}
                </NavLink>
              ))}
          </div>
        </div>
      ))}
    </nav>
  );
}

const themeOptions: { value: ThemeChoice; label: string; icon: typeof Sun }[] = [
  { value: 'light', label: 'Light', icon: Sun },
  { value: 'system', label: 'System', icon: Monitor },
  { value: 'dark', label: 'Dark', icon: Moon },
];

function ThemeSwitch() {
  const { choice, setChoice } = useTheme();
  return (
    <div role="radiogroup" aria-label="Color theme" className="inline-flex rounded-md border border-line p-0.5">
      {themeOptions.map(({ value, label, icon: Icon }) => (
        <button
          key={value}
          role="radio"
          aria-checked={choice === value}
          aria-label={label}
          title={label}
          onClick={() => setChoice(value)}
          className={`w-9 h-8 lg:w-7 lg:h-6 rounded-[4px] flex items-center justify-center transition-colors ${
            choice === value ? 'bg-slate-100 text-slate-900' : 'text-slate-400 hover:text-slate-700'
          }`}
        >
          <Icon className="w-3.5 h-3.5" strokeWidth={1.75} />
        </button>
      ))}
    </div>
  );
}

function UserFooter({ user, onLogout }: LayoutProps) {
  return (
    <div className="shrink-0 px-3 py-3 border-t border-line flex items-center gap-2">
      <div className="min-w-0 flex-1 pl-1">
        <div className="text-xs font-medium text-slate-800 truncate">{user.username}</div>
        <div className="text-[11px] text-slate-500">{user.role}</div>
      </div>
      <ThemeSwitch />
      <button
        onClick={onLogout}
        title="Sign out"
        aria-label="Sign out"
        className="p-2.5 lg:p-1.5 rounded-md text-slate-400 hover:text-slate-900 hover:bg-slate-100 transition-colors"
      >
        <LogOut className="w-4 h-4" strokeWidth={1.75} />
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
    <div className="min-h-dvh lg:flex bg-canvas text-slate-900">
      {/* Desktop sidebar */}
      <aside className="hidden lg:flex w-56 shrink-0 bg-surface border-r border-line flex-col sticky top-0 h-dvh">
        <div className="px-4 h-14 flex items-center border-b border-line">
          <Brand />
        </div>
        <NavList />
        <UserFooter user={user} onLogout={onLogout} />
      </aside>

      {/* Mobile / tablet top bar */}
      <header className="lg:hidden sticky top-0 z-40 bg-surface border-b border-line pt-[env(safe-area-inset-top)]">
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

      {/* Mobile / tablet drawer. Rendered only while open: iOS Safari mis-composites a permanently
          mounted, transform-hidden fixed panel (the lower half drew offset), so it mounts and slides in. */}
      {drawerOpen && (
        <div className="lg:hidden fixed inset-0 z-50">
          <div className="absolute inset-0 bg-black/50 animate-[ua-fade_200ms_ease-out_both]" onClick={() => setDrawerOpen(false)} />
          <aside
            role="dialog"
            aria-modal="true"
            aria-label="Menu"
            className="absolute right-0 top-0 bottom-0 w-[min(20rem,85vw)] bg-surface border-l border-line shadow-pop flex flex-col pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] pr-[env(safe-area-inset-right)] animate-[ua-slide-in_280ms_var(--ease-out-soft)_both]"
          >
            <div className="h-14 shrink-0 px-4 flex items-center justify-between border-b border-line">
              <Brand />
              <button
                onClick={() => setDrawerOpen(false)}
                aria-label="Close menu"
                className="p-3 -m-1 rounded-md text-slate-500 hover:bg-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <NavList onNavigate={() => setDrawerOpen(false)} />
            <UserFooter user={user} onLogout={onLogout} />
          </aside>
        </div>
      )}

      <main className="flex-1 min-w-0">
        <SweepProgressBar />
        <div
          key={location.pathname}
          className="animate-[ua-fade_160ms_ease-out_backwards] w-full max-w-[1680px] mx-auto px-[max(1rem,env(safe-area-inset-left))] py-4 sm:px-6 lg:px-8 lg:py-7 pb-[calc(5.5rem+env(safe-area-inset-bottom))] md:pb-6 lg:pb-8"
        >
          <Outlet />
        </div>
      </main>

      {/* Phone bottom bar (tablets and the unfolded Duo use the top bar + drawer) */}
      <nav
        className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-surface border-t border-line pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)]"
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
                  isActive ? 'text-slate-900' : 'text-slate-400 active:text-slate-900'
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
