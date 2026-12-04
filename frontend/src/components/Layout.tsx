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
import { useTheme, type ThemeChoice } from './theme';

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

function Brand({ onDark = false }: { onDark?: boolean }) {
  return (
    <div className="flex items-center gap-3 min-w-0">
      <div className="w-9 h-9 shrink-0 rounded-xl bg-gradient-to-br from-[#3987e5] to-[#1c5cab] shadow-[0_4px_14px_-4px_rgb(57_135_229/0.7)] flex items-center justify-center">
        <Activity className="w-5 h-5 text-white" strokeWidth={2.25} />
      </div>
      <div className="min-w-0">
        <div className={`font-semibold text-[15px] tracking-tight truncate ${onDark ? 'text-white' : 'text-slate-900'}`}>
          Update Assistant
        </div>
        <div className={`text-[11px] truncate ${onDark ? 'text-white/55' : 'text-slate-500'}`}>CVE & Patch Ops</div>
      </div>
    </div>
  );
}

/** Navigation on the dark sidebar / drawer surface (same look in light and dark mode). */
function NavList({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav className="flex-1 min-h-0 px-3 py-4 space-y-5 overflow-y-auto" aria-label="Main">
      {groups.map((g) => (
        <div key={g}>
          <div className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-[0.12em] text-white/35">{g}</div>
          <div className="space-y-0.5">
            {navItems
              .filter((n) => n.group === g)
              .map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  onClick={onNavigate}
                  className={({ isActive }) =>
                    `group relative flex items-center gap-3 px-3 py-3 lg:py-2 rounded-lg text-sm font-medium transition-colors duration-150 ${
                      isActive ? 'bg-white/10 text-white' : 'text-white/65 hover:text-white hover:bg-white/5'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <span
                        className={`absolute left-0 top-1/2 -translate-y-1/2 h-5 w-[3px] rounded-r-full bg-[#3987e5] transition-opacity duration-200 ${
                          isActive ? 'opacity-100' : 'opacity-0'
                        }`}
                        aria-hidden
                      />
                      <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#6da7ec]' : ''}`} />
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
    <div role="radiogroup" aria-label="Color theme" className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-white/5 border border-white/10">
      {themeOptions.map(({ value, label, icon: Icon }) => (
        <button
          key={value}
          role="radio"
          aria-checked={choice === value}
          aria-label={label}
          title={label}
          onClick={() => setChoice(value)}
          className={`min-h-9 lg:min-h-7 rounded-md flex items-center justify-center transition-colors ${
            choice === value ? 'bg-white/15 text-white' : 'text-white/50 hover:text-white'
          }`}
        >
          <Icon className="w-3.5 h-3.5" />
        </button>
      ))}
    </div>
  );
}

function UserFooter({ user, onLogout }: LayoutProps) {
  return (
    <div className="shrink-0 p-3 border-t border-white/10 space-y-3">
      <ThemeSwitch />
      <div className="flex items-center gap-3 px-1">
        <div className="w-8 h-8 rounded-full bg-white/10 text-white/80 text-xs font-semibold flex items-center justify-center uppercase shrink-0">
          {user.username.slice(0, 2)}
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-xs font-medium text-white truncate">{user.username}</div>
          <div className="text-[10px] text-white/45 uppercase tracking-wide">{user.role}</div>
        </div>
        <button
          onClick={onLogout}
          title="Sign out"
          aria-label="Sign out"
          className="p-2.5 rounded-lg text-white/50 hover:text-white hover:bg-white/10 transition-colors"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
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
      <aside className="hidden lg:flex w-60 shrink-0 bg-ink flex-col sticky top-0 h-dvh">
        <div className="px-5 py-4">
          <Brand onDark />
        </div>
        <NavList />
        <UserFooter user={user} onLogout={onLogout} />
      </aside>

      {/* Mobile / tablet top bar */}
      <header className="lg:hidden sticky top-0 z-40 bg-surface border-b border-slate-200 pt-[env(safe-area-inset-top)]">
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
            className="absolute right-0 top-0 bottom-0 w-[min(20rem,85vw)] bg-ink shadow-pop flex flex-col pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] pr-[env(safe-area-inset-right)] animate-[ua-slide-in_280ms_var(--ease-out-soft)_both]"
          >
            <div className="h-14 shrink-0 px-4 flex items-center justify-between border-b border-white/10">
              <Brand onDark />
              <button
                onClick={() => setDrawerOpen(false)}
                aria-label="Close menu"
                className="p-3 -m-1 rounded-lg text-white/60 hover:bg-white/10"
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
        <div
          key={location.pathname}
          className="animate-rise w-full max-w-[1680px] mx-auto px-[max(1rem,env(safe-area-inset-left))] py-4 sm:px-6 lg:px-8 lg:py-7 pb-[calc(5.5rem+env(safe-area-inset-bottom))] md:pb-6 lg:pb-8"
        >
          <Outlet />
        </div>
      </main>

      {/* Phone bottom bar (tablets and the unfolded Duo use the top bar + drawer) */}
      <nav
        className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-surface border-t border-slate-200 pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)]"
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
                  isActive ? 'text-brand' : 'text-slate-500 active:text-slate-900'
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
