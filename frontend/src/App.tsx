import { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { api, getToken, setToken } from './api/client';
import { Layout } from './components/Layout';
import { AuthPage } from './pages/AuthPage';
import { BackupsPage } from './pages/BackupsPage';
import { CredentialsPage } from './pages/CredentialsPage';
import { DashboardPage } from './pages/DashboardPage';
import { SettingsPage } from './pages/SettingsPage';
import { TargetDetailPage } from './pages/TargetDetailPage';
import { TargetsPage } from './pages/TargetsPage';
import { UpgradeConsolePage } from './pages/UpgradeConsolePage';
import { UpgradeJobsPage } from './pages/UpgradeJobsPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';
import type { User } from './types';

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [booting, setBooting] = useState(true);

  const checkAuth = async () => {
    try {
      const status = await api.authStatus();
      setNeedsSetup(status.needs_setup);
      if (!status.needs_setup && getToken()) {
        const me = await api.me();
        setUser(me);
      }
    } catch {
      setUser(null);
    } finally {
      setBooting(false);
    }
  };

  useEffect(() => {
    checkAuth();
    const onUnauth = () => setUser(null);
    window.addEventListener('ua:unauthorized', onUnauth);
    return () => window.removeEventListener('ua:unauthorized', onUnauth);
  }, []);

  if (booting) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-slate-500 text-sm">
        Initializing Update Assistant...
      </div>
    );
  }

  if (!user) {
    return (
      <AuthPage
        needsSetup={needsSetup}
        onAuthenticated={(u) => {
          setNeedsSetup(false);
          setUser(u);
        }}
      />
    );
  }

  return (
    <BrowserRouter>
      <Routes>
        <Route
          path="/"
          element={
            <Layout
              user={user}
              onLogout={() => {
                setToken(null);
                setUser(null);
              }}
            />
          }
        >
          <Route index element={<DashboardPage />} />
          <Route path="targets" element={<TargetsPage />} />
          <Route path="targets/:targetId" element={<TargetDetailPage />} />
          <Route path="vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="jobs" element={<UpgradeJobsPage />} />
          <Route path="jobs/:jobId" element={<UpgradeConsolePage />} />
          <Route path="backups" element={<BackupsPage />} />
          <Route path="credentials" element={<CredentialsPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
