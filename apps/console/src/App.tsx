import { lazy, Suspense } from 'react';
import { Routes, Route, Navigate } from 'react-router';
import AppShell from '@/components/AppShell';
import { Toaster } from '@/components/ui/sonner';

const LoginPage = lazy(() => import('@/pages/LoginPage'));
const CliAuthPage = lazy(() => import('@/pages/CliAuthPage'));
const DeviceVerifyPage = lazy(() => import('@/pages/DeviceVerifyPage'));
const OverviewPage = lazy(() => import('@/pages/OverviewPage'));
const KeysPage = lazy(() => import('@/pages/KeysPage'));
const SettingsPage = lazy(() => import('@/pages/SettingsPage'));
const KeysNewPage = lazy(() => import('@/pages/KeysNewPage'));
const TracePage = lazy(() => import('@/pages/TracePage'));
const IssuesPage = lazy(() => import('@/pages/IssuesPage'));

export default function App() {
  return (
    <>
      <Suspense
        fallback={
          <div className="flex items-center justify-center h-screen text-sm text-muted-foreground">Loading...</div>
        }
      >
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/cli-auth" element={<CliAuthPage />} />
          <Route path="/device" element={<DeviceVerifyPage />} />
          <Route element={<AppShell />}>
            <Route path="overview" element={<OverviewPage />} />
            <Route path="keys" element={<KeysPage />} />
            <Route path="trace" element={<TracePage />} />
            <Route path="issues" element={<IssuesPage />} />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="settings/activity" element={<SettingsPage />} />
            <Route path="settings/privacy" element={<SettingsPage />} />
            <Route path="settings/billing" element={<SettingsPage />} />
            <Route path="keys/new" element={<KeysNewPage />} />
            <Route path="dashboard" element={<Navigate to="/overview" replace />} />
          </Route>
          <Route index element={<Navigate to="/overview" replace />} />
          <Route path="*" element={<Navigate to="/overview" replace />} />
        </Routes>
      </Suspense>
      <Toaster />
    </>
  );
}
