import { Outlet, Navigate, useLocation } from 'react-router';
import Header from './Header';
import { useAuth } from '@/hooks/useAuth';
import { useBalance } from '@/hooks/useBalance';

export default function AppShell() {
  const { user, isLoading } = useAuth();
  const { balance } = useBalance();
  const location = useLocation();
  const isTraceRoute = location.pathname.startsWith('/trace');

  if (isLoading) return null;
  if (!user) {
    // Thread the attempted URL into ?next= so LoginPage can restore it after auth.
    // Root path (/) produces a bare /login redirect — no ?next= to avoid unnecessary encoding.
    const nextTarget =
      location.pathname === '/' && location.search === ''
        ? '/login'
        : `/login?next=${encodeURIComponent(location.pathname + location.search)}`;
    return <Navigate to={nextTarget} replace />;
  }

  return (
    <div className="flex min-h-screen flex-col">
      <Header user={user} balance={balance} />
      <main className="flex-1 overflow-auto">
        {isTraceRoute ? (
          <Outlet />
        ) : (
          <div className="max-w-[960px] mx-auto px-6 py-7">
            <Outlet />
          </div>
        )}
      </main>
    </div>
  );
}
