import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';

// ─── Mock useAuth ──────────────────────────────────────────────────────────────

const { mockUseAuth } = vi.hoisted(() => ({
  mockUseAuth: vi.fn(),
}));

vi.mock('@/hooks/useAuth', () => ({
  useAuth: mockUseAuth,
}));

vi.mock('@/hooks/useBalance', () => ({
  useBalance: vi.fn(() => ({ balance: null })),
}));

vi.mock('@/components/Header', () => ({
  default: () => <div data-testid="header" />,
}));

// ─── Mock Navigate to capture its `to` prop ────────────────────────────────────

const capturedNavigateTo: { value: string | null } = { value: null };

vi.mock('react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router')>();
  return {
    ...actual,
    Navigate: ({ to }: { to: string; replace?: boolean }) => {
      capturedNavigateTo.value = to;
      return <div data-testid="navigate" data-to={to} />;
    },
  };
});

import AppShell from '@/components/AppShell';

function renderAppShell(initialEntry: string) {
  capturedNavigateTo.value = null;
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <AppShell />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  capturedNavigateTo.value = null;
});

describe('AppShell — ?next= redirect (Task 1,  frontend)', () => {
  it('Test A: unauthenticated on /trace?session=abc123&key=K1 redirects with next= encoded', () => {
    mockUseAuth.mockReturnValue({ user: null, isLoading: false });
    renderAppShell('/trace?session=abc123&key=K1');
    const nav = screen.getByTestId('navigate');
    // Expected: /login?next=%2Ftrace%3Fsession%3Dabc123%26key%3DK1
    expect(nav.getAttribute('data-to')).toBe(`/login?next=${encodeURIComponent('/trace?session=abc123&key=K1')}`);
  });

  it('Test B: unauthenticated on / (root) redirects to /login without next= param', () => {
    mockUseAuth.mockReturnValue({ user: null, isLoading: false });
    renderAppShell('/');
    const nav = screen.getByTestId('navigate');
    expect(nav.getAttribute('data-to')).toBe('/login');
  });

  it('Test C: unauthenticated on /overview (no query string) redirects with next= encoded', () => {
    mockUseAuth.mockReturnValue({ user: null, isLoading: false });
    renderAppShell('/overview');
    const nav = screen.getByTestId('navigate');
    expect(nav.getAttribute('data-to')).toBe('/login?next=%2Foverview');
  });

  it('Test D: isTraceRoute still true for /trace path (layout exception preserved)', () => {
    mockUseAuth.mockReturnValue({ user: { user_id: 'u1', github_login: 'user' }, isLoading: false });
    renderAppShell('/trace');
    // When authenticated, AppShell renders — no Navigate. Header should appear.
    expect(screen.getByTestId('header')).toBeInTheDocument();
  });
});
