/**
 * OverviewPage smoke test — updated for real implementation.
 * (wave 4) replaces this with OverviewPage.test.tsx which has full coverage.
 * This file just guards that the page doesn't crash on import + basic render.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

// ─── Mock all data hooks ────────────────────────────────────────────

vi.mock('@/hooks/useAuth', () => ({
  useAuth: () => ({
    user: { user_id: 'u1', github_id: 1, github_login: 'octocat', avatar_url: '' },
    isLoading: false,
    isAuthenticated: true,
    networkError: null,
  }),
}));

vi.mock('@/hooks/useAnalytics', () => ({
  useAnalytics: () => ({
    data: null,
    error: null,
    isLoading: true,
    reload: vi.fn(),
  }),
}));

vi.mock('@/hooks/useKeys', () => ({
  useKeys: () => ({
    keys: null,
    error: null,
    isLoading: true,
    reload: vi.fn(),
  }),
}));

vi.mock('@/hooks/useBalance', () => ({
  useBalance: () => ({ balance: null, reload: vi.fn() }),
}));

vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));

// ─── Import OverviewPage after mocks ─────────────────────────────────

import OverviewPage from '@/pages/OverviewPage';

beforeEach(() => {
  vi.clearAllMocks();
});

describe('OverviewPage smoke (real implementation)', () => {
  it('renders without crashing — shows loading skeleton while data loads', () => {
    render(
      <MemoryRouter initialEntries={['/overview']}>
        <Routes>
          <Route path="/overview" element={<OverviewPage />} />
        </Routes>
      </MemoryRouter>,
    );
    // Page header should always render — h1 is now the personalized console name
    // The eyebrow "Overview" is a <p> element; h1 contains the personalized name
    expect(screen.getByText('Overview')).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1 })).toBeInTheDocument();
    // Loading skeleton is shown while data is loading
    expect(document.querySelector('[aria-busy="true"]')).not.toBeNull();
  });
});
