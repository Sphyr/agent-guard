import { fixtureNowMs } from './clock';
// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// SettingsPage smoke test.
// Verifies the page mounts + renders structure; deep dialog interaction is human-verified at the checkpoint.

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

// ─── Hoisted mock factories ────────────────────────────────────────────────────

const { mockListWebhooks, mockListRules } = vi.hoisted(() => ({
  mockListWebhooks: vi.fn(),
  mockListRules: vi.fn(),
}));

const { mockUseKeys } = vi.hoisted(() => ({
  mockUseKeys: vi.fn(),
}));

// ─── Module mocks ─────────────────────────────────────────────────────────────

vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: vi.fn() },
  Toaster: () => null,
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    consoleApi: {
      ...actual.consoleApi,
      listWebhooks: mockListWebhooks,
      listRules: mockListRules,
    },
  };
});

vi.mock('@/hooks/useKeys', () => ({
  useKeys: mockUseKeys,
}));

// ─── Fixtures ──────────────────────────────────────────────────────────────────

const WEBHOOK_FIXTURE = {
  id: 'wh_1',
  user_id: 'u_test',
  url: 'https://hooks.slack.com/services/T123/B456/secret',
  events: [],
  status: 'active' as const,
  last_delivery_at: null,
  last_delivery_status: null,
  created_at: fixtureNowMs() - 86_400_000,
  kind: 'slack' as const,
  label: 'Engineering Slack',
  recent_deliveries: [],
};

const RULE_FIXTURE = {
  id: 'nr_1',
  user_id: 'u_test',
  channel_id: 'wh_1',
  trigger_type: 'BLOCK_RATE_SPIKE',
  key_id: null,
  threshold_value: 10,
  window_seconds: 60,
  dedup_window_seconds: 300,
  last_fired_at: null,
  created_at: fixtureNowMs() - 86_400_000,
  active: 1,
  channel: {
    id: 'wh_1',
    label: 'Engineering Slack',
    kind: 'slack' as const,
    url_host: 'hooks.slack.com',
  },
};

const KEYS_FIXTURE = [
  {
    key_id: 'k1',
    name: 'production-key',
    created_at: fixtureNowMs() - 86_400_000,
    revoked_at: null,
    requests: 100,
    last_used: null,
    blocked_24h: 0,
    requests_24h: 0,
    dry_run: false,
    products_enabled: 'gateway',
    inbound_safety_mode: 'BLOCK' as const,
    tool_drift_mode: 'LOG' as const,
  },
];

import SettingsPage from '@/pages/SettingsPage';

// ─── Helper to render SettingsPage ─────────────────────────────────────────────

function renderSettings() {
  return render(
    <MemoryRouter initialEntries={['/settings']}>
      <Routes>
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/login" element={<div data-testid="login-page">Login</div>} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  mockUseKeys.mockReturnValue({ keys: KEYS_FIXTURE, error: null, isLoading: false, reload: vi.fn() });
});

// ─── Test: populated state ─────────────────────────────────────────────────────

describe('SettingsPage — populated state', () => {
  beforeEach(() => {
    mockListWebhooks.mockResolvedValue({ webhooks: [WEBHOOK_FIXTURE] });
    mockListRules.mockResolvedValue({ rules: [RULE_FIXTURE] });
  });

  it('renders the Settings heading', async () => {
    renderSettings();
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Settings');
    });
  });

  it('renders both subsection headings Destinations and Rules', async () => {
    renderSettings();
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Destinations' })).toBeInTheDocument();
      expect(screen.getByRole('heading', { level: 2, name: 'Rules' })).toBeInTheDocument();
    });
  });

  it('renders the Add destination and Add rule buttons', async () => {
    renderSettings();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Add destination/i })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /Add rule/i })).toBeInTheDocument();
    });
  });

  it('renders the seeded destination label Engineering Slack', async () => {
    renderSettings();
    await waitFor(() => {
      // Label appears in both destination table row and rules channel column
      const matches = screen.getAllByText('Engineering Slack');
      expect(matches.length).toBeGreaterThanOrEqual(1);
    });
  });

  it('renders the seeded rule humanized label Block rate spike > 10 / 60s', async () => {
    renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Block rate spike > 10 / 60s')).toBeInTheDocument();
    });
  });

  it('does NOT render empty-state copy when data is populated', async () => {
    renderSettings();
    await waitFor(() => {
      expect(screen.queryByText('No destinations yet')).not.toBeInTheDocument();
      expect(screen.queryByText('No rules yet')).not.toBeInTheDocument();
    });
  });
});

// ─── Test: empty state ─────────────────────────────────────────────────────────

describe('SettingsPage — empty state', () => {
  beforeEach(() => {
    mockListWebhooks.mockResolvedValue({ webhooks: [] });
    mockListRules.mockResolvedValue({ rules: [] });
  });

  it('renders empty-state copy for destinations', async () => {
    renderSettings();
    await waitFor(() => {
      expect(screen.getByText('No destinations yet')).toBeInTheDocument();
      expect(screen.getByText('Add a Slack channel or webhook URL to start receiving alerts.')).toBeInTheDocument();
    });
  });

  it('renders empty-state copy for rules', async () => {
    renderSettings();
    await waitFor(() => {
      expect(screen.getByText('No rules yet')).toBeInTheDocument();
      expect(screen.getByText('Create a rule to get notified when security events occur.')).toBeInTheDocument();
    });
  });
});

// ─── Test: session expired ─────────────────────────────────────────────────────

describe('SettingsPage — session expired', () => {
  it('redirects to /login when listWebhooks throws SessionExpiredError', async () => {
    const { SessionExpiredError } = await import('@/lib/api');
    mockListWebhooks.mockRejectedValue(new SessionExpiredError());
    mockListRules.mockResolvedValue({ rules: [] });

    renderSettings();
    await waitFor(() => {
      expect(screen.getByTestId('login-page')).toBeInTheDocument();
    });
  });
});
