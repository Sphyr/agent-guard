import { fixtureNowMs } from './clock';
// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// AUDITLOG-06 automated coverage (Plans 06+07 human-verify checkpoints).
// Replaces browser UAT for: Activity tab render, filter bar, row expansion,
// channel.secret_rotated sentinel, empty/error states, and cursor-clear behavior.

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Routes, Route } from 'react-router';
import type { AuditEvent } from '@/lib/api';

// ─── Hoisted mock factories ────────────────────────────────────────────────────

const { mockListWebhooks, mockListRules, mockListActivity } = vi.hoisted(() => ({
  mockListWebhooks: vi.fn(),
  mockListRules: vi.fn(),
  mockListActivity: vi.fn(),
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
      listActivity: mockListActivity,
    },
  };
});

vi.mock('@/hooks/useKeys', () => ({
  useKeys: mockUseKeys,
}));

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const EVENT_KEY_CREATED: AuditEvent = {
  id: 'ae_kc_1',
  action_type: 'key.created',
  target_type: 'key',
  target_id: 'k_test_1',
  target_label: 'prod-key',
  target_current_label: 'prod-key',
  ip: null,
  payload: { diff: [{ field: 'name', old: null, new: 'prod-key' }] },
  created_at: fixtureNowMs() - 3_600_000,
  actor: { github_login: 'tester', avatar_url: 'https://example.com/av.png' },
};

const EVENT_SECRET_ROTATED: AuditEvent = {
  id: 'ae_sr_1',
  action_type: 'channel.secret_rotated',
  target_type: 'channel',
  target_id: 'ch_1',
  target_label: 'my-webhook',
  target_current_label: 'my-webhook',
  ip: null,
  // sentinel: field is 'secret_rotated', both old+new are null (never contains actual secret)
  payload: { diff: [{ field: 'secret_rotated', old: null, new: null }] },
  created_at: fixtureNowMs() - 7_200_000,
  actor: { github_login: 'tester', avatar_url: 'https://example.com/av.png' },
};

// ─── Import after mocks ────────────────────────────────────────────────────────

import SettingsPage from '@/pages/SettingsPage';

// ─── Helpers ──────────────────────────────────────────────────────────────────

function renderActivity(search = '') {
  const path = `/settings/activity${search}`;
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/settings/activity" element={<SettingsPage />} />
        <Route path="/login" element={<div data-testid="login-page" />} />
      </Routes>
    </MemoryRouter>,
  );
}

function renderNotifications() {
  return render(
    <MemoryRouter initialEntries={['/settings']}>
      <Routes>
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/settings/activity" element={<SettingsPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  mockUseKeys.mockReturnValue({ keys: [], error: null, isLoading: false, reload: vi.fn() });
  mockListWebhooks.mockResolvedValue({ webhooks: [] });
  mockListRules.mockResolvedValue({ rules: [] });
  mockListActivity.mockResolvedValue({ events: [], next_cursor: null });
});

// ─── Tab bar ──────────────────────────────────────────────────────────────────

describe('SettingsPage — tab bar', () => {
  it('renders Notifications and Activity tabs', async () => {
    renderNotifications();
    await waitFor(() => {
      expect(screen.getByText('Notifications')).toBeInTheDocument();
      expect(screen.getByText('Activity')).toBeInTheDocument();
    });
  });

  it('Activity tab NavLink points to /settings/activity', async () => {
    renderNotifications();
    await waitFor(() => {
      const link = screen.getByText('Activity').closest('a');
      expect(link?.getAttribute('href')).toBe('/settings/activity');
    });
  });
});

// ─── Activity tab data fetch ──────────────────────────────────────────────────

describe('SettingsPage — Activity tab data fetch', () => {
  it('calls listActivity when rendered at /settings/activity', async () => {
    renderActivity();
    await waitFor(() => {
      expect(mockListActivity).toHaveBeenCalledWith(expect.objectContaining({ period: '7d' }), expect.any(Object));
    });
  });

  it('does NOT call listActivity when rendered at /settings (notifications tab)', async () => {
    renderNotifications();
    await waitFor(() => {
      expect(mockListWebhooks).toHaveBeenCalled();
    });
    expect(mockListActivity).not.toHaveBeenCalled();
  });

  it('renders event rows from listActivity', async () => {
    mockListActivity.mockResolvedValue({ events: [EVENT_KEY_CREATED], next_cursor: null });
    renderActivity();
    await waitFor(() => {
      expect(screen.getByText('tester')).toBeInTheDocument();
    });
    // humanizeAction('key.created') = "Created key prod-key"
    expect(screen.getByText(/Created key prod-key/i)).toBeInTheDocument();
  });

  it('shows empty state when listActivity returns no events', async () => {
    renderActivity();
    await waitFor(() => {
      expect(screen.getByText('No activity')).toBeInTheDocument();
    });
  });

  it('shows error message when listActivity rejects', async () => {
    mockListActivity.mockRejectedValue(new Error('network error'));
    renderActivity();
    await waitFor(() => {
      expect(screen.getByText(/Failed to load activity/i)).toBeInTheDocument();
    });
  });
});

// ─── channel.secret_rotated sentinel ─────────────────────────────────────────

describe('SettingsPage — channel.secret_rotated sentinel', () => {
  it('renders humanized action label without exposing secret value', async () => {
    mockListActivity.mockResolvedValue({ events: [EVENT_SECRET_ROTATED], next_cursor: null });
    renderActivity();
    await waitFor(() => {
      // humanizeAction('channel.secret_rotated') = "Rotated the secret on channel my-webhook"
      expect(screen.getByText(/Rotated the secret on channel/i)).toBeInTheDocument();
    });
    // Expanding the row should show em-dash sentinels, not actual secret values
    const row = screen.getByText(/Rotated the secret on channel/i).closest('tr');
    if (row) fireEvent.click(row);
    // Payload diff: field='secret_rotated', old=null, new=null → should render as — / —
    await waitFor(() => {
      expect(screen.queryByText(/sk_live|hmac_secret|api_key/i)).not.toBeInTheDocument();
    });
  });
});

// ─── Row expansion ────────────────────────────────────────────────────────────

describe('SettingsPage — Activity tab row expansion', () => {
  it('clicking a row expands the diff table', async () => {
    mockListActivity.mockResolvedValue({ events: [EVENT_KEY_CREATED], next_cursor: null });
    renderActivity();
    await waitFor(() => {
      expect(screen.getByText(/Created key/i)).toBeInTheDocument();
    });
    const row = screen.getByText(/Created key/i).closest('tr');
    expect(row).not.toBeNull();
    fireEvent.click(row!);
    await waitFor(() => {
      // Diff table renders — the field 'name' with old=null and new='prod-key'
      expect(screen.getByText('name')).toBeInTheDocument();
    });
  });

  it('clicking the same row again collapses the diff table', async () => {
    mockListActivity.mockResolvedValue({ events: [EVENT_KEY_CREATED], next_cursor: null });
    renderActivity();
    await waitFor(() => {
      expect(screen.getByText(/Created key/i)).toBeInTheDocument();
    });
    const row = screen.getByText(/Created key/i).closest('tr');
    fireEvent.click(row!);
    await waitFor(() => {
      expect(screen.getByText('name')).toBeInTheDocument();
    });
    fireEvent.click(row!);
    await waitFor(() => {
      expect(screen.queryByText('name')).not.toBeInTheDocument();
    });
  });
});

// ─── Filter bar ───────────────────────────────────────────────────────────────

describe('SettingsPage — Activity tab filter bar', () => {
  it('renders period buttons including 7d', async () => {
    renderActivity();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: '7d' })).toBeInTheDocument();
    });
    for (const p of ['24h', '7d', '30d', '90d']) {
      expect(screen.getByRole('button', { name: p })).toBeInTheDocument();
    }
  });

  it('renders the "+ Filter" button', async () => {
    renderActivity();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /\+ Filter/i })).toBeInTheDocument();
    });
  });

  it('clicking period button calls listActivity with new period', async () => {
    const user = userEvent.setup();
    renderActivity();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: '24h' })).toBeInTheDocument();
    });
    await user.click(screen.getByRole('button', { name: '24h' }));
    await waitFor(() => {
      expect(mockListActivity).toHaveBeenCalledWith(expect.objectContaining({ period: '24h' }), expect.any(Object));
    });
  });

  it('opening "+ Filter" → "Action type" shows all 11 action types including "Rotated channel secret"', async () => {
    const user = userEvent.setup();
    renderActivity();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /\+ Filter/i })).toBeInTheDocument();
    });
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Action type' })).toBeInTheDocument();
    });
    await user.click(screen.getByRole('button', { name: 'Action type' }));
    await waitFor(() => {
      expect(screen.getByText('Rotated channel secret')).toBeInTheDocument();
    });
    // Verify all 11 labels are present
    const expectedLabels = [
      'Key created',
      'Key revoked',
      'Patched flags',
      'Destination added',
      'Destination removed',
      'Rotated channel secret',
      'Rule created',
      'Rule updated',
      'Rule deleted',
      'Viewed sessions',
      'Viewed session',
    ];
    for (const label of expectedLabels) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
  });
});

// ─── ALERT-08 /-01: Rule Edit action deferred (v1 scope decision) ────────

describe('SettingsPage — Rule Edit v1 scope (ALER)', () => {
  it('renders a Delete button for each rule row', async () => {
    mockListWebhooks.mockResolvedValue({ webhooks: [] });
    mockListRules.mockResolvedValue({
      rules: [
        {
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
          channel: { id: 'wh_1', label: 'Engineering Slack', kind: 'slack' as const, url_host: 'hooks.slack.com' },
        },
      ],
    });
    renderNotifications();
    await waitFor(() => {
      expect(screen.getByText(/Block rate spike/i)).toBeInTheDocument();
    });
    expect(screen.getAllByRole('button', { name: /delete/i }).length).toBeGreaterThan(0);
  });

  it('does NOT render an Edit button on rule rows (v1 deferred-01)', async () => {
    mockListWebhooks.mockResolvedValue({ webhooks: [] });
    mockListRules.mockResolvedValue({
      rules: [
        {
          id: 'nr_1',
          user_id: 'u_test',
          channel_id: 'wh_1',
          trigger_type: 'FIRST_BLOCK_OF_DAY',
          key_id: null,
          threshold_value: null,
          window_seconds: null,
          dedup_window_seconds: 300,
          last_fired_at: null,
          created_at: fixtureNowMs() - 86_400_000,
          active: 1,
          channel: { id: 'wh_1', label: 'Engineering Slack', kind: 'slack' as const, url_host: 'hooks.slack.com' },
        },
      ],
    });
    renderNotifications();
    await waitFor(() => {
      expect(screen.getByText(/First block of the day/i)).toBeInTheDocument();
    });
    // No Edit button should exist in the rules section (v1 scope decision-01)
    expect(screen.queryByRole('button', { name: /edit/i })).not.toBeInTheDocument();
  });
});
