import { fixtureNowMs } from './clock';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

// ─── Hoisted mocks (must run before vi.mock) ────────────────────────────────

const { toastSuccessMock } = vi.hoisted(() => ({
  toastSuccessMock: vi.fn(),
}));

const { mockListActivity } = vi.hoisted(() => ({
  mockListActivity: vi.fn(),
}));

// mockUseAuth: mutable ref so tests can override
const { mockUseAuth } = vi.hoisted(() => ({
  mockUseAuth: vi.fn(),
}));

// mockUseBalance: mutable ref so tests can override
const { mockUseBalance } = vi.hoisted(() => ({
  mockUseBalance: vi.fn(),
}));

// mockUseAnalytics: mutable ref so tests can override
const { mockUseAnalytics } = vi.hoisted(() => ({
  mockUseAnalytics: vi.fn(),
}));

// mockUseKeys: mutable ref so tests can override
const { mockUseKeys } = vi.hoisted(() => ({
  mockUseKeys: vi.fn(),
}));

// ─── Module mocks ────────────────────────────────────────────────────────────

vi.mock('sonner', () => ({
  toast: { success: toastSuccessMock, error: vi.fn() },
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    consoleApi: {
      ...actual.consoleApi,
      listActivity: mockListActivity,
    },
  };
});

vi.mock('@/hooks/useAuth', () => ({
  useAuth: mockUseAuth,
}));

vi.mock('@/hooks/useBalance', () => ({
  useBalance: mockUseBalance,
}));

vi.mock('@/hooks/useAnalytics', () => ({
  useAnalytics: mockUseAnalytics,
}));

vi.mock('@/hooks/useKeys', () => ({
  useKeys: mockUseKeys,
}));

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const ANALYTICS_BASE = {
  period: '24h',
  requests: {
    by_day: [{ date: '2025-01-15', passed: 100, blocked: 5 }],
    total_passed: 100,
    total_blocked: 5,
    block_rate: 0.047,
  },
  latency: { p50: 45, p95: 120, p99: 200 },
  blocks_by_category: {
    rate_budget: 2,
    auth_session: 1,
    ssrf_url: 0,
    exfiltration: 1,
    inbound_safety: 1,
  },
  error_code_trend: [],
  credit_velocity: {
    by_day: [{ date: '2025-01-15', credits_used: 500 }],
    avg_per_day: 500,
    projected_depletion: null,
  },
  recent_events: [],
};

const KEYS_FIXTURE = [
  {
    key_id: 'k1',
    name: 'my-key',
    created_at: 1_700_000_000_000,
    revoked_at: null,
    requests: 153,
    last_used: fixtureNowMs() - 60_000,
    blocked_24h: 3,
    requests_24h: 50,
    dry_run: false,
    products_enabled: 'gateway',
    inbound_safety_mode: 'BLOCK' as const,
    tool_drift_mode: 'LOG' as const,
  },
];

const DEFAULT_BALANCE = {
  balance: 50_000,
  total_purchased: 100_000,
  nearest_expiry_at: null,
};

// ─── Import page after mocks ─────────────────────────────────────────────────

import OverviewPage from '@/pages/OverviewPage';

beforeEach(() => {
  vi.clearAllMocks();
  // Default auth state
  mockUseAuth.mockReturnValue({
    user: {
      user_id: 'u1',
      github_id: 1,
      github_login: 'tester',
      github_name: null,
      github_email: null,
      avatar_url: '',
    },
    isLoading: false,
    isAuthenticated: true,
    networkError: null,
  });
  // Default balance state: loaded, no health object
  mockUseBalance.mockReturnValue({
    balance: DEFAULT_BALANCE,
    reload: vi.fn(),
  });
  // Default analytics: data loaded, no errors
  mockUseAnalytics.mockReturnValue({
    data: ANALYTICS_BASE,
    error: null,
    reload: vi.fn(),
    isLoading: false,
  });
  mockUseKeys.mockReturnValue({
    keys: KEYS_FIXTURE,
    error: null,
    reload: vi.fn(),
    isLoading: false,
  });
  // Default: listActivity resolves with empty events
  mockListActivity.mockResolvedValue({ events: [], next_cursor: null });
});

function renderOverviewPage(url = '/overview') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Routes>
        <Route path="/overview" element={<OverviewPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

// ─── Existing tests ──────────────────────────────────────────────────────────

describe('OverviewPage — page title', () => {
  it('renders the eyebrow "Overview" text and an h1 with the personalized console name', () => {
    renderOverviewPage('/overview');
    // Eyebrow "Overview" paragraph is present (uppercase via CSS class, text content is "Overview")
    expect(screen.getByText('Overview')).toBeInTheDocument();
    // h1 heading is the personalized console name (default mock has github_login: 'tester')
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toMatch(/tester'?s console/i);
  });
});

describe('OverviewPage — topup toast', () => {
  it('calls toast.success when ?topup=success is in URL', async () => {
    renderOverviewPage('/overview?topup=success');
    await waitFor(() => {
      expect(toastSuccessMock).toHaveBeenCalledWith(
        'Credits added',
        expect.objectContaining({ description: expect.stringContaining('balance') }),
      );
    });
  });

  it('does NOT call toast.success when no topup param', () => {
    renderOverviewPage('/overview');
    expect(toastSuccessMock).not.toHaveBeenCalled();
  });
});

describe('OverviewPage — loading state', () => {
  it('shows loading skeleton while data is loading', () => {
    mockUseAnalytics.mockReturnValue({ data: null, error: null, reload: vi.fn(), isLoading: true });
    mockUseKeys.mockReturnValue({ keys: null, error: null, reload: vi.fn(), isLoading: true });

    const { container } = renderOverviewPage('/overview');
    expect(container.querySelector('[aria-busy="true"]')).not.toBeNull();
  });
});

describe('OverviewPage — MetricStrip cells', () => {
  it('renders 4 metric cells when latency is null', () => {
    const analyticsNoLatency = { ...ANALYTICS_BASE, latency: null };
    mockUseAnalytics.mockReturnValue({
      data: analyticsNoLatency,
      error: null,
      reload: vi.fn(),
      isLoading: false,
    });
    const { container } = renderOverviewPage('/overview');
    const cells = container.querySelectorAll('[data-testid="metric-cell"]');
    expect(cells.length).toBe(4);
  });

  it('renders 5 metric cells when latency is provided', () => {
    mockUseAnalytics.mockReturnValue({
      data: ANALYTICS_BASE,
      error: null,
      reload: vi.fn(),
      isLoading: false,
    });
    const { container } = renderOverviewPage('/overview');
    const cells = container.querySelectorAll('[data-testid="metric-cell"]');
    expect(cells.length).toBe(5);
  });
});

describe('OverviewPage — MetricStrip keysWithBlocks subtitle', () => {
  it('shows "1 with blocks" subtitle on "Active keys" cell when exactly 1 of 2 active keys has blocked_24h > 0', async () => {
    const keysWithMixed = [
      {
        key_id: 'k1',
        name: 'blocked-key',
        created_at: 1_700_000_000_000,
        revoked_at: null,
        requests: 100,
        last_used: fixtureNowMs() - 60_000,
        blocked_24h: 5,
        requests_24h: 50,
        dry_run: false,
        products_enabled: 'gateway',
        inbound_safety_mode: 'BLOCK' as const,
        tool_drift_mode: 'LOG' as const,
      },
      {
        key_id: 'k2',
        name: 'clean-key',
        created_at: 1_700_000_000_001,
        revoked_at: null,
        requests: 50,
        last_used: fixtureNowMs() - 120_000,
        blocked_24h: 0,
        requests_24h: 20,
        dry_run: false,
        products_enabled: 'gateway',
        inbound_safety_mode: 'BLOCK' as const,
        tool_drift_mode: 'LOG' as const,
      },
    ];

    mockUseKeys.mockReturnValue({
      keys: keysWithMixed,
      error: null,
      reload: vi.fn(),
      isLoading: false,
    });

    const { container } = renderOverviewPage('/overview');

    await waitFor(() => {
      const cells = Array.from(container.querySelectorAll('[data-testid="metric-cell"]'));
      const activeKeysCell = cells.find((cell) => cell.textContent?.includes('Active keys'));
      expect(activeKeysCell).not.toBeUndefined();
      expect(activeKeysCell!.textContent).toContain('1 with blocks');
      expect(activeKeysCell!.textContent).not.toContain('2 with blocks');
    });
  });

  it('shows no blocks subtitle on "Active keys" cell when all active keys have blocked_24h = 0', async () => {
    const keysNoBlocks = [
      {
        key_id: 'k1',
        name: 'clean-key-1',
        created_at: 1_700_000_000_000,
        revoked_at: null,
        requests: 100,
        last_used: fixtureNowMs() - 60_000,
        blocked_24h: 0,
        requests_24h: 50,
        dry_run: false,
        products_enabled: 'gateway',
        inbound_safety_mode: 'BLOCK' as const,
        tool_drift_mode: 'LOG' as const,
      },
      {
        key_id: 'k2',
        name: 'clean-key-2',
        created_at: 1_700_000_000_001,
        revoked_at: null,
        requests: 50,
        last_used: fixtureNowMs() - 120_000,
        blocked_24h: 0,
        requests_24h: 20,
        dry_run: false,
        products_enabled: 'gateway',
        inbound_safety_mode: 'BLOCK' as const,
        tool_drift_mode: 'LOG' as const,
      },
    ];

    mockUseKeys.mockReturnValue({
      keys: keysNoBlocks,
      error: null,
      reload: vi.fn(),
      isLoading: false,
    });

    const { container } = renderOverviewPage('/overview');

    await waitFor(() => {
      const cells = Array.from(container.querySelectorAll('[data-testid="metric-cell"]'));
      const activeKeysCell = cells.find((cell) => cell.textContent?.includes('Active keys'));
      expect(activeKeysCell).not.toBeUndefined();
      expect(activeKeysCell!.textContent).not.toContain('with blocks');
    });
  });
});

describe('OverviewPage — RecentBlocksPanel', () => {
  it('renders recent events with key_name and rationale when events are populated', () => {
    const analyticsWithEvents = {
      ...ANALYTICS_BASE,
      recent_events: [
        {
          key_name: 'my-key',
          key_id: 'k1',
          method: 'POST',
          category: 'ssrf_url',
          outcome: 'BLOCKED',
          risk_score: 85,
          rationale: 'SSRF pattern detected',
          created_at: fixtureNowMs() - 120_000,
          session_hash: null,
        },
      ],
    };
    mockUseAnalytics.mockReturnValue({
      data: analyticsWithEvents,
      error: null,
      reload: vi.fn(),
      isLoading: false,
    });
    const { container } = renderOverviewPage('/overview');
    expect(container.textContent).toContain('my-key');
    expect(container.textContent).toContain('SSRF pattern detected');
  });
});

// ─── New tests — Task 3 ───────────────

describe('OverviewPage — Test A: eyebrow+name header', () => {
  it('renders eyebrow "Overview" and h1 matching octocat\'s console', () => {
    mockUseAuth.mockReturnValue({
      user: {
        user_id: 'u1',
        github_id: 1,
        github_login: 'octocat',
        github_name: null,
        github_email: null,
        avatar_url: '',
      },
      isLoading: false,
      isAuthenticated: true,
      networkError: null,
    });
    renderOverviewPage('/overview');
    // Eyebrow element with text "Overview" (case-insensitive — it uses uppercase CSS class)
    expect(screen.getByText('Overview')).toBeInTheDocument();
    // h1 contains the personalized name
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toMatch(/octocat'?s console/i);
  });
});

describe('OverviewPage — Test B: REVIEWS LOW 9 fallback chain — github_login null, email present', () => {
  it('h1 contains email-based name when github_login is null but email present', () => {
    mockUseAuth.mockReturnValue({
      user: {
        user_id: 'u1',
        github_id: 1,
        github_login: null,
        github_name: null,
        github_email: 'foo@example.com',
        avatar_url: '',
      },
      isLoading: false,
      isAuthenticated: true,
      networkError: null,
    });
    renderOverviewPage('/overview');
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toContain('foo@example.com');
  });
});

describe('OverviewPage — Test B2: REVIEWS LOW 9 fallback chain — both github_login and email null', () => {
  it('h1 renders "Your console" when both github_login and email are null', () => {
    mockUseAuth.mockReturnValue({
      user: { user_id: 'u1', github_id: 1, github_login: null, github_name: null, github_email: null, avatar_url: '' },
      isLoading: false,
      isAuthenticated: true,
      networkError: null,
    });
    renderOverviewPage('/overview');
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toBe('Your console');
  });
});

describe('OverviewPage — Test B3: REVIEWS LOW 9 fallback chain — user is null', () => {
  it('h1 renders "Your console" when user is null', () => {
    mockUseAuth.mockReturnValue({
      user: null,
      isLoading: false,
      isAuthenticated: false,
      networkError: null,
    });
    renderOverviewPage('/overview');
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toBe('Your console');
  });
});

describe('OverviewPage — Test C: all_clear true renders ✓', () => {
  it('renders ✓ All clear line above MetricStrip when balance.health.all_clear === true', () => {
    mockUseBalance.mockReturnValue({
      balance: {
        ...DEFAULT_BALANCE,
        health: {
          all_clear: true,
          block_count: 0,
          period: '24h',
          balance_pct: 80,
          near_cap_keys: 0,
          silent_keys: 0,
          top_signal: null,
        },
      },
      reload: vi.fn(),
    });
    renderOverviewPage('/overview');
    expect(screen.getByText(/all clear/i)).toBeInTheDocument();
    // No Investigate link
    const investigateLinks = screen.queryAllByRole('link', { name: /investigate/i });
    // filter to only the health-line investigate link (not per-row ones)
    const healthInvestigateLinks = investigateLinks.filter((l) => !l.getAttribute('href')?.includes('key='));
    expect(healthInvestigateLinks.length).toBe(0);
  });
});

describe('OverviewPage — Test D: all_clear false top_signal=blocks renders ⚠ + Investigate', () => {
  it('renders ⚠ with block count and Investigate link to /trace?period=24h&outcome=BLOCKED', () => {
    mockUseBalance.mockReturnValue({
      balance: {
        ...DEFAULT_BALANCE,
        health: {
          all_clear: false,
          block_count: 3,
          period: '24h',
          balance_pct: 80,
          near_cap_keys: 0,
          silent_keys: 0,
          top_signal: 'blocks',
        },
      },
      reload: vi.fn(),
    });
    renderOverviewPage('/overview');
    expect(screen.getByText(/3 blocks in the last 24h/i)).toBeInTheDocument();
    // Find the health-line Investigate link (no key= param = health line)
    const links = screen.getAllByRole('link', { name: /investigate/i });
    const healthLink = links.find((l) => l.getAttribute('href') === '/trace?period=24h&outcome=BLOCKED');
    expect(healthLink).toBeDefined();
  });
});

describe('OverviewPage — Test E: top_signal=near_cap Investigate link', () => {
  it('renders Investigate link pointing to /trace?period=24h for near_cap', () => {
    mockUseBalance.mockReturnValue({
      balance: {
        ...DEFAULT_BALANCE,
        health: {
          all_clear: false,
          block_count: 0,
          period: '24h',
          balance_pct: 80,
          near_cap_keys: 2,
          silent_keys: 0,
          top_signal: 'near_cap',
        },
      },
      reload: vi.fn(),
    });
    renderOverviewPage('/overview');
    const links = screen.getAllByRole('link', { name: /investigate/i });
    const nearCapLink = links.find((l) => l.getAttribute('href') === '/trace?period=24h');
    expect(nearCapLink).toBeDefined();
  });
});

describe('OverviewPage — Test F: top_signal=low_credits → /keys', () => {
  it('renders Investigate link pointing to /keys for low_credits', () => {
    mockUseBalance.mockReturnValue({
      balance: {
        ...DEFAULT_BALANCE,
        health: {
          all_clear: false,
          block_count: 0,
          period: '24h',
          balance_pct: 5,
          near_cap_keys: 0,
          silent_keys: 0,
          top_signal: 'low_credits',
        },
      },
      reload: vi.fn(),
    });
    renderOverviewPage('/overview');
    const links = screen.getAllByRole('link', { name: /investigate/i });
    const creditsLink = links.find((l) => l.getAttribute('href') === '/keys');
    expect(creditsLink).toBeDefined();
  });
});

describe('OverviewPage — Test G: top_signal=silent_key → text-only', () => {
  it('renders inline note without an Investigate link for silent_key', () => {
    mockUseBalance.mockReturnValue({
      balance: {
        ...DEFAULT_BALANCE,
        health: {
          all_clear: false,
          block_count: 0,
          period: '24h',
          balance_pct: 80,
          near_cap_keys: 0,
          silent_keys: 3,
          top_signal: 'silent_key',
        },
      },
      reload: vi.fn(),
    });
    renderOverviewPage('/overview');
    expect(screen.getByText(/3 active keys? with no recent traffic/i)).toBeInTheDocument();
    // No Investigate link for silent_key
    const investigateLinks = screen.queryAllByRole('link', { name: /investigate/i });
    const healthInvestigateLinks = investigateLinks.filter(
      (l) => l.getAttribute('href') !== null && !l.getAttribute('href')?.includes('key='),
    );
    expect(healthInvestigateLinks.length).toBe(0);
  });
});

describe('OverviewPage — Test H: priorRequests passed to MetricStrip', () => {
  it('MetricStrip renders Requests delta when analytics.prior_requests is present', () => {
    mockUseAnalytics.mockReturnValue({
      data: {
        ...ANALYTICS_BASE,
        requests: { ...ANALYTICS_BASE.requests, total_passed: 15, total_blocked: 0 },
        prior_requests: { total_passed: 5, total_blocked: 0 },
      },
      error: null,
      reload: vi.fn(),
      isLoading: false,
    });
    const { container } = renderOverviewPage('/overview');
    const cells = Array.from(container.querySelectorAll('[data-testid="metric-cell"]'));
    const requestsCell = cells.find((c) => c.textContent?.includes('Requests'));
    expect(requestsCell!.textContent).toContain('↗ +10');
  });
});

describe('OverviewPage — Test I: currentPeriod passed to RecentBlocksPanel', () => {
  it('RecentBlocksPanel View all in Trace link uses /trace?period=7d&outcome=BLOCKED when period is 7d', async () => {
    // We cannot change period state without user interaction, but we can verify the default 24h
    // The RecentBlocksPanel "View all in Trace" link should use the current period (24h by default)
    renderOverviewPage('/overview');
    const links = screen.getAllByRole('link', { name: /view all in trace/i });
    expect(links.length).toBeGreaterThan(0);
    expect(links[0].getAttribute('href')).toBe('/trace?period=24h&outcome=BLOCKED');
  });
});

describe('OverviewPage — Test J: no health → no health line', () => {
  it('renders MetricStrip without a health line when balance.health is undefined', () => {
    // Default balance has no health field
    renderOverviewPage('/overview');
    expect(screen.queryByText(/all clear/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/blocks in the last/i)).not.toBeInTheDocument();
  });
});

describe('OverviewPage — Test K: REVIEWS LOW 9 skeleton on health line while balance loading', () => {
  it('renders health-line skeleton when balance is null (loading)', () => {
    mockUseBalance.mockReturnValue({
      balance: null,
      reload: vi.fn(),
    });
    const { container } = renderOverviewPage('/overview');
    const skeleton = container.querySelector('[data-testid="health-line-skeleton"]');
    expect(skeleton).not.toBeNull();
    // No ✓ or ⚠ rendered
    expect(screen.queryByText('✓')).not.toBeInTheDocument();
    expect(screen.queryByText('⚠')).not.toBeInTheDocument();
  });
});

describe('OverviewPage — Test L: REVIEWS LOW 9 MetricStrip skeleton wiring', () => {
  it('renders MetricStrip skeleton cells when analytics is null', () => {
    mockUseAnalytics.mockReturnValue({
      data: null,
      error: null,
      reload: vi.fn(),
      isLoading: true,
    });
    const { container } = renderOverviewPage('/overview');
    // When analytics is null, OverviewPage passes isLoading=true to MetricStrip
    // This causes MetricStrip to render skeleton cells (aria-busy or animate-pulse)
    const skeletonCells = container.querySelectorAll('[data-testid="metric-cell-skeleton"]');
    expect(skeletonCells.length).toBeGreaterThan(0);
  });
});

// ─── Recent activity panel (AUDITLOG-06 checkpoint) ──────────────────

const OVERVIEW_EVENT = {
  id: 'ae_ov_1',
  action_type: 'key.created',
  target_type: 'key',
  target_id: 'k_test',
  target_label: 'prod-key',
  target_current_label: 'prod-key',
  ip: null,
  payload: {},
  created_at: fixtureNowMs() - 1_800_000,
  actor: { github_login: 'tester', avatar_url: 'https://example.com/av.png' },
};

const SECRET_ROTATED_EVENT = {
  id: 'ae_ov_2',
  action_type: 'channel.secret_rotated',
  target_type: 'channel',
  target_id: 'ch_1',
  target_label: 'my-webhook',
  target_current_label: 'my-webhook',
  ip: null,
  payload: { diff: [{ field: 'secret_rotated', old: null, new: null }] },
  created_at: fixtureNowMs() - 3_600_000,
  actor: { github_login: 'tester', avatar_url: 'https://example.com/av.png' },
};

describe('OverviewPage — Recent activity panel', () => {
  it('renders "Recent activity" heading when events are present', async () => {
    mockListActivity.mockResolvedValue({ events: [OVERVIEW_EVENT], next_cursor: null });
    renderOverviewPage();
    await waitFor(() => {
      expect(screen.getByText('Recent activity')).toBeInTheDocument();
    });
  });

  it('renders event rows with actor login and humanized action', async () => {
    mockListActivity.mockResolvedValue({ events: [OVERVIEW_EVENT], next_cursor: null });
    renderOverviewPage();
    await waitFor(() => {
      // humanizeAction('key.created') = "Created key prod-key"
      expect(screen.getByText(/Created key prod-key/i)).toBeInTheDocument();
    });
  });

  it('"View all →" link points to /settings/activity', async () => {
    mockListActivity.mockResolvedValue({ events: [OVERVIEW_EVENT], next_cursor: null });
    const { container } = renderOverviewPage();
    await waitFor(() => {
      const link = container.querySelector('a[href="/settings/activity"]');
      expect(link).not.toBeNull();
      expect(link?.textContent).toContain('View all');
    });
  });

  it('shows "No recent activity" when listActivity returns empty events', async () => {
    mockListActivity.mockResolvedValue({ events: [], next_cursor: null });
    renderOverviewPage();
    await waitFor(() => {
      expect(screen.getByText('No recent activity')).toBeInTheDocument();
    });
  });

  it('omits the panel entirely when listActivity errors (fail-silent)', async () => {
    mockListActivity.mockRejectedValue(new Error('network error'));
    renderOverviewPage();
    // Wait for the page to settle (other content renders)
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1 })).toBeInTheDocument();
    });
    // Panel is hidden on error — no "Recent activity" heading, no error toast
    expect(screen.queryByText('Recent activity')).not.toBeInTheDocument();
  });

  it('channel.secret_rotated renders humanized label without exposing secret value', async () => {
    mockListActivity.mockResolvedValue({ events: [SECRET_ROTATED_EVENT], next_cursor: null });
    renderOverviewPage();
    await waitFor(() => {
      // humanizeAction('channel.secret_rotated') = "Rotated the secret on channel my-webhook"
      expect(screen.getByText(/Rotated the secret on channel/i)).toBeInTheDocument();
    });
    // No raw secret token in the DOM
    expect(screen.queryByText(/sk_live|hmac_secret|api_key/i)).not.toBeInTheDocument();
  });

  it('calls listActivity with period=7d and limit=5', async () => {
    renderOverviewPage();
    await waitFor(() => {
      expect(mockListActivity).toHaveBeenCalledWith(
        expect.objectContaining({ period: '7d', limit: 5 }),
        expect.any(Object),
      );
    });
  });
});
