import { fixtureNowMs } from './clock';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import type { AnalyticsResponse, ConsoleKey } from '@/lib/api';

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const ANALYTICS_BASE: AnalyticsResponse = {
  period: '24h',
  requests: {
    by_day: [{ date: '2025-01-15', passed: 10, blocked: 2 }],
    total_passed: 10,
    total_blocked: 2,
    block_rate: 0.167,
  },
  latency: { p50: 45, p95: 120, p99: 200 },
  blocks_by_category: {
    rate_budget: 1,
    auth_session: 1,
    ssrf_url: 0,
    exfiltration: 0,
    inbound_safety: 0,
  },
  error_code_trend: [],
  credit_velocity: {
    by_day: [{ date: '2025-01-15', credits_used: 300 }],
    avg_per_day: 300,
    projected_depletion: null,
  },
  recent_events: [],
};

const ACTIVE_KEYS: ConsoleKey[] = [
  {
    key_id: 'k1',
    name: 'key-one',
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
];

// Import component after fixtures
import { MetricStrip } from '@/components/MetricStrip';

beforeEach(() => {
  vi.clearAllMocks();
});

describe('MetricStrip — Test A: no priorRequests renders without delta', () => {
  it('renders Requests and Blocked cells without any delta text in the subtitle', () => {
    render(<MetricStrip analytics={ANALYTICS_BASE} activeKeyCount={1} activeKeys={ACTIVE_KEYS} />);
    // Requests cell exists
    const cells = screen.getAllByTestId('metric-cell');
    const requestsCell = cells.find((c) => c.textContent?.includes('Requests'));
    expect(requestsCell).toBeDefined();
    // No ↗ or ↘ arrows present
    expect(requestsCell!.textContent).not.toContain('↗');
    expect(requestsCell!.textContent).not.toContain('↘');
    // Blocked cell has no delta
    const blockedCell = cells.find((c) => c.textContent?.includes('Blocked'));
    expect(blockedCell).toBeDefined();
    expect(blockedCell!.textContent).not.toContain('↗');
    expect(blockedCell!.textContent).not.toContain('↘');
  });
});

describe('MetricStrip — Test B: Requests positive delta neutral', () => {
  it('renders ↗ +7 neutral delta when total is 12 vs prior 5', () => {
    const analytics: AnalyticsResponse = {
      ...ANALYTICS_BASE,
      requests: {
        ...ANALYTICS_BASE.requests,
        total_passed: 12,
        total_blocked: 0,
      },
    };
    render(
      <MetricStrip
        analytics={analytics}
        activeKeyCount={1}
        activeKeys={ACTIVE_KEYS}
        priorRequests={{ total_passed: 5, total_blocked: 0 }}
      />,
    );
    const cells = screen.getAllByTestId('metric-cell');
    const requestsCell = cells.find((c) => c.textContent?.includes('Requests'));
    expect(requestsCell!.textContent).toContain('↗ +7');
  });
});

describe('MetricStrip — Test C: Requests negative delta neutral', () => {
  it('renders ↘ 5 when total is 8 vs prior 13', () => {
    const analytics: AnalyticsResponse = {
      ...ANALYTICS_BASE,
      requests: {
        ...ANALYTICS_BASE.requests,
        total_passed: 6,
        total_blocked: 2,
      },
    };
    render(
      <MetricStrip
        analytics={analytics}
        activeKeyCount={1}
        activeKeys={ACTIVE_KEYS}
        priorRequests={{ total_passed: 10, total_blocked: 3 }}
      />,
    );
    const cells = screen.getAllByTestId('metric-cell');
    const requestsCell = cells.find((c) => c.textContent?.includes('Requests'));
    expect(requestsCell!.textContent).toContain('↘ 5');
  });
});

describe('MetricStrip — Test D: Blocked positive delta red', () => {
  it('renders ↗ +3 with text-red-600 class when blocked increases from 2 to 5', () => {
    const analytics: AnalyticsResponse = {
      ...ANALYTICS_BASE,
      requests: {
        ...ANALYTICS_BASE.requests,
        total_passed: 10,
        total_blocked: 5,
      },
    };
    render(
      <MetricStrip
        analytics={analytics}
        activeKeyCount={1}
        activeKeys={ACTIVE_KEYS}
        priorRequests={{ total_passed: 10, total_blocked: 2 }}
      />,
    );
    // getByText may match both inner span and parent container; find the span with the class
    const deltaEls = screen.getAllByText('↗ +3');
    const coloredEl = deltaEls.find((el) => el.className.includes('text-red-600'));
    expect(coloredEl).toBeDefined();
    expect(coloredEl!.className).toContain('text-red-600');
  });
});

describe('MetricStrip — Test E: Blocked negative delta green', () => {
  it('renders ↘ 3 fewer with text-green-600 class when blocked decreases from 4 to 1', () => {
    const analytics: AnalyticsResponse = {
      ...ANALYTICS_BASE,
      requests: {
        ...ANALYTICS_BASE.requests,
        total_passed: 10,
        total_blocked: 1,
      },
    };
    render(
      <MetricStrip
        analytics={analytics}
        activeKeyCount={1}
        activeKeys={ACTIVE_KEYS}
        priorRequests={{ total_passed: 10, total_blocked: 4 }}
      />,
    );
    // getByText may match both inner span and parent container; find the span with the class
    const deltaEls = screen.getAllByText('↘ 3 fewer');
    const coloredEl = deltaEls.find((el) => el.className.includes('text-green-600'));
    expect(coloredEl).toBeDefined();
    expect(coloredEl!.className).toContain('text-green-600');
  });
});

describe('MetricStrip — Test F: Blocked zero delta no subtitle', () => {
  it('renders no blocked delta when prior and current blocked are both 0', () => {
    const analytics: AnalyticsResponse = {
      ...ANALYTICS_BASE,
      requests: {
        ...ANALYTICS_BASE.requests,
        total_passed: 10,
        total_blocked: 0,
      },
    };
    render(
      <MetricStrip
        analytics={analytics}
        activeKeyCount={1}
        activeKeys={ACTIVE_KEYS}
        priorRequests={{ total_passed: 8, total_blocked: 0 }}
      />,
    );
    const cells = screen.getAllByTestId('metric-cell');
    const blockedCell = cells.find((c) => c.textContent?.includes('Blocked'));
    expect(blockedCell!.textContent).not.toContain('↗');
    expect(blockedCell!.textContent).not.toContain('↘');
  });
});

describe('MetricStrip — Test G: Requests zero delta no subtitle', () => {
  it('renders no requests delta when current total equals prior total', () => {
    const analytics: AnalyticsResponse = {
      ...ANALYTICS_BASE,
      requests: {
        ...ANALYTICS_BASE.requests,
        total_passed: 8,
        total_blocked: 2,
      },
    };
    render(
      <MetricStrip
        analytics={analytics}
        activeKeyCount={1}
        activeKeys={ACTIVE_KEYS}
        priorRequests={{ total_passed: 8, total_blocked: 2 }}
      />,
    );
    const cells = screen.getAllByTestId('metric-cell');
    const requestsCell = cells.find((c) => c.textContent?.includes('Requests'));
    expect(requestsCell!.textContent).not.toContain('↗');
    expect(requestsCell!.textContent).not.toContain('↘');
  });
});

describe('MetricStrip — Test H: skeleton when isLoading=true', () => {
  it('renders 5 skeleton cells when analytics is null and isLoading is true', () => {
    const { container } = render(<MetricStrip analytics={null} isLoading={true} activeKeyCount={0} activeKeys={[]} />);
    const skeletonCells = container.querySelectorAll('[data-testid="metric-cell-skeleton"]');
    expect(skeletonCells.length).toBe(5);
  });
});

describe('MetricStrip — Test I: no skeleton when analytics is non-null', () => {
  it('renders regular cells without skeletons when analytics data is available', () => {
    const { container } = render(
      <MetricStrip analytics={ANALYTICS_BASE} isLoading={false} activeKeyCount={1} activeKeys={ACTIVE_KEYS} />,
    );
    const skeletonCells = container.querySelectorAll('[data-testid="metric-cell-skeleton"]');
    expect(skeletonCells.length).toBe(0);
  });
});
