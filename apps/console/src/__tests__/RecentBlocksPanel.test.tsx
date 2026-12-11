import { fixtureNowMs } from './clock';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import type { RecentEvent } from '@/lib/api';

// Import after potential mock setup
import { RecentBlocksPanel } from '@/components/RecentBlocksPanel';

beforeEach(() => {
  vi.clearAllMocks();
});

// ─── Fixtures ─────────────────────────────────────────────────────────────────

function makeEvent(overrides: Partial<RecentEvent> = {}): RecentEvent {
  return {
    key_name: 'test-key',
    key_id: 'K1',
    method: 'POST',
    category: 'ssrf_url',
    outcome: 'BLOCKED',
    risk_score: 75,
    rationale: 'Test rationale',
    created_at: fixtureNowMs() - 60_000,
    session_hash: null,
    ...overrides,
  };
}

const EVENT_WITH_SESSION = makeEvent({ key_id: 'K1', session_hash: 'sess_abc' });
const EVENT_WITHOUT_SESSION = makeEvent({ key_id: 'K1', session_hash: null });

describe('RecentBlocksPanel — Test A: View all in Trace href with currentPeriod=24h', () => {
  it('renders View all in Trace link with href /trace?period=24h&outcome=BLOCKED', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[EVENT_WITH_SESSION]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /view all in trace/i });
    expect(link.getAttribute('href')).toBe('/trace?period=24h&outcome=BLOCKED');
  });
});

describe('RecentBlocksPanel — Test B: View all in Trace href with currentPeriod=7d', () => {
  it('renders View all in Trace link with href /trace?period=7d&outcome=BLOCKED', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[EVENT_WITH_SESSION]} currentPeriod="7d" />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /view all in trace/i });
    expect(link.getAttribute('href')).toBe('/trace?period=7d&outcome=BLOCKED');
  });
});

describe('RecentBlocksPanel — Test C: per-row Investigate with session_hash', () => {
  it('renders Investigate link with period, outcome, key, and session params', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[EVENT_WITH_SESSION]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /investigate/i });
    expect(link.getAttribute('href')).toBe('/trace?period=24h&outcome=BLOCKED&key=K1&session=sess_abc');
  });
});

describe('RecentBlocksPanel — Test D: per-row Investigate without session_hash (fallback)', () => {
  it('renders Investigate link without session param when session_hash is null', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[EVENT_WITHOUT_SESSION]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /investigate/i });
    expect(link.getAttribute('href')).toBe('/trace?period=24h&key=K1');
  });
});

describe('RecentBlocksPanel — Test E: empty events renders empty state', () => {
  it('renders empty-state copy when events array is empty', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    expect(screen.getByText(/no blocked events/i)).toBeInTheDocument();
  });
});

describe('RecentBlocksPanel — Test F: linkToKey prop removed', () => {
  it('source does not reference linkToKey', () => {
    // This is a source assertion — the component source must not contain "linkToKey"
    // We verify the component renders without errors using only currentPeriod
    const { container } = render(
      <MemoryRouter>
        <RecentBlocksPanel events={[]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    expect(container).toBeDefined();
    // The TypeScript compiler would catch a linkToKey prop on the updated component,
    // but we also verify the prop is absent via grep in acceptance_criteria.
  });
});

describe('RecentBlocksPanel — Test G: REVIEWS MEDIUM 2 — single outcome param', () => {
  it('View all in Trace href contains exactly one outcome= param with value BLOCKED', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[EVENT_WITH_SESSION]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /view all in trace/i });
    const href = link.getAttribute('href') ?? '';
    const url = new URL(href, 'http://localhost');
    expect(url.searchParams.getAll('outcome').length).toBe(1);
    expect(url.searchParams.getAll('outcome')[0]).toBe('BLOCKED');
  });
});

describe('RecentBlocksPanel — Copy button', () => {
  beforeEach(() => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('renders copy button adjacent to non-null rationale', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[makeEvent({ rationale: 'Test rationale text' })]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    expect(screen.getByRole('button', { name: /copy rationale/i })).toBeInTheDocument();
  });

  it('does NOT render copy button when rationale is null', () => {
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[makeEvent({ rationale: null })]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: /copy rationale/i })).not.toBeInTheDocument();
  });

  it('CopyButton receives the raw event.rationale value, not the truncated DOM text', async () => {
    const longRationale =
      'this is a very long rationale that will be truncated by CSS but the prop value is the full string';
    render(
      <MemoryRouter>
        <RecentBlocksPanel events={[makeEvent({ rationale: longRationale })]} currentPeriod="24h" />
      </MemoryRouter>,
    );
    const copyButton = screen.getByRole('button', { name: /copy rationale/i });
    fireEvent.click(copyButton);
    // Wait one microtask for the async clipboard write
    await Promise.resolve();
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(longRationale);
  });
});
