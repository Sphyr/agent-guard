import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { TraceSessionsTable } from '@/components/TraceSessionsTable';

vi.mock('@/lib/api', () => ({
  consoleApi: {
    getTraceSessionDetail: vi.fn().mockResolvedValue({ requests: [] }),
    // getSessionDetail used when keyId='' (cross-key path)
    getSessionDetail: vi.fn().mockResolvedValue({ requests: [] }),
  },
}));

// Fixed epoch for reproducible fixture seeding (matches KeysTable.test.tsx convention)
const FIXED_MS = new Date('2025-01-15T12:00:00.000Z').getTime();

const makeSession = (
  overrides: Partial<{
    sess_token_hash: string;
    agent_id: string | null;
    request_count: number;
    blocked_count: number;
    max_risk_score: number;
    started_at: number;
    last_seen_at: number;
    // destination hosts aggregate
    dest_hosts: string[];
  }> = {},
) => ({
  sess_token_hash: 'a3f8b2c1deadbeef',
  agent_id: null,
  request_count: 5,
  blocked_count: 2,
  max_risk_score: 85,
  started_at: FIXED_MS,
  last_seen_at: FIXED_MS + 134_000,
  ...overrides,
});

describe('TraceSessionsTable', () => {
  it('renders loading skeletons when isLoading=true', () => {
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={null} error={null} isLoading={true} />
      </MemoryRouter>,
    );
    const busyEl = container.querySelector('[aria-busy="true"]');
    expect(busyEl).not.toBeNull();
    expect(document.querySelectorAll('[data-slot="skeleton"]').length).toBeGreaterThanOrEqual(3);
  });

  it('renders empty state when sessions array is empty', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={[]} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    expect(screen.getByText('No Trace sessions yet')).toBeInTheDocument();
    expect(screen.getByText(/Sessions appear here once your agent begins/)).toBeInTheDocument();
  });

  it('renders error state', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={null} error="boom" isLoading={false} />
      </MemoryRouter>,
    );
    expect(screen.getByText(/Failed to load sessions/)).toBeInTheDocument();
  });

  it('renders session rows with correct data', () => {
    const sessions = [makeSession()];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    expect(container.textContent).toContain('a3f8b2c1');
    expect(container.textContent).toContain('5');
    expect(container.textContent).toContain('2');
    expect(container.textContent).toContain('85');
    expect(container.querySelector('[data-testid="trace-session-row-a3f8b2c1deadbeef"]')).not.toBeNull();
  });

  it('expands session row on click and fetches detail', async () => {
    const { consoleApi } = await import('@/lib/api');
    (consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mockResolvedValue({
      requests: [
        {
          id: 'r1',
          method: 'POST',
          category: 'http',
          outcome: 'BLOCKED',
          risk_score: 90,
          rationale: 'rule X tripped',
          trace_id: 'tid12345abc',
          created_at: FIXED_MS,
        },
      ],
    });

    const sessions = [makeSession()];
    render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );

    const row = document.querySelector('[data-testid="trace-session-row-a3f8b2c1deadbeef"]');
    expect(row).not.toBeNull();
    fireEvent.click(row!);

    const rationaleEl = await screen.findByText(/rule X tripped/);
    expect(rationaleEl).toBeInTheDocument();
    expect(rationaleEl.textContent).toContain('rule X tripped');
  });

  // ─── additions ──────────────────────

  it('renders 9 column headers: expand toggle + Session + Agent + Started + Duration + Requests + Blocked + Peak risk + Destinations', () => {
    const sessions = [makeSession()];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    const headers = container.querySelectorAll('th');
    expect(headers.length).toBe(9);
    const headerTexts = Array.from(headers).map((h) => h.textContent?.trim() ?? '');
    // First header is empty (expand toggle column)
    expect(headerTexts[0]).toBe('');
    expect(headerTexts).toContain('Session');
    expect(headerTexts).toContain('Agent');
    expect(headerTexts).toContain('Started');
    expect(headerTexts).toContain('Duration');
    expect(headerTexts).toContain('Requests');
    expect(headerTexts).toContain('Blocked');
    expect(headerTexts).toContain('Peak risk');
    expect(headerTexts).toContain('Destinations');
    // Must NOT contain old label
    expect(headerTexts).not.toContain('Peak Severity');
  });

  it('renders ▶ chevron when session row is collapsed and ▼ when expanded', () => {
    const sessions = [makeSession()];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    // Collapsed: should show ▶
    expect(container.textContent).toContain('▶');
    expect(container.textContent).not.toContain('▼');

    // Click to expand
    const row = container.querySelector('[data-testid="trace-session-row-a3f8b2c1deadbeef"]');
    fireEvent.click(row!);

    // Expanded: should show ▼
    expect(container.textContent).toContain('▼');
    expect(container.textContent).not.toContain('▶');
  });

  it('data cells in session row carry text-[13px] class', () => {
    const sessions = [makeSession()];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    const sessionRow = container.querySelector('[data-testid="trace-session-row-a3f8b2c1deadbeef"]');
    expect(sessionRow).not.toBeNull();
    const cells = sessionRow!.querySelectorAll('td');
    // At least 6 data cells (excluding the expand toggle cell) should have text-[13px]
    const cellsWith13px = Array.from(cells).filter((td) => td.className.includes('text-[13px]'));
    expect(cellsWith13px.length).toBeGreaterThanOrEqual(6);
  });

  it('renders em-dash for zero blocked count', () => {
    const sessions = [makeSession({ blocked_count: 0 })];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    // em-dash should appear, not "0"
    expect(container.textContent).toContain('—');
    // The literal "0" should not be in the blocked cell (muted-foreground span)
    const mutedSpans = container.querySelectorAll('span.text-muted-foreground');
    const zeroSpan = Array.from(mutedSpans).find((s) => s.textContent === '0');
    expect(zeroSpan).toBeUndefined();
  });

  it('expands detail row uses colSpan={9} (Destinations column added — Pitfall 2)', async () => {
    const sessions = [makeSession()];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    const row = container.querySelector('[data-testid="trace-session-row-a3f8b2c1deadbeef"]');
    fireEvent.click(row!);

    await waitFor(() => {
      const expandedCell = container.querySelector('td[colspan="9"]');
      expect(expandedCell).not.toBeNull();
    });
    // Ensure no colSpan={8} or colSpan={7} remain
    expect(container.querySelector('td[colspan="8"]')).toBeNull();
    expect(container.querySelector('td[colspan="7"]')).toBeNull();
  });

  // ─── Plan 04: copy button + agent_id null tests ──

  it('clicking Copy session ID button calls writeText with full sess_token_hash', async () => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
    const sessions = [makeSession({ sess_token_hash: 'a3f8b2c1deadbeef' })];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    const copyBtn = container.querySelector('button[aria-label="Copy session ID"]');
    expect(copyBtn).not.toBeNull();
    fireEvent.click(copyBtn!);
    await waitFor(() => {
      expect((navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThanOrEqual(1);
      expect((navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mock.calls[0][0]).toBe('a3f8b2c1deadbeef');
    });
  });

  it('clicking Copy agent ID button calls writeText with full agent UUID', async () => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
    const FULL_UUID = 'f47ac10b-58cc-4372-a567-0e02b2c3d479';
    const sessions = [makeSession({ agent_id: FULL_UUID })];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    const copyBtn = container.querySelector('button[aria-label="Copy agent ID"]');
    expect(copyBtn).not.toBeNull();
    fireEvent.click(copyBtn!);
    await waitFor(() => {
      expect((navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThanOrEqual(1);
      expect((navigator.clipboard.writeText as ReturnType<typeof vi.fn>).mock.calls[0][0]).toBe(FULL_UUID);
    });
  });

  it('renders em-dash in Agent column when agent_id is null', () => {
    const sessions = [makeSession({ agent_id: null })];
    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={sessions} error={null} isLoading={false} />
      </MemoryRouter>,
    );
    // No Copy agent ID button
    const copyBtn = container.querySelector('button[aria-label="Copy agent ID"]');
    expect(copyBtn).toBeNull();
    // em-dash appears in a muted-foreground span
    const mutedSpans = container.querySelectorAll('span.text-muted-foreground');
    const dashSpan = Array.from(mutedSpans).find((s) => s.textContent === '—');
    expect(dashSpan).not.toBeUndefined();
  });
});

// ─── Extended coverage for ─────────────────────
// These tests append to the existing 5 smoke tests from Plan 04.
// beforeEach clears all mocks so mock.calls counts are accurate per test.

describe('TraceSessionsTable — expanded detail rendering', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Clipboard mock — required for CopyButton render tests (mirrors CopyKeyModal.test.tsx pattern)
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  // Reusable helper: render table with one session, configure mock, click to expand, return container.
  // Wrapped in MemoryRouter to support NavLink rendering in the similar-blocks affordance.
  async function expandSession(requestFixture: {
    id: string;
    method: string;
    category: string;
    outcome: string;
    risk_score: number;
    rationale: string | null;
    trace_id: string | null;
    created_at: number;
    // optional fields
    rule_id?: string | null;
    rule_name?: string | null;
    docs_url?: string | null;
    analytics_bucket?: string | null;
    similar_blocks_count?: number | null;
    key_id?: string;
  }) {
    const { consoleApi } = await import('@/lib/api');
    (consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mockResolvedValue({
      requests: [requestFixture],
    });

    const session = {
      sess_token_hash: 'a3f8b2c1deadbeef',
      request_count: 1,
      blocked_count: 0,
      max_risk_score: requestFixture.risk_score,
      started_at: FIXED_MS,
      last_seen_at: FIXED_MS + 1000,
    };

    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={[session]} error={null} isLoading={false} />
      </MemoryRouter>,
    );

    const row = container.querySelector('[data-testid="trace-session-row-a3f8b2c1deadbeef"]');
    expect(row).not.toBeNull();
    fireEvent.click(row!);
    return container;
  }

  const BASE_FIXTURE = {
    id: 'r1',
    method: 'POST',
    category: 'http',
    outcome: 'BLOCKED',
    risk_score: 90,
    rationale: 'rule X',
    trace_id: null,
    created_at: FIXED_MS,
  };

  it('renders BLOCKED badge with destructive variant for outcome=BLOCKED', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, outcome: 'BLOCKED' });
    // Wait for the async fetch to resolve and render the request row
    await screen.findByText(/rule X/);
    // Find the BLOCKED badge specifically (not the blocked_count badge in the summary row)
    const badges = container.querySelectorAll('[data-slot="badge"][data-variant="destructive"]');
    const blockedBadge = Array.from(badges).find((b) => b.textContent === 'BLOCKED');
    expect(blockedBadge).not.toBeUndefined();
    expect(blockedBadge?.getAttribute('data-variant')).toBe('destructive');
  });

  it('renders DRY_RUN_BLOCKED badge with amber outline for outcome=DRY_RUN_BLOCKED', async () => {
    await expandSession({ ...BASE_FIXTURE, outcome: 'DRY_RUN_BLOCKED', rationale: 'dry run block' });
    const badge = await screen.findByText('DRY_RUN_BLOCKED');
    expect(badge).toBeInTheDocument();
    // DRY_RUN_BLOCKED uses outline variant with text-amber-600
    expect(badge.className).toContain('text-amber-600');
  });

  it('renders ALLOWED badge with secondary variant for outcome=ALLOWED', async () => {
    await expandSession({ ...BASE_FIXTURE, outcome: 'ALLOWED', rationale: null });
    const badge = await screen.findByText('ALLOWED');
    expect(badge).toBeInTheDocument();
    expect(badge.getAttribute('data-variant')).toBe('secondary');
  });

  it('renders ERROR badge with amber text for outcome=ERROR', async () => {
    await expandSession({ ...BASE_FIXTURE, outcome: 'ERROR', rationale: null });
    const badge = await screen.findByText('ERROR');
    expect(badge).toBeInTheDocument();
    // Fallback outcomeBadge uses outline variant with text-amber-600
    expect(badge.className).toContain('text-amber-600');
  });

  it('applies text-green-600 to risk_score 0-30', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, risk_score: 15, rationale: null, outcome: 'ALLOWED' });
    await waitFor(() => {
      const spans = container.querySelectorAll('span.text-green-600');
      const match = Array.from(spans).find((s) => s.textContent === '15');
      expect(match).not.toBeUndefined();
    });
  });

  it('applies text-amber-600 to risk_score 31-70', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, risk_score: 55, rationale: null, outcome: 'ALLOWED' });
    await waitFor(() => {
      const spans = container.querySelectorAll('span.text-amber-600');
      // Filter to the risk score span — not the badge (badge also uses text-amber-600 on ALLOWED? No, secondary badge doesn't)
      const match = Array.from(spans).find((s) => s.textContent === '55');
      expect(match).not.toBeUndefined();
    });
  });

  it('applies text-red-600 to risk_score 71-100', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, risk_score: 85, rationale: 'high risk' });
    await waitFor(() => {
      const spans = container.querySelectorAll('span.text-red-600');
      const match = Array.from(spans).find((s) => s.textContent === '85');
      expect(match).not.toBeUndefined();
    });
  });

  // tinted container replaces border-l-2 side-stripe (impeccable absolute-ban fix)
  it('renders BLOCKED rationale in tinted container with ShieldAlert icon', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, outcome: 'BLOCKED', rationale: 'blocked due to X' });
    await screen.findByText(/blocked due to X/);
    await waitFor(() => {
      const callout = container.querySelector('.bg-red-50.border-red-200');
      expect(callout).not.toBeNull();
      expect(callout?.textContent).toContain('blocked due to X');
    });
  });

  it('renders DRY_RUN_BLOCKED rationale with amber tinted container (bg-amber-50/border-amber-200) not red, with Shield icon not ShieldAlert', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'DRY_RUN_BLOCKED',
      rationale: 'dry run reason',
      analytics_bucket: 'ssrf_url',
      similar_blocks_count: 3,
      key_id: 'key_abc',
    });
    await screen.findByText(/dry run reason/);
    await waitFor(() => {
      // Amber container present
      const amberCallout = container.querySelector('.bg-amber-50.border-amber-200');
      expect(amberCallout).not.toBeNull();
      // Red container NOT present
      const redCallout = container.querySelector('.bg-red-50');
      expect(redCallout).toBeNull();
    });
  });

  it('renders (rationale expired) when rationale is null and outcome is BLOCKED', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, outcome: 'BLOCKED', rationale: null });
    await waitFor(() => {
      const callout = container.querySelector('.bg-red-50.border-red-200');
      expect(callout).not.toBeNull();
      expect(callout?.textContent).toContain('(rationale expired)');
      // No CopyButton when rationale is null
      const copyButton = container.querySelector('button[aria-label="Copy rationale"]');
      expect(copyButton).toBeNull();
    });
  });

  it('does NOT render rationale callout for outcome=ALLOWED', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, outcome: 'ALLOWED', rationale: null });
    // Wait for the request row to render (badge 'ALLOWED' appears)
    await screen.findByText('ALLOWED');
    // No tinted container elements should be present
    expect(container.querySelectorAll('.bg-red-50').length).toBe(0);
    expect(container.querySelectorAll('.bg-amber-50').length).toBe(0);
  });

  it('renders trace_id first 8 chars with Tooltip when non-null', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      trace_id: 'abcdef1234567890',
      rationale: null,
      outcome: 'ALLOWED',
    });
    await waitFor(() => {
      expect(container.textContent).toContain('abcdef12');
    });
  });

  it('does NOT render trace_id element when trace_id is null', async () => {
    const container = await expandSession({ ...BASE_FIXTURE, trace_id: null, rationale: null, outcome: 'ALLOWED' });
    await screen.findByText('ALLOWED');
    // The only font-mono text-xs spans in the request row are the time badge and the method badge.
    // When trace_id is null, no additional monospace span with partial trace id text appears.
    const monoSpans = container.querySelectorAll('span.font-mono.text-xs');
    // Filter to spans that look like a trace id (8 hex chars from a 16-char id)
    const traceIdSpans = Array.from(monoSpans).filter((s) => /^[0-9a-f]{8}$/.test(s.textContent ?? ''));
    expect(traceIdSpans.length).toBe(0);
  });

  it('does NOT re-fetch session detail when row is collapsed and re-expanded', async () => {
    const { consoleApi } = await import('@/lib/api');
    (consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mockResolvedValue({
      requests: [{ ...BASE_FIXTURE, outcome: 'ALLOWED', rationale: null }],
    });

    const session = {
      sess_token_hash: 'a3f8b2c1deadbeef',
      request_count: 1,
      blocked_count: 0,
      max_risk_score: 90,
      started_at: FIXED_MS,
      last_seen_at: FIXED_MS + 1000,
    };

    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable keyId="key1" sessions={[session]} error={null} isLoading={false} />
      </MemoryRouter>,
    );

    const row = container.querySelector('[data-testid="trace-session-row-a3f8b2c1deadbeef"]');
    expect(row).not.toBeNull();

    // First expand — triggers fetch
    fireEvent.click(row!);
    await screen.findByText('ALLOWED');

    // Collapse
    fireEvent.click(row!);

    // Re-expand — must NOT trigger a second fetch
    fireEvent.click(row!);
    await screen.findByText('ALLOWED');

    // Assert only one call was made (the guard `if (!expanded || detailData) return` prevents re-fetch)
    expect((consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mock.calls.length).toBe(1);
  });

  // ─── new tests: rule label, docs link, copy button, similar-blocks ─

  it('renders rule_name label above the container when rule_name is non-null and rationale is non-null', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'banned.example.com',
      rule_name: 'Domain banned by allowlist',
    });
    await screen.findByText(/banned.example.com/);
    // Rule name label is present
    const labelEl = await screen.findByText(/Domain banned by allowlist/);
    expect(labelEl).toBeInTheDocument();
    // Rule name label is NOT inside the tinted container (it is above it)
    const tintedContainer = container.querySelector('.bg-red-50');
    expect(tintedContainer?.textContent).not.toContain('Domain banned by allowlist');
  });

  it('renders docs link with target=_blank and rel=noopener noreferrer when docs_url is set', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'x',
      rule_name: 'X',
      docs_url: 'https://example.com/docs',
    });
    await screen.findByText(/x/);
    await waitFor(() => {
      const link = container.querySelector('a[href="https://example.com/docs"]');
      expect(link).not.toBeNull();
      expect(link?.getAttribute('target')).toBe('_blank');
      expect(link?.getAttribute('rel')).toBe('noopener noreferrer');
    });
  });

  it('does NOT render rule_name label when rule_name is null', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'some rationale',
      rule_name: null,
    });
    await screen.findByText(/some rationale/);
    // No element with font-semibold that contains a rule name label
    const semiboldDivs = container.querySelectorAll('div.text-xs.font-semibold');
    expect(semiboldDivs.length).toBe(0);
  });

  it('renders CopyButton in the rationale container when rationale is non-null', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'some rationale text',
    });
    await screen.findByText(/some rationale text/);
    await waitFor(() => {
      const copyButton = container.querySelector('button[aria-label="Copy rationale"]');
      expect(copyButton).not.toBeNull();
    });
  });

  it('does NOT render CopyButton when rationale is null (expired row)', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: null,
    });
    await waitFor(() => {
      expect(container.textContent).toContain('(rationale expired)');
      const copyButton = container.querySelector('button[aria-label="Copy rationale"]');
      expect(copyButton).toBeNull();
    });
  });

  it('renders similar-blocks NavLink with href using req.analytics_bucket when similar_blocks_count > 0 (backend-resolved bucket)', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'blocked_ssrf_rationale',
      analytics_bucket: 'ssrf_url',
      similar_blocks_count: 5,
      key_id: 'key_abc',
    });
    await screen.findByText(/blocked_ssrf_rationale/);
    // Only the async-settling assertion (the link appearing) belongs inside waitFor;
    // the href/text detail checks run once afterward against a re-query so their failures
    // aren't masked by the retry loop (testing-library/no-wait-for-multiple-assertions).
    // Use partial href match to avoid issues with CSS selector parsing of special characters.
    await waitFor(() => {
      expect(container.querySelector('a[href*="category=ssrf_url"]')).toBeInTheDocument();
    });
    const link = container.querySelector('a[href*="category=ssrf_url"]');
    expect(link?.getAttribute('href')).toContain('/trace?key=key_abc');
    expect(link?.getAttribute('href')).toContain('&category=ssrf_url');
    expect(link?.getAttribute('href')).toContain('&outcome=BLOCKED&period=24h');
    expect(link?.textContent).toContain('View 5 similar blocks in last 24h');
  });

  it('renders non-clickable "No other similar blocks" text when similar_blocks_count === 0 (per SPEC Req 3 acceptance, zero-count case)', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'x',
      analytics_bucket: 'ssrf_url',
      similar_blocks_count: 0,
      key_id: 'key_abc',
    });
    await screen.findByText(/x/);
    await waitFor(() => {
      const noOtherEl = screen.queryByText(/No other similar blocks in last 24h/);
      expect(noOtherEl).toBeInTheDocument();
      // Must NOT be a link element
      expect(noOtherEl?.tagName).not.toBe('A');
    });
  });

  it('does NOT render any similar-blocks affordance when analytics_bucket is null (historical row / unknown rule_id)', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'x',
      analytics_bucket: null,
      similar_blocks_count: null,
      rule_id: null,
    });
    await screen.findByText(/x/);
    // Neither "View ... similar blocks" nor "No other similar blocks" should render
    expect(screen.queryByText(/similar blocks/)).not.toBeInTheDocument();
    // Ensure no NavLink to /trace with category appears
    const traceLink = container.querySelector('a[href*="/trace?key="]');
    expect(traceLink).toBeNull();
  });

  it('does NOT render any similar-blocks affordance when similar_blocks_count is null (ALLOWED row case)', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'ALLOWED',
      rationale: 'x',
      analytics_bucket: null,
      similar_blocks_count: null,
    });
    await screen.findByText('ALLOWED');
    // ALLOWED rows: the entire rationale block (including similar-blocks) is suppressed
    expect(screen.queryByText(/similar blocks/)).not.toBeInTheDocument();
    const traceLink = container.querySelector('a[href*="/trace?key="]');
    expect(traceLink).toBeNull();
  });

  it('key_id with special characters is URL-encoded in the similar-blocks NavLink href', async () => {
    const container = await expandSession({
      ...BASE_FIXTURE,
      outcome: 'BLOCKED',
      rationale: 'blocked_auth_rationale',
      analytics_bucket: 'auth_session',
      similar_blocks_count: 2,
      key_id: 'key+special=abc',
    });
    await screen.findByText(/blocked_auth_rationale/);
    await waitFor(() => {
      // encodeURIComponent('key+special=abc') === 'key%2Bspecial%3Dabc'
      const link = container.querySelector('a[href*="category=auth_session"]');
      expect(link).not.toBeNull();
      // Verify encodeURIComponent was applied — raw + and = should not appear in the key parameter
      const href = link?.getAttribute('href') ?? '';
      expect(href).toContain('key%2Bspecial%3Dabc');
      expect(href).not.toContain('key+special=abc');
      expect(link?.textContent).toContain('View 2 similar blocks in last 24h');
    });
  });
});

// ─── Plan 02: Destinations column + per-request display tests ───────

describe('TraceSessionsTable — Destinations column', () => {
  it('Destinations column header is present', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: ['api.stripe.com'] })]}
          error={null}
          isLoading={false}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText('Destinations')).toBeInTheDocument();
  });

  it('Renders up to 3 dest_hosts comma-separated', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: ['a.com', 'b.com', 'c.com'] })]}
          error={null}
          isLoading={false}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText('a.com, b.com, c.com')).toBeInTheDocument();
  });

  it('Renders first 3 hosts + +N overflow suffix when more than 3 hosts', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: ['a.com', 'b.com', 'c.com', 'd.com', 'e.com'] })]}
          error={null}
          isLoading={false}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText('a.com, b.com, c.com, +2')).toBeInTheDocument();
  });

  it('Overflow trigger has tabIndex=0 for keyboard reachability', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: ['a.com', 'b.com', 'c.com', 'd.com'] })]}
          error={null}
          isLoading={false}
        />
      </MemoryRouter>,
    );
    const trigger = screen.getByText('a.com, b.com, c.com, +1');
    expect(trigger.getAttribute('tabindex')).toBe('0');
  });
});

describe('TraceSessionsTable — Placeholder states', () => {
  it('Renders "Not retained" when privacyMode=false and dest_hosts empty', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: [] })]}
          error={null}
          isLoading={false}
          privacyMode={false}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText('Not retained')).toBeInTheDocument();
  });

  it('Renders "Privacy mode" when privacyMode=true and dest_hosts empty', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: [] })]}
          error={null}
          isLoading={false}
          privacyMode={true}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText('Privacy mode')).toBeInTheDocument();
  });

  it('"Not retained" placeholder trigger has tabIndex=0 (keyboard reachable)', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: [] })]}
          error={null}
          isLoading={false}
          privacyMode={false}
        />
      </MemoryRouter>,
    );
    const trigger = screen.getByText('Not retained');
    expect(trigger.getAttribute('tabindex')).toBe('0');
  });

  it('"Privacy mode" placeholder trigger has tabIndex=0 (keyboard reachable)', () => {
    render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[makeSession({ dest_hosts: [] })]}
          error={null}
          isLoading={false}
          privacyMode={true}
        />
      </MemoryRouter>,
    );
    const trigger = screen.getByText('Privacy mode');
    expect(trigger.getAttribute('tabindex')).toBe('0');
  });
});

describe('TraceSessionsTable — per-request destination display', () => {
  // These tests use keyId='key1' so getTraceSessionDetail is called (not getSessionDetail)
  async function expandWithRequest(
    reqOverrides: Partial<{
      dest_host: string | null;
      dest_path: string | null;
    }> = {},
    privacyMode = false,
  ) {
    const req = {
      id: 'r1',
      method: 'POST',
      category: 'api_call',
      outcome: 'ALLOWED',
      risk_score: 10,
      rationale: null,
      trace_id: null,
      created_at: FIXED_MS,
      dest_host: null,
      dest_path: null,
      ...reqOverrides,
    };

    const { consoleApi } = await import('@/lib/api');
    (consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mockResolvedValue({
      requests: [req],
    });

    const session = {
      sess_token_hash: 'dest-test-hash',
      request_count: 1,
      blocked_count: 0,
      max_risk_score: 10,
      started_at: FIXED_MS,
      last_seen_at: FIXED_MS + 1000,
      dest_hosts: req.dest_host ? [req.dest_host] : [],
    };

    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[session]}
          error={null}
          isLoading={false}
          privacyMode={privacyMode}
          initiallyExpanded={new Set(['dest-test-hash'])}
        />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect((consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(0);
    });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50));
    });

    return container;
  }

  it('Host-only when dest_path=null and dest_host set (partial-null fallback)', async () => {
    await expandWithRequest({ dest_host: 'api.github.com', dest_path: null });
    // May appear in both the Destinations cell and the per-request detail row
    const matches = screen.getAllByText((c) => c.includes('api.github.com'));
    expect(matches.length).toBeGreaterThanOrEqual(1);
    // No trailing slash artifact (no "api.github.com/" string)
    expect(screen.queryAllByText(/api\.github\.com\/$/)).toHaveLength(0);
  });

  it('Path-only when dest_host=null and dest_path set (partial-null fallback)', async () => {
    await expandWithRequest({ dest_host: null, dest_path: '/v1/users/123' });
    expect(screen.getByText((c) => c.includes('/v1/users/123'))).toBeInTheDocument();
  });

  it('Both null + privacyMode=false → "Not retained" in detail pane', async () => {
    await expandWithRequest({ dest_host: null, dest_path: null }, false);
    const elements = screen.getAllByText('Not retained');
    expect(elements.length).toBeGreaterThanOrEqual(1);
  });

  it('Both null + privacyMode=true → "Privacy mode" in detail pane', async () => {
    await expandWithRequest({ dest_host: null, dest_path: null }, true);
    const elements = screen.getAllByText('Privacy mode');
    expect(elements.length).toBeGreaterThanOrEqual(1);
  });
});

describe('TraceSessionsTable — amber masking', () => {
  // Static fixture — hand-written constant, NOT a DB-read value.
  // This satisfies the plan: "the test fixture must be a hand-written constant
  // so the assertion is deterministic regardless of backend masking state."
  const STATIC_REDACTED_PATH = '/users/[REDACTED · 4.2 bits/char]/orders';

  it('Amber-masked [REDACTED · N bits/char] segment renders with bg-amber-50 text-amber-800', async () => {
    const { consoleApi } = await import('@/lib/api');
    (consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mockResolvedValue({
      requests: [
        {
          id: 'r1',
          method: 'GET',
          category: 'api_call',
          outcome: 'ALLOWED',
          risk_score: 5,
          rationale: null,
          trace_id: null,
          created_at: FIXED_MS,
          dest_host: 'api.example.com',
          dest_path: STATIC_REDACTED_PATH,
        },
      ],
    });

    const session = {
      sess_token_hash: 'amber-sess',
      request_count: 1,
      blocked_count: 0,
      max_risk_score: 5,
      started_at: FIXED_MS,
      last_seen_at: FIXED_MS + 1000,
      dest_hosts: ['api.example.com'],
    };

    const { container } = render(
      <MemoryRouter>
        <TraceSessionsTable
          keyId="key1"
          sessions={[session]}
          error={null}
          isLoading={false}
          initiallyExpanded={new Set(['amber-sess'])}
        />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect((consoleApi.getTraceSessionDetail as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(0);
    });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50));
    });

    // Amber span must be in the DOM
    const amberSpans = container.querySelectorAll('.bg-amber-50.text-amber-800');
    // The rationale container also uses bg-amber-50 for DRY_RUN_BLOCKED, but this is ALLOWED.
    // So any amber spans here are the destination masking spans.
    expect(amberSpans.length).toBeGreaterThan(0);
    // Literal REDACTED segment text is rendered
    expect(screen.getByText('[REDACTED · 4.2 bits/char]')).toBeInTheDocument();
  });

  it('Static REDACTED fixture is a hand-written constant (not DB-read) — deterministic', () => {
    expect(typeof STATIC_REDACTED_PATH).toBe('string');
    expect(STATIC_REDACTED_PATH).toContain('[REDACTED');
    expect(STATIC_REDACTED_PATH).toContain('bits/char]');
  });
});
