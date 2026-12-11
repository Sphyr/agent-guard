import { fixtureNowMs } from './clock';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, act, fireEvent } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';
import type { ErrorIssue } from '@/lib/api';
import IssuesPage from '@/pages/IssuesPage';

// ─── Module mocks ──────────────────────────────────────────────────────────────

const { mockListErrorIssues, mockGetErrorIssue, mockUpdateErrorIssueStatus, mockToast } = vi.hoisted(() => ({
  mockListErrorIssues: vi.fn(),
  mockGetErrorIssue: vi.fn(),
  mockUpdateErrorIssueStatus: vi.fn(),
  mockToast: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    consoleApi: {
      ...actual.consoleApi,
      listErrorIssues: mockListErrorIssues,
      getErrorIssue: mockGetErrorIssue,
      updateErrorIssueStatus: mockUpdateErrorIssueStatus,
    },
  };
});

vi.mock('sonner', () => ({
  toast: (...args: unknown[]) => mockToast(...args),
  Toaster: () => null,
}));

// Mock recharts — jsdom has no layout, so ResponsiveContainer renders 0px and the
// bar never paints. The frequency bar's role="img" wrapper (in IssuesPage) carries
// the accessible label, so the chart internals do not need to render for tests.
vi.mock('recharts', () => ({
  ResponsiveContainer: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  BarChart: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  Bar: () => <div data-testid="recharts-bar" />,
  XAxis: () => null,
  YAxis: () => null,
  Tooltip: () => null,
}));

// ─── Fixtures ──────────────────────────────────────────────────────────────────

function makeIssue(overrides: Partial<ErrorIssue> = {}): ErrorIssue {
  const now = fixtureNowMs();
  return {
    fingerprint: 'fp_default',
    error_code: 'INTERNAL_ERROR',
    normalized_route: '/v1/gateway',
    worker: 'api',
    count: 12,
    first_seen: now - 3_600_000,
    last_seen: now,
    status: 'open',
    sample_request_id: 'req_abc123',
    last_alerted_count: 0,
    retain_until: now + 30 * 86_400_000,
    created_at: now - 3_600_000,
    ...overrides,
  };
}

beforeEach(() => {
  mockListErrorIssues.mockReset();
  mockGetErrorIssue.mockReset();
  mockUpdateErrorIssueStatus.mockReset();
  mockToast.mockReset();
});

function renderIssues(url = '/issues') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Routes>
        <Route path="/issues" element={<IssuesPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('IssuesPage — list render', () => {
  it('Test 1: renders rows from listErrorIssues (error_code, count, worker, frequency bar)', async () => {
    mockListErrorIssues.mockResolvedValue({
      issues: [makeIssue({ fingerprint: 'fp_1', error_code: 'SSRF_BLOCKED', count: 42, worker: 'admin' })],
    });
    renderIssues();
    await waitFor(() => {
      expect(screen.getByText('SSRF_BLOCKED')).toBeInTheDocument();
    });
    expect(screen.getByText('42')).toBeInTheDocument();
    expect(screen.getByText('admin')).toBeInTheDocument();
    // Frequency bar accessible wrapper present
    expect(screen.getAllByRole('img', { name: /Frequency:/i }).length).toBeGreaterThan(0);
  });
});

describe('IssuesPage — sort segmented control', () => {
  it('Test 2: toggling to Recency updates ?sort and re-queries with sort=recency', async () => {
    mockListErrorIssues.mockResolvedValue({ issues: [] });
    renderIssues('/issues');
    // Initial frequency call
    await waitFor(() => {
      expect(mockListErrorIssues).toHaveBeenCalledWith(
        expect.objectContaining({ sort: 'frequency' }),
        expect.anything(),
      );
    });

    const recencyBtn = screen.getByRole('button', { name: 'Recency' });
    act(() => {
      fireEvent.click(recencyBtn);
    });

    await waitFor(() => {
      expect(mockListErrorIssues).toHaveBeenCalledWith(expect.objectContaining({ sort: 'recency' }), expect.anything());
    });
    expect(recencyBtn.getAttribute('aria-pressed')).toBe('true');
  });
});

describe('IssuesPage — status filter chips', () => {
  it('Test 2b: Open is the active chip and queried status on initial load', async () => {
    mockListErrorIssues.mockResolvedValue({ issues: [] });
    renderIssues('/issues');
    await waitFor(() => {
      expect(mockListErrorIssues).toHaveBeenCalledWith(expect.objectContaining({ status: 'open' }), expect.anything());
    });
    expect(screen.getByRole('button', { name: 'Open' }).getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByRole('button', { name: 'All' }).getAttribute('aria-pressed')).toBe('false');
  });

  it('Test 2c: clicking All queries status=all (show-all, not param removal)', async () => {
    mockListErrorIssues.mockResolvedValue({ issues: [] });
    renderIssues('/issues');
    await waitFor(() => expect(mockListErrorIssues).toHaveBeenCalled());

    const allBtn = screen.getByRole('button', { name: 'All' });
    act(() => {
      fireEvent.click(allBtn);
    });

    await waitFor(() => {
      expect(mockListErrorIssues).toHaveBeenCalledWith(expect.objectContaining({ status: 'all' }), expect.anything());
    });
    expect(allBtn.getAttribute('aria-pressed')).toBe('true');
  });
});

describe('IssuesPage — detail drawer', () => {
  it('Test 3: clicking a row opens the drawer with the Workers Observability link', async () => {
    mockListErrorIssues.mockResolvedValue({
      issues: [makeIssue({ fingerprint: 'fp_obs', sample_request_id: 'req_xyz789' })],
    });
    renderIssues();
    await waitFor(() => expect(screen.getByTestId('issue-row-fp_obs')).toBeInTheDocument());

    act(() => {
      fireEvent.click(screen.getByTestId('issue-row-fp_obs'));
    });

    await waitFor(() => {
      const link = screen.getByText('View in Workers Observability').closest('a');
      expect(link?.getAttribute('href')).toContain('request_id=req_xyz789');
      expect(link?.getAttribute('target')).toBe('_blank');
    });
  });

  it('Test 3b: null sample_request_id shows fallback copy', async () => {
    mockListErrorIssues.mockResolvedValue({
      issues: [makeIssue({ fingerprint: 'fp_noid', sample_request_id: null })],
    });
    renderIssues('/issues?fp=fp_noid');
    await waitFor(() => {
      expect(screen.getByText('No sample request ID available.')).toBeInTheDocument();
    });
  });
});

describe('IssuesPage — status action', () => {
  it('Test 4: drawer Resolve calls updateErrorIssueStatus + optimistic update', async () => {
    mockListErrorIssues.mockResolvedValue({
      issues: [makeIssue({ fingerprint: 'fp_act', status: 'open' })],
    });
    mockUpdateErrorIssueStatus.mockResolvedValue({ ok: true });
    renderIssues('/issues?fp=fp_act');

    await waitFor(() => expect(screen.getByText('Mark as resolved')).toBeInTheDocument());

    act(() => {
      fireEvent.click(screen.getByText('Mark as resolved'));
    });

    await waitFor(() => {
      expect(mockUpdateErrorIssueStatus).toHaveBeenCalledWith('fp_act', 'resolved');
    });
    // Optimistic update: a resolved status badge appears in the drawer
    await waitFor(() => {
      expect(screen.getAllByText('resolved').length).toBeGreaterThan(0);
    });
    expect(mockToast).toHaveBeenCalledWith('Issue marked as resolved.');
  });
});

describe('IssuesPage — load error', () => {
  it('shows the exact error copy on fetch failure', async () => {
    mockListErrorIssues.mockRejectedValue(new Error('boom'));
    renderIssues();
    await waitFor(() => {
      expect(screen.getByText('Failed to load issues — try refreshing.')).toBeInTheDocument();
    });
  });
});
