import { fixtureNowMs } from './clock';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import Header from '@/components/Header';
import type { ConsoleUser, CreditBalance } from '@/lib/api';

// Mock consoleApi — startTopup is overridden per-test in the URL scheme suite below.
const { mockStartTopup, mockToastError } = vi.hoisted(() => ({
  mockStartTopup: vi.fn().mockResolvedValue({ url: 'https://stripe.example/checkout' }),
  mockToastError: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    consoleApi: {
      ...actual.consoleApi,
      startTopup: mockStartTopup,
    },
  };
});

vi.mock('sonner', () => ({
  toast: { error: mockToastError },
}));

const FAKE_USER: ConsoleUser = {
  user_id: 'u1',
  github_id: 1,
  github_login: 'octocat',
  avatar_url: 'https://avatars.githubusercontent.com/u/1',
};

const FAKE_BALANCE: CreditBalance = {
  balance: 100_000,
  total_purchased: 100_000,
  nearest_expiry_at: null,
};

// Helper: render Header inside MemoryRouter (required because NavLink needs Router context)
function renderHeader(balance: CreditBalance | null = FAKE_BALANCE, initialPath = '/overview') {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <Header user={FAKE_USER} balance={balance} />
    </MemoryRouter>,
  );
}

describe('Header — wordmark', () => {
  it('renders the Sphyr wordmark as a link to sphyr.io', () => {
    const { container } = renderHeader();
    const link = screen.getByRole('link', { name: /sphyr/i });
    expect(link).toHaveAttribute('href', 'https://sphyr.io');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
    expect(link).toHaveAttribute('rel', expect.stringContaining('noreferrer'));
    expect(link).toHaveAttribute('title', 'Back to sphyr.io');
    // credit balance span must carry data-testid="credit-balance"
    expect(container.querySelector('[data-testid="credit-balance"]')).not.toBeNull();
    // topup button (Button variant at pct=1.0) must carry data-testid="topup-button"
    expect(container.querySelector('[data-testid="topup-button"]')).not.toBeNull();
  });

  it('renders the wordmark as an SVG logo image (not text)', () => {
    renderHeader();
    const link = screen.getByRole('link', { name: /sphyr/i });
    // Logo replaced text wordmark — link wraps two img tags (light/dark variants)
    expect(link.className).toContain('flex items-center');
    const imgs = link.querySelectorAll('img');
    expect(imgs.length).toBeGreaterThanOrEqual(1);
    expect(imgs[0]?.getAttribute('alt')).toBe('Sphyr');
  });

  it('renders no visible text — logo image only', () => {
    renderHeader();
    const link = screen.getByRole('link', { name: /sphyr/i });
    // Accessible name comes from img alt, not inner text
    expect(link.textContent?.trim()).toBe('');
  });

  it('renders data-testid="topup-button" as a Button element (not Badge) when balance is below 20%', () => {
    // pct = 10_000 / 100_000 = 0.10 — the button is ALWAYS a Button, never a Badge
    const LOW_BALANCE: CreditBalance = { balance: 10_000, total_purchased: 100_000, nearest_expiry_at: null };
    const { container } = renderHeader(LOW_BALANCE);
    const btn = container.querySelector('[data-testid="topup-button"]');
    expect(btn).not.toBeNull();
    expect(btn?.tagName).toBe('BUTTON');
  });
});

describe('Header — credit expiry warning', () => {
  it('shows no expiry warning when nearest_expiry_at is null', () => {
    renderHeader();
    expect(screen.queryByText(/expire/i)).not.toBeInTheDocument();
  });

  it('shows amber warning when credits expire in 15 days', () => {
    const fifteenDaysMs = fixtureNowMs() + 15 * 24 * 60 * 60 * 1000;
    renderHeader({ ...FAKE_BALANCE, nearest_expiry_at: fifteenDaysMs });
    const warning = screen.getByText('Credits expire in 15d');
    expect(warning.className).toContain('bg-amber-100');
    expect(warning.className).not.toContain('bg-red-100');
  });

  it('shows red warning when credits expire in 3 days', () => {
    const threeDaysMs = fixtureNowMs() + 3 * 24 * 60 * 60 * 1000;
    renderHeader({ ...FAKE_BALANCE, nearest_expiry_at: threeDaysMs });
    const warning = screen.getByText('Credits expire in 3d');
    expect(warning.className).toContain('bg-red-100');
    expect(warning.className).not.toContain('bg-amber-100');
  });

  it('shows red "Credits expiring today" when nearest_expiry_at is in the past', () => {
    renderHeader({ ...FAKE_BALANCE, nearest_expiry_at: fixtureNowMs() - 1000 });
    const warning = screen.getByText('Credits expiring today');
    expect(warning.className).toContain('bg-red-100');
  });
});

describe('Header startTopup URL scheme validation', () => {
  let locationHref = '';

  beforeEach(() => {
    locationHref = '';
    mockStartTopup.mockReset();
    mockToastError.mockReset();
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: {
        ...window.location,
        get href() {
          return locationHref;
        },
        set href(val: string) {
          locationHref = val;
        },
      },
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('rejects javascript: URLs — calls toast.error and does NOT navigate', async () => {
    mockStartTopup.mockResolvedValue({ url: 'javascript:alert(1)' });
    renderHeader();
    const btn = screen.getByTestId('topup-button');
    fireEvent.click(btn);

    await waitFor(() => expect(mockToastError).toHaveBeenCalledTimes(1));
    expect(locationHref).toBe('');
  });

  it('rejects http: URLs — calls toast.error and does NOT navigate', async () => {
    mockStartTopup.mockResolvedValue({ url: 'http://example.com/checkout' });
    renderHeader();
    const btn = screen.getByTestId('topup-button');
    fireEvent.click(btn);

    await waitFor(() => expect(mockToastError).toHaveBeenCalledTimes(1));
    expect(locationHref).toBe('');
  });

  it('accepts https://checkout.stripe.com URLs — navigates without calling toast.error', async () => {
    const stripeUrl = 'https://checkout.stripe.com/pay/abc';
    mockStartTopup.mockResolvedValue({ url: stripeUrl });
    renderHeader();
    const btn = screen.getByTestId('topup-button');
    fireEvent.click(btn);

    await waitFor(() => expect(locationHref).toBe(stripeUrl));
    expect(mockToastError).not.toHaveBeenCalled();
  });
});

describe('Header — Stripe redirect protocol guard', () => {
  beforeEach(() => {
    mockStartTopup.mockClear();
    mockToastError.mockClear();
  });

  it('rejects http: protocol Stripe URL with toast.error and no navigation', async () => {
    mockStartTopup.mockResolvedValueOnce({ url: 'http://checkout.stripe.com/abc123' });
    renderHeader();
    const btn = screen.getByTestId('topup-button');
    fireEvent.click(btn);

    await waitFor(() => expect(mockToastError).toHaveBeenCalledWith('Invalid checkout URL. Please try again.'));
  });

  it('rejects ftp: protocol Stripe URL with toast.error', async () => {
    mockStartTopup.mockResolvedValueOnce({ url: 'ftp://checkout.stripe.com/abc123' });
    renderHeader();
    const btn = screen.getByTestId('topup-button');
    fireEvent.click(btn);

    await waitFor(() => expect(mockToastError).toHaveBeenCalledWith('Invalid checkout URL. Please try again.'));
  });
});

describe('Header — Issues link is operator-only', () => {
  it('hides the Issues link for a regular user', () => {
    renderHeader();
    expect(screen.getByRole('link', { name: 'Keys' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Issues' })).not.toBeInTheDocument();
  });

  it('shows the Issues link when /me reports is_operator', () => {
    render(
      <MemoryRouter initialEntries={['/overview']}>
        <Header user={{ ...FAKE_USER, is_operator: true }} balance={FAKE_BALANCE} />
      </MemoryRouter>,
    );
    expect(screen.getByRole('link', { name: 'Issues' })).toHaveAttribute('href', '/issues');
  });
});
