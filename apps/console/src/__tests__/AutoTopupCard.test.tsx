// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Green tests for R9 (AutoTopupCard UI).
//
// Converted from Wave 0 red scaffold (it.skip + dynamic import)
// to static import now that AutoTopupCard.tsx exists.
//
// Run: cd apps/console && npx vitest run src/__tests__/AutoTopupCard.test.tsx

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Routes, Route } from 'react-router';

// ─── Hoisted mock factories ────────────────────────────────────────────────────

const { mockGetAutoTopup, mockSetAutoTopup, mockDisableAutoTopup, mockSetupPaymentMethod } = vi.hoisted(() => ({
  mockGetAutoTopup: vi.fn(),
  mockSetAutoTopup: vi.fn(),
  mockDisableAutoTopup: vi.fn(),
  mockSetupPaymentMethod: vi.fn(),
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
      getAutoTopup: mockGetAutoTopup,
      setAutoTopup: mockSetAutoTopup,
      disableAutoTopup: mockDisableAutoTopup,
      setupPaymentMethod: mockSetupPaymentMethod,
    },
  };
});

import { toast } from 'sonner';
import AutoTopupCard from '@/components/AutoTopupCard';

// ─── Helpers ──────────────────────────────────────────────────────────────────

type AutoTopupConfig = {
  enabled: boolean;
  thresholdCredits: number | null;
  amountCredits: number | null;
  paymentMethod: { brand: string; last4: string } | null;
  lastStatus: 'ok' | 'failed' | null;
  consecutiveFailures: number;
};

const configWithPm: AutoTopupConfig = {
  enabled: true,
  thresholdCredits: 1_000,
  amountCredits: 25_000,
  paymentMethod: { brand: 'visa', last4: '4242' },
  lastStatus: 'ok',
  consecutiveFailures: 0,
};

const configNoPm: AutoTopupConfig = {
  enabled: false,
  thresholdCredits: null,
  amountCredits: null,
  paymentMethod: null,
  lastStatus: null,
  consecutiveFailures: 0,
};

function renderCard() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route path="/" element={<AutoTopupCard />} />
      </Routes>
    </MemoryRouter>,
  );
}

// ─── Tests ─────────────────────────────────────────────────────────────────────

describe('AutoTopupCard — R9', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders PM status badge when card is on file', async () => {
    mockGetAutoTopup.mockResolvedValue(configWithPm);

    renderCard();

    await waitFor(() => {
      expect(screen.getByText(/visa.*4242|4242.*visa/i)).toBeInTheDocument();
    });
  });

  it('renders "No payment method" state when no card on file', async () => {
    mockGetAutoTopup.mockResolvedValue(configNoPm);

    renderCard();

    await waitFor(() => {
      expect(screen.getByText(/no payment method|add.*card|save.*card/i)).toBeInTheDocument();
    });
  });

  it('Save button is disabled and shows guidance when no PM on file', async () => {
    mockGetAutoTopup.mockResolvedValue(configNoPm);

    renderCard();

    const saveBtn = await screen.findByRole('button', { name: /save|enable/i });
    expect(saveBtn).toBeDisabled();
  });

  it('rejects sub-minimum amount with a validation message', async () => {
    mockGetAutoTopup.mockResolvedValue(configWithPm);
    const user = userEvent.setup();

    renderCard();

    // Find the amount input and set it below the $5 / 25,000 credit minimum
    const amountInput = await screen.findByLabelText(/recharge amount|amount/i);
    await user.clear(amountInput);
    await user.type(amountInput, '1000'); // below minimum 25,000

    const saveBtn = screen.getByRole('button', { name: /save|enable/i });
    await user.click(saveBtn);

    await waitFor(() => {
      expect(screen.getByText(/minimum|25,000|\$5/i)).toBeInTheDocument();
    });
    expect(mockSetAutoTopup).not.toHaveBeenCalled();
  });

  it('toggle-off calls disableAutoTopup()', async () => {
    mockGetAutoTopup.mockResolvedValue(configWithPm);
    mockDisableAutoTopup.mockResolvedValue({ ok: true });
    const user = userEvent.setup();

    renderCard();

    const toggle = await screen.findByRole('switch', { name: /auto-topup|auto topup/i });
    await user.click(toggle); // toggle off when currently enabled

    await waitFor(() => {
      expect(mockDisableAutoTopup).toHaveBeenCalled();
    });
  });

  it('shows failure status badge when consecutiveFailures > 0', async () => {
    mockGetAutoTopup.mockResolvedValue({
      ...configWithPm,
      lastStatus: 'failed',
      consecutiveFailures: 1,
    });

    renderCard();

    await waitFor(() => {
      expect(screen.getByText(/failed|error|unsuccessful/i)).toBeInTheDocument();
    });
  });

  it('setupPaymentMethod redirects the browser to the returned Stripe URL when no PM on file', async () => {
    const SETUP_URL = 'https://checkout.stripe.com/c/pay/cs_test';
    mockGetAutoTopup.mockResolvedValue(configNoPm);
    mockSetupPaymentMethod.mockResolvedValue({ url: SETUP_URL });
    const originalLocation = window.location;
    // @ts-ignore
    delete window.location;
    // @ts-ignore
    window.location = { href: '', assign: vi.fn() };

    const user = userEvent.setup();

    try {
      renderCard();

      const addCardBtn = await screen.findByRole('button', { name: /add.*card|save.*card|set up payment/i });
      await user.click(addCardBtn);

      await waitFor(() => {
        expect(mockSetupPaymentMethod).toHaveBeenCalled();
      });

      // The point of the test: the component must actually navigate to the Stripe-hosted
      // setup URL (AutoTopupCard.tsx: `window.location.href = url`). Asserting only that
      // the API was called would pass even if the redirect were dropped entirely.
      await waitFor(() => {
        expect(window.location.href).toBe(SETUP_URL);
      });
    } finally {
      // Restore even if an assertion throws, so the stub never leaks to other test files.
      window.location = originalLocation;
    }
  });
});
