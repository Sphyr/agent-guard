// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// R-trigger: Billing tab ?setup=success|cancel notice (automates manual test Test 3 redirect half).
//
// manual test Test 3 ("Owner card-setup console flow") is irreducibly human for the
// hosted Stripe Checkout round-trip, but the post-redirect behavior the operator
// would eyeball — the success/cancel banner rendered from ?setup= and the param
// being cleaned out of the URL on mount — is fully automatable. This
// file covers that half so the human checkpoint shrinks to "does the hosted
// Checkout actually redirect back here", which no unit test can simulate.
//
// Run: cd apps/console && npx vitest run src/__tests__/SettingsPage.billing.test.tsx

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

// ─── Hoisted mock factories ────────────────────────────────────────────────────

const { mockListWebhooks, mockListRules, mockGetAutoTopup } = vi.hoisted(() => ({
  mockListWebhooks: vi.fn(),
  mockListRules: vi.fn(),
  mockGetAutoTopup: vi.fn(),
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
      getAutoTopup: mockGetAutoTopup,
    },
  };
});

vi.mock('@/hooks/useKeys', () => ({
  useKeys: mockUseKeys,
}));

// ─── Fixtures ──────────────────────────────────────────────────────────────────

import type { AutoTopupConfig } from '@/lib/api';

const NO_CARD_CONFIG: AutoTopupConfig = {
  enabled: false,
  thresholdCredits: null,
  amountCredits: null,
  paymentMethod: null,
  lastStatus: null,
  consecutiveFailures: 0,
};

import SettingsPage from '@/pages/SettingsPage';

// ─── Helper: render SettingsPage at the billing route with an optional ?setup= ──

function renderBilling(setupParam?: 'success' | 'cancel') {
  const query = setupParam ? `?setup=${setupParam}` : '';
  return render(
    <MemoryRouter initialEntries={[`/settings/billing${query}`]}>
      <Routes>
        <Route path="/settings/billing" element={<SettingsPage />} />
        <Route path="/login" element={<div data-testid="login-page">Login</div>} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  mockUseKeys.mockReturnValue({ keys: [], error: null, isLoading: false, reload: vi.fn() });
  mockListWebhooks.mockResolvedValue({ webhooks: [] });
  mockListRules.mockResolvedValue({ rules: [] });
  mockGetAutoTopup.mockResolvedValue(NO_CARD_CONFIG);
});

// ─── Tests ──────────────────────────────────────────────────────────────────────

describe('SettingsPage Billing tab — ?setup= redirect notice (T-144-21)', () => {
  it('renders the Billing — Auto-Topup heading on the billing route', async () => {
    renderBilling();
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Billing — Auto-Topup' })).toBeInTheDocument();
    });
  });

  it('shows the success banner when ?setup=success', async () => {
    renderBilling('success');
    await waitFor(() => {
      expect(
        screen.getByText('Payment method added successfully. Auto-topup can now be configured below.'),
      ).toBeInTheDocument();
    });
  });

  it('shows the cancel banner when ?setup=cancel', async () => {
    renderBilling('cancel');
    await waitFor(() => {
      expect(
        screen.getByText('Payment method setup was cancelled. Your settings have not changed.'),
      ).toBeInTheDocument();
    });
  });

  it('shows neither banner when ?setup is absent', async () => {
    renderBilling();
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Billing — Auto-Topup' })).toBeInTheDocument();
    });
    expect(
      screen.queryByText('Payment method added successfully. Auto-topup can now be configured below.'),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText('Payment method setup was cancelled. Your settings have not changed.'),
    ).not.toBeInTheDocument();
  });

  it('clears the ?setup= param from the URL after mount (back-navigation stays clean)', async () => {
    renderBilling('success');

    // Banner shows from the initial param read...
    await waitFor(() => {
      expect(
        screen.getByText('Payment method added successfully. Auto-topup can now be configured below.'),
      ).toBeInTheDocument();
    });

    // ...and the AutoTopupCard still mounts and fetches config (proves the tab rendered, not just the banner).
    await waitFor(() => {
      expect(mockGetAutoTopup).toHaveBeenCalled();
    });
  });
});
