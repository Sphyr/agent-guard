// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
// Wave 0 test stubs — FAIL until plan 06 creates DeviceVerifyPage.tsx.

/**
 * DeviceVerifyPage tests.
 *
 * Tests the console SPA page that handles the device authorization verification
 * flow — displaying the user_code, handling approvals, and redirecting on
 * session expiry (Pitfall 5).
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import DeviceVerifyPage from '../pages/DeviceVerifyPage';

// Mock consoleApi — mirrors the pattern used by the plan-06 delivery.
// Uses approveDevice named method (NOT generic .post()) — per established CliAuthPage pattern
// (consoleApi.createKey) and the MEMORY note: "add named methods like approveDevice(userCode), never .post(path, body)"
vi.mock('@/lib/api', () => {
  const { SessionExpiredError: _SEE, ...rest } = vi.importActual<typeof import('@/lib/api')>('@/lib/api') as Record<
    string,
    unknown
  >;
  void rest;

  class SessionExpiredError extends Error {
    constructor(msg = 'Session expired') {
      super(msg);
      this.name = 'SessionExpiredError';
    }
  }

  const consoleApi = {
    getMe: vi.fn(),
    approveDevice: vi.fn(),
    createKey: vi.fn(),
    revokeKey: vi.fn(),
    listKeys: vi.fn(),
    getUsage: vi.fn(),
    getCreditBalance: vi.fn(),
  };

  return { consoleApi, SessionExpiredError };
});

import { consoleApi, SessionExpiredError } from '@/lib/api';

beforeEach(() => {
  vi.resetAllMocks();
  // W-12: the page fetches the signed-in account to display whose credential is granted.
  (consoleApi.getMe as ReturnType<typeof vi.fn>).mockResolvedValue({ github_login: 'octocat' });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function renderPage(search = '') {
  return render(
    <MemoryRouter initialEntries={[`/device${search}`]}>
      <Routes>
        <Route path="/device" element={<DeviceVerifyPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

/** W-12: the Authorize button is gated on the "I started this request" checkbox. */
async function confirmInitiated() {
  await userEvent.click(screen.getByLabelText(/I started this authorization request/i));
}

describe('DeviceVerifyPage', () => {
  it('renders user_code from ?code= query param when it matches /^[A-Z2-9]{4}-[A-Z2-9]{4}$/', () => {
    renderPage('?code=J3K9-M7PQ');
    expect(screen.getByText(/J3K9-M7PQ/)).toBeInTheDocument();
  });

  it('renders an INVALID_CODE error when ?code= param has wrong format (ASVS V5 input validation)', () => {
    renderPage('?code=invalid');
    expect(screen.getByText(/[Ii]nvalid device code/)).toBeInTheDocument();
  });

  it('renders the manual code entry form when no ?code= param is present', () => {
    renderPage();
    // The manual entry form must include an input accepting XXXX-XXXX format codes.
    // (The fully-unauthenticated OAuth round-trip is deferred success criteria
    // Branch B — this test only asserts the input affordance is present.)
    expect(screen.getByPlaceholderText('XXXX-XXXX')).toBeInTheDocument();
  });

  it('redirects to /login?from=device&code=XXXX-XXXX when SessionExpiredError is thrown on approve action (Pitfall 5)', async () => {
    // Stub window.location.href setter
    const originalHref = window.location.href;
    const hrefSetter = vi.fn();
    Object.defineProperty(window, 'location', {
      value: {
        ...window.location,
        set href(v: string) {
          hrefSetter(v);
        },
      },
      writable: true,
      configurable: true,
    });

    (consoleApi.approveDevice as ReturnType<typeof vi.fn>).mockRejectedValue(
      new SessionExpiredError('Session expired'),
    );

    renderPage('?code=J3K9-M7PQ');
    await confirmInitiated();

    const authorizeBtn = screen.getByRole('button', { name: /[Aa]uthoriz/i });
    await userEvent.click(authorizeBtn);

    await waitFor(() => {
      expect(hrefSetter).toHaveBeenCalledWith(expect.stringContaining('/login?from=device&code=J3K9-M7PQ'));
    });

    // Restore
    Object.defineProperty(window, 'location', {
      value: { href: originalHref },
      writable: true,
      configurable: true,
    });
  });

  it('calls consoleApi.approveDevice with the user_code on Authorize click', async () => {
    (consoleApi.approveDevice as ReturnType<typeof vi.fn>).mockResolvedValue({ success: true });

    renderPage('?code=J3K9-M7PQ');
    await confirmInitiated();

    const authorizeBtn = screen.getByRole('button', { name: /[Aa]uthoriz/i });
    await userEvent.click(authorizeBtn);

    expect(consoleApi.approveDevice).toHaveBeenCalledWith('J3K9-M7PQ');
  });

  it('Authorize is disabled until the "I started this request" checkbox is ticked', async () => {
    renderPage('?code=J3K9-M7PQ');
    const authorizeBtn = screen.getByRole('button', { name: /[Aa]uthoriz/i });
    expect(authorizeBtn).toBeDisabled();
    await confirmInitiated();
    expect(authorizeBtn).toBeEnabled();
  });

  it('shows the signed-in account identity and a phishing warning', async () => {
    renderPage('?code=J3K9-M7PQ');
    await waitFor(() => {
      expect(screen.getByTestId('device-account-identity')).toHaveTextContent('octocat');
    });
    expect(screen.getByText(/do not approve it/i)).toBeInTheDocument();
  });

  it('renders the already_authorized notice in the success state', async () => {
    (consoleApi.approveDevice as ReturnType<typeof vi.fn>).mockResolvedValue({ already_authorized: true });
    renderPage('?code=J3K9-M7PQ');
    await confirmInitiated();
    await userEvent.click(screen.getByRole('button', { name: /[Aa]uthoriz/i }));
    await waitFor(() => {
      expect(screen.getByText(/already authorized/i)).toBeInTheDocument();
    });
  });

  it('shows success state after successful approval', async () => {
    (consoleApi.approveDevice as ReturnType<typeof vi.fn>).mockResolvedValue({ success: true });

    renderPage('?code=J3K9-M7PQ');
    await confirmInitiated();

    const authorizeBtn = screen.getByRole('button', { name: /[Aa]uthoriz/i });
    await userEvent.click(authorizeBtn);

    await waitFor(() => {
      expect(screen.getByText(/[Aa]uthorized|[Ss]uccess/)).toBeInTheDocument();
    });
  });
});
