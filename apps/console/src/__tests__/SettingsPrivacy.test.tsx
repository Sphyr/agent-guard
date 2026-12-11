// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Privacy settings tab tests.
// Covers: tab renders, toggle-on opens dialog, confirm calls setPrivacyMode(true),
// cancel closes without API call, toggle-off calls setPrivacyMode(false) with no dialog,
// and toggle is disabled while setPrivacyMode is in flight (cross-AI review LOW, Gemini).

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Routes, Route } from 'react-router';

// ─── Hoisted mock factories ────────────────────────────────────────────────────

const { mockGetPrivacyMode, mockSetPrivacyMode, mockListWebhooks, mockListRules } = vi.hoisted(() => ({
  mockGetPrivacyMode: vi.fn(),
  mockSetPrivacyMode: vi.fn(),
  mockListWebhooks: vi.fn(),
  mockListRules: vi.fn(),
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
      getPrivacyMode: mockGetPrivacyMode,
      setPrivacyMode: mockSetPrivacyMode,
      listWebhooks: mockListWebhooks,
      listRules: mockListRules,
    },
  };
});

vi.mock('@/hooks/useKeys', () => ({
  useKeys: mockUseKeys,
}));

// ─── Helpers ──────────────────────────────────────────────────────────────────

function renderPrivacyTab(privacyModeValue = false) {
  mockGetPrivacyMode.mockResolvedValue({ privacy_mode: privacyModeValue });
  mockListWebhooks.mockResolvedValue({ webhooks: [] });
  mockListRules.mockResolvedValue({ rules: [] });
  mockUseKeys.mockReturnValue({ keys: [] });

  const { unmount } = render(
    <MemoryRouter initialEntries={['/settings/privacy']}>
      <Routes>
        <Route path="settings/privacy" element={<SettingsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="settings/activity" element={<SettingsPage />} />
      </Routes>
    </MemoryRouter>,
  );

  return { unmount };
}

// Lazy import to avoid hoisting issues with vi.mock
import SettingsPage from '@/pages/SettingsPage';
import { toast } from 'sonner';

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('SettingsPage — Privacy tab', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders the Privacy Mode heading and toggle', async () => {
    renderPrivacyTab(false);

    await waitFor(() => {
      expect(screen.getByText('Privacy Mode')).toBeInTheDocument();
    });

    expect(screen.getByRole('switch', { name: 'Hide destination data' })).toBeInTheDocument();
  });

  it('renders the helper text about next-session timing', async () => {
    renderPrivacyTab(false);

    await waitFor(() => {
      expect(screen.getByText(/Effect takes place at each agent/)).toBeInTheDocument();
    });

    // Must include refresh cross-page note (integration requirement)
    expect(screen.getByText(/The Trace view may need a refresh/)).toBeInTheDocument();
  });

  it('toggle-on opens the PrivacyModeEnableDialog', async () => {
    const user = userEvent.setup();
    renderPrivacyTab(false);

    const toggle = await screen.findByRole('switch', { name: 'Hide destination data' });
    await user.click(toggle);

    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument();
    });

    expect(screen.getByText('Enable privacy mode?')).toBeInTheDocument();
    expect(
      screen.getByText(/All stored destinations for your account will be permanently removed/),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Enable privacy mode' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Keep destinations' })).toBeInTheDocument();

    // API must NOT have been called yet
    expect(mockSetPrivacyMode).not.toHaveBeenCalled();
  });

  it('confirming the dialog calls setPrivacyMode(true)', async () => {
    mockSetPrivacyMode.mockResolvedValue({ ok: true });
    const user = userEvent.setup();
    renderPrivacyTab(false);

    const toggle = await screen.findByRole('switch', { name: 'Hide destination data' });
    await user.click(toggle);

    const confirmBtn = await screen.findByRole('button', { name: 'Enable privacy mode' });
    await user.click(confirmBtn);

    await waitFor(() => {
      expect(mockSetPrivacyMode).toHaveBeenCalledWith(true);
    });

    expect(toast.success).toHaveBeenCalledWith(expect.stringContaining('Privacy mode enabled'));
  });

  it('"Keep destinations" closes the dialog without calling the API', async () => {
    const user = userEvent.setup();
    renderPrivacyTab(false);

    const toggle = await screen.findByRole('switch', { name: 'Hide destination data' });
    await user.click(toggle);

    const cancelBtn = await screen.findByRole('button', { name: 'Keep destinations' });
    await user.click(cancelBtn);

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    expect(mockSetPrivacyMode).not.toHaveBeenCalled();
  });

  it('toggle-off calls setPrivacyMode(false) with no dialog', async () => {
    mockSetPrivacyMode.mockResolvedValue({ ok: true });
    const user = userEvent.setup();
    renderPrivacyTab(true); // start with privacy mode ON

    const toggle = await screen.findByRole('switch', { name: 'Hide destination data' });
    await user.click(toggle);

    // Dialog must NOT appear
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    await waitFor(() => {
      expect(mockSetPrivacyMode).toHaveBeenCalledWith(false);
    });

    expect(toast.success).toHaveBeenCalledWith(expect.stringContaining('Privacy mode disabled'));
  });

  it('toggle is disabled while setPrivacyMode is in flight', async () => {
    // Never-resolving promise simulates an in-flight mutation
    let resolveCall!: (value: { ok: true }) => void;
    const pendingPromise = new Promise<{ ok: true }>((res) => {
      resolveCall = res;
    });
    mockSetPrivacyMode.mockReturnValue(pendingPromise);

    const user = userEvent.setup();
    renderPrivacyTab(true); // privacy ON → clicking toggles it OFF (no dialog)

    const toggle = await screen.findByRole('switch', { name: 'Hide destination data' });
    await user.click(toggle); // fires setPrivacyMode(false)

    // While the promise is pending the toggle must be disabled
    await waitFor(() => {
      expect(toggle).toBeDisabled();
    });

    // Clean up — resolve so component teardown doesn't log errors
    resolveCall({ ok: true });
  });
});
