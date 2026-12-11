import { fixtureNowMs } from './clock';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';

// ─── Module mocks ────────────────────────────────────────────────────────────

const { mockPatchKeyFlags, mockGetKeyChart, mockListActivity } = vi.hoisted(() => ({
  mockPatchKeyFlags: vi.fn(),
  mockGetKeyChart: vi.fn(),
  mockListActivity: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    consoleApi: {
      ...actual.consoleApi,
      patchKeyFlags: mockPatchKeyFlags,
      getKeyChart: mockGetKeyChart,
      listActivity: mockListActivity,
    },
  };
});

// ─── Fixture ──────────────────────────────────────────────────────────────────

const BASE_KEY = {
  key_id: 'K1',
  name: 'my-api-key',
  created_at: 1_700_000_000_000,
  revoked_at: null,
  requests: 500,
  last_used: fixtureNowMs() - 60_000,
  blocked_24h: 0,
  requests_24h: 10,
  dry_run: false,
  products_enabled: 'gateway',
  inbound_safety_mode: 'BLOCK' as const,
  tool_drift_mode: 'LOG' as const,
  spend_cap_credits: null as number | null, // unlimited baseline — all existing tests unaffected
  spend_used_credits: 0,
  destination_allowlist: null as string[] | null, // no allowlist baseline
  destination_allowlist_mode: 'ENFORCE' as 'ENFORCE' | 'MONITOR',
};

// ─── Import after mocks ───────────────────────────────────────────────────────

import KeyDrawer from '@/components/KeyDrawer';

function renderDrawer(
  overrides: Partial<typeof BASE_KEY> = {},
  handlers: {
    onClose?: () => void;
    onSaved?: () => void;
    onRevoke?: (name: string) => void;
  } = {},
) {
  const keyData = { ...BASE_KEY, ...overrides };
  return render(
    <MemoryRouter>
      <KeyDrawer
        keyData={keyData}
        onClose={handlers.onClose ?? vi.fn()}
        onSaved={handlers.onSaved ?? vi.fn()}
        onRevoke={handlers.onRevoke ?? vi.fn()}
      />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  // Default: chart resolves with empty days
  mockGetKeyChart.mockResolvedValue({ days: [] });
  // Default: patchKeyFlags resolves successfully
  mockPatchKeyFlags.mockResolvedValue({ ok: true });
  // Default: listActivity resolves with empty events
  mockListActivity.mockResolvedValue({ events: [], next_cursor: null });
});

describe('KeyDrawer — initial render', () => {
  it('renders the key name in a font-mono element', () => {
    const { container } = renderDrawer();
    const monoEl = container.querySelector('span.font-mono');
    expect(monoEl).not.toBeNull();
    expect(monoEl!.textContent).toContain('my-api-key');
  });

  it('Save button is disabled initially (no dirty state)', () => {
    const { container } = renderDrawer();
    // Find the Save button — it's disabled when !dirty
    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    expect(saveButton).not.toBeUndefined();
    expect(saveButton!.disabled).toBe(true);
  });
});

describe('KeyDrawer — dirty state', () => {
  it('changing Inbound safety select enables the Save button', () => {
    const { container } = renderDrawer();
    const select = container.querySelector<HTMLSelectElement>('#inbound-safety-select');
    expect(select).not.toBeNull();

    fireEvent.change(select!, { target: { value: 'REPORT' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    expect(saveButton!.disabled).toBe(false);
  });

  it('toggling Dry run ON renders callout text "Threats will not be blocked"', () => {
    const { container } = renderDrawer({ dry_run: false });
    const dryRunToggle = container.querySelector<HTMLButtonElement>('#dry-run-toggle');
    expect(dryRunToggle).not.toBeNull();

    fireEvent.click(dryRunToggle!);

    expect(screen.getByText(/Threats will not be blocked/)).toBeInTheDocument();
  });
});

describe('KeyDrawer — save behavior', () => {
  it('clicking Save while dirty calls patchKeyFlags with only changed fields', async () => {
    const { container } = renderDrawer();
    const select = container.querySelector<HTMLSelectElement>('#inbound-safety-select');
    fireEvent.change(select!, { target: { value: 'REPORT' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', { inbound_safety_mode: 'REPORT' });
    });
  });

  it('when patchKeyFlags rejects, an inline error appears and Save remains enabled', async () => {
    mockPatchKeyFlags.mockRejectedValueOnce(new Error('Server error'));

    const { container } = renderDrawer();
    const select = container.querySelector<HTMLSelectElement>('#inbound-safety-select');
    fireEvent.change(select!, { target: { value: 'REPORT' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(screen.getByText(/Server error/)).toBeInTheDocument();
    });

    // Save button still enabled (form is still dirty after error)
    const saveButtonAfter = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    expect(saveButtonAfter!.disabled).toBe(false);
  });

  it('toggling Sphyr Trace ON results in patch containing products_enabled with trace', async () => {
    const { container } = renderDrawer({ products_enabled: 'gateway' });
    const traceToggle = container.querySelector<HTMLButtonElement>('#trace-toggle');
    expect(traceToggle).not.toBeNull();

    fireEvent.click(traceToggle!);

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', {
        products_enabled: expect.stringContaining('trace'),
      });
    });

    // Verify 'gateway' is also present
    const callArg = mockPatchKeyFlags.mock.calls[0][1] as { products_enabled?: string };
    expect(callArg.products_enabled).toContain('gateway');
    expect(callArg.products_enabled).toContain('trace');
  });
});

describe('KeyDrawer — spend cap validation', () => {
  it('entering "5.99" (float) and saving shows error "Spend cap must be a non-negative whole number (e.g. 1000)."', async () => {
    const { container } = renderDrawer();
    const spendCapInput = container.querySelector<HTMLInputElement>('#spend-cap-input');
    expect(spendCapInput).not.toBeNull();

    fireEvent.change(spendCapInput!, { target: { value: '5.99' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    expect(saveButton!.disabled).toBe(false); // dirty because spendCapInput is non-empty
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(screen.getByText('Spend cap must be a non-negative whole number (e.g. 1000).')).toBeInTheDocument();
    });
    expect(mockPatchKeyFlags).not.toHaveBeenCalled();
  });

  it('entering "-0" (negative zero) and saving shows error "Spend cap must be a non-negative whole number (e.g. 1000)."', async () => {
    // Note: type="number" inputs reject hex (0x10) at the DOM level — jsdom silently maps
    // invalid number strings to empty string. "-0" IS accepted as a number input value
    // but must be rejected by !/^\d+$/.test(trimmed) since it contains a minus sign.
    const { container } = renderDrawer();
    const spendCapInput = container.querySelector<HTMLInputElement>('#spend-cap-input');
    expect(spendCapInput).not.toBeNull();

    fireEvent.change(spendCapInput!, { target: { value: '-0' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(screen.getByText('Spend cap must be a non-negative whole number (e.g. 1000).')).toBeInTheDocument();
    });
    expect(mockPatchKeyFlags).not.toHaveBeenCalled();
  });

  it('entering "1e2" (scientific notation) and saving shows error "Spend cap must be a non-negative whole number (e.g. 1000)."', async () => {
    const { container } = renderDrawer();
    const spendCapInput = container.querySelector<HTMLInputElement>('#spend-cap-input');
    expect(spendCapInput).not.toBeNull();

    fireEvent.change(spendCapInput!, { target: { value: '1e2' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(screen.getByText('Spend cap must be a non-negative whole number (e.g. 1000).')).toBeInTheDocument();
    });
    expect(mockPatchKeyFlags).not.toHaveBeenCalled();
  });

  it('entering "500" (valid integer) calls patchKeyFlags and does NOT show validation error', async () => {
    const { container } = renderDrawer();
    const spendCapInput = container.querySelector<HTMLInputElement>('#spend-cap-input');
    expect(spendCapInput).not.toBeNull();

    fireEvent.change(spendCapInput!, { target: { value: '500' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', { spend_cap_credits: 500 });
    });
    expect(screen.queryByText('Spend cap must be a non-negative whole number (e.g. 1000).')).not.toBeInTheDocument();
  });
});

describe('KeyDrawer — spend cap removal (REVIEW.md W-13)', () => {
  it('clearing the field sends spend_cap_credits: null (removes the cap)', async () => {
    const { container } = renderDrawer({ spend_cap_credits: 1000 });
    const spendCapInput = container.querySelector<HTMLInputElement>('#spend-cap-input');
    expect(spendCapInput).not.toBeNull();
    expect(spendCapInput!.value).toBe('1000');

    fireEvent.change(spendCapInput!, { target: { value: '' } });

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    expect(saveButton!.disabled).toBe(false); // clearing an existing cap is a real change
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', { spend_cap_credits: null });
    });
  });

  it('does NOT send spend_cap_credits when the field was empty and stays empty', async () => {
    const { container } = renderDrawer({ spend_cap_credits: null, dry_run: false });
    // Make some OTHER field dirty so Save is enabled without touching the cap.
    const dryRunSwitch =
      container.querySelector<HTMLButtonElement>('#dry-run-switch') ??
      (Array.from(container.querySelectorAll('button[role="switch"]'))[0] as HTMLButtonElement | undefined);
    expect(dryRunSwitch).not.toBeUndefined();
    fireEvent.click(dryRunSwitch!);

    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    fireEvent.click(saveButton!);

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledTimes(1);
    });
    const patch = mockPatchKeyFlags.mock.calls[0]![1] as Record<string, unknown>;
    expect('spend_cap_credits' in patch).toBe(false);
  });
});

describe('KeyDrawer — destination allowlist', () => {
  function saveButton(): HTMLButtonElement {
    return screen.getByRole('button', { name: 'Save changes' });
  }

  it('is off for a key with no allowlist: no host field, Save disabled', () => {
    renderDrawer();
    expect(screen.getByRole('switch', { name: 'Restrict destinations' })).toHaveAttribute('aria-checked', 'false');
    expect(screen.queryByLabelText('Allowed hosts')).not.toBeInTheDocument();
    expect(screen.getByText('Off: this key can reach any public host.')).toBeInTheDocument();
    expect(saveButton()).toBeDisabled();
  });

  it('shows the stored hosts and mode for a key that has an allowlist', () => {
    renderDrawer({ destination_allowlist: ['api.example.com', '*.example.org'], destination_allowlist_mode: 'MONITOR' });
    expect(screen.getByRole('switch', { name: 'Restrict destinations' })).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByLabelText('Allowed hosts')).toHaveValue('api.example.com\n*.example.org');
    expect(screen.getByLabelText('When a host is not listed')).toHaveValue('MONITOR');
    expect(saveButton()).toBeDisabled();
  });

  it('turning it on and saving sends the trimmed host list with the mode', async () => {
    renderDrawer();
    fireEvent.click(screen.getByRole('switch', { name: 'Restrict destinations' }));
    fireEvent.change(screen.getByLabelText('Allowed hosts'), {
      target: { value: '  api.example.com \n\n*.example.org\n' },
    });
    fireEvent.click(saveButton());

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledTimes(1);
    });
    expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', {
      destination_allowlist: ['api.example.com', '*.example.org'],
      destination_allowlist_mode: 'ENFORCE',
    });
  });

  it('warns that an empty list blocks everything, and still lets the operator save it', async () => {
    renderDrawer();
    fireEvent.click(screen.getByRole('switch', { name: 'Restrict destinations' }));

    expect(screen.getByRole('alert')).toHaveTextContent(
      'No hosts listed. Every request from this key will be blocked.',
    );

    fireEvent.click(saveButton());
    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledTimes(1);
    });
    expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', {
      destination_allowlist: [],
      destination_allowlist_mode: 'ENFORCE',
    });
  });

  it('hides the empty-list warning once a host is entered', () => {
    renderDrawer();
    fireEvent.click(screen.getByRole('switch', { name: 'Restrict destinations' }));
    expect(screen.getByRole('alert')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Allowed hosts'), { target: { value: 'api.example.com' } });
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('switching to "Allow and record it" sends MONITOR with the unchanged list', async () => {
    renderDrawer({ destination_allowlist: ['api.example.com'] });
    fireEvent.change(screen.getByLabelText('When a host is not listed'), { target: { value: 'MONITOR' } });
    fireEvent.click(saveButton());

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledTimes(1);
    });
    expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', {
      destination_allowlist: ['api.example.com'],
      destination_allowlist_mode: 'MONITOR',
    });
  });

  it('turning it off sends an explicit null so the server removes the allowlist', async () => {
    renderDrawer({ destination_allowlist: ['api.example.com'] });
    fireEvent.click(screen.getByRole('switch', { name: 'Restrict destinations' }));
    fireEvent.click(saveButton());

    await waitFor(() => {
      expect(mockPatchKeyFlags).toHaveBeenCalledTimes(1);
    });
    expect(mockPatchKeyFlags).toHaveBeenCalledWith('K1', { destination_allowlist: null });
  });

  it('does not treat reordered blank lines as a change', () => {
    renderDrawer({ destination_allowlist: ['api.example.com'] });
    fireEvent.change(screen.getByLabelText('Allowed hosts'), { target: { value: '\napi.example.com\n\n' } });
    expect(saveButton()).toBeDisabled();
  });

  it('shows the server validation message when the list is rejected', async () => {
    mockPatchKeyFlags.mockRejectedValueOnce(new Error('Invalid destination_allowlist entry "*.com"'));
    renderDrawer();
    fireEvent.click(screen.getByRole('switch', { name: 'Restrict destinations' }));
    fireEvent.change(screen.getByLabelText('Allowed hosts'), { target: { value: '*.com' } });
    fireEvent.click(saveButton());

    await waitFor(() => {
      expect(screen.getByText('Invalid destination_allowlist entry "*.com"')).toBeInTheDocument();
    });
    expect(saveButton()).toBeEnabled();
  });
});

describe('KeyDrawer — revoke delegation', () => {
  it('clicking "Revoke…" calls onRevoke with the key name', () => {
    const onRevoke = vi.fn();
    const { container } = renderDrawer({}, { onRevoke });

    const revokeButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Revoke'),
    );
    expect(revokeButton).not.toBeUndefined();

    fireEvent.click(revokeButton!);

    expect(onRevoke).toHaveBeenCalledWith('my-api-key');
  });
});

describe('KeyDrawer — spend cap display', () => {
  it('drawer opens with spend cap input pre-populated from key.spend_cap_credits', () => {
    const { container } = renderDrawer({ spend_cap_credits: 1000, spend_used_credits: 0 });
    const input = container.querySelector<HTMLInputElement>('#spend-cap-input');
    expect(input).not.toBeNull();
    expect(input!.value).toBe('1000');
  });

  it('Save button is disabled on open when cap is pre-populated (no user change)', () => {
    const { container } = renderDrawer({ spend_cap_credits: 1000, spend_used_credits: 0 });
    const saveButton = Array.from(container.querySelectorAll('button')).find((btn) =>
      btn.textContent?.includes('Save'),
    );
    expect(saveButton!.disabled).toBe(true);
  });

  it('usage line shows correct numbers and is muted at 0%', () => {
    renderDrawer({ spend_cap_credits: 1000, spend_used_credits: 0 });
    expect(screen.getByText('0 / 1000 credits used')).toBeInTheDocument();
  });

  it('usage line is amber at >=80%', () => {
    const { container } = renderDrawer({ spend_cap_credits: 1000, spend_used_credits: 800 });
    const usageLine = container.querySelector('.text-amber-500');
    expect(usageLine).not.toBeNull();
    expect(usageLine!.textContent).toContain('800 / 1000 credits used');
  });

  it('usage line is red at >=95%', () => {
    const { container } = renderDrawer({ spend_cap_credits: 1000, spend_used_credits: 950 });
    const usageLine = container.querySelector('.text-red-500');
    expect(usageLine).not.toBeNull();
    expect(usageLine!.textContent).toContain('950 / 1000 credits used');
  });

  it('unlimited key (null cap) shows no usage line', () => {
    renderDrawer({ spend_cap_credits: null, spend_used_credits: 0 });
    expect(screen.queryByText(/credits used/)).not.toBeInTheDocument();
  });
});

describe('KeyDrawer — trace link', () => {
  it('Test J: active key shows "View this key\'s sessions →" NavLink to /trace?key=K1', () => {
    const { container } = renderDrawer({ key_id: 'K1', revoked_at: null });
    const traceLink = container.querySelector('a[href*="/trace"]');
    expect(traceLink).not.toBeNull();
    expect(traceLink?.textContent).toMatch(/View this key's sessions/i);
    expect(traceLink?.getAttribute('href')).toContain('/trace?key=K1');
  });

  it('Test J revoked: revoked key does NOT show the trace link', () => {
    const { container } = renderDrawer({ key_id: 'K1', revoked_at: 1_700_000_000_000 });
    const traceLink = container.querySelector('a[href*="/trace"]');
    expect(traceLink).toBeNull();
  });
});

// ─── Section 6c — Recent activity (AUDITLOG-06 checkpoint) ────────────

const ACTIVITY_EVENT = {
  id: 'ae_1',
  action_type: 'key.flags_patched',
  target_type: 'key',
  target_id: 'K1',
  target_label: 'my-api-key',
  target_current_label: 'my-api-key',
  ip: null,
  payload: { diff: [] },
  created_at: fixtureNowMs() - 3_600_000,
  actor: { github_login: 'tester', avatar_url: 'https://example.com/av.png' },
};

describe('KeyDrawer — Section 6c Recent activity', () => {
  it('renders "Recent activity" heading', async () => {
    renderDrawer();
    await waitFor(() => {
      expect(screen.getByText('Recent activity')).toBeInTheDocument();
    });
  });

  it('"View all →" link includes ?target_id with the key_id', async () => {
    const { container } = renderDrawer({ key_id: 'K1' });
    await waitFor(() => {
      expect(screen.getByText('Recent activity')).toBeInTheDocument();
    });
    const link = container.querySelector('a[href*="target_id"]');
    expect(link).not.toBeNull();
    expect(link?.getAttribute('href')).toContain('target_id=K1');
    expect(link?.getAttribute('href')).toContain('/settings/activity');
  });

  it('renders humanized short action for each recent event', async () => {
    mockListActivity.mockResolvedValue({ events: [ACTIVITY_EVENT], next_cursor: null });
    renderDrawer();
    await waitFor(() => {
      // humanizeShortAction('key.flags_patched') = 'Patched flags'
      expect(screen.getByText(/Patched flags/i)).toBeInTheDocument();
    });
  });

  it('shows "No changes recorded" when listActivity returns empty events', async () => {
    mockListActivity.mockResolvedValue({ events: [], next_cursor: null });
    renderDrawer();
    await waitFor(() => {
      expect(screen.getByText('No changes recorded')).toBeInTheDocument();
    });
  });

  it('shows "Could not load recent activity." on listActivity error (fail-silent text)', async () => {
    mockListActivity.mockRejectedValue(new Error('network error'));
    renderDrawer();
    await waitFor(() => {
      expect(screen.getByText('Could not load recent activity.')).toBeInTheDocument();
    });
  });

  it('renders Section 6c for a revoked key (no isRevoked guard —)', async () => {
    mockListActivity.mockResolvedValue({ events: [ACTIVITY_EVENT], next_cursor: null });
    renderDrawer({ revoked_at: 1_700_000_000_000 });
    await waitFor(() => {
      expect(screen.getByText('Recent activity')).toBeInTheDocument();
      expect(screen.getByText(/Patched flags/i)).toBeInTheDocument();
    });
  });

  it('calls listActivity with the key_id as target_id', async () => {
    renderDrawer({ key_id: 'K1' });
    await waitFor(() => {
      expect(mockListActivity).toHaveBeenCalledWith(
        expect.objectContaining({ target_id: 'K1', limit: 3 }),
        expect.any(Object),
      );
    });
  });
});
