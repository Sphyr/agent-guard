import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { readFileSync } from 'fs';
import { join } from 'path';

// ─── Mock useKeys ──────────────────────────────────────────────────────────────

const { mockUseKeys } = vi.hoisted(() => ({
  mockUseKeys: vi.fn(),
}));

vi.mock('@/hooks/useKeys', () => ({
  useKeys: mockUseKeys,
}));

const emptyKeys = { keys: [], error: null, isLoading: false, reload: vi.fn() };

// Set up default useKeys return value
beforeEach(() => {
  vi.clearAllMocks();
  mockUseKeys.mockReturnValue(emptyKeys);
});

import { FilterBar } from '@/components/FilterBar';
import { FilterChip } from '@/components/FilterChip';

// ─── Helpers ──────────────────────────────────────────────────────────────────

function renderFilterBar(overrides: Partial<Parameters<typeof FilterBar>[0]> = {}) {
  const onFiltersChange = vi.fn();
  const onPeriodChange = vi.fn();
  render(
    <FilterBar
      filters={overrides.filters ?? {}}
      onFiltersChange={overrides.onFiltersChange ?? onFiltersChange}
      period={overrides.period ?? '24h'}
      onPeriodChange={overrides.onPeriodChange ?? onPeriodChange}
    />,
  );
  return { onFiltersChange, onPeriodChange };
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('FilterBar — period segmented control', () => {
  it('Test A: renders 5 period buttons with 24h having aria-pressed="true"', () => {
    renderFilterBar({ period: '24h' });
    for (const label of ['1h', '24h', '7d', '30d', 'Custom...']) {
      expect(screen.getByRole('button', { name: label })).toBeInTheDocument();
    }
    const btn24h = screen.getByRole('button', { name: '24h' });
    expect(btn24h.getAttribute('aria-pressed')).toBe('true');
  });

  it('Test B: clicking 7d button calls onPeriodChange with "7d"', async () => {
    const user = userEvent.setup();
    const { onPeriodChange } = renderFilterBar({ period: '24h' });
    await user.click(screen.getByRole('button', { name: '7d' }));
    expect(onPeriodChange).toHaveBeenCalledWith('7d');
  });
});

describe('FilterBar — popover and filter fields', () => {
  it('Test C: clicking + Filter opens popover with 4 field options', async () => {
    const user = userEvent.setup();
    renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Key' })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Outcome' })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Category' })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Risk score' })).toBeInTheDocument();
    });
  });

  it('Test D: clicking Outcome in popover shows 7 outcome options plus Any block shortcut', async () => {
    const user = userEvent.setup();
    renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Outcome' })).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Outcome' }));
    await waitFor(() => {
      for (const o of [
        'ALLOWED',
        'BLOCKED',
        'DRY_RUN_BLOCKED',
        'ERR_BLOCK',
        'HONEYTOKEN',
        'QUOTA_EXCEEDED',
        'FORMAT_ERROR',
      ]) {
        expect(screen.getByLabelText(o)).toBeInTheDocument();
      }
      expect(screen.getByText('Any block')).toBeInTheDocument();
    });
  });

  it('Test E: selecting DRY_RUN_BLOCKED outcome emits onFiltersChange and closes popover', async () => {
    const user = userEvent.setup();
    const { onFiltersChange } = renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Outcome' })).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Outcome' }));
    await waitFor(() => expect(screen.getByLabelText('DRY_RUN_BLOCKED')).toBeInTheDocument());
    await user.click(screen.getByLabelText('DRY_RUN_BLOCKED'));
    // Submit (apply the selection)
    const applyBtn = screen.getByRole('button', { name: /apply/i });
    await user.click(applyBtn);
    expect(onFiltersChange).toHaveBeenCalledWith(expect.objectContaining({ outcome: ['DRY_RUN_BLOCKED'] }));
  });

  it('Test E2: Any block shortcut emits single outcome=BLOCKED', async () => {
    const user = userEvent.setup();
    const { onFiltersChange } = renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Outcome' })).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Outcome' }));
    await waitFor(() => expect(screen.getByText('Any block')).toBeInTheDocument());
    await user.click(screen.getByText('Any block'));
    // Any block writes exactly { outcome: ['BLOCKED'] } — single synonym, NOT 6 codes
    expect(onFiltersChange).toHaveBeenCalledWith({ outcome: ['BLOCKED'] });
  });
});

describe('FilterBar — active filter chips', () => {
  it('Test F: chips rendered from filters prop — Outcome: BLOCKED and Category: ssrf_url', () => {
    renderFilterBar({ filters: { outcome: ['BLOCKED'], category: ['ssrf_url'] } });
    expect(screen.getByText('Outcome: BLOCKED')).toBeInTheDocument();
    expect(screen.getByText('Category: ssrf_url')).toBeInTheDocument();
  });
});

describe('FilterChip', () => {
  it('Test G: clicking × button calls onRemove once', async () => {
    const user = userEvent.setup();
    const onRemove = vi.fn();
    render(<FilterChip label="Outcome: BLOCKED" onRemove={onRemove} />);
    await user.click(screen.getByRole('button', { name: /Remove Outcome: BLOCKED/i }));
    expect(onRemove).toHaveBeenCalledTimes(1);
  });

  it('Test H (display-only source assertion): FilterChip does NOT import useSearchParams', () => {
    const src = readFileSync(join(process.cwd(), 'src/components/FilterChip.tsx'), 'utf-8');
    // Confirm there is no actual import statement that includes useSearchParams
    expect(src).not.toMatch(/import\s+\{[^}]*useSearchParams[^}]*\}/);
  });
});

describe('FilterBar — Key field', () => {
  it('Test I: Key field shows keys from useKeys; selecting two emits key array', async () => {
    mockUseKeys.mockReturnValue({
      keys: [
        { key_id: 'K1', name: 'prod', revoked_at: null, products_enabled: 'gateway' },
        { key_id: 'K2', name: 'staging', revoked_at: null, products_enabled: 'gateway' },
      ],
      error: null,
      isLoading: false,
      reload: vi.fn(),
    });
    const user = userEvent.setup();
    const { onFiltersChange } = renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Key' })).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Key' }));
    await waitFor(() => {
      expect(screen.getByLabelText('prod')).toBeInTheDocument();
      expect(screen.getByLabelText('staging')).toBeInTheDocument();
    });
    await user.click(screen.getByLabelText('prod'));
    await user.click(screen.getByLabelText('staging'));
    const applyBtn = screen.getByRole('button', { name: /apply/i });
    await user.click(applyBtn);
    expect(onFiltersChange).toHaveBeenCalledWith(
      expect.objectContaining({ key: expect.arrayContaining(['K1', 'K2']) }),
    );
  });
});

describe('FilterBar — keyboard a11y', () => {
  it('Test J: pressing Esc closes the popover', async () => {
    const user = userEvent.setup();
    renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Outcome' })).toBeInTheDocument());
    // Press Escape — Radix closes the popover
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Outcome' })).not.toBeInTheDocument();
    });
  });

  it('Test K: focus returns to + Filter button after Esc closes popover', async () => {
    const user = userEvent.setup();
    renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Outcome' })).toBeInTheDocument());
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole('button', { name: /\+ Filter/i }));
    });
  });

  it('Test L: Tab cycles through popover fields', async () => {
    const user = userEvent.setup();
    renderFilterBar();
    await user.click(screen.getByRole('button', { name: /\+ Filter/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Key' })).toBeInTheDocument());
    // Tab should move focus within the popover content
    await user.tab();
    // After tab, focused element should be one of the field buttons in the popover
    const focusedEl = document.activeElement;
    const fieldNames = ['Key', 'Outcome', 'Category', 'Risk score'];
    const isFocusedOnField = fieldNames.some(
      (name) => focusedEl?.textContent?.includes(name) && focusedEl?.tagName === 'BUTTON',
    );
    expect(isFocusedOnField).toBe(true);
  });
});
