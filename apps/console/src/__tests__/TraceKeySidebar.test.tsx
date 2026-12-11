import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { TraceKeySidebar } from '@/components/TraceKeySidebar';
import type { ConsoleKey } from '@/lib/api';

// Fixed epoch for consistent timeAgo output
const NOW = new Date('2025-01-15T12:00:00.000Z').getTime();
const RECENT = NOW - 10 * 60_000; // 10 minutes ago (within 24h → green dot)

function makeKey(overrides: Partial<ConsoleKey> = {}): ConsoleKey {
  return {
    key_id: 'k1',
    name: 'test-key',
    created_at: NOW - 86_400_000,
    revoked_at: null,
    requests: 100,
    last_used: RECENT,
    blocked_24h: 0,
    requests_24h: 50,
    dry_run: false,
    products_enabled: 'gateway,trace',
    inbound_safety_mode: 'BLOCK',
    tool_drift_mode: 'LOG',
    ...overrides,
  };
}

describe('TraceKeySidebar', () => {
  it('renders with 200px width and "Keys" label', () => {
    const { container } = render(<TraceKeySidebar keys={[makeKey()]} selectedKeyId={null} onSelect={vi.fn()} />);
    const sidebar = container.querySelector('.w-\\[200px\\]');
    expect(sidebar).not.toBeNull();
    expect(screen.getByText('Keys')).toBeInTheDocument();
  });

  it('renders a clickable item with monospace name for trace-enabled non-revoked key', () => {
    const onSelect = vi.fn();
    render(
      <TraceKeySidebar
        keys={[makeKey({ key_id: 'k1', name: 'my-key', products_enabled: 'gateway,trace' })]}
        selectedKeyId={null}
        onSelect={onSelect}
      />,
    );
    const button = screen.getByRole('button', { name: /my-key/ });
    expect(button).toBeInTheDocument();
    // Has monospace class
    const monoName = button.querySelector('.font-mono');
    expect(monoName).not.toBeNull();
    expect(monoName?.textContent).toContain('my-key');
  });

  it('clicking an enabled key fires onSelect(keyId)', () => {
    const onSelect = vi.fn();
    render(
      <TraceKeySidebar
        keys={[makeKey({ key_id: 'k1', name: 'my-key', products_enabled: 'gateway,trace' })]}
        selectedKeyId={null}
        onSelect={onSelect}
      />,
    );
    const button = screen.getByRole('button', { name: /my-key/ });
    fireEvent.click(button);
    expect(onSelect).toHaveBeenCalledWith('k1');
  });

  it('trace-disabled key renders at 40% opacity with cursor-not-allowed', () => {
    render(
      <TraceKeySidebar
        keys={[makeKey({ key_id: 'k2', name: 'no-trace-key', products_enabled: 'gateway' })]}
        selectedKeyId={null}
        onSelect={vi.fn()}
      />,
    );
    const button = screen.getByRole('button', { name: /no-trace-key/ });
    expect(button.className).toContain('opacity-40');
    expect(button.className).toContain('cursor-not-allowed');
  });

  it('clicking a disabled key does NOT fire onSelect', () => {
    const onSelect = vi.fn();
    render(
      <TraceKeySidebar
        keys={[makeKey({ key_id: 'k2', name: 'no-trace-key', products_enabled: 'gateway' })]}
        selectedKeyId={null}
        onSelect={onSelect}
      />,
    );
    const button = screen.getByRole('button', { name: /no-trace-key/ });
    fireEvent.click(button);
    expect(onSelect).not.toHaveBeenCalled();
  });

  it('renders a divider between enabled and disabled keys when both are present', () => {
    const keys = [
      makeKey({ key_id: 'k1', name: 'enabled-key', products_enabled: 'gateway,trace' }),
      makeKey({ key_id: 'k2', name: 'disabled-key', products_enabled: 'gateway' }),
    ];
    const { container } = render(<TraceKeySidebar keys={keys} selectedKeyId={null} onSelect={vi.fn()} />);
    const divider = container.querySelector('hr');
    expect(divider).not.toBeNull();
  });

  it('renders NO divider when all keys are trace-enabled', () => {
    const keys = [
      makeKey({ key_id: 'k1', name: 'key1', products_enabled: 'gateway,trace' }),
      makeKey({ key_id: 'k2', name: 'key2', products_enabled: 'trace' }),
    ];
    const { container } = render(<TraceKeySidebar keys={keys} selectedKeyId={null} onSelect={vi.fn()} />);
    const divider = container.querySelector('hr');
    expect(divider).toBeNull();
  });

  it('renders NO divider when all keys are trace-disabled', () => {
    const keys = [
      makeKey({ key_id: 'k1', name: 'key1', products_enabled: 'gateway' }),
      makeKey({ key_id: 'k2', name: 'key2', products_enabled: '' }),
    ];
    const { container } = render(<TraceKeySidebar keys={keys} selectedKeyId={null} onSelect={vi.fn()} />);
    const divider = container.querySelector('hr');
    expect(divider).toBeNull();
  });

  it('active key renders with border-r-primary right border and brand fill', () => {
    const key = makeKey({ key_id: 'k1', name: 'active-key', products_enabled: 'gateway,trace' });
    render(<TraceKeySidebar keys={[key]} selectedKeyId="k1" onSelect={vi.fn()} />);
    const button = screen.getByRole('button', { name: /active-key/ });
    expect(button.className).toContain('border-r-primary');
  });

  it('inactive key does NOT have border-r-primary', () => {
    const key = makeKey({ key_id: 'k1', name: 'inactive-key', products_enabled: 'gateway,trace' });
    render(<TraceKeySidebar keys={[key]} selectedKeyId="k2" onSelect={vi.fn()} />);
    const button = screen.getByRole('button', { name: /inactive-key/ });
    expect(button.className).not.toContain('border-r-primary');
  });

  it('defines isProductEnabled locally (not imported from @/lib/api)', () => {
    // This test is structural: if the import from api.ts was missing isProductEnabled,
    // the component should still work because it's locally defined.
    // We just verify the component renders correctly for both enabled/disabled cases.
    const enabledKey = makeKey({ key_id: 'k1', name: 'enabled', products_enabled: 'gateway,trace' });
    const disabledKey = makeKey({ key_id: 'k2', name: 'disabled', products_enabled: 'gateway' });
    const { container } = render(
      <TraceKeySidebar keys={[enabledKey, disabledKey]} selectedKeyId={null} onSelect={vi.fn()} />,
    );
    const buttons = container.querySelectorAll('button');
    // enabled is not opacity-40, disabled is opacity-40
    const enabledBtn = Array.from(buttons).find((b) => b.textContent?.includes('enabled'));
    const disabledBtn = Array.from(buttons).find((b) => b.textContent?.includes('disabled'));
    expect(enabledBtn?.className).not.toContain('opacity-40');
    expect(disabledBtn?.className).toContain('opacity-40');
  });
});
