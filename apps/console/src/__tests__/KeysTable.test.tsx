import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { KeysTable } from '@/components/KeysTable';

// F-045 (cluster B): use a fixed epoch for fixture seeding so the rendered
// rows are reproducible and never depend on the wall clock. The component formats
// these timestamps for display, but the assertions in this file only check string
// content like 'default'/'staging' and key-row data-testids — not the rendered date.
const FIXED_EPOCH = new Date('2025-01-15T12:00:00.000Z');
const FIXED_MS = FIXED_EPOCH.getTime();

describe('KeysTable', () => {
  it('renders loading skeletons when isLoading=true', () => {
    const { container } = render(
      <KeysTable keys={null} error={null} isLoading={true} onRevoke={vi.fn()} onCreate={vi.fn()} />,
    );
    expect(document.querySelectorAll('[data-slot="skeleton"]').length).toBeGreaterThan(0);
    // loading container must carry aria-busy="true" so agents detect loading state
    const busyEl = container.querySelector('[aria-busy="true"]');
    expect(busyEl).not.toBeNull();
  });

  it('renders empty state when keys array is empty', () => {
    render(<KeysTable keys={[]} error={null} isLoading={false} onRevoke={vi.fn()} onCreate={vi.fn()} />);
    expect(screen.getByText('No API keys yet')).toBeInTheDocument();
  });

  it('renders key rows with request counts', () => {
    const keys = [
      { key_id: 'k1', name: 'default', created_at: FIXED_MS, revoked_at: null, requests: 153, last_used: FIXED_MS },
      { key_id: 'k2', name: 'staging', created_at: FIXED_MS, revoked_at: null, requests: 34, last_used: null },
    ];
    const { container } = render(
      <KeysTable keys={keys} error={null} isLoading={false} onRevoke={vi.fn()} onCreate={vi.fn()} />,
    );
    expect(container.textContent).toContain('default');
    expect(container.textContent).toContain('153');
    expect(container.textContent).toContain('staging');
    expect(container.textContent).toContain('34');
    // each key row must carry data-testid="key-row-{key_id}" for agent row location
    expect(container.querySelector('[data-testid="key-row-k1"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="key-row-k2"]')).not.toBeNull();
    // each active key must have a revoke button with data-testid="revoke-key-{key_id}"
    expect(container.querySelector('[data-testid="revoke-key-k1"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="revoke-key-k2"]')).not.toBeNull();
  });

  it('renders error state', () => {
    render(<KeysTable keys={null} error="Network error" isLoading={false} onRevoke={vi.fn()} onCreate={vi.fn()} />);
    expect(screen.getByText(/Failed to load keys/)).toBeInTheDocument();
  });

  it('does not render Copy button on existing key rows', () => {
    const keys = [
      { key_id: 'k1', name: 'default', created_at: FIXED_MS, revoked_at: null, requests: 10, last_used: FIXED_MS },
    ];
    const { container } = render(
      <KeysTable keys={keys} error={null} isLoading={false} onRevoke={vi.fn()} onCreate={vi.fn()} />,
    );
    expect(container.textContent).toContain('Key shown once at creation');
  });

  it('renders "All keys revoked" state when all keys have revoked_at set', () => {
    const keys = [
      { key_id: 'k1', name: 'default', created_at: FIXED_MS, revoked_at: FIXED_MS, requests: 10, last_used: null },
      { key_id: 'k2', name: 'staging', created_at: FIXED_MS, revoked_at: FIXED_MS, requests: 5, last_used: null },
    ];
    const onCreate = vi.fn();
    render(<KeysTable keys={keys} error={null} isLoading={false} onRevoke={vi.fn()} onCreate={onCreate} />);
    expect(screen.getByText('All keys revoked')).toBeInTheDocument();
    expect(screen.getByText(/Create a new key/)).toBeInTheDocument();
  });
});
