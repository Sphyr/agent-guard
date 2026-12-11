import { describe, it, expect, vi } from 'vitest';
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import KeyRow from '@/components/KeyRow';

// Stub the chart fetch so useEffect in KeyRow does not attempt a real API call.
vi.mock('@/lib/api', () => ({
  consoleApi: {
    getKeyChart: vi.fn().mockResolvedValue({ days: [] }),
  },
}));

// Fixed epoch for reproducible fixture seeding (matches KeysTable.test.tsx convention).
const FIXED_MS = new Date('2025-01-15T12:00:00.000Z').getTime();

// KeyRow returns sibling TableRow elements — they must be inside a tbody to avoid
// React DOM invariant warnings. Wrapping in MemoryRouter provides Link routing context.
function renderKeyRow(props: Partial<Parameters<typeof KeyRow>[0]> = {}) {
  const defaultRow = {
    key_id: 'k1',
    name: 'test',
    revoked_at: null,
    requests: 0,
    created_at: FIXED_MS,
    last_used: null,
  };
  const merged = { expanded: false, onExpand: vi.fn(), onRevoke: vi.fn(), row: defaultRow, ...props };
  return render(
    <MemoryRouter>
      <table>
        <tbody>
          <KeyRow {...merged} />
        </tbody>
      </table>
    </MemoryRouter>,
  );
}

describe('KeyRow — Trace link', () => {
  it('renders Trace → link in expanded sub-row pointing to /trace?key=:keyId', () => {
    const { container } = renderKeyRow({ expanded: true });
    const link = container.querySelector('[data-testid="trace-link-k1"]');
    expect(link).not.toBeNull();
    expect(link?.getAttribute('href')).toBe('/trace?key=k1');
    expect(link?.textContent).toContain('Trace →');
  });

  it('does NOT render Trace → link when row is collapsed', () => {
    const { container } = renderKeyRow({ expanded: false });
    expect(container.querySelector('[data-testid="trace-link-k1"]')).toBeNull();
  });

  it('does NOT render Trace → link when row is revoked', () => {
    const { container } = renderKeyRow({
      expanded: true,
      row: {
        key_id: 'k1',
        name: 'test',
        revoked_at: FIXED_MS,
        requests: 0,
        created_at: FIXED_MS,
        last_used: null,
      },
    });
    // The {expanded && !isRevoked && ...} guard suppresses the link when revoked_at is non-null.
    expect(container.querySelector('[data-testid="trace-link-k1"]')).toBeNull();
  });
});
