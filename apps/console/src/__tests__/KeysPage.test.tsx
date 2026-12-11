import { fixtureNowMs } from './clock';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const ACTIVE_KEY_1 = {
  key_id: 'k1',
  name: 'active-key',
  created_at: 1_700_000_000_000,
  revoked_at: null,
  requests: 153,
  last_used: fixtureNowMs() - 60_000,
  blocked_24h: 3,
  requests_24h: 50,
  dry_run: false,
  products_enabled: 'gateway',
  inbound_safety_mode: 'BLOCK' as const,
  tool_drift_mode: 'LOG' as const,
};

const ACTIVE_KEY_2 = {
  key_id: 'k2',
  name: 'another-key',
  created_at: 1_700_000_000_000,
  revoked_at: null,
  requests: 42,
  last_used: null,
  blocked_24h: 0,
  requests_24h: 0,
  dry_run: false,
  products_enabled: 'gateway',
  inbound_safety_mode: 'BLOCK' as const,
  tool_drift_mode: 'LOG' as const,
};

const REVOKED_KEY = {
  key_id: 'k3',
  name: 'revoked-key',
  created_at: 1_700_000_000_000,
  revoked_at: 1_710_000_000_000,
  requests: 10,
  last_used: null,
  blocked_24h: 0,
  requests_24h: 0,
  dry_run: false,
  products_enabled: 'gateway',
  inbound_safety_mode: 'BLOCK' as const,
  tool_drift_mode: 'LOG' as const,
};

const KEYS_FIXTURE = [ACTIVE_KEY_1, ACTIVE_KEY_2, REVOKED_KEY];

// ─── Module mocks ────────────────────────────────────────────────────────────

const { mockUseKeys } = vi.hoisted(() => ({
  mockUseKeys: vi.fn(),
}));

vi.mock('@/hooks/useKeys', () => ({
  useKeys: mockUseKeys,
}));

// Mock KeyDrawer to a simple stub with data-testid
vi.mock('@/components/KeyDrawer', () => ({
  default: ({ keyData }: { keyData: { key_id: string; name: string } }) => (
    <div data-testid={`drawer-${keyData.key_id}`}>drawer-{keyData.name}</div>
  ),
}));

// Mock modals to avoid unrelated complexity
vi.mock('@/components/CreateKeyModal', () => ({
  CreateKeyModal: ({ open, onClose }: { open: boolean; onClose: () => void }) =>
    open ? (
      <div data-testid="create-key-modal" role="dialog">
        <button onClick={onClose}>Close</button>
      </div>
    ) : null,
}));

vi.mock('@/components/CopyKeyModal', () => ({
  CopyKeyModal: ({ open }: { open: boolean }) => (open ? <div data-testid="copy-key-modal" role="dialog" /> : null),
}));

vi.mock('@/components/RevokeKeyModal', () => ({
  RevokeKeyModal: ({ open }: { open: boolean }) => (open ? <div data-testid="revoke-key-modal" role="dialog" /> : null),
}));

// ─── Import after mocks ───────────────────────────────────────────────────────

import KeysPage from '@/pages/KeysPage';

beforeEach(() => {
  vi.clearAllMocks();
  mockUseKeys.mockReturnValue({
    keys: KEYS_FIXTURE,
    error: null,
    reload: vi.fn(),
    isLoading: false,
  });
});

function renderKeysPage(url = '/keys') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Routes>
        <Route path="/keys" element={<KeysPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('KeysPage — key list rendering', () => {
  it('renders all keys from useKeys in the list', () => {
    const { container } = renderKeysPage('/keys');
    expect(container.querySelector('[data-testid="key-row-k1"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="key-row-k2"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="key-row-k3"]')).not.toBeNull();
  });

  it('displays key names in the list', () => {
    const { container } = renderKeysPage('/keys');
    expect(container.textContent).toContain('active-key');
    expect(container.textContent).toContain('another-key');
    expect(container.textContent).toContain('revoked-key');
  });
});

describe('KeysPage — row click opens drawer', () => {
  it('clicking a non-revoked key row opens the drawer', async () => {
    const { container } = renderKeysPage('/keys');
    const row = container.querySelector('[data-testid="key-row-k1"]');
    expect(row).not.toBeNull();

    fireEvent.click(row!);

    await waitFor(() => {
      expect(container.querySelector('[data-testid="drawer-k1"]')).not.toBeNull();
    });
  });

  it('clicking one key and then another updates the drawer', async () => {
    const { container } = renderKeysPage('/keys');
    fireEvent.click(container.querySelector('[data-testid="key-row-k1"]')!);

    await waitFor(() => {
      expect(container.querySelector('[data-testid="drawer-k1"]')).not.toBeNull();
    });

    fireEvent.click(container.querySelector('[data-testid="key-row-k2"]')!);

    await waitFor(() => {
      expect(container.querySelector('[data-testid="drawer-k2"]')).not.toBeNull();
    });
  });
});

describe('KeysPage — revoked key row', () => {
  it('revoked key row has opacity-[0.45] class and pointer-events-none', () => {
    const { container } = renderKeysPage('/keys');
    const revokedRow = container.querySelector('[data-testid="key-row-k3"]');
    expect(revokedRow).not.toBeNull();
    expect(revokedRow!.className).toContain('opacity-[0.45]');
    expect(revokedRow!.className).toContain('pointer-events-none');
  });

  it('clicking a revoked row does NOT open the drawer', () => {
    const { container } = renderKeysPage('/keys');
    const revokedRow = container.querySelector('[data-testid="key-row-k3"]');
    fireEvent.click(revokedRow!);
    // Drawer for revoked key should NOT appear
    expect(container.querySelector('[data-testid="drawer-k3"]')).toBeNull();
  });
});

describe('KeysPage — ?create=true URL param', () => {
  it('visiting /keys?create=true opens the CreateKeyModal', async () => {
    renderKeysPage('/keys?create=true');
    await waitFor(() => {
      expect(screen.queryByTestId('create-key-modal')).toBeInTheDocument();
    });
  });

  it('visiting /keys without ?create=true does NOT open the CreateKeyModal', () => {
    renderKeysPage('/keys');
    expect(screen.queryByTestId('create-key-modal')).not.toBeInTheDocument();
  });
});
