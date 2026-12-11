import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { RevokeKeyModal } from '@/components/RevokeKeyModal';

// Module-level mock. Factory is hoisted; only vi.fn() is safe inside.
vi.mock('@/lib/api', () => ({
  consoleApi: {
    revokeKey: vi.fn(),
  },
}));

function renderModal(overrides: Partial<React.ComponentProps<typeof RevokeKeyModal>> = {}) {
  return render(
    <RevokeKeyModal
      open={true}
      keyId="key_abc"
      keyName="test-key"
      onClose={vi.fn()}
      onRevoked={vi.fn()}
      {...overrides}
    />,
  );
}

describe('RevokeKeyModal — success path', () => {
  beforeEach(async () => {
    const { consoleApi } = await import('@/lib/api');
    vi.mocked(consoleApi.revokeKey).mockReset();
  });

  it('Revoke key button is disabled until the key name is typed exactly', () => {
    renderModal({ keyName: 'test-key' });
    const btn = screen.getByTestId('revoke-confirm-button');
    expect(btn).toBeDisabled();

    fireEvent.change(screen.getByTestId('revoke-confirm-input'), { target: { value: 'test-ke' } });
    expect(btn).toBeDisabled();

    fireEvent.change(screen.getByTestId('revoke-confirm-input'), { target: { value: 'test-key' } });
    expect(btn).not.toBeDisabled();
  });

  it('calls consoleApi.revokeKey with the keyId prop when user types name and clicks Revoke key', async () => {
    const { consoleApi } = await import('@/lib/api');
    vi.mocked(consoleApi.revokeKey).mockResolvedValue({ ok: true });

    renderModal();

    fireEvent.change(screen.getByTestId('revoke-confirm-input'), { target: { value: 'test-key' } });
    fireEvent.click(screen.getByTestId('revoke-confirm-button'));

    await waitFor(() => {
      expect(vi.mocked(consoleApi.revokeKey)).toHaveBeenCalledWith('key_abc');
    });
  });

  it('calls onRevoked after revokeKey resolves', async () => {
    const { consoleApi } = await import('@/lib/api');
    vi.mocked(consoleApi.revokeKey).mockResolvedValue({ ok: true });

    const onRevoked = vi.fn();
    renderModal({ onRevoked });

    fireEvent.change(screen.getByTestId('revoke-confirm-input'), { target: { value: 'test-key' } });
    fireEvent.click(screen.getByTestId('revoke-confirm-button'));

    await waitFor(() => {
      expect(onRevoked).toHaveBeenCalled();
    });
  });

  it('renders the keyName inside the dialog description', () => {
    renderModal({ keyName: 'test-key' });
    // Dialog renders into a portal; query from document since shadcn Dialog uses Radix portal.
    expect(document.body.textContent).toContain('test-key');
  });

  it('shows fallback error message when revokeKey throws a non-Error value', async () => {
    const { consoleApi } = await import('@/lib/api');
    vi.mocked(consoleApi.revokeKey).mockRejectedValue('string error');

    renderModal();
    fireEvent.change(screen.getByTestId('revoke-confirm-input'), { target: { value: 'test-key' } });
    fireEvent.click(screen.getByTestId('revoke-confirm-button'));

    await waitFor(() => {
      expect(document.body.textContent).toContain('Revocation failed');
    });
  });

  it('shows the specific error message when revokeKey throws an Error instance', async () => {
    const { consoleApi } = await import('@/lib/api');
    vi.mocked(consoleApi.revokeKey).mockRejectedValue(new Error('Key not found'));

    renderModal();
    fireEvent.change(screen.getByTestId('revoke-confirm-input'), { target: { value: 'test-key' } });
    fireEvent.click(screen.getByTestId('revoke-confirm-button'));

    await waitFor(() => {
      expect(document.body.textContent).toContain('Key not found');
    });
  });

  it('truncates a 150-character upstream error message to at most 100 characters', async () => {
    const { consoleApi } = await import('@/lib/api');
    const long = 'X'.repeat(150);
    vi.mocked(consoleApi.revokeKey).mockRejectedValueOnce(new Error(long));

    renderModal();
    fireEvent.change(screen.getByTestId('revoke-confirm-input'), { target: { value: 'test-key' } });
    fireEvent.click(screen.getByTestId('revoke-confirm-button'));

    await waitFor(() => {
      const errEl = document.body.querySelector('.text-destructive');
      expect(errEl).not.toBeNull();
      expect(errEl!.textContent!.length).toBeLessThanOrEqual(100);
      expect(errEl!.textContent).toContain('X'.repeat(100));
    });
  });
});
