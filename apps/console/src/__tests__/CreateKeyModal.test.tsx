import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { CreateKeyModal } from '@/components/CreateKeyModal';

// Module-level mock. Factory is hoisted; only vi.fn() is safe inside.
vi.mock('@/lib/api', () => ({
  consoleApi: {
    createKey: vi.fn(),
  },
}));

function renderModal(overrides: Partial<React.ComponentProps<typeof CreateKeyModal>> = {}) {
  return render(<CreateKeyModal open={true} onClose={vi.fn()} onCreated={vi.fn()} {...overrides} />);
}

describe('CreateKeyModal — success path', () => {
  beforeEach(async () => {
    const { consoleApi } = await import('@/lib/api');
    vi.mocked(consoleApi.createKey).mockReset();
  });

  it('calls consoleApi.createKey with the trimmed name when user submits', async () => {
    const { consoleApi } = await import('@/lib/api');
    vi.mocked(consoleApi.createKey).mockResolvedValue({
      key_id: 'key_abc',
      key: 'sk_live_test',
      name: 'my-key',
      is_first_key: false,
      credential: `sphyr_v1_key_abc.${'0'.repeat(64)}`,
    });

    renderModal();

    fireEvent.change(screen.getByLabelText('Key name'), { target: { value: 'my-key' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create key' }));

    await waitFor(() => {
      expect(vi.mocked(consoleApi.createKey)).toHaveBeenCalledWith('my-key');
    });
  });

  it('calls onCreated with the full key payload after createKey resolves', async () => {
    const { consoleApi } = await import('@/lib/api');
    const fakeCred = `sphyr_v1_key_abc.${'0'.repeat(64)}`;
    vi.mocked(consoleApi.createKey).mockResolvedValue({
      key_id: 'key_abc',
      key: 'sk_live_test',
      name: 'my-key',
      is_first_key: false,
      credential: fakeCred,
    });

    const onCreated = vi.fn();
    renderModal({ onCreated });

    fireEvent.change(screen.getByLabelText('Key name'), { target: { value: 'my-key' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create key' }));

    await waitFor(() => {
      expect(onCreated).toHaveBeenCalledWith('key_abc', 'sk_live_test', 'my-key', false, fakeCred);
    });
  });

  it('disables the Create key button when the input is empty', () => {
    renderModal();
    const button = screen.getByRole('button', { name: 'Create key' });
    expect(button).toBeDisabled();
  });

  it('truncates a 150-character upstream error message to at most 100 characters', async () => {
    const { consoleApi } = await import('@/lib/api');
    const long = 'X'.repeat(150);
    vi.mocked(consoleApi.createKey).mockRejectedValueOnce(new Error(long));

    renderModal();

    fireEvent.change(screen.getByLabelText('Key name'), { target: { value: 'my-key' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create key' }));

    await waitFor(() => {
      const errEl = document.body.querySelector('.text-destructive');
      expect(errEl).not.toBeNull();
      // errEl textContent includes inline "Contact support" link text; isolate the error message
      // by checking the first text node directly.
      const errorText = errEl!.firstChild!.textContent ?? '';
      expect(errorText.length).toBeLessThanOrEqual(100);
      expect(errorText).toContain('X'.repeat(100));
    });
  });
});
