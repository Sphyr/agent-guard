import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { WebhookSecretModal } from '@/components/WebhookSecretModal';

const FAKE_SECRET = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';

function renderModal(overrides: Partial<React.ComponentProps<typeof WebhookSecretModal>> = {}) {
  return render(<WebhookSecretModal secret={FAKE_SECRET} onClose={vi.fn()} {...overrides} />);
}

describe('WebhookSecretModal', () => {
  beforeEach(() => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('renders when secret is provided', () => {
    renderModal();
    expect(screen.getByText('Webhook signing secret')).toBeInTheDocument();
  });

  it('does not render when secret is null', () => {
    renderModal({ secret: null });
    expect(screen.queryByText('Webhook signing secret')).not.toBeInTheDocument();
  });

  it('displays the secret value in the modal', () => {
    renderModal();
    expect(screen.getByText(FAKE_SECRET)).toBeInTheDocument();
  });

  it('shows a "save this now" warning', () => {
    renderModal();
    expect(screen.getByText(/save this now/i)).toBeInTheDocument();
  });

  it('shows the copy button', () => {
    renderModal();
    expect(screen.getByRole('button', { name: /copy signing secret/i })).toBeInTheDocument();
  });

  it('copy button writes the secret to clipboard', async () => {
    renderModal();
    fireEvent.click(screen.getByRole('button', { name: /copy signing secret/i }));
    await Promise.resolve();
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(FAKE_SECRET);
  });

  it('shows a Done button that calls onClose', () => {
    const onClose = vi.fn();
    renderModal({ onClose });
    fireEvent.click(screen.getByRole('button', { name: /done/i }));
    expect(onClose).toHaveBeenCalledOnce();
  });

  it('shows X-Sphyr-Signature header name in the warning', () => {
    renderModal();
    expect(screen.getByText(/X-Sphyr-Signature/)).toBeInTheDocument();
  });
});
