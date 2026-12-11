import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { CopyKeyModal } from '@/components/CopyKeyModal';

// A valid sphyr_v1_ credential fixture (key_id + signing_secret, shown once)
const FAKE_CREDENTIAL =
  'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

function renderModal(overrides: Partial<React.ComponentProps<typeof CopyKeyModal>> = {}) {
  return render(
    <CopyKeyModal
      open={true}
      credential={FAKE_CREDENTIAL}
      isFirstKey={false}
      isCli={false}
      onClose={vi.fn()}
      {...overrides}
    />,
  );
}

describe('CopyKeyModal (single credential field, per CRED-07)', () => {
  beforeEach(() => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('renders exactly one credential field (not two separate fields)', () => {
    renderModal();
    expect(screen.getByText('Credential')).toBeInTheDocument();
    // Must NOT show old separate fields
    expect(screen.queryByText('API Key')).not.toBeInTheDocument();
    expect(screen.queryByText('HMAC Secret')).not.toBeInTheDocument();
  });

  it('shows the credential value in plain text', () => {
    renderModal();
    expect(screen.getByText(FAKE_CREDENTIAL)).toBeInTheDocument();
  });

  it('copy button writes SPHYR_CREDENTIAL=<credential> to clipboard', async () => {
    renderModal();
    // CRED-07 allows an icon shortcut button + the full-width button — 2 copy controls total
    const copyButtons = screen.getAllByRole('button', { name: /copy/i });
    expect(copyButtons).toHaveLength(2);
    // Click the icon copy button (first match)
    fireEvent.click(copyButtons[0]!);
    await Promise.resolve();
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(`SPHYR_CREDENTIAL=${FAKE_CREDENTIAL}`);
  });

  it('Copy SPHYR_CREDENTIAL button writes the env var form', async () => {
    renderModal();
    fireEvent.click(screen.getByRole('button', { name: /copy sphyr_credential/i }));
    await Promise.resolve();
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(`SPHYR_CREDENTIAL=${FAKE_CREDENTIAL}`);
  });

  it('renders the next-steps TypeScript snippet with autoInstrument()', () => {
    renderModal();
    const pre = document.querySelector('pre');
    expect(pre).not.toBeNull();
    expect(pre!.textContent).toContain('autoInstrument');
    expect(pre!.textContent).not.toContain('SphyrClient');
    expect(pre!.textContent).not.toContain(FAKE_CREDENTIAL);
    expect(pre!.textContent).not.toContain('credential:');
    expect(pre!.textContent).not.toContain('guard.agentGuard.call');
    // Must NOT contain old two-credential snippet
    expect(pre!.textContent).not.toContain('apiKey:');
    expect(pre!.textContent).not.toContain('hmacSecret:');
  });

  it('renders the View quickstart docs link to https://sphyr.io/docs', () => {
    renderModal();
    const link = screen.getByRole('link', { name: /view quickstart docs/i });
    expect(link).toHaveAttribute('href', 'https://sphyr.io/docs');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
  });

  it('renders the Python quickstart link to https://sphyr.io/docs/quickstart', () => {
    renderModal();
    const link = screen.getByRole('link', { name: /python\? see quickstart/i });
    expect(link).toHaveAttribute('href', 'https://sphyr.io/docs/quickstart');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
  });

  it('shows the first-key credit note when isFirstKey=true', () => {
    renderModal({ isFirstKey: true });
    expect(screen.getByText('1,000 free credits added to your account.')).toBeInTheDocument();
  });
});

describe('CopyKeyModal (isCli=true)', () => {
  it('shows terminal copy instruction in description', () => {
    renderModal({ isCli: true });
    expect(screen.getByText(/Paste this into your terminal to finish setup\./i)).toBeInTheDocument();
  });

  it('does NOT call onClose when clicking outside the modal (prevent-close guard)', () => {
    const onClose = vi.fn();
    renderModal({ isCli: true, onClose });
    // Simulate clicking outside the dialog — Radix fires onInteractOutside on pointer-down
    // outside the dialog content. When isCli=true, e.preventDefault() is called, which
    // prevents onOpenChange from firing, so onClose must NOT be invoked.
    fireEvent.pointerDown(document.body);
    expect(onClose).not.toHaveBeenCalled();
  });
});
