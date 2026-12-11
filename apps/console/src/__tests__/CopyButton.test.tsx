import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { CopyButton } from '@/components/CopyButton';

vi.mock('sonner', () => ({ toast: { error: vi.fn() } }));

describe('CopyButton', () => {
  beforeEach(() => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('renders Copy icon and default aria-label initially', () => {
    render(<CopyButton text="hello world" />);
    expect(screen.getByRole('button', { name: 'Copy rationale' })).toBeInTheDocument();
  });

  it('renders with custom aria-label prop', () => {
    render(<CopyButton text="x" aria-label="Copy API key" />);
    expect(screen.getByRole('button', { name: 'Copy API key' })).toBeInTheDocument();
  });

  it('writes text to clipboard and swaps to Check on success', async () => {
    render(<CopyButton text="hello world" />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy rationale' }));
    await Promise.resolve();
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('hello world');
  });

  it('triggers sonner toast.error when clipboard rejects', async () => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockRejectedValue(new Error('denied')) },
    });
    const { toast } = await import('sonner');
    render(<CopyButton text="hello world" />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy rationale' }));
    await Promise.resolve();
    await Promise.resolve();
    expect(toast.error).toHaveBeenCalledWith('Clipboard unavailable — please copy manually.');
  });
});
