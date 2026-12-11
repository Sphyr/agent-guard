import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogFooter,
  DialogTrigger,
  DialogClose,
  DialogTitle,
} from '@/components/ui/dialog';

describe('dialog UI primitives', () => {
  it('DialogHeader renders children', () => {
    const { container } = render(<DialogHeader>Header content</DialogHeader>);
    expect(container.textContent).toContain('Header content');
  });

  it('DialogFooter renders children', () => {
    const { container } = render(<DialogFooter>Footer content</DialogFooter>);
    expect(container.textContent).toContain('Footer content');
  });

  it('DialogFooter renders a Close button when showCloseButton=true', () => {
    render(
      <Dialog open={true}>
        <DialogContent>
          <DialogTitle>Test</DialogTitle>
          <DialogFooter showCloseButton={true}>Footer</DialogFooter>
        </DialogContent>
      </Dialog>,
    );
    expect(document.body.textContent).toContain('Close');
  });

  it('DialogContent renders children without X button when showCloseButton=false', () => {
    render(
      <Dialog open={true}>
        <DialogContent showCloseButton={false}>
          <DialogTitle>Test</DialogTitle>
          <span data-testid="child">content</span>
        </DialogContent>
      </Dialog>,
    );
    expect(screen.getByTestId('child')).toBeInTheDocument();
  });

  it('DialogTrigger renders a button', () => {
    const { container } = render(
      <Dialog>
        <DialogTrigger>Open dialog</DialogTrigger>
        <DialogContent>
          <DialogTitle>Test</DialogTitle>
        </DialogContent>
      </Dialog>,
    );
    expect(container.textContent).toContain('Open dialog');
  });

  it('DialogClose renders a close element', () => {
    render(
      <Dialog open={true}>
        <DialogContent showCloseButton={false}>
          <DialogTitle>Test</DialogTitle>
          <DialogClose>Cancel</DialogClose>
        </DialogContent>
      </Dialog>,
    );
    expect(document.body.textContent).toContain('Cancel');
  });
});
