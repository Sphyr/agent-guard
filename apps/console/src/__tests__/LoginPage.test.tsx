import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import LoginPage from '@/pages/LoginPage';

describe('LoginPage', () => {
  it('renders the Sphyr wordmark image', () => {
    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    );
    expect(screen.getByAltText('Sphyr')).toBeInTheDocument();
  });

  it('renders the sign-in heading', () => {
    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    );
    expect(screen.getByRole('heading', { name: 'Sign in to Console' })).toBeInTheDocument();
  });

  it('GitHub link points to the OAuth endpoint', () => {
    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  it('GitHub link includes CLI params when from=cli and port provided', () => {
    render(
      <MemoryRouter initialEntries={['/login?from=cli&port=8080']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github?from=cli&port=8080');
  });

  it('GitHub link includes device params when from=device and code provided', () => {
    render(
      <MemoryRouter initialEntries={['/login?from=device&code=J3K9-M7PQ']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github?from=device&code=J3K9-M7PQ');
  });

  it('GitHub link falls back to base OAuth URL when from=device but no code provided', () => {
    render(
      <MemoryRouter initialEntries={['/login?from=device']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  it('does not show error alert by default', () => {
    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows error alert when ?error=github_failed', () => {
    render(
      <MemoryRouter initialEntries={['/login?error=github_failed']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('GitHub sign-in failed. Please try again.');
  });

  it('shows rate-limit error alert when ?error=rate_limited', () => {
    render(
      <MemoryRouter initialEntries={['/login?error=rate_limited']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Too many sign-up attempts from this network.');
  });

  it('shows the signups-closed alert when ?error=signups_closed', () => {
    render(
      <MemoryRouter initialEntries={['/login?error=signups_closed']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(
      'Sphyr is not accepting new accounts right now. Existing accounts can still sign in.',
    );
  });

  it('falls back to base OAuth URL when from is an unknown value (e.g. foo)', () => {
    render(
      <MemoryRouter initialEntries={['/login?from=foo&port=9999']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  it('falls back to base OAuth URL when from contains a script tag', () => {
    render(
      <MemoryRouter initialEntries={['/login?from=%3Cscript%3E']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  // ─── Task 1 — ?next= threading tests ─

  it('Test E: next= param threads into OAuth URL when it is a valid same-origin path', () => {
    render(
      <MemoryRouter initialEntries={['/login?next=%2Ftrace%3Fkey%3DK1']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', `/v1/console/auth/github?next=${encodeURIComponent('/trace?key=K1')}`);
  });

  it('Test F: open-redirect via :// substring is rejected — loginUrl falls back to base OAuth URL', () => {
    render(
      <MemoryRouter initialEntries={['/login?next=https%3A%2F%2Fevil.example.com']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  it('Test F2: //evil.com bypass rejected — loginUrl falls back to base OAuth URL', () => {
    render(
      <MemoryRouter initialEntries={['/login?next=%2F%2Fevil.example.com']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    // //evil.example.com satisfies startsWith('/') and !includes('://') but NOT !startsWith('//')
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  it('Test F3: //evil.com/path bypass rejected', () => {
    render(
      <MemoryRouter initialEntries={['/login?next=%2F%2Fevil.example.com%2Fpath']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  it('Test G: next= without leading slash is rejected — loginUrl falls back to base OAuth URL', () => {
    render(
      <MemoryRouter initialEntries={['/login?next=trace%3Fkey%3DK1']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github');
  });

  it('Test H: existing cli branch is unchanged when from=cli — next= param does not override cli URL', () => {
    render(
      <MemoryRouter initialEntries={['/login?from=cli&port=8765&next=%2Ftrace']}>
        <LoginPage />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Continue with GitHub/i });
    expect(link).toHaveAttribute('href', '/v1/console/auth/github?from=cli&port=8765');
  });
});
