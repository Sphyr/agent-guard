import { describe, expect, it } from 'vitest';

import { resolveCredentials, SphyrClient } from '../client';
import { SphyrConfigError } from '../errors';
import { assertTrustedEndpoint, safeUrl } from '../url-guard';

// REVIEW.md W-10: resolveCredentials() reads SPHYR_MCP_URL / ~/.sphyr/config.json
// and hands the URL to the transport that signs and sends credentialed traffic.
// A poisoned value would redirect the credential to an attacker host. The guard
// enforces the same https-or-local rule the CLI applies at login — but as a
// throwing library primitive (the SDK never calls process.exit).

const VALID_CREDENTIAL = 'sphyr_v1_test-key.test-signing-secret';

describe('assertTrustedEndpoint', () => {
  it('accepts https endpoints', () => {
    expect(() => assertTrustedEndpoint('https://api.sphyr.io/mcp')).not.toThrow();
  });

  it('accepts local http endpoints', () => {
    expect(() => assertTrustedEndpoint('http://localhost:8787/mcp')).not.toThrow();
    expect(() => assertTrustedEndpoint('http://127.0.0.1:8787/mcp')).not.toThrow();
    expect(() => assertTrustedEndpoint('http://[::1]:8787/mcp')).not.toThrow();
  });

  it('throws SphyrConfigError on http:// to a non-local host', () => {
    expect(() => assertTrustedEndpoint('http://evil.host/mcp')).toThrow(SphyrConfigError);
  });

  it('throws on a non-http(s) scheme to a non-local host', () => {
    expect(() => assertTrustedEndpoint('ftp://evil.host/mcp')).toThrow(SphyrConfigError);
  });

  it('throws on an unparseable URL', () => {
    expect(() => assertTrustedEndpoint('not a url')).toThrow(SphyrConfigError);
  });

  it('does not leak embedded credentials in the thrown message', () => {
    let message = '';
    try {
      assertTrustedEndpoint('http://user:s3cret@evil.host/mcp');
    } catch (err) {
      message = (err as Error).message;
    }
    expect(message).not.toContain('s3cret');
    // Guard against a vacuous pass: the host MUST be shown (stripped), proving the
    // URL is reported and the secret was removed — not that the URL is absent.
    expect(message).toContain('evil.host');
  });
});

describe('safeUrl', () => {
  it('strips userinfo', () => {
    expect(safeUrl('https://user:pass@host/x')).not.toContain('pass');
  });

  it('returns a placeholder for an invalid URL', () => {
    expect(safeUrl('::::')).toBe('<invalid url>');
  });
});

describe('resolveCredentials — W-10 credential-layer guard', () => {
  it('rejects a poisoned mcpUrl before returning it for credentialed traffic', () => {
    expect(() =>
      resolveCredentials({ credential: VALID_CREDENTIAL, mcpUrl: 'http://evil.host/mcp' }),
    ).toThrow(SphyrConfigError);
  });

  it('passes through a valid https mcpUrl', () => {
    const { mcpUrl } = resolveCredentials({
      credential: VALID_CREDENTIAL,
      mcpUrl: 'https://api.sphyr.io/mcp',
    });
    expect(mcpUrl).toBe('https://api.sphyr.io/mcp');
  });
});

describe('SphyrClient construction — W-10', () => {
  it('throws on a poisoned mcpUrl at construction (no lazy first-call wait)', () => {
    expect(() => new SphyrClient({ credential: VALID_CREDENTIAL, mcpUrl: 'http://evil.host/mcp' })).toThrow(
      SphyrConfigError,
    );
  });
});
