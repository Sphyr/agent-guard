import { describe, it, expect, vi } from 'vitest';
import {
  validateRequiredConfig,
  validateAdminConfig,
  REQUIRED_CONFIG,
  denialKeyPairMatches,
} from '../../src/lib/validate-config';
import type { Env } from '../../src/types';

describe('validateRequiredConfig', () => {
  const MOCK_ENV: Partial<Env> = {
    // Ed25519 signing key required by validateRequiredConfig
    DENIAL_SIGNING_KEY: 'test-denial-signing-key',
    // Ed25519 public key JWK x field — served from well-known endpoint.
    DENIAL_PUBLIC_KEY_X: 'test-public-key-x-jwk-base64url-placeholder',
    // production-required. Both new vars must be present in every env.
    DENIAL_PUBLIC_KEY_SPKI: 'MCowBQYDK2VwAyEA000000000000000000000000000000000000000000000000',
    DENIAL_KEY_URL: 'https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1-test.pub',
    // H-03: AES-256-GCM key for hmac_secret column encryption (minLength: 44)
    HMAC_ENCRYPTION_KEY: 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=', // 44 chars
    // versioned keyring — REQUIRED_CONFIG now includes HMAC_KEY_V1 + HMAC_CURRENT_VERSION.
    // HMAC_KEY_V1 must be ≥44 chars (base64-encoded 32-byte key). Iterator regression test
    // at line 109 requires every REQUIRED_CONFIG key to have a value here.
    HMAC_KEY_V1: 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=', // 44 chars (same as HMAC_ENCRYPTION_KEY for test simplicity)
    HMAC_CURRENT_VERSION: '1',
    // Secrets active on every request path (C-02 fix)
    LOG_SALT: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4',
    GITHUB_CLIENT_SECRET: 'test-github-client-secret',
    // Hot-path secrets — every console login / CORS preflight / admin auth
    GITHUB_CLIENT_ID: 'test-github-client-id',
    ADMIN_KEY_ID: 'a'.repeat(32),
    CONSOLE_PAGES_URL: 'https://sphyr-console.pages.dev',
  };

  it('returns valid when all secrets are present', () => {
    const result = validateRequiredConfig(MOCK_ENV as Env);
    expect(result.valid).toBe(true);
    expect(result.missing).toHaveLength(0);
    expect(result.weak).toHaveLength(0);
  });


  it('returns missing when multiple secrets are missing', () => {
    const env = {...MOCK_ENV, DENIAL_SIGNING_KEY: undefined, LOG_SALT: undefined } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_SIGNING_KEY');
    expect(result.missing).toContain('LOG_SALT');
  });

  // Status analytics are optional: without them /v1/status reports "not-configured".
  it('passes when the status analytics settings are absent', () => {
    const env = {...MOCK_ENV, CF_ACCOUNT_ID: undefined, CF_AE_READ_TOKEN: undefined } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.missing).toEqual([]);
    expect(result.valid).toBe(true);
  });


  it('returns missing when GITHUB_CLIENT_ID is missing', () => {
    const env = {...MOCK_ENV, GITHUB_CLIENT_ID: undefined } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('GITHUB_CLIENT_ID');
  });

  it('returns missing when ADMIN_KEY_ID is missing', () => {
    const env = {...MOCK_ENV, ADMIN_KEY_ID: undefined } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('ADMIN_KEY_ID');
  });

  it('rejects ADMIN_KEY_ID shorter than 32 characters', () => {
    const env = {...MOCK_ENV, ADMIN_KEY_ID: 'short' };
    const result = validateRequiredConfig(env as Env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('ADMIN_KEY_ID');
  });

  it('accepts ADMIN_KEY_ID of 32+ characters', () => {
    const env = {...MOCK_ENV, ADMIN_KEY_ID: 'a'.repeat(32) };
    const result = validateRequiredConfig(env as Env);
    expect(result.missing).not.toContain('ADMIN_KEY_ID');
  });

  // Iterator regression: any future REQUIRED_CONFIG entry must have a MOCK_ENV value or this fails.
  it.each(REQUIRED_CONFIG)('surfaces $key in missing when its value is stripped', ({ key }) => {
    const env = {...MOCK_ENV, [key]: undefined } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain(key);
  });

  it('rejects env missing DENIAL_PUBLIC_KEY_SPKI [@security]', () => {
    // vars are production-required. validate-config enforces this
    // at api-worker boot. The "omit fields" code path in attachDenialProof is
    // defense-in-depth for empty-string load failures, NOT a fail-open boot posture.
    const env = {...MOCK_ENV, DENIAL_PUBLIC_KEY_SPKI: undefined } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_PUBLIC_KEY_SPKI');
  });

  it('rejects env missing DENIAL_KEY_URL [@security]', () => {
    // production-required. Missing DENIAL_KEY_URL blocks api-worker boot.
    const env = {...MOCK_ENV, DENIAL_KEY_URL: undefined } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_KEY_URL');
  });

  it('rejects env with malformed (non-URL) DENIAL_KEY_URL [@security]', () => {
    // a string that passes minLength but is not a valid URL must fail boot validation.
    const env = {...MOCK_ENV, DENIAL_KEY_URL: 'not-a-url' } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_KEY_URL');
  });

  it('rejects env with non-https DENIAL_KEY_URL scheme (javascript:) [@security]', () => {
    // `new URL()` accepts `javascript:` as a valid URL. Block at boot to prevent
    // scheme injection into receipt envelopes.
    const env = {...MOCK_ENV, DENIAL_KEY_URL: 'javascript:alert(1)' } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_KEY_URL');
  });

  it('rejects env with non-https DENIAL_KEY_URL scheme (file:) [@security]', () => {
    // same as above for file: scheme.
    const env = {...MOCK_ENV, DENIAL_KEY_URL: 'file:///etc/passwd' } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_KEY_URL');
  });

  it('rejects env with http (non-TLS) DENIAL_KEY_URL [@security]', () => {
    // http:// is rejected — public archive must be over TLS.
    const env = {...MOCK_ENV, DENIAL_KEY_URL: 'http://github.com/Sphyr/agent-guard' } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_KEY_URL');
  });

  it('rejects env with REPLACE_WITH_ sentinel DENIAL_PUBLIC_KEY_SPKI [@security]', () => {
    // the wrangler.api.toml [env.production].vars block ships with
    // DENIAL_PUBLIC_KEY_SPKI = "REPLACE_WITH_PRODUCTION_SPKI_AT_DEPLOY_TIME" as a placeholder.
    // A worker booted with this unreplaced sentinel embeds a non-parseable string in every
    // denial receipt — verifiers see MALFORMED_KEY across the entire customer base.
    const env = {...MOCK_ENV, DENIAL_PUBLIC_KEY_SPKI: 'REPLACE_WITH_PRODUCTION_SPKI_AT_DEPLOY_TIME' } as unknown as Env;
    const result = validateRequiredConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('DENIAL_PUBLIC_KEY_SPKI');
  });
});

describe('validateAdminConfig', () => {
  // admin-worker subset — only ADMIN_KEY_ID + keyring (AUTH-04: UNKEY_ROOT_KEY removed).
  // Stripe/AE secrets are api-worker concerns and must NOT cause admin cold-start failures.
  // HMAC_KEY_V1 + HMAC_CURRENT_VERSION added to ADMIN_REQUIRED_CONFIG (Pitfall 1
  // admin cron decrypts webhook secrets). ADMIN_MOCK_ENV must include them to pass validation.
  const ADMIN_MOCK_ENV: Partial<Env> = {
    ADMIN_KEY_ID: 'a'.repeat(32),
    HMAC_KEY_V1: 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=',
    HMAC_CURRENT_VERSION: '1',
  };

  it('returns valid when all admin secrets are present', () => {
    const result = validateAdminConfig(ADMIN_MOCK_ENV as Env);
    expect(result.valid).toBe(true);
    expect(result.missing).toHaveLength(0);
    expect(result.weak).toHaveLength(0);
  });

  it('returns missing when ADMIN_KEY_ID is absent', () => {
    const env = {...ADMIN_MOCK_ENV, ADMIN_KEY_ID: undefined } as unknown as Env;
    const result = validateAdminConfig(env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('ADMIN_KEY_ID');
  });

  it('rejects ADMIN_KEY_ID shorter than 32 characters', () => {
    const env = {...ADMIN_MOCK_ENV, ADMIN_KEY_ID: 'short' };
    const result = validateAdminConfig(env as Env);
    expect(result.valid).toBe(false);
    expect(result.missing).toContain('ADMIN_KEY_ID');
  });

  it('accepts ADMIN_KEY_ID of 32+ characters', () => {
    const env = {...ADMIN_MOCK_ENV, ADMIN_KEY_ID: 'a'.repeat(32) };
    const result = validateAdminConfig(env as Env);
    expect(result.missing).not.toContain('ADMIN_KEY_ID');
  });

  it('does NOT fail when api-worker-only secrets are absent', () => {
    // guard: these absences must never block admin-worker cold-start
    const env = {
...ADMIN_MOCK_ENV,
      CF_ACCOUNT_ID: undefined,
      CF_AE_READ_TOKEN: undefined,
    } as unknown as Env;
    const result = validateAdminConfig(env);
    expect(result.valid).toBe(true);
    expect(result.missing).not.toContain('CF_ACCOUNT_ID');
    expect(result.missing).not.toContain('CF_AE_READ_TOKEN');
  });
});

describe('denialKeyPairMatches', () => {
  // The dev placeholder pair from wrangler.api.toml: SPKI = Ed25519 SPKI prefix + raw x.
  const X = 'xtfVKT3YygM27mCBCWJvxgQ81A0DTlCG5rgKBPiTvVs';
  const SPKI = 'MCowBQYDK2VwAyEAxtfVKT3YygM27mCBCWJvxgQ81A0DTlCG5rgKBPiTvVs=';
  // Published production key k1 (public-keys/k1.pub, k1.jwk.json).
  const K1_X = 'Yn-WS1zQENFo394ZIshd1MmDNzcw9PMyeuf7TnI6eV4';
  const K1_SPKI = 'MCowBQYDK2VwAyEAYn+WS1zQENFo394ZIshd1MmDNzcw9PMyeuf7TnI6eV4=';

  it('accepts an SPKI and JWK x of the same key', () => {
    expect(denialKeyPairMatches(SPKI, X)).toBe(true);
    expect(denialKeyPairMatches(K1_SPKI, K1_X)).toBe(true);
  });

  it('rejects an SPKI of a different key', () => {
    expect(denialKeyPairMatches(K1_SPKI, X)).toBe(false);
  });

  it('rejects the old 48-byte all-zero placeholder', () => {
    expect(denialKeyPairMatches('MCowBQYDK2VwAyEA000000000000000000000000000000000000000000000000', X)).toBe(false);
  });

  it('rejects non-base64 input without throwing', () => {
    expect(denialKeyPairMatches('not base64!!', X)).toBe(false);
  });

  it('logs startup.denial_key_mismatch when X and SPKI disagree', () => {
    const spy = vi.spyOn(console, 'log').mockImplementation(() => {});
    validateRequiredConfig({ DENIAL_PUBLIC_KEY_SPKI: K1_SPKI, DENIAL_PUBLIC_KEY_X: X } as unknown as Env);
    validateRequiredConfig({ DENIAL_PUBLIC_KEY_SPKI: SPKI, DENIAL_PUBLIC_KEY_X: X } as unknown as Env);
    const lines = spy.mock.calls.map((c) => String(c[0]));
    spy.mockRestore();
    // Exactly one mismatch: the K1_SPKI/X call, not the matching SPKI/X call.
    expect(lines.filter((l) => l.includes('startup.denial_key_mismatch'))).toHaveLength(1);
  });
});
