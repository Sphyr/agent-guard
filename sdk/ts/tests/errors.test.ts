// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * sdk/ts/tests/errors.test.ts
 *
 * Tests for SphyrError base fields and typed subclass narrowing.
 * Cross-module instanceof tests live in the parity suite.
 */

import { describe, it, expect } from 'vitest';
import {
  SphyrError,
  SphyrAuthError,
  SphyrRateLimitError,
  SphyrSecurityError,
  SphyrNetworkError,
  SphyrBillingError,
  SphyrConfigError,
  SphyrRequestError,
  DegradedModeError,
  makeSphyrError,
  type DenialProof,
  type DenialProofPayload,
  type SphyrJsonEnvelope,
} from '../errors';
import { SphyrError as SphyrErrorFromUtils, makeSphyrError as makeFromUtils } from '../../agent_guard_utils.js';

describe('SphyrError base class fields', () => {
  it('has code, message, retryable, requestId, docsUrl, name', () => {
    const err = new SphyrError('test error', {
      code: 'SESS_INVALID',
      retryable: false,
      requestId: 'r-1',
      docsUrl: 'https://sphyr.io/docs/errors/SESS_INVALID',
    });
    expect(err.code).toBe('SESS_INVALID');
    expect(err.message).toBe('test error');
    expect(err.retryable).toBe(false);
    expect(err.requestId).toBe('r-1');
    expect(err.docsUrl).toBe('https://sphyr.io/docs/errors/SESS_INVALID');
    expect(err.name).toBe('SphyrError');
    expect(err instanceof Error).toBe(true);
  });

  it('carries remediationAction shortcut', () => {
    const err = new SphyrError('m', {
      code: 'RATE_LIMITED', retryable: true, requestId: '', docsUrl: '',
      remediationAction: 'BACKOFF',
    });
    expect(err.remediationAction).toBe('BACKOFF');
  });

  it('carries full remediation object', () => {
    const err = new SphyrError('m', {
      code: 'RATE_LIMITED', retryable: true, requestId: '', docsUrl: '',
      remediation: { action: 'BACKOFF', description: 'wait', parameters: { retry_after_ms: 5000 } },
    });
    expect(err.remediation?.parameters?.retry_after_ms).toBe(5000);
  });
});

describe('SphyrError subclass narrowing', () => {
  it('SphyrAuthError instanceof SphyrError, name set correctly', () => {
    const err = new SphyrAuthError('auth', {
      code: 'SESS_INVALID', retryable: false, requestId: '', docsUrl: '',
    });
    expect(err instanceof SphyrError).toBe(true);
    expect(err instanceof SphyrAuthError).toBe(true);
    expect(err.name).toBe('SphyrAuthError');
  });

  it('SphyrRateLimitError carries retryAfterMs', () => {
    const err = new SphyrRateLimitError('rl', {
      code: 'RATE_LIMITED', retryable: true, requestId: '', docsUrl: '',
      retryAfterMs: 1234,
    });
    expect(err.retryAfterMs).toBe(1234);
    expect(err instanceof SphyrError).toBe(true);
    expect(err.name).toBe('SphyrRateLimitError');
  });

  it('DegradedModeError extends SphyrNetworkError', () => {
    const err = new DegradedModeError('api.example.com');
    expect(err instanceof SphyrNetworkError).toBe(true);
    expect(err instanceof SphyrError).toBe(true);
    expect(err.code).toBe('GATEWAY_UNREACHABLE');
    expect(err.hostname).toBe('api.example.com');
    expect(err.name).toBe('DegradedModeError');
  });

  it('all named subclasses extend SphyrError', () => {
    const opts = { code: 'X', retryable: false, requestId: '', docsUrl: '' };
    expect(new SphyrAuthError('m', opts) instanceof SphyrError).toBe(true);
    expect(new SphyrSecurityError('m', opts) instanceof SphyrError).toBe(true);
    expect(new SphyrNetworkError('m', opts) instanceof SphyrError).toBe(true);
    expect(new SphyrBillingError('m', opts) instanceof SphyrError).toBe(true);
    expect(new SphyrConfigError('m', opts) instanceof SphyrError).toBe(true);
    expect(new SphyrRequestError('m', opts) instanceof SphyrError).toBe(true);
  });
});

describe('makeSphyrError factory', () => {
  it('RATE_LIMITED → SphyrRateLimitError with retryAfterMs', () => {
    const err = makeSphyrError({
      error: 'rate limited',
      code: 'RATE_LIMITED',
      retryable: true,
      request_id: 'r-1',
      docs_url: 'https://sphyr.io/docs/errors/RATE_LIMITED',
      remediation: { action: 'BACKOFF', description: 'wait', parameters: { retry_after_ms: 5000 } },
    });
    expect(err instanceof SphyrRateLimitError).toBe(true);
    expect((err as SphyrRateLimitError).retryAfterMs).toBe(5000);
    expect(err.remediationAction).toBe('BACKOFF');
  });

  it('GLOBAL_PAUSE → SphyrRateLimitError (per RESEARCH §Subclass Taxonomy)', () => {
    const err = makeSphyrError({
      error: 'global pause', code: 'GLOBAL_PAUSE', retryable: true, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrRateLimitError).toBe(true);
  });

  it('SESS_INVALID → SphyrAuthError', () => {
    const err = makeSphyrError({
      error: 'invalid', code: 'SESS_INVALID', retryable: false, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrAuthError).toBe(true);
  });

  it('SSRF_BLOCKED → SphyrSecurityError', () => {
    const err = makeSphyrError({
      error: 'blocked', code: 'SSRF_BLOCKED', retryable: false, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrSecurityError).toBe(true);
  });

  it('FETCH_ERROR → SphyrNetworkError', () => {
    const err = makeSphyrError({
      error: 'net', code: 'FETCH_ERROR', retryable: true, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrNetworkError).toBe(true);
  });

  it('INSUFFICIENT_CREDITS → SphyrBillingError', () => {
    const err = makeSphyrError({
      error: 'no credits', code: 'INSUFFICIENT_CREDITS', retryable: false, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrBillingError).toBe(true);
  });

  it('SIG_INVALID → SphyrConfigError', () => {
    const err = makeSphyrError({
      error: 'sig', code: 'SIG_INVALID', retryable: false, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrConfigError).toBe(true);
  });

  it('INVALID_URL → SphyrRequestError', () => {
    const err = makeSphyrError({
      error: 'url', code: 'INVALID_URL', retryable: false, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrRequestError).toBe(true);
  });

  it('unknown code falls back to base SphyrError', () => {
    const err = makeSphyrError({
      error: 'x', code: 'NOT_A_REAL_CODE', retryable: false, request_id: '', docs_url: '',
    });
    expect(err instanceof SphyrError).toBe(true);
    expect(err.constructor.name).toBe('SphyrError');
  });

  it('synthesizes default docsUrl when omitted', () => {
    const err = makeSphyrError({
      error: 'x', code: 'AUTH_FAILED', retryable: false, request_id: '',
    } as Parameters<typeof makeSphyrError>[0]);
    expect(err.docsUrl).toBe('https://sphyr.io/docs/errors/AUTH_FAILED');
  });
});

describe('Cross-module instanceof', () => {
  // agent_guard_utils.js imports from sdk/ts/dist/errors.js (compiled JS).
  // Vitest transforms sdk/ts/errors (TS source) as a separate module identity.
  // To prove cross-module identity, we compare both against the compiled dist
  // — the same module that agent_guard_utils.js resolves at runtime.
  it('SphyrError from sdk/ts/dist/errors.js and sdk/agent_guard_utils.js are the same class object', async () => {
    // @ts-ignore — dist not present at typecheck time; requires `npm run build` in sdk/ts/
    const distModule = await import('../dist/errors.js');
    expect(distModule.SphyrError).toBe(SphyrErrorFromUtils);
  });

  it('an error constructed via the utils re-export is instanceof SphyrError from sdk/ts/dist/errors.js', async () => {
    // @ts-ignore — dist not present at typecheck time; requires `npm run build` in sdk/ts/
    const { SphyrError: SphyrErrorFromDist } = await import('../dist/errors.js');
    const err = new SphyrErrorFromUtils('test', {
      code: 'SESS_INVALID', retryable: false, requestId: '', docsUrl: '',
    });
    expect(err instanceof SphyrErrorFromDist).toBe(true);
  });

  it('makeSphyrError from utils re-export produces the same subclass identity as the dist export', async () => {
    // @ts-ignore — dist not present at typecheck time; requires `npm run build` in sdk/ts/
    const distModule = await import('../dist/errors.js');
    const errFromUtils = makeFromUtils({
      error: 'rl', code: 'RATE_LIMITED', retryable: true, request_id: '', docs_url: '',
    });
    const errFromDist = distModule.makeSphyrError({
      error: 'rl', code: 'RATE_LIMITED', retryable: true, request_id: '', docs_url: '',
    });
    expect(errFromUtils.constructor).toBe(errFromDist.constructor);
    expect(errFromUtils instanceof distModule.SphyrRateLimitError).toBe(true);
  });
});

describe('DenialProof parser — self-contained receipts [@security]', () => {
  it('populates publicKey and keyUrl from JSON envelope', () => {
    const data = {
      error: 'blocked',
      code: 'SSRF_BLOCKED',
      denial_proof: {
        payload: { block_reason: 'SSRF_BLOCKED', kid: 'k1', request_id: 'req_123', session_id: 'sess_456', timestamp: 1747958400 },
        sig: 'A'.repeat(86),
        public_key: 'SPKI_BASE64_FAKE',
        key_url: 'https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub',
      },
    };
    const err = makeSphyrError(data as SphyrJsonEnvelope);
    expect(err.denialProof?.publicKey).toBe('SPKI_BASE64_FAKE');
    expect(err.denialProof?.keyUrl).toBe('https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub');
  });

  it('tolerates absence of publicKey/keyUrl (backward compat)', () => {
    const data = {
      error: 'blocked',
      code: 'SSRF_BLOCKED',
      denial_proof: {
        payload: { block_reason: 'SSRF_BLOCKED', kid: 'k1', request_id: 'req_123', session_id: 'sess_456', timestamp: 1747958400 },
        sig: 'A'.repeat(86),
      },
    };
    const err = makeSphyrError(data as SphyrJsonEnvelope);
    expect(err.denialProof?.publicKey).toBeUndefined();
    expect(err.denialProof?.keyUrl).toBeUndefined();
    expect(err.denialProof?.sig).toBe('A'.repeat(86));
  });
});

describe('SphyrError.denialProof [@security]', () => {
  const sampleProof = {
    payload: {
      block_reason: 'SSRF_BLOCKED',
      kid: 'k1',
      request_id: 'req_abc',
      session_id: 'sess_xyz',
      timestamp: 1714215600,
    },
    sig: 'fake-base64url-sig',
  };

  it('makeSphyrError populates denialProof from data.denial_proof', () => {
    const err = makeSphyrError({
      error: 'SSRF target is blocked.',
      code: 'SSRF_BLOCKED',
      retryable: false,
      request_id: 'req_abc',
      docs_url: 'https://sphyr.io/docs/errors/SSRF_BLOCKED',
      denial_proof: sampleProof,
    } as SphyrJsonEnvelope);
    expect(err.denialProof).toBeDefined();
    expect(err.denialProof?.payload.block_reason).toBe('SSRF_BLOCKED');
    expect(err.denialProof?.payload.kid).toBe('k1');
    expect(err.denialProof?.payload.session_id).toBe('sess_xyz');
    expect(err.denialProof?.sig).toBe('fake-base64url-sig');
  });

  it('makeSphyrError leaves denialProof undefined when data.denial_proof is absent', () => {
    const err = makeSphyrError({
      error: 'X',
      code: 'SSRF_BLOCKED',
      retryable: false,
    } as SphyrJsonEnvelope);
    expect(err.denialProof).toBeUndefined();
  });

  it('makeSphyrError handles malformed denial_proof without throwing', () => {
    const err = makeSphyrError({
      error: 'X',
      code: 'SSRF_BLOCKED',
      retryable: false,
      // @ts-expect-error: testing malformed input
      denial_proof: 'not an object',
    });
    expect(err).toBeInstanceOf(SphyrError);
    expect(err.denialProof).toBeUndefined();
  });

  it('DenialProof and DenialProofPayload are exported types', () => {
    // Compile-time check: importing the types from the SDK index is enough.
    // If types weren't exported, this file would fail tsc.
    const proofRef: DenialProof = sampleProof;
    const payloadRef: DenialProofPayload = sampleProof.payload;
    expect(proofRef.sig).toBe('fake-base64url-sig');
    expect(payloadRef.kid).toBe('k1');
  });
});

it('exports verifyDenialProofLocally from the package root [@security]', async () => {
  const mod = await import('../index.js');
  expect(typeof mod.verifyDenialProofLocally).toBe('function');
});
