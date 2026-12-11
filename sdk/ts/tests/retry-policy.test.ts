import { describe, expect, it, vi } from 'vitest';

import {
  executeWithRetry,
  MAX_RETRY_ATTEMPTS,
  MAX_RETRY_ELAPSED_MS,
  MAX_RETRY_AFTER_MS,
} from '../retry-policy';
import { SphyrClient } from '../client';
import { createIdempotencyKey } from '../idempotency';
import { SphyrNetworkError, SphyrRateLimitError } from '../errors';

describe('retry policy', () => {
  it('retries transient failures with hard attempt and elapsed budget caps', async () => {
    let now = 0;
    const operation = vi
      .fn<({ attempt }: { attempt: number; timeoutMs: number; signal: AbortSignal }) => Promise<string>>()
      .mockRejectedValue(
        new SphyrNetworkError('upstream unavailable', {
          code: 'FETCH_ERROR',
          retryable: true,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/FETCH_ERROR',
        }),
      );

    await expect(
      executeWithRetry({
        operation,
        timeoutMs: 1_000,
        now: () => now,
        random: () => 0,
        sleep: async (ms: number) => {
          now += ms;
        },
      }),
    ).rejects.toMatchObject({
      code: 'FETCH_ERROR',
    });

    expect(operation).toHaveBeenCalledTimes(MAX_RETRY_ATTEMPTS);
    expect(now).toBeLessThanOrEqual(MAX_RETRY_ELAPSED_MS);
  });

  it('uses remediation retry_after_ms over local jitter strategy', async () => {
    let now = 0;
    const sleep = vi.fn(async (ms: number) => {
      now += ms;
    });

    const operation = vi
      .fn<({ attempt }: { attempt: number; timeoutMs: number; signal: AbortSignal }) => Promise<string>>()
      .mockRejectedValueOnce(
        new SphyrRateLimitError('rate limited', {
          code: 'RATE_LIMITED',
          retryable: true,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/RATE_LIMITED',
          retryAfterMs: 1_234,
          remediation: { action: 'BACKOFF', description: 'wait', parameters: { retry_after_ms: 1_234 } },
        }),
      )
      .mockResolvedValueOnce('ok');

    const result = await executeWithRetry({
      operation,
      timeoutMs: 1_000,
      now: () => now,
      random: () => 0.99,
      sleep,
    });

    expect(result).toBe('ok');
    expect(sleep).toHaveBeenCalledTimes(1);
    expect(sleep).toHaveBeenCalledWith(1_234);
  });

  it('enforces request-level timeout and emits deterministic telemetry hooks', async () => {
    const events: string[] = [];

    await expect(
      executeWithRetry({
        operation: async ({ signal }: { attempt: number; timeoutMs: number; signal: AbortSignal }) => {
          await new Promise((resolve, reject) => {
            signal.addEventListener('abort', () => {
              const timeoutError = new Error('transport timeout');
              timeoutError.name = 'TimeoutError';
              reject(timeoutError);
            });
            setTimeout(resolve, 25);
          });
          return 'never';
        },
        timeoutMs: 10,
        now: (() => {
          let now = 0;
          return () => {
            now += 5;
            return now;
          };
        })(),
        sleep: async () => undefined,
        random: () => 0,
        onAttempt: (event) => {
          events.push(`attempt:${event.attempt}:${event.timeout_ms}`);
        },
        onRetry: (event) => {
          events.push(`retry:${event.attempt}:${event.reason}:${event.elapsed_ms}`);
        },
        onGiveUp: (event) => {
          events.push(`giveup:${event.attempt}:${event.reason}:${event.timeout_ms}`);
        },
      }),
    ).rejects.toMatchObject({
      name: 'TimeoutError',
    });

    expect(events.some((event) => event.startsWith('attempt:1:10'))).toBe(true);
    expect(events.some((event) => event.includes('retry:1:timeout'))).toBe(true);
    expect(events.some((event) => event.includes('giveup:3:timeout:10'))).toBe(true);
  });

  it('does not hard-cancel transports that ignore cancellation', async () => {
    const result = await executeWithRetry({
      operation: async () => {
        await new Promise((resolve) => {
          setTimeout(resolve, 20);
        });
        return 'ok';
      },
      timeoutMs: 5,
      maxAttempts: 1,
      sleep: async () => undefined,
    });

    expect(result).toBe('ok');
  });

  it('throws non-retryable SphyrError without retrying', async () => {
    let now = 0;
    const { SphyrAuthError } = await import('../errors');
    const operation = vi
      .fn<({ attempt }: { attempt: number; timeoutMs: number; signal: AbortSignal }) => Promise<string>>()
      .mockRejectedValue(
        new SphyrAuthError('invalid', {
          code: 'SESS_INVALID',
          retryable: false,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/SESS_INVALID',
        }),
      );

    await expect(
      executeWithRetry({
        operation,
        timeoutMs: 1_000,
        now: () => now,
        random: () => 0,
        sleep: async (ms: number) => {
          now += ms;
        },
      }),
    ).rejects.toMatchObject({ code: 'SESS_INVALID' });

    expect(operation).toHaveBeenCalledTimes(1); // No retries — non-retryable
  });

  it('caps server-supplied retryAfterMs at MAX_RETRY_AFTER_MS to prevent hostile delay amplification [@security]', async () => {
    let now = 0;
    const sleep = vi.fn(async (ms: number) => {
      now += ms;
    });

    const operation = vi
      .fn<({ attempt }: { attempt: number; timeoutMs: number; signal: AbortSignal }) => Promise<string>>()
      .mockRejectedValueOnce(
        new SphyrRateLimitError('rate limited', {
          code: 'RATE_LIMITED',
          retryable: true,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/RATE_LIMITED',
          retryAfterMs: 999_999, // hostile: ~16.7 minutes, far above MAX_RETRY_AFTER_MS
          remediation: { action: 'BACKOFF', description: 'wait', parameters: { retry_after_ms: 999_999 } },
        }),
      )
      .mockResolvedValueOnce('ok');

    const result = await executeWithRetry({
      operation,
      timeoutMs: 1_000,
      now: () => now,
      random: () => 0.99,
      sleep,
      maxElapsedMs: 999_999_999, // do not let budget gate trigger
    });

    expect(result).toBe('ok');
    expect(sleep).toHaveBeenCalledTimes(1);
    // Cap must be applied: sleep was called with MAX_RETRY_AFTER_MS, NOT 999_999.
    expect(sleep).toHaveBeenCalledWith(MAX_RETRY_AFTER_MS);
  });

  it('exports MAX_RETRY_AFTER_MS as 60_000 [@security]', () => {
    expect(MAX_RETRY_AFTER_MS).toBe(60_000);
  });
});

describe('idempotency', () => {
  it('produces stable keys for same logical operation even with volatile fields', async () => {
    const keyA = await createIdempotencyKey({
      method: 'POST',
      path: '/api/admin/credits/grant',
      body: {
        user_id: 'usr_123',
        amount: 50,
        timestamp: '2026-01-01T00:00:00.000Z',
        nonce: 'nonce-a',
      },
    });

    const keyB = await createIdempotencyKey({
      method: 'POST',
      path: '/api/admin/credits/grant',
      body: {
        user_id: 'usr_123',
        amount: 50,
        timestamp: '2026-03-05T12:30:55.000Z',
        nonce: 'nonce-b',
      },
    });

    expect(keyA).toBe(keyB);
  });

  it('produces distinct keys for distinct logical operations', async () => {
    const grant = await createIdempotencyKey({
      method: 'POST',
      path: '/api/admin/credits/grant',
      body: { user_id: 'usr_123', amount: 50 },
    });

    const revoke = await createIdempotencyKey({
      method: 'DELETE',
      path: '/api/admin/keys/revoke',
      body: { key_id: 'key_abc' },
    });

    expect(grant).not.toBe(revoke);
  });

  it('injects Idempotency-Key on documented write paths only', async () => {
    const requests: Array<Record<string, unknown>> = [];
    const client = new SphyrClient({
      apiKey: 'ak_test',
      hmacSecret: 'secret',
      mcpUrl: 'http://localhost:8787/mcp',
      transport: async (request) => {
        requests.push(request as Record<string, unknown>);
        return { ok: true };
      },
    });

    await client.call({
      url: 'https://api.sphyr.io/v1/admin/keys/revoke',
      mthd: 'POST',
      cat: 'admin-key-revoke',
    });
    await client.call({
      url: 'https://api.sphyr.io/v1/status',
      mthd: 'GET',
      cat: 'status-read',
    });

    const writeHeaders = requests[0]?.headers as Record<string, string>;
    const readHeaders = requests[1]?.headers as Record<string, string> | undefined;
    expect(writeHeaders['Idempotency-Key']).toBeTypeOf('string');
    expect(readHeaders?.['Idempotency-Key']).toBeUndefined();
  });

  it('allows explicit custom override for Idempotency-Key', async () => {
    const requests: Array<Record<string, unknown>> = [];
    const client = new SphyrClient({
      apiKey: 'ak_test',
      hmacSecret: 'secret',
      mcpUrl: 'http://localhost:8787/mcp',
      transport: async (request) => {
        requests.push(request as Record<string, unknown>);
        return { ok: true };
      },
    });

    await client.call({
      url: 'https://api.sphyr.io/v1/admin/credits/topup',
      mthd: 'POST',
      cat: 'credit-topup',
      idempotencyKey: 'custom-override-key',
    });

    const writeHeaders = requests[0]?.headers as Record<string, string>;
    expect(writeHeaders['Idempotency-Key']).toBe('custom-override-key');
  });
});
