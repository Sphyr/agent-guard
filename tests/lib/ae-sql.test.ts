// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, vi, afterEach } from 'vitest';
import { queryAESQL, AeSqlError } from '../../src/lib/ae-sql';

const env = {
  CF_ACCOUNT_ID: 'acct-test-123',
  CF_AE_READ_TOKEN: 'cf-leak-canary-XYZ',
} as const;

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('queryAESQL', () => {
  it('POSTs raw SQL to the AE SQL endpoint with Bearer auth', async () => {
    const fetchMock = vi.fn(
      async () => new Response(JSON.stringify({ data: [{ x: 1 }], rows: 1, meta: [] }), { status: 200 }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const result = await queryAESQL(env, 'SELECT 1');

    expect(result.data).toEqual([{ x: 1 }]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const firstCall = fetchMock.mock.calls[0] as unknown[] | undefined;
    if (!firstCall) throw new Error('fetch was not called');
    const url = firstCall[0];
    const init = firstCall[1] as RequestInit | undefined;
    if (typeof url !== 'string' || init === undefined) throw new Error('fetch call arguments missing');
    expect(url).toBe('https://api.cloudflare.com/client/v4/accounts/acct-test-123/analytics_engine/sql');
    expect(init.method).toBe('POST');
    expect(init.headers).toEqual({ Authorization: 'Bearer cf-leak-canary-XYZ' });
    expect(init.body).toBe('SELECT 1');
  });

  it('throws AeSqlError with HTTP status on non-2xx', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('internal error body with SELECT secret', { status: 502 })),
    );

    const err = await queryAESQL(env, 'SELECT 1').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AeSqlError);
    expect((err as AeSqlError).status).toBe(502);
    expect((err as Error).message).toBe('AE SQL query failed');
  });

  it('throws AeSqlError with status 0 on fetch rejection', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Promise.reject(new Error('network down'))),
    );

    const err = await queryAESQL(env, 'SELECT 1').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AeSqlError);
    expect((err as AeSqlError).status).toBe(0);
  });

  it('does not leak CF_AE_READ_TOKEN into thrown error serialization', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('nope', { status: 500 })),
    );

    const err = await queryAESQL(env, 'SELECT 1').catch((e: unknown) => e);
    const serialized = JSON.stringify(err, Object.getOwnPropertyNames(err as object)) + ((err as Error).stack ?? '');
    expect(serialized).not.toContain('cf-leak-canary-XYZ');
  });

  it('does not leak SQL text into thrown error serialization', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('bad', { status: 500 })),
    );

    const err = await queryAESQL(env, 'SELECT SECRET FROM leaks').catch((e: unknown) => e);
    const serialized = JSON.stringify(err, Object.getOwnPropertyNames(err as object)) + ((err as Error).stack ?? '');
    expect(serialized).not.toContain('SELECT SECRET FROM leaks');
  });

  it('throws AeSqlError when success JSON lacks a data array', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ rows: 0, meta: [] }), { status: 200 })),
    );

    const err = await queryAESQL(env, 'SELECT 1').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AeSqlError);
  });
});

describe('queryAESQL without analytics settings', () => {
  it('throws AeSqlError without calling fetch', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(queryAESQL({ CF_ACCOUNT_ID: undefined, CF_AE_READ_TOKEN: undefined }, 'SELECT 1')).rejects.toBeInstanceOf(
      AeSqlError,
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
