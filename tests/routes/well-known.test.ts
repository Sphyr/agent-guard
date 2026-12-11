// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, expect, it } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';

async function callWellKnown(): Promise<Response> {
  const req = new Request('http://localhost/.well-known/sphyr-config');
  const ctx = createExecutionContext();
  const res = await app.fetch(req, env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

describe('GET /.well-known/sphyr-config', () => {
  it('returns 200 JSON with strict schema_version and required TRUST-01 fields', async () => {
    const res = await callWellKnown();
    const body = (await res.json()) as Record<string, unknown>;

    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toContain('application/json');
    expect(Object.keys(body).sort()).toEqual([
      'gateway_version',
      'rate_limit_defaults',
      'rate_limit_layers',
      'schema_version',
      'status_endpoint_url',
      'supported_remediation_actions',
      'supported_sdk_versions',
    ]);
    expect(body.schema_version).toBe('1.0');
  });

  it('returns conservative public CORS and cache revalidation headers', async () => {
    const res = await callWellKnown();
    const cacheControl = res.headers.get('Cache-Control') ?? '';

    expect(res.headers.get('Access-Control-Allow-Origin')).toBe('*');
    expect(res.headers.get('Access-Control-Allow-Credentials')).toBeNull();
    expect(cacheControl).toContain('public');
    expect(cacheControl).toContain('max-age=');
    expect(cacheControl).toContain('stale-while-revalidate=');
  });
});

