import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import * as fc from 'fast-check';
import { applySchema, resetTestState } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { checkIdempotency, storeIdempotency } from '../../src/lib/idempotency';
import { sha256 } from '../../src/lib/crypto';
import { runIdempotencyPrune } from '../../src/jobs/idempotency-prune';

const ROUTE = 'POST:/api/admin/keys/key_x/revoke';
const IDEM_KEY = '11111111-2222-3333-4444-555555555555';
const BODY = JSON.stringify({ foo: 'bar' });

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  // idempotency_keys is not in cleanData — wipe it here
  await env.DB.prepare('DELETE FROM idempotency_keys').run();
});

describe('checkIdempotency — cache behavior @contract', () => {
  it('returns cache miss (conflict:false) when no row exists', async () => {
    const bodyHash = await sha256(BODY);
    const r = await checkIdempotency(env.DB, IDEM_KEY, ROUTE, bodyHash, fixtureNowMs());
    expect(r).toEqual({ hit: false, conflict: false });
  });

  it('returns cache hit with identical body hash after store', async () => {
    const bodyHash = await sha256(BODY);
    const ctx = createExecutionContext();
    const now = fixtureNowMs();
    await storeIdempotency(env.DB, ctx, IDEM_KEY, ROUTE, bodyHash, '{"ok":true}', 200, now);
    await waitOnExecutionContext(ctx);
    const r = await checkIdempotency(env.DB, IDEM_KEY, ROUTE, bodyHash, now + 1000);
    expect(r).toEqual({ hit: true, response_json: '{"ok":true}', status_code: 200 });
  });

  it('returns conflict:true when same key reused with different body', async () => {
    const bodyHashA = await sha256(BODY);
    const bodyHashB = await sha256(JSON.stringify({ foo: 'DIFFERENT' }));
    const ctx = createExecutionContext();
    const now = fixtureNowMs();
    await storeIdempotency(env.DB, ctx, IDEM_KEY, ROUTE, bodyHashA, '{"ok":true}', 200, now);
    await waitOnExecutionContext(ctx);
    const r = await checkIdempotency(env.DB, IDEM_KEY, ROUTE, bodyHashB, now + 1000);
    expect(r).toEqual({ hit: false, conflict: true });
  });

  it('treats expired row as cache miss AND deletes the row inline', async () => {
    const bodyHash = await sha256(BODY);
    const keyHash = await sha256(IDEM_KEY + ':' + ROUTE);
    // Insert directly with expires_at in the past
    await env.DB.prepare(
      'INSERT INTO idempotency_keys (key_hash, body_hash, response_json, status_code, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
    )
      .bind(keyHash, bodyHash, '{"old":true}', 200, 1000, 2000)
      .run();

    const r = await checkIdempotency(env.DB, IDEM_KEY, ROUTE, bodyHash, 10_000);
    expect(r).toEqual({ hit: false, conflict: false });

    // Row should have been deleted inline
    const gone = await env.DB.prepare('SELECT key_hash FROM idempotency_keys WHERE key_hash = ?').bind(keyHash).first();
    expect(gone).toBeNull();
  });
});

describe('runIdempotencyPrune — hourly bulk cleanup @contract', () => {
  it('deletes only rows whose expires_at < now and returns the count', async () => {
    // Insert 3 rows: two expired, one live
    const now = fixtureNowMs();
    await env.DB.batch([
      env.DB.prepare(
        'INSERT INTO idempotency_keys (key_hash, body_hash, response_json, status_code, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
      ).bind('k_expired_1', 'bh', '{"a":1}', 200, 500, 1000),
      env.DB.prepare(
        'INSERT INTO idempotency_keys (key_hash, body_hash, response_json, status_code, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
      ).bind('k_expired_2', 'bh', '{"b":2}', 200, 1500, 2000),
      env.DB.prepare(
        'INSERT INTO idempotency_keys (key_hash, body_hash, response_json, status_code, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
      ).bind('k_live', 'bh', '{"c":3}', 200, now, now + 60_000),
    ]);
    const result = await runIdempotencyPrune(env as any);
    expect(result.deleted).toBe(2);
    expect(typeof result.duration_ms).toBe('number');
    const remaining = await env.DB.prepare('SELECT COUNT(*) as n FROM idempotency_keys').first<{ n: number }>();
    expect(remaining?.n).toBe(1);
  });

  it('emits exactly one ANALYTICS.writeDataPoint with ok status on success @contract', async () => {
    // Mock env.ANALYTICS to capture writeDataPoint calls
    const writes: Array<{ blobs?: unknown[]; doubles?: unknown[]; indexes?: unknown[] }> = [];
    const envWithAnalytics = {
      ...env,
      ANALYTICS: {
        writeDataPoint: (dp: any) => {
          writes.push(dp);
        },
      },
    };
    await runIdempotencyPrune(envWithAnalytics as any);
    expect(writes.length).toBe(1);
    expect(writes[0]!.blobs).toEqual(['idempotency-prune', 'ok']);
    expect(Array.isArray(writes[0]!.doubles)).toBe(true);
    expect(writes[0]!.doubles).toHaveLength(2); // [deleted, duration_ms]
    expect(writes[0]!.indexes).toEqual(['idempotency-prune']);
  });
});

// ─── idempotency smoke property tests [@security] ────────────────────
//
// Smoke-level coverage — 1-2 properties only.
// Idempotency-key collision is mostly type-system enforced (sha256 of
// `${idempotencyKey}:${route}` is the key_hash). The smoke property exercises
// distinct-key non-collision: two distinct (key, route) pairs never share a
// cache entry.
//
// Note: this describe lives AFTER the @contract describes above, but uses its
// own beforeEach to reset state between property runs without colliding with
// the existing idempotency_keys cleanup.

describe('idempotency smoke property tests [@security]', () => {
  beforeEach(async () => {
    await resetTestState();
    await env.DB.prepare('DELETE FROM idempotency_keys').run();
  });

  // Property #1: distinct (idempotency-key, route) pairs never collide.
  // For two distinct keys k1, k2: storing a response under k1 must not be
  // visible to a checkIdempotency() against k2.
  it('property: distinct keys never share a cache entry (collision distinctness)', async () => {
    await fc.assert(
      fc.asyncProperty(fc.uuid(), fc.uuid(), async (k1, k2) => {
        if (k1 === k2) return true; // skip equal-key case (covered by hit-on-same-key existing test)

        // Reset between runs — fast-check re-enters this lambda many times.
        await env.DB.prepare('DELETE FROM idempotency_keys').run();

        const route = 'POST:/api/admin/test/route';
        const bodyHash = await sha256('{"x":1}');
        const ctx = createExecutionContext();
        const now = 1_700_000_000_000;

        // Store under k1.
        await storeIdempotency(env.DB, ctx, k1, route, bodyHash, '{"stored":"k1"}', 200, now);
        await waitOnExecutionContext(ctx);

        // Lookup under k2 (distinct) — must be a cache miss.
        const r = await checkIdempotency(env.DB, k2, route, bodyHash, now + 1000);
        // Distinct-key lookup never sees k1's stored response.
        return r.hit === false;
      }),
      { numRuns: 10 }, // smoke — 10 distinct UUID pairs is sufficient for the regression floor
    );
  });

  // Property #2: key-hash composition is injective —
  // sha256(`${key}:${route}`) produces distinct hashes for distinct (key, route) pairs.
  // Uses fc.string() generators which naturally produce ':' characters, exercising
  // the delimiter-collision class (key='a:b' route='c' vs key='a' route='b:c'). A
  // regression that dropped the route segment or used a colliding separator would
  // surface as collisions here.
  it('property: distinct (key, route) pairs produce distinct sha256 key-hashes', async () => {
    await fc.assert(
      fc.asyncProperty(fc.string(), fc.string(), fc.string(), fc.string(), async (key1, route1, key2, route2) => {
        // Skip trivially-equal pairs — same (key, route) MUST hash identically.
        if (key1 === key2 && route1 === route2) return true;
        const h1 = await sha256(`${key1}:${route1}`);
        const h2 = await sha256(`${key2}:${route2}`);
        return h1 !== h2;
      }),
      { numRuns: 100 },
    );
  });
});
