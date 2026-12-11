// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * ENTROPY_MODE and the URL path rules, through the real 12-phase pipeline.
 *
 * - The entropy scan blocks only when ENTROPY_MODE is exactly "ENFORCE". Any other value,
 *   or unset, records the hit on the request's log row and lets the request through.
 * - A correctly percent-encoded non-ASCII URL path is ordinary traffic and passes. Raw
 *   non-ASCII in the path or query, and percent-encoded control characters, are refused.
 *
 * The harness mirrors tests/scorecard/accuracy.scorecard.test.ts (runCase): the pipeline
 * runs with DNS and the upstream mocked, on an env whose ENTROPY_MODE is overridden per call.
 */

import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_HMAC_SECRET,
  TEST_IP,
  HIGH_ENTROPY_PAYLOAD,
  clearKvForKey,
} from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';
import { runGatewayPipeline } from '../../src/mcp/gateway/pipeline';
import type { GatewayContext } from '../../src/mcp/gateway/context';
import { generateId } from '../../src/lib/crypto';
import { DEFAULTS } from '../../src/lib/constants';
import { parseSession } from '../../src/types';
import { isKeyPaused } from '../../src/lib/db/keys';
import { ERR } from '../../src/mcp/utils/errors';

const CF_DOH = 'https://cloudflare-dns.com';
const GOOGLE_DOH = 'https://dns.google';
const PUBLIC_IP = '93.184.216.34';
const HOST = 'external.example.com';

interface Run {
  isError: boolean;
  code: string | null;
  rows: { outcome: string; rationale: string | null }[];
  queueSends: { trigger_type: string }[];
  paused: boolean;
}

function mockNetwork(url: string): void {
  const u = new URL(url);
  const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: PUBLIC_IP }] });
  const empty = JSON.stringify({ Status: 0, Answer: [] });
  const byName = new RegExp(`name=${encodeURIComponent(u.hostname).replace(/\./g, '\\.')}(&|$)`);
  for (const origin of [CF_DOH, GOOGLE_DOH]) {
    fetchMock.get(origin).intercept({ path: byName }).reply(200, answer);
    fetchMock.get(origin).intercept({ path: byName }).reply(200, empty);
  }
  fetchMock
    .get(u.origin)
    .intercept({ path: () => true })
    .reply(200, '{"ok":true}');
}

/**
 * Runs one request through the pipeline. `entropyMode` is set as given (including the
 * empty string); `undefined` means the binding is unset, the shipped default.
 * `primeAutoPause` fills the 60-second entropy auto-pause counter to its threshold, so a
 * counted entropy block would pause the key and an uncounted hit leaves it live.
 */
async function run(
  req: { url: string; mthd?: 'GET' | 'POST'; body?: string },
  entropyMode: string | undefined,
  primeAutoPause = false,
): Promise<Run> {
  const mthd = req.mthd ?? 'GET';
  mockNetwork(req.url);
  if (primeAutoPause) {
    const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`ent:${TEST_KEY_ID}`));
    for (let i = 0; i < 2; i++) await stub.checkWindow(60, 2);
  }

  const sessToken = '00000000-0000-4000-a000-0000000000e1';
  const nonce = '00000000-0000-4000-b000-0000000000e1';
  await env.SESSIONS.put(
    `sess:${sessToken}`,
    JSON.stringify({
      key_id: TEST_KEY_ID,
      user_id: TEST_USER_ID,
      risk_score: 0,
      created_at: fixtureNowMs(),
      nonce,
      bound_ip: TEST_IP,
      dry_run: false,
    }),
    { expirationTtl: 1800 },
  );

  const ts = fixtureNowSec();
  const cat = 'entropy-mode';
  const sig = await buildSig(req.url, mthd, req.body, undefined, TEST_HMAC_SECRET, nonce, ts, cat, '');
  const args = {
    url: req.url,
    mthd,
    cat,
    sig,
    ts,
    sess_token: sessToken,
    preflight: false,
    ...(req.body !== undefined ? { body: req.body } : {}),
  };

  // Bindings are read through the prototype; ENTROPY_MODE and the queue are overridden.
  const queueSends: { trigger_type: string }[] = [];
  const typedEnv = Object.create(env as object) as GatewayContext['env'];
  Object.defineProperty(typedEnv, 'ENTROPY_MODE', { value: entropyMode, enumerable: true });
  Object.defineProperty(typedEnv, 'NOTIFICATIONS_QUEUE', {
    value: { send: vi.fn(async (m: { trigger_type: string }) => void queueSends.push(m)) },
    enumerable: true,
  });
  const now = fixtureNowMs();
  const ctx = createExecutionContext();
  const gctx: GatewayContext = {
    env: typedEnv,
    ip: TEST_IP,
    ctx,
    now,
    hourBucket: Math.floor(now / 3600000),
    logId: generateId(),
    rawPurgeAt: now + DEFAULTS.LOG_RAW_TTL_DAYS * 86_400_000,
    retainUntil: now + DEFAULTS.LOG_RETAIN_DAYS * 86_400_000,
    args,
    session: parseSession(await typedEnv.SESSIONS.get(`sess:${sessToken}`)),
    urlForHash: req.url,
    domainHash: '',
    logIndex: 0,
    dryRunFaults: [],
    creditFailSafe: false,
    creditRefunded: false,
    gatewayHeaders: {},
    cachedUrlHash: null,
    cachedIpHash: null,
    cachedUserIdHash: null,
    cachedSessTokenHash: null,
    sigValid: false,
    rl: null,
    entropyAllowlist: null,
    honeytokenDomain: null,
    urlObj: null,
    resolvedIp: null,
    creditCost: 0,
    deductResult: null,
    spendCheck: { allowed: true, remaining: undefined },
    proxyRes: null,
    timings: {},
  };

  const result = await runGatewayPipeline(gctx);
  await waitOnExecutionContext(ctx);

  let code: string | null = null;
  if (result.isError) {
    code = (JSON.parse(result.content[0]?.text ?? '{}') as { code?: string }).code ?? 'UNKNOWN';
  }
  const { results } = await env.DB.prepare(
    'SELECT outcome, rationale FROM request_logs WHERE key_id = ? ORDER BY created_at, id',
  )
    .bind(TEST_KEY_ID)
    .all<{ outcome: string; rationale: string | null }>();
  return {
    isError: !!result.isError,
    code,
    rows: results,
    queueSends,
    paused: await isKeyPaused(env.DB, TEST_KEY_ID),
  };
}

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`ent:${TEST_KEY_ID}`))._resetForTest();
  fetchMock.deactivate(); // also drops interceptors left by the previous case
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

const HIGH_ENTROPY_REQUEST = {
  url: `https://${HOST}/upload`,
  mthd: 'POST' as const,
  body: JSON.stringify({ note: HIGH_ENTROPY_PAYLOAD }),
};

describe('ENTROPY_MODE', () => {
  it('unset: a high-entropy body is allowed, logged once as DRY_RUN_BLOCKED, with no auto-pause count and no notification [@security]', async () => {
    const r = await run(HIGH_ENTROPY_REQUEST, undefined, true);
    expect(r.isError).toBe(false);
    expect(r.rows).toHaveLength(1);
    expect(r.rows[0]!.outcome).toBe('DRY_RUN_BLOCKED');
    expect(r.rows[0]!.rationale).toMatch(/^entropy_violation:/);
    // The counter was primed to its threshold: a counted hit would have paused the key.
    expect(r.paused).toBe(false);
    expect(r.queueSends).toHaveLength(0);
  });

  it('ENFORCE: the same body is refused with ENTROPY_BLOCKED, the counter counts and a notification is queued [@security]', async () => {
    const r = await run(HIGH_ENTROPY_REQUEST, 'ENFORCE', true);
    expect(r.isError).toBe(true);
    expect(r.code).toBe(ERR.ENTROPY_BLOCKED);
    expect(r.rows).toHaveLength(1);
    expect(r.rows[0]!.outcome).toBe('BLOCKED');
    expect(r.rows[0]!.rationale).toMatch(/^entropy_violation:/);
    // Positive control for the two observations used in the monitor test above.
    expect(r.paused).toBe(true);
    expect(r.queueSends.map((m) => m.trigger_type)).toEqual(['ENTROPY_BLOCKED']);
  });

  it.each(['enforce', 'on', 'true', '1', ' ENFORCE', 'ENFORCE ', ''])(
    'value %j is monitor, not enforce: only the exact string "ENFORCE" blocks [@security]',
    async (mode) => {
      const r = await run(HIGH_ENTROPY_REQUEST, mode, true);
      expect(r.isError).toBe(false);
      expect(r.rows).toHaveLength(1);
      expect(r.rows[0]!.outcome).toBe('DRY_RUN_BLOCKED');
      expect(r.paused).toBe(false);
      expect(r.queueSends).toHaveLength(0);
    },
  );
});

describe('URL path and query rules', () => {
  it('allows a correctly percent-encoded non-ASCII path', async () => {
    const r = await run({ url: `https://${HOST}/caf%C3%A9` }, undefined);
    expect(r.isError).toBe(false);
    expect(r.code).toBeNull();
  });

  it('allows a correctly percent-encoded non-ASCII query', async () => {
    const r = await run({ url: `https://${HOST}/search?q=%E4%BD%A0%E5%A5%BD` }, undefined);
    expect(r.isError).toBe(false);
  });

  it('refuses raw non-ASCII in the path with INVALID_URL and the unicode_path_blocked rule [@security]', async () => {
    const r = await run({ url: `https://${HOST}/café` }, undefined);
    expect(r.isError).toBe(true);
    expect(r.code).toBe(ERR.INVALID_URL);
    expect(r.rows).toHaveLength(1);
    expect(r.rows[0]!.outcome).toBe('BLOCKED');
    expect(r.rows[0]!.rationale).toBe('unicode_path_blocked');
  });

  it('refuses raw non-ASCII in the query with INVALID_URL [@security]', async () => {
    const r = await run({ url: `https://${HOST}/search?q=café` }, undefined);
    expect(r.isError).toBe(true);
    expect(r.code).toBe(ERR.INVALID_URL);
    expect(r.rows[0]!.rationale).toBe('unicode_path_blocked');
  });

  it.each([
    ['%00', `https://${HOST}/a%00b`],
    ['%0d%0a', `https://${HOST}/a%0d%0ab`],
    ['%7f', `https://${HOST}/a%7Fb`],
    ['%0A in the query', `https://${HOST}/a?q=x%0Ay`],
  ])('refuses a percent-encoded control character (%s) with INVALID_URL [@security]', async (_name, url) => {
    const r = await run({ url }, undefined);
    expect(r.isError).toBe(true);
    expect(r.code).toBe(ERR.INVALID_URL);
    expect(r.rows).toHaveLength(1);
    expect(r.rows[0]!.rationale).toBe('unicode_path_blocked');
  });

  it('allows raw non-ASCII that is only in the fragment (never sent upstream)', async () => {
    const r = await run({ url: `https://${HOST}/page#café` }, undefined);
    expect(r.isError).toBe(false);
  });

  it('allows an IDN host with an ASCII path', async () => {
    const r = await run({ url: 'https://münchen.example.com/about' }, undefined);
    expect(r.isError).toBe(false);
  });
});
