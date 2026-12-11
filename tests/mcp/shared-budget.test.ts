// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Shared budget across a key chain (WP6, lib/db/keys.ts checkAndDeductChainSpend):
 * a child key's spend counts against its own lifetime cap and every ancestor's, in
 * one all-or-nothing statement; a refund reverses it on the same rows.
 *
 * Every case runs a real audit_sess handshake and then the real sphyr_net tool and
 * 12-phase pipeline (DNS and the upstream mocked). Links are made through the real
 * admin tool admin_set_key_lineage; caps through the real setKeySpendLimit. Real
 * timers: audit_sess pads each handshake to a constant time with setTimeout.
 */

import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createMultiToolExtractor, createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { registerAuditSessTool } from '../../src/mcp/tools/audit_sess';
import { registerKeyTools } from '../../src/mcp/tools/admin/keys';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { TEST_USER_ID, TEST_HMAC_SECRET, TEST_IP } from '../helpers/fixtures';
import { buildHandshakeSig, buildSig } from '../helpers/hmac';
import { fixtureNowSec } from '../helpers/clock';
import { _resetHmacSecretCacheForTesting } from '../../src/lib/crypto';
import { checkAndDeductChainSpend, setKeyHourlyLimit, setKeySpendLimit } from '../../src/lib/db/keys';
import { toMicro } from '../../src/lib/db/credits';
import { ERR } from '../../src/mcp/utils/errors';
import { RECORD_V3_FIELDS, verifyActionRecord, type SignedActionRecord } from '../../src/lib/records';
import type { Env } from '../../src/types';

const CF_DOH = 'https://cloudflare-dns.com';
const ROOT = 'key_budget_root';
const KIDS = ['key_budget_kid_a', 'key_budget_kid_b', 'key_budget_kid_c'] as const;
const GRAND = 'key_budget_grand';
const ALL_KEYS = [ROOT, ...KIDS, GRAND];

type ToolResult = { content: Array<{ type: string; text: string }>; isError?: boolean };
type Body = Record<string, unknown>;
type Sess = { sess_token: string; nonce: string };

let pkcs8B64: string;
let spkiB64: string;
let pathCounter = 0;

function e(): Env {
  return env as unknown as Env;
}

function testEnv(): Env {
  return {
    ...e(),
    DENIAL_SIGNING_KEY: pkcs8B64,
    DENIAL_PUBLIC_KEY_SPKI: spkiB64,
    // Set explicitly: the local .dev.vars may also reach this pool.
    RECEIPTS_FOR_ALLOWED: 'false',
  };
}

function parse(result: ToolResult): Body {
  return JSON.parse(result.content[0]!.text) as Body;
}

async function linkUnder(child: string, parent: string): Promise<void> {
  const tools = createMultiToolExtractor(registerKeyTools, testEnv());
  const result = await tools['admin_set_key_lineage']!({ target_key_id: child, parent_key_id: parent });
  expect(result.isError === true, JSON.stringify(parse(result))).toBe(false);
}

async function capCredits(keyId: string, credits: number | null): Promise<void> {
  await setKeySpendLimit(e().DB, keyId, credits, 'test');
}

async function usedMicro(keyId: string): Promise<number> {
  const row = await e()
    .DB.prepare('SELECT spend_used_credits FROM key_flags WHERE key_id = ?')
    .bind(keyId)
    .first<{ spend_used_credits: number }>();
  expect(row).not.toBeNull();
  return row!.spend_used_credits;
}

async function resetGuards(keyIds: string[]): Promise<void> {
  const ns = e().SESSION_GUARD;
  const names = [`ip_audit:${TEST_IP}`, `gn_ip:${TEST_IP}`];
  for (const k of keyIds) names.push(k, `ent:${k}`, `hmac:${k}`, `gn_agent:agent-${k}`);
  for (const n of names) await ns.get(ns.idFromName(n))._resetForTest();
}

/** Real audit_sess handshake for `keyId`. */
async function session(keyId: string): Promise<Sess> {
  await resetGuards([keyId]);
  const handler = createToolExtractor<
    { key_id: string; agent_id: string; ts: string; client_nonce: string; sig: string },
    ToolResult
  >(registerAuditSessTool, testEnv(), TEST_IP, createExecutionContext());
  const ts = String(fixtureNowSec());
  const clientNonce = crypto.randomUUID();
  const agentId = `agent-${keyId}`;
  const sig = await buildHandshakeSig(keyId, agentId, ts, clientNonce, TEST_HMAC_SECRET);
  const result = await handler({ key_id: keyId, agent_id: agentId, ts, client_nonce: clientNonce, sig });
  const body = parse(result);
  if (result.isError) throw new Error(`handshake for ${keyId} refused: ${JSON.stringify(body)}`);
  return { sess_token: body.sess_token as string, nonce: body.nonce as string };
}

async function storedSession(sessToken: string): Promise<Record<string, unknown>> {
  const raw = await e().SESSIONS.get(`sess:${sessToken}`);
  expect(raw).not.toBeNull();
  return JSON.parse(raw!) as Record<string, unknown>;
}

/** DNS for `host` (A then AAAA) and, unless `upstreamFails`, a 200 upstream. */
function mockHost(host: string, upstreamFails = false): void {
  const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
  const empty = JSON.stringify({ Status: 0, Answer: [] });
  const byName = { path: new RegExp(`dns-query.*name=${encodeURIComponent(host)}`) };
  fetchMock.get(CF_DOH).intercept(byName).reply(200, answer);
  fetchMock.get(CF_DOH).intercept(byName).reply(200, empty);
  const upstream = fetchMock.get(`https://${host}`).intercept({ path: /.*/ });
  if (upstreamFails) upstream.replyWithError('Connection refused');
  else upstream.reply(200, '{"ok":true}');
}

/** One sphyr_net GET on a real session, to its own host so parallel calls cannot share mocks. */
async function request(sess: Sess, opts: { upstreamFails?: boolean } = {}): Promise<Body> {
  const n = ++pathCounter;
  const host = `h${n}.budget.example`;
  mockHost(host, opts.upstreamFails === true);
  const url = `https://${host}/item/${n}`;
  const ts = fixtureNowSec();
  const sig = await buildSig(url, 'GET', undefined, undefined, TEST_HMAC_SECRET, sess.nonce, ts, 'test', '');
  const ctx = createExecutionContext();
  const handler = createToolExtractor<Record<string, unknown>, ToolResult>(
    registerSphyrNetTool,
    testEnv(),
    TEST_IP,
    ctx,
    `req-budget-${n}`,
  );
  const result = await handler({ url, mthd: 'GET', cat: 'test', sig, ts, sess_token: sess.sess_token, trace_id: '' });
  await waitOnExecutionContext(ctx);
  return parse(result);
}

function allowed(body: Body): boolean {
  return body.error === undefined && body.code === undefined && body.status === 200;
}

async function expectBudgetRefusal(body: Body, keyId: string, ancestor: string | null): Promise<void> {
  expect(body.code).toBe(ERR.KEY_BUDGET_EXCEEDED);
  const record = body.record as SignedActionRecord;
  expect(Object.keys(record.payload).sort()).toEqual([...RECORD_V3_FIELDS].sort());
  expect(record.payload).toMatchObject({
    v: 3,
    outcome: 'REFUSED',
    rule: ERR.KEY_BUDGET_EXCEEDED,
    key_id: keyId,
    ancestor_key_id: ancestor,
  });
  expect(await verifyActionRecord(spkiB64, record.sig, record.payload)).toBe(true);
}

beforeAll(async () => {
  await applySchema();
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const b64 = (buf: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  pkcs8B64 = b64((await crypto.subtle.exportKey('pkcs8', kp.privateKey)) as ArrayBuffer);
  spkiB64 = b64((await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer);
});

beforeEach(async () => {
  _resetHmacSecretCacheForTesting();
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  // D1 rows and the shared KV/DO fixtures (CI guard); then every KV entry these
  // keys left behind, since clearKvForKey only scopes TEST_KEY_ID.
  await resetTestState();
  const kv = e().SESSIONS;
  const all = await kv.list();
  await Promise.all(all.keys.map((k) => kv.delete(k.name)));
  // The owner's wallet is far above every cap here, so only the key caps refuse.
  await seedUser(TEST_USER_ID, 100.0);
  for (const k of ALL_KEYS) await seedConsoleKeyWithHmac(k, TEST_USER_ID, TEST_HMAC_SECRET, k);
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('shared budget across a key chain [@security]', () => {
  it("three children under a parent capped at 10: the 11th request from any of them is refused, and the record names the parent's cap", async () => {
    for (const kid of KIDS) await linkUnder(kid, ROOT);
    await capCredits(ROOT, 10);
    const sessions = await Promise.all(KIDS.map((k) => session(k)));
    // The children have no cap of their own; the parent's cap puts the chain on the charge path.
    for (const s of sessions) expect((await storedSession(s.sess_token)).has_spend_limit).toBe(true);

    const outcomes: Body[] = [];
    for (let i = 0; i < 10; i++) outcomes.push(await request(sessions[i % 3]!));
    expect(outcomes).toHaveLength(10);
    for (const body of outcomes) expect(allowed(body), JSON.stringify(body)).toBe(true);

    // 11th from kid_b (i = 10 → index 1), then 12th from kid_a: both refused.
    const eleventh = await request(sessions[1]!);
    await expectBudgetRefusal(eleventh, KIDS[1], ROOT);
    const twelfth = await request(sessions[0]!);
    await expectBudgetRefusal(twelfth, KIDS[0], ROOT);

    // The parent's counter holds the whole subtree's spend; each child's holds its own.
    expect(await usedMicro(ROOT)).toBe(toMicro(10));
    expect(await usedMicro(KIDS[0])).toBe(toMicro(4));
    expect(await usedMicro(KIDS[1])).toBe(toMicro(3));
    expect(await usedMicro(KIDS[2])).toBe(toMicro(3));
  }, 60_000);

  it('N parallel requests against a shared cap of N-1: exactly N-1 are allowed', async () => {
    const N = 6;
    for (const kid of KIDS) await linkUnder(kid, ROOT);
    await capCredits(ROOT, N - 1);
    const sessions = await Promise.all(KIDS.map((k) => session(k)));

    const bodies = await Promise.all(Array.from({ length: N }, (_, i) => request(sessions[i % 3]!)));
    expect(bodies).toHaveLength(N);
    const ok = bodies.filter(allowed);
    const refused = bodies.filter((b) => b.code === ERR.KEY_BUDGET_EXCEEDED);
    expect(ok).toHaveLength(N - 1);
    expect(refused).toHaveLength(1);
    expect((refused[0]!.record as SignedActionRecord).payload.ancestor_key_id).toBe(ROOT);
    // No double charge: the parent was charged exactly once per allowed request, and
    // the children's counters add up to the same.
    expect(await usedMicro(ROOT)).toBe(toMicro(N - 1));
    const kidsTotal = (await Promise.all(KIDS.map((k) => usedMicro(k)))).reduce((a, b) => a + b, 0);
    expect(kidsTotal).toBe(toMicro(N - 1));
  }, 60_000);

  it('20 concurrent chain charges against a cap of 5: exactly 5 succeed, each counter moves 5 times', async () => {
    // The pipeline staggers requests before phase 10, so this drives the charge itself
    // with real overlapping D1 calls: a check-then-charge split across two statements
    // lets all 20 through here (seen in the mutation check).
    await capCredits(ROOT, 5);
    await capCredits(KIDS[0], null);
    const results = await Promise.all(
      Array.from({ length: 20 }, () => checkAndDeductChainSpend(e().DB, [KIDS[0], ROOT], 1, 1)),
    );
    expect(results).toHaveLength(20);
    expect(results.filter((r) => r.allowed)).toHaveLength(5);
    const refused = results.filter((r) => !r.allowed);
    expect(refused).toHaveLength(15);
    for (const r of refused) expect(r).toMatchObject({ reason: 'lifetime', refusedByKeyId: ROOT, remaining: 0 });
    expect(await usedMicro(ROOT)).toBe(toMicro(5));
    expect(await usedMicro(KIDS[0])).toBe(toMicro(5));
  });

  it('a refund on a proxy error restores every row of the chain', async () => {
    // root ← kid_a ← grand; both ancestors capped.
    await linkUnder(KIDS[0], ROOT);
    await linkUnder(GRAND, KIDS[0]);
    await capCredits(ROOT, 10);
    await capCredits(KIDS[0], 10);
    const s = await session(GRAND);
    expect((await storedSession(s.sess_token)).lineage).toEqual([KIDS[0], ROOT]);

    // One forwarded request charges all three rows.
    expect(allowed(await request(s))).toBe(true);
    const chain = [GRAND, KIDS[0], ROOT];
    const charged = await Promise.all(chain.map((k) => usedMicro(k)));
    expect(charged).toEqual([toMicro(1), toMicro(1), toMicro(1)]);

    // The upstream fails: the request is charged, then refunded on all three rows.
    const failed = await request(s, { upstreamFails: true });
    expect(failed.code).toBe(ERR.FETCH_ERROR);
    const after = await Promise.all(chain.map((k) => usedMicro(k)));
    expect(after).toEqual(charged);
  }, 60_000);

  it("a child's own lower cap refuses first, the record names no ancestor, and the parent is not charged", async () => {
    await linkUnder(KIDS[0], ROOT);
    await capCredits(ROOT, 10);
    await capCredits(KIDS[0], 2);
    const s = await session(KIDS[0]);
    expect(allowed(await request(s))).toBe(true);
    expect(allowed(await request(s))).toBe(true);
    await expectBudgetRefusal(await request(s), KIDS[0], null);
    expect(await usedMicro(KIDS[0])).toBe(toMicro(2));
    expect(await usedMicro(ROOT)).toBe(toMicro(2));
  }, 60_000);

  it('a request that fills two caps at once charges both rows (the guard reads the rows before the update)', async () => {
    await linkUnder(KIDS[0], ROOT);
    await capCredits(ROOT, 1);
    await capCredits(KIDS[0], 1);
    const s = await session(KIDS[0]);
    expect(allowed(await request(s))).toBe(true);
    expect(await usedMicro(KIDS[0])).toBe(toMicro(1));
    expect(await usedMicro(ROOT)).toBe(toMicro(1));
    // Both full: the key's own cap is named first.
    await expectBudgetRefusal(await request(s), KIDS[0], null);
  }, 60_000);

  it("an uncapped ancestor adds no limit but the walk continues past it to the root's cap", async () => {
    await linkUnder(KIDS[0], ROOT);
    await linkUnder(GRAND, KIDS[0]);
    await capCredits(ROOT, 1);
    const s = await session(GRAND);
    expect(allowed(await request(s))).toBe(true);
    await expectBudgetRefusal(await request(s), GRAND, ROOT);
    expect(await usedMicro(KIDS[0])).toBe(toMicro(1));
  }, 60_000);

  it("a child's own hourly cap still refuses with HOURLY_BUDGET_EXCEEDED and leaves the chain uncharged", async () => {
    await linkUnder(KIDS[0], ROOT);
    await capCredits(ROOT, 10);
    await setKeyHourlyLimit(e().DB, KIDS[0], 1, 'test');
    const s = await session(KIDS[0]);
    expect(allowed(await request(s))).toBe(true);
    const refused = await request(s);
    expect(refused.code).toBe(ERR.HOURLY_BUDGET_EXCEEDED);
    expect((refused.record as SignedActionRecord).payload.ancestor_key_id).toBeNull();
    expect(await usedMicro(ROOT)).toBe(toMicro(1));
  }, 60_000);

  it('a key with no parent keeps the single-key path: no lineage on the session, its own cap', async () => {
    await capCredits(ROOT, 1);
    const s = await session(ROOT);
    const stored = await storedSession(s.sess_token);
    expect(stored).not.toHaveProperty('lineage');
    expect(stored.has_spend_limit).toBe(true);
    expect(allowed(await request(s))).toBe(true);
    await expectBudgetRefusal(await request(s), ROOT, null);
    expect(await usedMicro(ROOT)).toBe(toMicro(1));
  }, 60_000);
});
