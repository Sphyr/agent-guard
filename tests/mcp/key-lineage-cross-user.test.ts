// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Key lineage never crosses users. A key can only be issued under a key of the same
 * user (console_keys.user_id):
 *
 *  - the admin route admin_set_key_lineage refuses a cross-user parent
 *    (LINEAGE_CROSS_USER) and writes nothing;
 *  - a cross-user row already in key_flags (written before that check existed, or
 *    around it) is never followed: the child's session is refused with
 *    LINEAGE_CROSS_USER, so no pause, budget, allowlist or registered value of the
 *    other user's key reaches it, and the parent's descendant walk neither lists nor
 *    touches it, so a pause, a revoke (console response included) or a registered
 *    value on the parent stays within its own user.
 *
 * Every case drives the real code: admin tools, a real audit_sess handshake, the
 * real sphyr_net pipeline, the real emergency_stop tool and the real console
 * DELETE /keys/:keyId route. Cross-user rows are written straight into key_flags,
 * as only pre-existing data can hold one.
 */

import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createMultiToolExtractor, createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { registerAuditSessTool } from '../../src/mcp/tools/audit_sess';
import { registerKeyTools } from '../../src/mcp/tools/admin/keys';
import { registerRegisteredSecretTools } from '../../src/mcp/tools/admin/registered-secrets';
import { registerEmergencyStopTool } from '../../src/mcp/tools/emergency_stop';
import consoleRouter from '../../src/routes/console';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { TEST_USER_ID, TEST_HMAC_SECRET, TEST_IP } from '../helpers/fixtures';
import { buildHandshakeSig, buildSig } from '../helpers/hmac';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';
import { toolkit } from '../scorecard/generators';
import { _resetHmacSecretCacheForTesting } from '../../src/lib/crypto';
import { isKeyPaused, setKeySpendLimit, updateKeyFlags } from '../../src/lib/db/keys';
import { loadAncestors, loadDescendants } from '../../src/lib/key-lineage';
import { verifyCancellation, type SignedCancellation } from '../../src/lib/cancellation';
import { ERR } from '../../src/mcp/utils/errors';
import type { Env } from '../../src/types';

const CF_DOH = 'https://cloudflare-dns.com';
const HOST = 'svc.crossuser.example';
const USER_A = TEST_USER_ID;
const USER_B = 'user_test_cross_b';
const A_ROOT = 'key_xuser_a_root';
const A_CHILD = 'key_xuser_a_child';
const B_KEY = 'key_xuser_b_key';
const B_GRAND = 'key_xuser_b_grand';
const CONSOLE_SESSION = 'xuser-console-sess-001';

// Key-shaped value from a seeded generator (hard rule 9): no real credential.
const { gen } = toolkit(20261211);
const SECRET = `sk_live_${gen('base62', 32)}`;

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
    RECEIPTS_FOR_ALLOWED: 'true',
  };
}

function parse(result: ToolResult): Body {
  return JSON.parse(result.content[0]!.text) as Body;
}

async function adminTool(name: string, args: Record<string, unknown>): Promise<{ isError: boolean; body: Body }> {
  const tools = createMultiToolExtractor((server, env2) => {
    registerKeyTools(server, env2);
    registerRegisteredSecretTools(server, env2);
  }, testEnv());
  const result = await tools[name]!(args);
  return { isError: result.isError === true, body: parse(result) };
}

/** A cross-user link as only pre-existing data can hold one: written straight into key_flags. */
async function writeLinkDirectly(child: string, parent: string): Promise<void> {
  const stmt = await updateKeyFlags(e().DB, child, { parent_key_id: parent }, 'test');
  await stmt!.run();
}

async function storedParent(keyId: string): Promise<string | null> {
  const row = await e()
    .DB.prepare('SELECT parent_key_id FROM key_flags WHERE key_id = ?')
    .bind(keyId)
    .first<{ parent_key_id: string | null }>();
  return row?.parent_key_id ?? null;
}

async function resetGuards(keyIds: string[]): Promise<void> {
  const ns = e().SESSION_GUARD;
  const names = [`ip_audit:${TEST_IP}`, `gn_ip:${TEST_IP}`, `console:keys:${USER_A}`];
  for (const k of keyIds) names.push(k, `ent:${k}`, `hmac:${k}`, `gn_agent:agent-${k}`);
  for (const n of names) await ns.get(ns.idFromName(n))._resetForTest();
}

async function handshake(keyId: string): Promise<{ ok: true; sess: Sess } | { ok: false; body: Body }> {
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
  if (result.isError) return { ok: false, body };
  return { ok: true, sess: { sess_token: body.sess_token as string, nonce: body.nonce as string } };
}

async function session(keyId: string): Promise<Sess> {
  const s = await handshake(keyId);
  if (!s.ok) throw new Error(`handshake for ${keyId} refused: ${JSON.stringify(s.body)}`);
  return s.sess;
}

/** The session is refused with LINEAGE_CROSS_USER, pointing at no cancellation of the other user. */
function expectCrossUserRefusal(s: { ok: true; sess: Sess } | { ok: false; body: Body }): void {
  expect(s.ok).toBe(false);
  if (s.ok) return;
  expect(s.body.code).toBe(ERR.LINEAGE_CROSS_USER);
  expect(s.body.error).toBe('This key is linked to a parent key of a different user.');
  expect(s.body).not.toHaveProperty('cancellation_id');
}

function mockForward(host: string): void {
  const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
  const empty = JSON.stringify({ Status: 0, Answer: [] });
  const byName = { path: new RegExp(`dns-query.*name=${encodeURIComponent(host)}`) };
  fetchMock.get(CF_DOH).intercept(byName).reply(200, answer);
  fetchMock.get(CF_DOH).intercept(byName).reply(200, empty);
  fetchMock.get(`https://${host}`).intercept({ path: /.*/ }).reply(200, '{"ok":true}');
}

/** One sphyr_net GET on a real session, forwarded (DNS and upstream mocked). */
async function request(sess: Sess): Promise<Body> {
  mockForward(HOST);
  const url = `https://${HOST}/item/${++pathCounter}`;
  const ts = fixtureNowSec();
  const sig = await buildSig(url, 'GET', undefined, undefined, TEST_HMAC_SECRET, sess.nonce, ts, 'test', '');
  const ctx = createExecutionContext();
  const handler = createToolExtractor<Record<string, unknown>, ToolResult>(
    registerSphyrNetTool,
    testEnv(),
    TEST_IP,
    ctx,
    'req-xuser',
  );
  const result = await handler({ url, mthd: 'GET', cat: 'test', sig, ts, sess_token: sess.sess_token, trace_id: '' });
  await waitOnExecutionContext(ctx);
  return parse(result);
}

async function emergencyStop(keyId: string): Promise<SignedCancellation> {
  const tools = createMultiToolExtractor(registerEmergencyStopTool, testEnv(), TEST_IP);
  const result = await tools['emergency_stop']!({
    target: 'key',
    target_key_id: keyId,
    reason: 'test',
    action: 'pause',
  });
  expect(result.isError).not.toBe(true);
  return parse(result).cancellation as SignedCancellation;
}

/** Real console DELETE /keys/:keyId as user A. Returns the raw response text and its JSON. */
async function consoleRevokeAsA(keyId: string): Promise<{ text: string; body: Body }> {
  await e().SESSIONS.put(
    `console:session:${CONSOLE_SESSION}`,
    JSON.stringify({
      user_id: USER_A,
      github_id: 4243,
      github_login: 'xuser-a',
      created_at: fixtureNowMs(),
      last_seen: fixtureNowMs(),
    }),
  );
  const res = await consoleRouter.fetch(
    new Request(`http://localhost/keys/${keyId}`, {
      method: 'DELETE',
      headers: { Cookie: `console_session=${CONSOLE_SESSION}`, Origin: 'https://console.sphyr.io' },
    }),
    testEnv(),
  );
  expect(res.status).toBe(200);
  const text = await res.text();
  return { text, body: JSON.parse(text) as Body };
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
  // D1 rows and the shared KV/DO fixtures (CI guard), then every KV entry these keys
  // left behind, since clearKvForKey only scopes TEST_KEY_ID.
  await resetTestState();
  const kv = e().SESSIONS;
  const all = await kv.list();
  await Promise.all(all.keys.map((k) => kv.delete(k.name)));
  await seedUser(USER_A, 100.0);
  await seedUser(USER_B, 100.0);
  for (const k of [A_ROOT, A_CHILD]) await seedConsoleKeyWithHmac(k, USER_A, TEST_HMAC_SECRET, k);
  for (const k of [B_KEY, B_GRAND]) await seedConsoleKeyWithHmac(k, USER_B, TEST_HMAC_SECRET, k);
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('admin_set_key_lineage refuses a parent of another user [@security]', () => {
  it("refuses user B's key under user A's key with LINEAGE_CROSS_USER and writes nothing", async () => {
    const r = await adminTool('admin_set_key_lineage', {
      target_key_id: B_KEY,
      parent_key_id: A_ROOT,
      owner: 'team-b',
      card_fingerprint: `sha256:${'c'.repeat(64)}`,
    });
    expect(r.isError).toBe(true);
    expect(r.body.code).toBe('LINEAGE_CROSS_USER');
    expect(r.body.error).toBe(
      `Refused: key_id '${B_KEY}' and parent '${A_ROOT}' belong to different users. A key can only be issued under a key of the same user.`,
    );
    const row = await e().DB.prepare('SELECT key_id FROM key_flags WHERE key_id = ?').bind(B_KEY).first();
    expect(row).toBeNull();
  });

  it("refuses user A's key under user B's key the same way (the check is symmetric)", async () => {
    const r = await adminTool('admin_set_key_lineage', { target_key_id: A_CHILD, parent_key_id: B_KEY });
    expect(r.isError).toBe(true);
    expect(r.body.code).toBe('LINEAGE_CROSS_USER');
    expect(await storedParent(A_CHILD)).toBeNull();
  });

  it('refuses re-confirming a cross-user link already stored (a pre-existing row is not grandfathered)', async () => {
    await writeLinkDirectly(B_KEY, A_ROOT);
    const r = await adminTool('admin_set_key_lineage', { target_key_id: B_KEY, parent_key_id: A_ROOT, owner: 'x' });
    expect(r.isError).toBe(true);
    expect(r.body.code).toBe('LINEAGE_CROSS_USER');
    const row = await e().DB.prepare('SELECT owner FROM key_flags WHERE key_id = ?').bind(B_KEY).first();
    expect(row).toEqual({ owner: null });
  });

  it('still links two keys of the same user', async () => {
    const r = await adminTool('admin_set_key_lineage', { target_key_id: A_CHILD, parent_key_id: A_ROOT });
    expect(r.isError).toBe(false);
    expect(r.body.status).toBe('KEY_LINEAGE_SET');
    expect(await storedParent(A_CHILD)).toBe(A_ROOT);
    expect((await handshake(A_CHILD)).ok).toBe(true);
  }, 20_000);
});

describe('a pre-existing cross-user row is never followed [@security]', () => {
  it('the ancestor walk stops at the first key of another user, at any hop', async () => {
    await writeLinkDirectly(B_KEY, A_ROOT);
    await writeLinkDirectly(B_GRAND, B_KEY);
    expect(await loadAncestors(e().DB, B_KEY, A_ROOT)).toEqual({ ok: false, reason: 'cross_user', key_id: A_ROOT });
    // Second hop: B_GRAND -> B_KEY is same-user, B_KEY -> A_ROOT is not.
    expect(await loadAncestors(e().DB, B_GRAND, B_KEY)).toEqual({ ok: false, reason: 'cross_user', key_id: A_ROOT });
    // A same-user chain still loads.
    await writeLinkDirectly(A_CHILD, A_ROOT);
    const same = await loadAncestors(e().DB, A_CHILD, A_ROOT);
    expect(same.ok).toBe(true);
    if (same.ok) expect(same.ancestors.map((a) => a.key_id)).toEqual([A_ROOT]);
  });

  it("the child's session is refused with LINEAGE_CROSS_USER, at the first hop and further down", async () => {
    await writeLinkDirectly(B_KEY, A_ROOT);
    await writeLinkDirectly(B_GRAND, B_KEY);
    expectCrossUserRefusal(await handshake(B_KEY));
    expectCrossUserRefusal(await handshake(B_GRAND));
    // The parent itself is unaffected.
    expect((await handshake(A_ROOT)).ok).toBe(true);
  }, 30_000);

  it("A's pause or revoke does not reach B's key through the row, and leaks no cancellation of A", async () => {
    await writeLinkDirectly(B_KEY, A_ROOT);
    const c = await emergencyStop(A_ROOT);
    expect(JSON.parse(c.payload.descendants)).toEqual([]);
    expect(await isKeyPaused(e().DB, B_KEY)).toBe(false);
    // Not KEY_PAUSED naming A's cancellation: the link itself is refused.
    expectCrossUserRefusal(await handshake(B_KEY));

    await consoleRevokeAsA(A_ROOT);
    // Not AUTH_FAILED with A's cancellation id (ancestor_revoked): the user check comes first.
    expectCrossUserRefusal(await handshake(B_KEY));
  }, 30_000);

  it("A's spend cap and allowlist do not reach B's key: no session, so nothing is charged or inherited", async () => {
    await writeLinkDirectly(B_KEY, A_ROOT);
    await setKeySpendLimit(e().DB, A_ROOT, 10, 'test');
    const stmt = await updateKeyFlags(e().DB, A_ROOT, { destination_allowlist: JSON.stringify([HOST]) }, 'test');
    await stmt!.run();
    expectCrossUserRefusal(await handshake(B_KEY));
    const used = await e()
      .DB.prepare('SELECT spend_used_credits FROM key_flags WHERE key_id = ?')
      .bind(A_ROOT)
      .first<{ spend_used_credits: number }>();
    expect(used).toEqual({ spend_used_credits: 0 });
    // Control: A's own same-user child (inside A's allowlist) is charged to A's cap through the chain.
    await writeLinkDirectly(A_CHILD, A_ROOT);
    const own = await updateKeyFlags(e().DB, A_CHILD, { destination_allowlist: JSON.stringify([HOST]) }, 'test');
    await own!.run();
    const body = await request(await session(A_CHILD));
    expect(body.status).toBe(200);
    const after = await e()
      .DB.prepare('SELECT spend_used_credits FROM key_flags WHERE key_id = ?')
      .bind(A_ROOT)
      .first<{ spend_used_credits: number }>();
    expect(after!.spend_used_credits).toBeGreaterThan(0);
  }, 30_000);

  it("the descendant walk neither lists nor goes below another user's key", async () => {
    await writeLinkDirectly(A_CHILD, A_ROOT);
    await writeLinkDirectly(B_KEY, A_ROOT);
    await writeLinkDirectly(B_GRAND, B_KEY);
    expect(await loadDescendants(e().DB, A_ROOT)).toEqual([A_CHILD]);
    // From B's side the walk is B's own: B_GRAND is B's key under B's key.
    expect(await loadDescendants(e().DB, B_KEY)).toEqual([B_GRAND]);
  });

  it("A registering a value on its key drops only A's sessions, never B's", async () => {
    await writeLinkDirectly(A_CHILD, A_ROOT);
    // B_KEY starts its session as a root key, then the cross-user row appears.
    const bSess = await session(B_KEY);
    await writeLinkDirectly(B_KEY, A_ROOT);
    const r = await adminTool('admin_register_secret', { target_key_id: A_ROOT, label: 'a-only', value: SECRET });
    expect(r.isError).toBe(false);
    expect(r.body.keys_affected).toBe(2);
    expect(await e().SESSIONS.get(`sess:${bSess.sess_token}`)).not.toBeNull();
  }, 30_000);
});

describe('console revoke never lists key ids of another user [@security]', () => {
  it("user A revoking its key gets a cancellation listing only A's keys, even with B's keys linked underneath", async () => {
    await writeLinkDirectly(A_CHILD, A_ROOT);
    await writeLinkDirectly(B_KEY, A_ROOT);
    await writeLinkDirectly(B_GRAND, B_KEY);

    const { text, body } = await consoleRevokeAsA(A_ROOT);
    expect(body.ok).toBe(true);
    const c = body.cancellation as SignedCancellation;
    expect(c.payload).toMatchObject({ action: 'revoke', key_id: A_ROOT, descendant_count: 1, by: 'console' });
    expect(JSON.parse(c.payload.descendants)).toEqual([A_CHILD]);
    expect(await verifyCancellation(spkiB64, c.sig, c.payload)).toBe(true);
    // Nowhere in the response: not in the list, the count, or any other field.
    expect(text).toContain(A_CHILD);
    expect(text).not.toContain(B_KEY);
    expect(text).not.toContain(B_GRAND);
    // And B's keys were not paused by A's revoke.
    expect(await isKeyPaused(e().DB, B_KEY)).toBe(false);
    expect(await isKeyPaused(e().DB, B_GRAND)).toBe(false);
  }, 20_000);
});
