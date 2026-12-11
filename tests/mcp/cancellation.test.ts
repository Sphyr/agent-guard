// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Proof of cancellation (migration 0054, lib/cancellation.ts): pausing or revoking a
 * key signs one record naming the key, the keys issued under it and the time, and
 * every later refusal of that key or of a key issued under it points at the record.
 *
 * Every case drives the real code: keys are linked through admin_set_key_lineage,
 * sessions come from a real audit_sess handshake, requests go through the real
 * sphyr_net tool and pipeline, and the pause or revoke comes from the real
 * emergency_stop tool, the real console DELETE /keys/:keyId route, or a real
 * honeytoken hit (an automatic pause). Real timers: audit_sess pads each handshake.
 */

import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createMultiToolExtractor, createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { registerAuditSessTool } from '../../src/mcp/tools/audit_sess';
import { registerKeyTools } from '../../src/mcp/tools/admin/keys';
import { registerEmergencyStopTool } from '../../src/mcp/tools/emergency_stop';
import consoleRouter from '../../src/routes/console';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { TEST_USER_ID, TEST_HMAC_SECRET, TEST_IP } from '../helpers/fixtures';
import { buildHandshakeSig, buildSig } from '../helpers/hmac';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';
import { _resetHmacSecretCacheForTesting } from '../../src/lib/crypto';
import { verifyActionRecord, type SignedActionRecord } from '../../src/lib/records';
import {
  CANCELLATION_V1_FIELDS,
  cancellationId,
  verifyCancellation,
  type SignedCancellation,
} from '../../src/lib/cancellation';
import { cancellationIdOf, verifyCancellationLocally, verifyRecordLocally } from '../../sdk/ts/verify';
import type { Env } from '../../src/types';

const CF_DOH = 'https://cloudflare-dns.com';
const HOST = 'svc.cancel.example';
const HONEY_URL = 'https://sphyr-decoy.test/canary';
const ROOT = 'key_cancel_root';
const CHILD_1 = 'key_cancel_child_1';
const CHILD_2 = 'key_cancel_child_2';
const LATE = 'key_cancel_late';
const CONSOLE_SESSION = 'cancel-console-sess-001';

type ToolResult = { content: Array<{ type: string; text: string }>; isError?: boolean };
type Body = Record<string, unknown>;

let pkcs8B64: string;
let spkiB64: string;
let pathCounter = 0;

function testEnv(): Env {
  return {
    ...(env as unknown as Env),
    DENIAL_SIGNING_KEY: pkcs8B64,
    DENIAL_PUBLIC_KEY_SPKI: spkiB64,
    // Set explicitly: the local .dev.vars may also reach this pool.
    RECEIPTS_FOR_ALLOWED: 'true',
  };
}

function parse(result: ToolResult): Body {
  return JSON.parse(result.content[0]!.text) as Body;
}

async function link(target: string, parent: string): Promise<void> {
  const tools = createMultiToolExtractor(registerKeyTools, testEnv());
  const result = await tools['admin_set_key_lineage']!({ target_key_id: target, parent_key_id: parent });
  expect(result.isError).not.toBe(true);
}

/** ROOT with two children. No allowlists anywhere, so only the pause can refuse. */
async function rootWithTwoChildren(): Promise<void> {
  await link(CHILD_1, ROOT);
  await link(CHILD_2, ROOT);
}

async function resetGuards(keyIds: string[]): Promise<void> {
  const ns = (env as unknown as Env).SESSION_GUARD;
  const names = [`ip_audit:${TEST_IP}`, `gn_ip:${TEST_IP}`, `console:keys:${TEST_USER_ID}`];
  for (const k of keyIds) names.push(k, `ent:${k}`, `hmac:${k}`, `gn_agent:agent-${k}`);
  for (const n of names) await ns.get(ns.idFromName(n))._resetForTest();
}

async function handshake(
  keyId: string,
): Promise<{ ok: true; sess_token: string; nonce: string } | { ok: false; body: Body }> {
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
  return { ok: true, sess_token: body.sess_token as string, nonce: body.nonce as string };
}

async function session(keyId: string): Promise<{ sess_token: string; nonce: string }> {
  const s = await handshake(keyId);
  if (!s.ok) throw new Error(`handshake for ${keyId} refused: ${JSON.stringify(s.body)}`);
  return s;
}

function mockForward(host: string): void {
  const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
  const empty = JSON.stringify({ Status: 0, Answer: [] });
  const byName = { path: new RegExp(`dns-query.*name=${encodeURIComponent(host)}`) };
  fetchMock.get(CF_DOH).intercept(byName).reply(200, answer);
  fetchMock.get(CF_DOH).intercept(byName).reply(200, empty);
  fetchMock.get(`https://${host}`).intercept({ path: /.*/ }).reply(200, '{"ok":true}');
}

/** One sphyr_net GET on a real session. Mocks DNS and upstream only when `forwards`. */
async function request(
  sess: { sess_token: string; nonce: string },
  forwards: boolean,
  url = `https://${HOST}/item/${++pathCounter}`,
): Promise<Body> {
  if (forwards) mockForward(new URL(url).hostname);
  const ts = fixtureNowSec();
  const sig = await buildSig(url, 'GET', undefined, undefined, TEST_HMAC_SECRET, sess.nonce, ts, 'test', '');
  const ctx = createExecutionContext();
  const handler = createToolExtractor<Record<string, unknown>, ToolResult>(
    registerSphyrNetTool,
    testEnv(),
    TEST_IP,
    ctx,
    'req-cancel',
  );
  const result = await handler({ url, mthd: 'GET', cat: 'test', sig, ts, sess_token: sess.sess_token, trace_id: '' });
  await waitOnExecutionContext(ctx);
  return parse(result);
}

async function emergencyStop(keyId: string, action: 'pause' | 'resume'): Promise<Body> {
  const tools = createMultiToolExtractor(registerEmergencyStopTool, testEnv(), TEST_IP);
  const result = await tools['emergency_stop']!({ target: 'key', target_key_id: keyId, reason: 'test', action });
  expect(result.isError).not.toBe(true);
  return parse(result);
}

async function consoleRevoke(keyId: string): Promise<Body> {
  await (env as unknown as Env).SESSIONS.put(
    `console:session:${CONSOLE_SESSION}`,
    JSON.stringify({
      user_id: TEST_USER_ID,
      github_id: 4242,
      github_login: 'cancel-user',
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
  return res.json<Body>();
}

async function storedCancellations(keyId: string): Promise<Array<{ cancellation_id: string }>> {
  const { results } = await (env as unknown as Env).DB.prepare(
    'SELECT cancellation_id FROM key_cancellations WHERE key_id = ?',
  )
    .bind(keyId)
    .all<{ cancellation_id: string }>();
  return results ?? [];
}

/** Gateway and offline (SDK) verification of a cancellation; returns the SDK's descendant list. */
async function verifiedBoth(c: SignedCancellation): Promise<string[]> {
  expect(await verifyCancellation(spkiB64, c.sig, c.payload)).toBe(true);
  const offline = await verifyCancellationLocally(c, { trustedPublicKey: spkiB64 });
  expect(offline.valid).toBe(true);
  return offline.valid ? offline.descendants : [];
}

/** A refusal that must point at `id`: error body, signed record, and the record verifies. */
async function expectRefusalNaming(
  body: Body,
  id: string,
  keyId: string,
  ancestor: string | null,
  rule = 'KEY_PAUSED',
): Promise<void> {
  expect(body.code).toBe(rule);
  const record = body.record as SignedActionRecord;
  expect(record.payload).toMatchObject({
    v: 3,
    outcome: 'REFUSED',
    rule,
    key_id: keyId,
    ancestor_key_id: ancestor,
    cancellation_id: id,
  });
  expect(await verifyActionRecord(spkiB64, record.sig, record.payload)).toBe(true);
  expect((await verifyRecordLocally(record, { trustedPublicKey: spkiB64 })).valid).toBe(true);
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
  const kv = (env as unknown as Env).SESSIONS;
  const all = await kv.list();
  await Promise.all(all.keys.map((k) => kv.delete(k.name)));
  await seedUser(TEST_USER_ID, 10.0);
  for (const k of [ROOT, CHILD_1, CHILD_2, LATE]) {
    await seedConsoleKeyWithHmac(k, TEST_USER_ID, TEST_HMAC_SECRET, k);
  }
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('pause (emergency_stop)', () => {
  it('pausing a parent with two children signs one cancellation listing both, verifiable offline', async () => {
    await rootWithTwoChildren();
    const result = await emergencyStop(ROOT, 'pause');
    expect(result.status).toBe('KEY_PAUSED');
    const c = result.cancellation as SignedCancellation;

    expect(c.payload).toMatchObject({
      type: 'cancellation',
      v: 1,
      kid: 'k1',
      action: 'pause',
      key_id: ROOT,
      descendant_count: 2,
      by: 'emergency_stop',
    });
    // The time is the moment of the pause.
    const times = await (env as unknown as Env).DB.prepare(
      `SELECT kc.created_at AS created_at, pk.paused_at AS paused_at
         FROM key_cancellations kc JOIN paused_keys pk ON pk.cancellation_id = kc.cancellation_id
        WHERE kc.key_id = ?`,
    )
      .bind(ROOT)
      .first<{ created_at: number; paused_at: number }>();
    expect(c.payload.ts).toBe(Math.floor(times!.created_at / 1000));
    expect(Math.abs(times!.created_at - times!.paused_at)).toBeLessThan(5_000);
    expect(JSON.parse(c.payload.descendants)).toEqual([CHILD_1, CHILD_2]);
    expect(Object.keys(c.payload).sort()).toEqual([...CANCELLATION_V1_FIELDS]);
    expect(await verifiedBoth(c)).toEqual([CHILD_1, CHILD_2]);
    // The id is the hash of the signed payload, computed the same way on both sides.
    expect(c.cancellation_id).toBe(await cancellationId(c.payload));
    expect(c.cancellation_id).toBe(await cancellationIdOf(c.payload as unknown as Record<string, unknown>));

    // Exactly one record, stored and readable through the admin read path.
    expect(await storedCancellations(ROOT)).toEqual([{ cancellation_id: c.cancellation_id }]);
    const tools = createMultiToolExtractor(registerKeyTools, testEnv());
    const read = parse(await tools['admin_get_cancellations']!({ cancellation_id: c.cancellation_id }));
    expect(read.cancellations).toEqual([c]);
    const byKey = parse(await tools['admin_get_cancellations']!({ target_key_id: ROOT }));
    expect(byKey.cancellations).toEqual([c]);
  }, 20_000);

  it("after the pause each child's requests are refused with a record pointing at it, and so is the parent's next session", async () => {
    await rootWithTwoChildren();
    const child1 = await session(CHILD_1);
    const child2 = await session(CHILD_2);
    // Before the pause the children are forwarded and their records point at nothing.
    const before = await request(child1, true);
    expect((before.record as SignedActionRecord).payload).not.toHaveProperty('cancellation_id');

    const id = ((await emergencyStop(ROOT, 'pause')).cancellation as SignedCancellation).cancellation_id;

    const refusals: Array<[string, Body]> = [
      [CHILD_1, await request(child1, false)],
      [CHILD_2, await request(child2, false)],
      [CHILD_1, await request(child1, false)],
    ];
    expect(refusals).toHaveLength(3);
    for (const [keyId, body] of refusals) {
      expect(body.cancellation_id).toBe(id);
      await expectRefusalNaming(body, id, keyId, ROOT);
    }

    // emergency_stop ends the paused key's own sessions; its next session
    // is refused at the handshake, and the refusal names the same cancellation.
    const parent = await handshake(ROOT);
    expect(parent.ok).toBe(false);
    if (!parent.ok) {
      expect(parent.body.code).toBe('KEY_PAUSED');
      expect(parent.body.cancellation_id).toBe(id);
    }
  }, 30_000);

  it("a key issued under the cancelled key afterwards is refused, pointing at the ancestor's cancellation", async () => {
    await rootWithTwoChildren();
    const c = (await emergencyStop(ROOT, 'pause')).cancellation as SignedCancellation;
    await link(LATE, CHILD_1);
    expect(JSON.parse(c.payload.descendants)).not.toContain(LATE);

    const late = await handshake(LATE);
    expect(late.ok).toBe(false);
    if (!late.ok) {
      expect(late.body.code).toBe('KEY_PAUSED');
      expect(late.body.cancellation_id).toBe(c.cancellation_id);
    }
  }, 20_000);

  it('resume keeps the record; requests pass again and their records point at nothing', async () => {
    await rootWithTwoChildren();
    const child = await session(CHILD_1);
    const c = (await emergencyStop(ROOT, 'pause')).cancellation as SignedCancellation;
    expect((await request(child, false)).code).toBe('KEY_PAUSED');

    expect((await emergencyStop(ROOT, 'resume')).status).toBe('KEY_RESUMED');
    const after = await request(child, true);
    expect(after.code).toBeUndefined();
    expect((after.record as SignedActionRecord).payload).not.toHaveProperty('cancellation_id');

    const tools = createMultiToolExtractor(registerKeyTools, testEnv());
    expect(parse(await tools['admin_get_cancellations']!({ target_key_id: ROOT })).cancellations).toEqual([c]);
  }, 30_000);

  it('tampering with any field of the cancellation fails verification', async () => {
    await rootWithTwoChildren();
    const c = (await emergencyStop(ROOT, 'pause')).cancellation as SignedCancellation;
    expect(await verifiedBoth(c)).toHaveLength(2);

    const changes: Record<(typeof CANCELLATION_V1_FIELDS)[number], unknown> = {
      action: 'revoke',
      by: 'console',
      descendant_count: 1,
      descendants: JSON.stringify([CHILD_1]),
      key_id: CHILD_1,
      kid: 'k2',
      ts: c.payload.ts + 1,
      type: 'record',
      v: 2,
    };
    const fields = Object.keys(changes);
    expect(fields).toHaveLength(CANCELLATION_V1_FIELDS.length);
    for (const field of fields) {
      const payload = { ...c.payload, [field]: changes[field as keyof typeof changes] };
      expect(await verifyCancellation(spkiB64, c.sig, payload), field).toBe(false);
      const offline = await verifyCancellationLocally({ ...c, payload }, { trustedPublicKey: spkiB64 });
      expect(offline.valid, field).toBe(false);
    }
    // Dropping one child and fixing the count still breaks the signature.
    const fewer = { ...c.payload, descendants: JSON.stringify([CHILD_2]), descendant_count: 1 };
    expect(await verifyCancellation(spkiB64, c.sig, fewer)).toBe(false);
    expect(await verifyCancellationLocally({ ...c, payload: fewer }, { trustedPublicKey: spkiB64 })).toEqual({
      valid: false,
      reason: 'SIGNATURE_MISMATCH',
    });
    // A wrong id is caught offline.
    const wrongId = { ...c, cancellation_id: `sha256:${'0'.repeat(64)}` };
    expect(await verifyCancellationLocally(wrongId, { trustedPublicKey: spkiB64 })).toEqual({
      valid: false,
      reason: 'ID_MISMATCH',
    });
  }, 20_000);
});

describe('revoke (console DELETE /keys/:keyId)', () => {
  it('revoking a parent signs one cancellation listing both children, and every later request points at it', async () => {
    await rootWithTwoChildren();
    const root = await session(ROOT);
    const child1 = await session(CHILD_1);
    const child2 = await session(CHILD_2);

    const revoked = await consoleRevoke(ROOT);
    expect(revoked.ok).toBe(true);
    const c = revoked.cancellation as SignedCancellation;
    expect(c.payload).toMatchObject({ action: 'revoke', key_id: ROOT, descendant_count: 2, by: 'console' });
    expect(await verifiedBoth(c)).toEqual([CHILD_1, CHILD_2]);
    expect(await storedCancellations(ROOT)).toHaveLength(1);

    // The revoked key's own session is still open; its request is refused with the record.
    await expectRefusalNaming(await request(root, false), c.cancellation_id, ROOT, null);
    await expectRefusalNaming(await request(child1, false), c.cancellation_id, CHILD_1, ROOT);
    await expectRefusalNaming(await request(child2, false), c.cancellation_id, CHILD_2, ROOT);

    // A child's next session is refused (revoked ancestor) and names the record too.
    const fresh = await handshake(CHILD_2);
    expect(fresh.ok).toBe(false);
    if (!fresh.ok) {
      expect(fresh.body.code).toBe('AUTH_FAILED');
      expect(fresh.body.cancellation_id).toBe(c.cancellation_id);
    }
  }, 30_000);
});

describe('automatic pause (honeytoken)', () => {
  it('a honeytoken hit pauses the key with a signed cancellation, and every later request points at it', async () => {
    await rootWithTwoChildren();
    const root = await session(ROOT);
    const child1 = await session(CHILD_1);
    const child2 = await session(CHILD_2);

    const hit = await request(root, false, HONEY_URL);
    expect(hit.code).toBe('HONEYTOKEN');
    const id = ((hit.record as SignedActionRecord).payload.cancellation_id ?? '') as string;
    expect(id).toMatch(/^sha256:[0-9a-f]{64}$/);
    // The refusal that caused the pause already names it.
    await expectRefusalNaming(hit, id, ROOT, null, 'HONEYTOKEN');

    const tools = createMultiToolExtractor(registerKeyTools, testEnv());
    const read = parse(await tools['admin_get_cancellations']!({ cancellation_id: id }));
    const list = read.cancellations as SignedCancellation[];
    expect(list).toHaveLength(1);
    const c = list[0]!;
    expect(c.payload).toMatchObject({ action: 'pause', key_id: ROOT, by: 'honeytoken_auto_revoke' });
    expect(await verifiedBoth(c)).toEqual([CHILD_1, CHILD_2]);

    await expectRefusalNaming(await request(root, false), id, ROOT, null);
    await expectRefusalNaming(await request(child1, false), id, CHILD_1, ROOT);
    await expectRefusalNaming(await request(child2, false), id, CHILD_2, ROOT);
  }, 30_000);
});
