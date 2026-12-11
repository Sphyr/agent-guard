// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Grants per skill (migration 0055, lib/skill-label.ts). A skill runs under its own
 * child key with its own grants; "skill" is a label on that key, carried in every
 * signed record of the key and in a cancellation of it. No new mechanism: the
 * separation between skills is the child key's own allowlist.
 *
 *  - two skills under one parent: each skill's key reaches its own host and is
 *    refused the other skill's host, and each record names its skill (signed);
 *  - a label on a root key is refused at the admin route (SKILL_ON_ROOT_KEY), and a
 *    label written onto a root key some other way is never signed;
 *  - cross-user lineage rules still hold for a labelled key;
 *  - a cancellation of a labelled key names the skill; a refusal under a paused
 *    parent names both the skill and the ancestor's cancellation;
 *  - run bundles carry the label and refuse one that does not match the records.
 *
 * Every gateway case runs a real audit_sess handshake and then the real sphyr_net
 * tool and pipeline (DNS and the upstream mocked). Links and labels go through the
 * real admin tool admin_set_key_lineage; pauses through the real emergency_stop tool.
 */

import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createMultiToolExtractor, createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { registerAuditSessTool } from '../../src/mcp/tools/audit_sess';
import { registerKeyTools } from '../../src/mcp/tools/admin/keys';
import { registerEmergencyStopTool } from '../../src/mcp/tools/emergency_stop';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { TEST_USER_ID, TEST_HMAC_SECRET, TEST_IP } from '../helpers/fixtures';
import { buildHandshakeSig, buildSig } from '../helpers/hmac';
import { fixtureNowSec } from '../helpers/clock';
import { _resetHmacSecretCacheForTesting } from '../../src/lib/crypto';
import { updateKeyFlags } from '../../src/lib/db/keys';
import { RECORD_V3_FIELDS, verifyActionRecord, type SignedActionRecord } from '../../src/lib/records';
import { cancellationId, verifyCancellation, type SignedCancellation } from '../../src/lib/cancellation';
import { ERR } from '../../src/mcp/utils/errors';
import { verifyCancellationLocally, verifyRecordLocally } from '../../sdk/ts/verify';
import { buildRunBundle, verifyRunBundle } from '../../sdk/ts/run-bundle';
import type { Env } from '../../src/types';

const CF_DOH = 'https://cloudflare-dns.com';
const HOST_A = 'invoices.skills.example';
const HOST_B = 'pdf.skills.example';
const PARENT = 'key_skills_parent';
const KEY_A = 'key_skills_a';
const KEY_B = 'key_skills_b';
const OTHER_USER = 'user_test_skills_other';
const OTHER_KEY = 'key_skills_other_user';
const SKILL_A = 'invoice-reader';
const SKILL_B = 'docs:pdf';
const OWNER = 'payments-team';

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

async function link(args: Record<string, unknown>): Promise<{ isError: boolean; body: Body }> {
  const tools = createMultiToolExtractor(registerKeyTools, testEnv());
  const result = await tools['admin_set_key_lineage']!(args);
  return { isError: result.isError === true, body: parse(result) };
}

async function setFlags(keyId: string, patch: Parameters<typeof updateKeyFlags>[2]): Promise<void> {
  const stmt = await updateKeyFlags(e().DB, keyId, patch, 'test');
  await stmt!.run();
}

async function storedFlags(keyId: string): Promise<{ parent_key_id: string | null; skill: string | null } | null> {
  return e()
    .DB.prepare('SELECT parent_key_id, skill FROM key_flags WHERE key_id = ?')
    .bind(keyId)
    .first<{ parent_key_id: string | null; skill: string | null }>();
}

async function resetGuards(keyIds: string[]): Promise<void> {
  const ns = e().SESSION_GUARD;
  const names = [`ip_audit:${TEST_IP}`, `gn_ip:${TEST_IP}`];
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

async function storedSession(sessToken: string): Promise<Record<string, unknown>> {
  const raw = await e().SESSIONS.get(`sess:${sessToken}`);
  expect(raw).not.toBeNull();
  return JSON.parse(raw!) as Record<string, unknown>;
}

function mockForward(host: string): void {
  const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
  const empty = JSON.stringify({ Status: 0, Answer: [] });
  const byName = { path: new RegExp(`dns-query.*name=${encodeURIComponent(host)}`) };
  fetchMock.get(CF_DOH).intercept(byName).reply(200, answer);
  fetchMock.get(CF_DOH).intercept(byName).reply(200, empty);
  fetchMock.get(`https://${host}`).intercept({ path: /.*/ }).reply(200, '{"ok":true}');
}

/** One sphyr_net GET to `host` on a real session. Mocks DNS and upstream only when `forwards`. */
async function request(sess: Sess, host: string, forwards: boolean): Promise<Body> {
  if (forwards) mockForward(host);
  const url = `https://${host}/item/${++pathCounter}`;
  const ts = fixtureNowSec();
  const sig = await buildSig(url, 'GET', undefined, undefined, TEST_HMAC_SECRET, sess.nonce, ts, 'test', '');
  const ctx = createExecutionContext();
  const handler = createToolExtractor<Record<string, unknown>, ToolResult>(
    registerSphyrNetTool,
    testEnv(),
    TEST_IP,
    ctx,
    'req-skills',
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

function recordOf(body: Body): SignedActionRecord {
  const record = body.record as SignedActionRecord | undefined;
  expect(record).toBeDefined();
  return record!;
}

async function verified(record: SignedActionRecord): Promise<boolean> {
  return verifyActionRecord(spkiB64, record.sig, record.payload);
}

/** One parent reaching both hosts, and one child key per skill, each granted only its own host. */
async function parentWithTwoSkills(): Promise<void> {
  await setFlags(PARENT, { destination_allowlist: JSON.stringify([HOST_A, HOST_B]), owner: OWNER });
  const a = await link({
    target_key_id: KEY_A,
    parent_key_id: PARENT,
    destination_allowlist: [HOST_A],
    skill: SKILL_A,
  });
  expect(a.isError).toBe(false);
  expect(a.body).toMatchObject({ status: 'KEY_LINEAGE_SET', key_id: KEY_A, parent_key_id: PARENT, skill: SKILL_A });
  const b = await link({
    target_key_id: KEY_B,
    parent_key_id: PARENT,
    destination_allowlist: [HOST_B],
    skill: SKILL_B,
  });
  expect(b.isError).toBe(false);
  expect(b.body.skill).toBe(SKILL_B);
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
  await seedUser(TEST_USER_ID, 100.0);
  await seedUser(OTHER_USER, 100.0);
  for (const k of [PARENT, KEY_A, KEY_B]) await seedConsoleKeyWithHmac(k, TEST_USER_ID, TEST_HMAC_SECRET, k);
  await seedConsoleKeyWithHmac(OTHER_KEY, OTHER_USER, TEST_HMAC_SECRET, OTHER_KEY);
});

afterAll(() => {
  fetchMock.deactivate();
});

// ─── Proofs, through the real pipeline ───────────────────────────────────────

describe('grants per skill through the real pipeline [@security]', () => {
  it("two skills under one parent: each reaches its own host, is refused the other's, and every record names its skill", async () => {
    await parentWithTwoSkills();
    const cases: Array<{ key: string; skill: string; own: string; other: string }> = [
      { key: KEY_A, skill: SKILL_A, own: HOST_A, other: HOST_B },
      { key: KEY_B, skill: SKILL_B, own: HOST_B, other: HOST_A },
    ];
    expect(cases).toHaveLength(2);
    for (const c of cases) {
      const s = await session(c.key);
      expect((await storedSession(s.sess_token)).skill).toBe(c.skill);

      const allowed = await request(s, c.own, true);
      expect(allowed.error).toBeUndefined();
      expect(allowed.status).toBe(200);
      const refused = await request(s, c.other, false);
      expect(refused.code).toBe('DESTINATION_NOT_ALLOWED');

      const records = [recordOf(allowed), recordOf(refused)];
      expect(records).toHaveLength(2);
      expect(records[0]!.payload).toMatchObject({ outcome: 'ALLOWED', rule: null, key_id: c.key, skill: c.skill });
      expect(records[1]!.payload).toMatchObject({
        outcome: 'REFUSED',
        rule: 'DESTINATION_NOT_ALLOWED',
        key_id: c.key,
        skill: c.skill,
        owner: OWNER,
      });
      for (const record of records) {
        // Exactly the v3 fields plus the one optional label: nothing else was added.
        expect(Object.keys(record.payload).sort()).toEqual([...RECORD_V3_FIELDS, 'skill'].sort());
        expect(await verified(record)).toBe(true);
        expect(await verifyRecordLocally(record as never, { trustedPublicKey: spkiB64 })).toEqual({ valid: true });
      }
    }
  }, 30_000);

  it('the skill is signed: moving a record to another skill, or dropping the label, breaks it', async () => {
    await parentWithTwoSkills();
    const s = await session(KEY_A);
    const record = recordOf(await request(s, HOST_B, false));
    expect(record.payload.skill).toBe(SKILL_A);
    expect(await verified(record)).toBe(true);

    const moved = { ...record, payload: { ...record.payload, skill: SKILL_B } };
    expect(await verified(moved)).toBe(false);
    expect(await verifyRecordLocally(moved as never, { trustedPublicKey: spkiB64 })).toEqual({
      valid: false,
      reason: 'SIGNATURE_MISMATCH',
    });
    const { skill: _dropped, ...withoutSkill } = record.payload;
    const stripped = { ...record, payload: withoutSkill };
    expect(await verified(stripped as SignedActionRecord)).toBe(false);
  }, 20_000);

  it('a skill label on a root key is refused at the admin route, and nothing is written', async () => {
    const refused = await link({ target_key_id: PARENT, parent_key_id: null, owner: OWNER, skill: SKILL_A });
    expect(refused.isError).toBe(true);
    expect(refused.body.code).toBe(ERR.SKILL_ON_ROOT_KEY);
    expect(refused.body.error).toBe(
      `Refused: key_id '${PARENT}' has no parent. A skill label is only allowed on a child key: issue a child key for the skill under this key and label that one.`,
    );
    expect(await storedFlags(PARENT)).toBeNull();

    // Clearing a label (null) on a root key is not a label, so it stays allowed.
    const cleared = await link({ target_key_id: PARENT, parent_key_id: null, skill: null });
    expect(cleared.isError).toBe(false);
    expect(cleared.body.skill).toBeNull();
  });

  it('a label that is not a valid skill name is refused with LINEAGE_INVALID, and nothing is written', async () => {
    await setFlags(PARENT, { destination_allowlist: JSON.stringify([HOST_A]) });
    const refused = await link({
      target_key_id: KEY_A,
      parent_key_id: PARENT,
      destination_allowlist: [HOST_A],
      skill: 'has space',
    });
    expect(refused.isError).toBe(true);
    expect(refused.body.code).toBe('LINEAGE_INVALID');
    expect(await storedFlags(KEY_A)).toBeNull();
  });

  it('a label found on a root key (written around the admin route) is never signed into a record', async () => {
    await setFlags(PARENT, { destination_allowlist: JSON.stringify([HOST_A]), skill: SKILL_A });
    expect((await storedFlags(PARENT))?.skill).toBe(SKILL_A);
    const s = await session(PARENT);
    expect(await storedSession(s.sess_token)).not.toHaveProperty('skill');
    const record = recordOf(await request(s, HOST_B, false));
    expect(record.payload).not.toHaveProperty('skill');
    expect(Object.keys(record.payload).sort()).toEqual([...RECORD_V3_FIELDS]);
    expect(await verified(record)).toBe(true);
  }, 15_000);

  it('a child key with no label behaves as before: no skill in its session or records', async () => {
    await setFlags(PARENT, { destination_allowlist: JSON.stringify([HOST_A, HOST_B]) });
    expect((await link({ target_key_id: KEY_A, parent_key_id: PARENT, destination_allowlist: [HOST_A] })).isError).toBe(
      false,
    );
    const s = await session(KEY_A);
    expect(await storedSession(s.sess_token)).not.toHaveProperty('skill');
    const record = recordOf(await request(s, HOST_B, false));
    expect(Object.keys(record.payload).sort()).toEqual([...RECORD_V3_FIELDS]);
    expect(await verified(record)).toBe(true);
  }, 15_000);

  it('cross-user rules still hold for a labelled key', async () => {
    // The admin route refuses another user's key under PARENT, label or not, and writes nothing.
    const refused = await link({ target_key_id: OTHER_KEY, parent_key_id: PARENT, skill: SKILL_A });
    expect(refused.isError).toBe(true);
    expect(refused.body.code).toBe(ERR.LINEAGE_CROSS_USER);
    expect(await storedFlags(OTHER_KEY)).toBeNull();

    // A cross-user link with a label written straight into key_flags is never followed:
    // the session is refused, so the label never reaches a record.
    await setFlags(OTHER_KEY, { parent_key_id: PARENT, skill: SKILL_A });
    const s = await handshake(OTHER_KEY);
    expect(s.ok).toBe(false);
    if (!s.ok) expect(s.body.code).toBe(ERR.LINEAGE_CROSS_USER);
  }, 15_000);
});

describe('cancellations and run bundles name the skill', () => {
  it("a cancellation of a skill's key names the skill; a refusal under a paused parent names both", async () => {
    await parentWithTwoSkills();
    const own = await emergencyStop(KEY_A);
    expect(own.payload).toMatchObject({ type: 'cancellation', key_id: KEY_A, skill: SKILL_A });
    expect(await verifyCancellation(spkiB64, own.sig, own.payload)).toBe(true);
    expect(await cancellationId(own.payload)).toBe(own.cancellation_id);
    expect(await verifyCancellationLocally(own as never, { trustedPublicKey: spkiB64 })).toMatchObject({ valid: true });
    const relabelled = { ...own.payload, skill: SKILL_B };
    expect(await verifyCancellation(spkiB64, own.sig, relabelled)).toBe(false);

    // The parent is a root key: its cancellation has no label, and the other skill's
    // refusal names its own skill, the paused ancestor and that cancellation.
    const b = await session(KEY_B);
    const parent = await emergencyStop(PARENT);
    expect(parent.payload).not.toHaveProperty('skill');
    const refused = await request(b, HOST_B, false);
    expect(refused.code).toBe('KEY_PAUSED');
    const record = recordOf(refused);
    expect(record.payload).toMatchObject({
      outcome: 'REFUSED',
      rule: 'KEY_PAUSED',
      key_id: KEY_B,
      skill: SKILL_B,
      ancestor_key_id: PARENT,
      cancellation_id: parent.cancellation_id,
    });
    expect(await verified(record)).toBe(true);
  }, 30_000);

  it("a run bundle of a skill's session carries the label and refuses a header that does not match it", async () => {
    await parentWithTwoSkills();
    const s = await session(KEY_A);
    const records = [
      recordOf(await request(s, HOST_A, true)),
      recordOf(await request(s, HOST_B, false)),
      recordOf(await request(s, HOST_A, true)),
    ];
    expect(records).toHaveLength(3);
    const bundle = buildRunBundle(records);
    expect(bundle.skill).toBe(SKILL_A);
    const trusted = { k1: spkiB64 };
    const ok = await verifyRunBundle(bundle, trusted);
    expect(ok.valid).toBe(true);
    if (ok.valid) expect(ok.summary).toMatchObject({ keyId: KEY_A, skill: SKILL_A, count: 3, refused: 1 });

    const claimed = await verifyRunBundle({ ...bundle, skill: SKILL_B }, trusted);
    expect(claimed.valid).toBe(false);
    if (!claimed.valid) {
      expect(claimed.problems).toHaveLength(3);
      for (const p of claimed.problems) expect(p).toMatchObject({ reason: 'HEADER_MISMATCH', field: 'skill' });
    }
    const { skill: _s, ...unlabelled } = bundle;
    const dropped = await verifyRunBundle(unlabelled, trusted);
    expect(dropped.valid).toBe(false);
    if (!dropped.valid) expect(dropped.problems[0]).toMatchObject({ reason: 'HEADER_MISMATCH', field: 'skill' });
  }, 30_000);
});
