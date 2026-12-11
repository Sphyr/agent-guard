// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Child keys (migration 0051, lib/key-lineage.ts): a key issued under a parent can
 * only be narrower, a paused ancestor stops every descendant, and every signed
 * record names the key's owner and card.
 *
 * Every gateway case runs a real audit_sess handshake and then the real sphyr_net
 * tool and 12-phase pipeline (DNS and the upstream mocked). Links are made through
 * the real admin tool admin_set_key_lineage. Real timers: audit_sess pads each
 * handshake to a constant time with setTimeout.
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
import { pauseKey, updateKeyFlags } from '../../src/lib/db/keys';
import { RECORD_V3_FIELDS, verifyActionRecord, type SignedActionRecord } from '../../src/lib/records';
import {
  KEY_LINEAGE_MAX_DEPTH,
  allowlistEntryCovered,
  resolveLineage,
  uncoveredEntries,
} from '../../src/lib/key-lineage';
import { verifyRecordLocally } from '../../sdk/ts/verify';
import type { Env } from '../../src/types';

const CF_DOH = 'https://cloudflare-dns.com';
const HOST_A = 'a.lineage.example';
const HOST_B = 'b.lineage.example';
const ROOT = 'key_lineage_root';
const CHILD = 'key_lineage_child';
const GRAND = 'key_lineage_grand';
const OWNER = 'payments-team';
const FP_ROOT = `sha256:${'a'.repeat(64)}`;
const FP_CHILD = `sha256:${'b'.repeat(64)}`;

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

async function seedKeyRow(keyId: string): Promise<void> {
  await seedConsoleKeyWithHmac(keyId, TEST_USER_ID, TEST_HMAC_SECRET, keyId);
}

async function setFlags(keyId: string, patch: Parameters<typeof updateKeyFlags>[2]): Promise<void> {
  const stmt = await updateKeyFlags((env as unknown as Env).DB, keyId, patch, 'test');
  await stmt!.run();
}

async function link(args: Record<string, unknown>): Promise<{ isError: boolean; body: Body }> {
  const tools = createMultiToolExtractor(registerKeyTools, testEnv());
  const result = await tools['admin_set_key_lineage']!(args);
  return { isError: result.isError === true, body: parse(result) };
}

async function resetGuards(keyIds: string[]): Promise<void> {
  const ns = (env as unknown as Env).SESSION_GUARD;
  const names = [`ip_audit:${TEST_IP}`, `gn_ip:${TEST_IP}`];
  for (const k of keyIds) names.push(k, `ent:${k}`, `hmac:${k}`, `gn_agent:agent-${k}`);
  for (const n of names) await ns.get(ns.idFromName(n))._resetForTest();
}

/** Real audit_sess handshake for `keyId`. Returns the session or the refusal body. */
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

async function storedSession(sessToken: string): Promise<Record<string, unknown>> {
  const raw = await (env as unknown as Env).SESSIONS.get(`sess:${sessToken}`);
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
async function request(sess: { sess_token: string; nonce: string }, host: string, forwards: boolean): Promise<Body> {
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
    'req-lineage',
  );
  const result = await handler({ url, mthd: 'GET', cat: 'test', sig, ts, sess_token: sess.sess_token, trace_id: '' });
  await waitOnExecutionContext(ctx);
  return parse(result);
}

async function session(keyId: string): Promise<{ sess_token: string; nonce: string }> {
  const s = await handshake(keyId);
  if (!s.ok) throw new Error(`handshake for ${keyId} refused: ${JSON.stringify(s.body)}`);
  return s;
}

async function verified(record: SignedActionRecord): Promise<boolean> {
  return verifyActionRecord(spkiB64, record.sig, record.payload);
}

/** Root may reach A and B; child issued under it with only A. */
async function rootAndChild(): Promise<void> {
  await setFlags(ROOT, { destination_allowlist: JSON.stringify([HOST_A, HOST_B]) });
  const made = await link({
    target_key_id: CHILD,
    parent_key_id: ROOT,
    destination_allowlist: [HOST_A],
  });
  expect(made.isError).toBe(false);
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
  // D1 rows and the shared KV/DO fixtures (CI guard); then every KV entry the
  // three lineage keys left behind, since clearKvForKey only scopes TEST_KEY_ID.
  await resetTestState();
  const kv = (env as unknown as Env).SESSIONS;
  const all = await kv.list();
  await Promise.all(all.keys.map((k) => kv.delete(k.name)));
  await seedUser(TEST_USER_ID, 10.0);
  for (const k of [ROOT, CHILD, GRAND]) await seedKeyRow(k);
});

afterAll(() => {
  fetchMock.deactivate();
});

// ─── Pure rules ───────────────────────────────────────────────────────────────

describe('allowlist coverage rules', () => {
  it('an exact host is covered by an equal entry or a wildcard above it, nothing else', () => {
    expect(allowlistEntryCovered('a.x.com', ['a.x.com'])).toBe(true);
    expect(allowlistEntryCovered('a.x.com', ['*.x.com'])).toBe(true);
    expect(allowlistEntryCovered('x.com', ['*.x.com'])).toBe(false);
    expect(allowlistEntryCovered('a.x.com', ['b.x.com'])).toBe(false);
  });

  it('a wildcard is covered only by an equal or wider wildcard', () => {
    expect(allowlistEntryCovered('*.x.com', ['*.x.com'])).toBe(true);
    expect(allowlistEntryCovered('*.a.x.com', ['*.x.com'])).toBe(true);
    expect(allowlistEntryCovered('*.x.com', ['*.a.x.com'])).toBe(false);
    expect(allowlistEntryCovered('*.x.com', ['a.x.com', 'b.x.com'])).toBe(false);
    expect(allowlistEntryCovered('*.evilx.com', ['*.x.com'])).toBe(false);
  });

  it('uncoveredEntries lists exactly the entries the parent lacks', () => {
    expect(uncoveredEntries(['a.x.com', 'b.y.com', '*.x.com'], ['*.x.com'])).toEqual(['b.y.com']);
  });

  it('a root key keeps its own settings unchanged', () => {
    const self = {
      destination_allowlist: JSON.stringify([HOST_A]),
      destination_allowlist_mode: 'MONITOR' as const,
      dry_run: true,
      owner: null,
    };
    expect(resolveLineage(self, [])).toEqual({ ...self, dropped: [] });
  });
});

// ─── Proofs, through the real pipeline ───────────────────────────────────────

describe('child keys through the real pipeline [@security]', () => {
  it('a key with no parent behaves as before: no lineage fields, its own allowlist', async () => {
    await setFlags(ROOT, { destination_allowlist: JSON.stringify([HOST_A]) });
    const s = await session(ROOT);
    const stored = await storedSession(s.sess_token);
    for (const field of ['lineage', 'owner', 'card_fingerprint']) expect(stored).not.toHaveProperty(field);
    expect(stored.destination_allowlist).toBe(JSON.stringify([HOST_A]));
    const allowed = await request(s, HOST_A, true);
    expect(allowed.error).toBeUndefined();
    expect(allowed.status).toBe(200);
    const refused = await request(s, HOST_B, false);
    expect(refused.code).toBe('DESTINATION_NOT_ALLOWED');
  }, 15_000);

  it('a child is refused a host its parent may reach but did not grant it', async () => {
    await rootAndChild();
    const s = await session(CHILD);
    const refused = await request(s, HOST_B, false);
    expect(refused.code).toBe('DESTINATION_NOT_ALLOWED');
    const allowed = await request(s, HOST_A, true);
    expect(allowed.error).toBeUndefined();
    expect(allowed.status).toBe(200);
    // The parent itself still reaches B.
    const parent = await session(ROOT);
    const parentB = await request(parent, HOST_B, true);
    expect(parentB.status).toBe(200);
  }, 20_000);

  it('creating a child with a host the parent lacks is refused, and nothing is written', async () => {
    await setFlags(ROOT, { destination_allowlist: JSON.stringify([HOST_A]) });
    const refused = await link({ target_key_id: CHILD, parent_key_id: ROOT, destination_allowlist: [HOST_A, HOST_B] });
    expect(refused.isError).toBe(true);
    expect(refused.body.code).toBe('CHILD_WIDER_THAN_PARENT');
    expect(refused.body.error).toContain(HOST_B);
    const row = await (env as unknown as Env).DB.prepare(
      'SELECT parent_key_id, destination_allowlist FROM key_flags WHERE key_id = ?',
    )
      .bind(CHILD)
      .first<{ parent_key_id: string | null; destination_allowlist: string | null }>();
    expect(row).toBeNull();

    // No allowlist at all under a parent that has one is wider too (fail closed).
    const none = await link({ target_key_id: CHILD, parent_key_id: ROOT });
    expect(none.isError).toBe(true);
    expect(none.body.code).toBe('CHILD_WIDER_THAN_PARENT');

    // A wildcard is wider than the exact host under it.
    const wild = await link({
      target_key_id: CHILD,
      parent_key_id: ROOT,
      destination_allowlist: ['*.lineage.example'],
    });
    expect(wild.body.code).toBe('CHILD_WIDER_THAN_PARENT');
  });

  it('a grandchild cannot regain what its parent lost', async () => {
    await rootAndChild();
    // Through the admin route: refused against the child (A only), although the root has B.
    const refused = await link({ target_key_id: GRAND, parent_key_id: CHILD, destination_allowlist: [HOST_A, HOST_B] });
    expect(refused.isError).toBe(true);
    expect(refused.body.code).toBe('CHILD_WIDER_THAN_PARENT');
    expect(refused.body.error).toContain(CHILD);

    // Linked narrow, then widened behind the route's back (a direct flags write):
    // the session cuts it back to what every ancestor covers.
    const made = await link({ target_key_id: GRAND, parent_key_id: CHILD, destination_allowlist: [HOST_A] });
    expect(made.isError).toBe(false);
    await setFlags(GRAND, { destination_allowlist: JSON.stringify([HOST_A, HOST_B]) });
    const s = await session(GRAND);
    expect((await storedSession(s.sess_token)).destination_allowlist).toBe(JSON.stringify([HOST_A]));
    const regained = await request(s, HOST_B, false);
    expect(regained.code).toBe('DESTINATION_NOT_ALLOWED');
    const kept = await request(s, HOST_A, true);
    expect(kept.status).toBe(200);
  }, 20_000);

  it("narrowing the parent after the child exists takes effect on the child's next session", async () => {
    await setFlags(ROOT, { destination_allowlist: JSON.stringify([HOST_A, HOST_B]) });
    expect(
      (await link({ target_key_id: CHILD, parent_key_id: ROOT, destination_allowlist: [HOST_A, HOST_B] })).isError,
    ).toBe(false);
    const before = await session(CHILD);
    expect((await request(before, HOST_B, true)).status).toBe(200);

    await setFlags(ROOT, { destination_allowlist: JSON.stringify([HOST_A]) });
    const after = await session(CHILD);
    const refused = await request(after, HOST_B, false);
    expect(refused.code).toBe('DESTINATION_NOT_ALLOWED');
    expect((await request(after, HOST_A, true)).status).toBe(200);
  }, 20_000);

  it("a child in MONITOR mode cannot relax its parent's enforced allowlist", async () => {
    await rootAndChild();
    await setFlags(CHILD, { destination_allowlist_mode: 'MONITOR', dry_run: true });
    const s = await session(CHILD);
    const stored = await storedSession(s.sess_token);
    expect(stored).not.toHaveProperty('destination_allowlist_mode');
    expect(stored).not.toHaveProperty('dry_run');
    expect((await request(s, HOST_B, false)).code).toBe('DESTINATION_NOT_ALLOWED');
  }, 15_000);

  it('pausing the parent refuses the child and the grandchild, each with a signed record naming the paused ancestor', async () => {
    await rootAndChild();
    expect((await link({ target_key_id: GRAND, parent_key_id: CHILD, destination_allowlist: [HOST_A] })).isError).toBe(
      false,
    );
    const child = await session(CHILD);
    const grand = await session(GRAND);
    expect((await storedSession(grand.sess_token)).lineage).toEqual([CHILD, ROOT]);

    const e = env as unknown as Env;
    await pauseKey(e.DB, e.SESSIONS, ROOT, TEST_USER_ID, 'test', 'lineage test');

    const refusals: Array<[string, Body]> = [
      [CHILD, await request(child, HOST_A, false)],
      [GRAND, await request(grand, HOST_A, false)],
    ];
    expect(refusals).toHaveLength(2);
    for (const [keyId, body] of refusals) {
      expect(body.code).toBe('KEY_PAUSED');
      const record = body.record as SignedActionRecord;
      expect(record.payload).toMatchObject({
        v: 3,
        outcome: 'REFUSED',
        rule: 'KEY_PAUSED',
        key_id: keyId,
        ancestor_key_id: ROOT,
      });
      expect(await verified(record)).toBe(true);
    }

    // A new session for a descendant is refused at the handshake too.
    const fresh = await handshake(GRAND);
    expect(fresh.ok).toBe(false);
    if (!fresh.ok) expect(fresh.body.code).toBe('KEY_PAUSED');
  }, 20_000);

  it('every record carries the owner and the card fingerprint', async () => {
    await setFlags(ROOT, { destination_allowlist: JSON.stringify([HOST_A, HOST_B]) });
    expect(
      (await link({ target_key_id: ROOT, parent_key_id: null, owner: OWNER, card_fingerprint: FP_ROOT })).isError,
    ).toBe(false);
    // The child names no owner of its own: it inherits the root's.
    const made = await link({
      target_key_id: CHILD,
      parent_key_id: ROOT,
      destination_allowlist: [HOST_A],
      card_fingerprint: FP_CHILD,
    });
    expect(made.isError).toBe(false);
    expect(made.body.inherited_owner).toBe(OWNER);

    const rootSess = await session(ROOT);
    const childSess = await session(CHILD);
    const cases: Array<[string, string, Body]> = [
      [ROOT, FP_ROOT, await request(rootSess, HOST_A, true)],
      [ROOT, FP_ROOT, await request(rootSess, 'not-listed.example', false)],
      [CHILD, FP_CHILD, await request(childSess, HOST_A, true)],
      [CHILD, FP_CHILD, await request(childSess, HOST_B, false)],
    ];
    expect(cases).toHaveLength(4);
    const outcomes: string[] = [];
    const seqs: unknown[] = [];
    for (const [keyId, fp, body] of cases) {
      const record = body.record as SignedActionRecord;
      expect(record).toBeDefined();
      const p = record.payload as unknown as Record<string, unknown>;
      expect(Object.keys(p).sort()).toEqual([...RECORD_V3_FIELDS]);
      seqs.push(p.seq);
      expect(p).toMatchObject({ v: 3, key_id: keyId, owner: OWNER, card_fingerprint: fp, ancestor_key_id: null });
      expect(await verified(record)).toBe(true);
      expect(await verifyRecordLocally(record as never, { trustedPublicKey: spkiB64 })).toEqual({ valid: true });
      outcomes.push(p.outcome as string);
    }
    expect(outcomes).toEqual(['ALLOWED', 'REFUSED', 'ALLOWED', 'REFUSED']);
    // Each session numbers its own records from 1 (record v3).
    expect(seqs).toEqual([1, 2, 1, 2]);
  }, 20_000);
});

describe('chain limits and refusals [@security]', () => {
  async function chain(length: number): Promise<string[]> {
    const ids = Array.from({ length }, (_, i) => `key_chain_${i}`);
    for (const id of ids) await seedKeyRow(id);
    // Written directly so the gateway's own walk is what is tested.
    for (let i = 1; i < ids.length; i++) await setFlags(ids[i]!, { parent_key_id: ids[i - 1]! });
    return ids;
  }

  it(`a key with ${KEY_LINEAGE_MAX_DEPTH} ancestors gets a session; one more is refused`, async () => {
    const ids = await chain(KEY_LINEAGE_MAX_DEPTH + 2);
    const deepestAllowed = ids[KEY_LINEAGE_MAX_DEPTH]!;
    const ok = await handshake(deepestAllowed);
    expect(ok.ok).toBe(true);
    if (ok.ok) expect((await storedSession(ok.sess_token)).lineage).toHaveLength(KEY_LINEAGE_MAX_DEPTH);
    const tooDeep = await handshake(ids[KEY_LINEAGE_MAX_DEPTH + 1]!);
    expect(tooDeep.ok).toBe(false);
    if (!tooDeep.ok) {
      expect(tooDeep.body.code).toBe('AUTH_FAILED');
      expect(JSON.stringify(tooDeep.body.remediation)).toContain('depth_exceeded');
    }
  }, 15_000);

  it('the admin route allows a link at the limit and refuses one deeper', async () => {
    const ids = await chain(KEY_LINEAGE_MAX_DEPTH + 1);
    // Under ids[7] the child has exactly 8 ancestors: allowed.
    const atLimit = await link({
      target_key_id: CHILD,
      parent_key_id: ids[KEY_LINEAGE_MAX_DEPTH - 1]!,
      destination_allowlist: [],
    });
    expect(atLimit.isError).toBe(false);
    // Under ids[8] it would have 9: refused.
    const refused = await link({
      target_key_id: GRAND,
      parent_key_id: ids[KEY_LINEAGE_MAX_DEPTH]!,
      destination_allowlist: [],
    });
    expect(refused.isError).toBe(true);
    expect(refused.body.code).toBe('LINEAGE_INVALID');
    expect(refused.body.error).toContain('depth_exceeded');
  });

  it('a cycle is refused at the session', async () => {
    await setFlags(ROOT, { parent_key_id: CHILD });
    await setFlags(CHILD, { parent_key_id: ROOT });
    const s = await handshake(CHILD);
    expect(s.ok).toBe(false);
    if (!s.ok) expect(JSON.stringify(s.body.remediation)).toContain('cycle');
  }, 10_000);

  it('a revoked parent refuses the child session', async () => {
    await rootAndChild();
    await (env as unknown as Env).DB.prepare("UPDATE console_keys SET revoked_at = '2026-01-01' WHERE key_id = ?")
      .bind(ROOT)
      .run();
    const s = await handshake(CHILD);
    expect(s.ok).toBe(false);
    if (!s.ok) {
      expect(s.body.code).toBe('AUTH_FAILED');
      expect(JSON.stringify(s.body.remediation)).toContain('ancestor_revoked');
    }
  }, 10_000);

  it('a parent is set once: re-parenting is refused', async () => {
    await rootAndChild();
    const moved = await link({ target_key_id: CHILD, parent_key_id: GRAND, destination_allowlist: [HOST_A] });
    expect(moved.isError).toBe(true);
    expect(moved.body.code).toBe('LINEAGE_IMMUTABLE');
  });

  it('a malformed lineage in a stored session invalidates the session instead of dropping the check', async () => {
    await rootAndChild();
    const s = await session(CHILD);
    const kv = (env as unknown as Env).SESSIONS;
    const stored = await storedSession(s.sess_token);
    // A string where an array belongs: parseSession must reject it, not drop it.
    stored.lineage = 'key_lineage_root';
    await kv.put(`sess:${s.sess_token}`, JSON.stringify(stored));
    const body = await request(s, HOST_A, false);
    expect(body.code).toBe('SESS_INVALID');
  }, 10_000);
});
