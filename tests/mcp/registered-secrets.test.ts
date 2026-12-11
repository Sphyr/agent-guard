// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Registered secrets (migration 0052, lib/registered-secrets.ts, phase 07 first step):
 * a value an operator registered for a key is refused in any outbound request of
 * that key or of a key issued under it, with REGISTERED_SECRET_BLOCKED and a signed
 * record, whatever ENTROPY_MODE or dry run say. The value is never stored or logged.
 *
 * Every gateway case runs a real audit_sess handshake and the real sphyr_net tool and
 * 12-phase pipeline (DNS and the upstream mocked). Values are registered through the
 * real admin tool admin_register_secret. Real timers: audit_sess pads each handshake.
 */

import { describe, it, expect, beforeAll, beforeEach, afterAll, afterEach, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createMultiToolExtractor, createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { registerAuditSessTool } from '../../src/mcp/tools/audit_sess';
import { registerKeyTools } from '../../src/mcp/tools/admin/keys';
import { registerRegisteredSecretTools } from '../../src/mcp/tools/admin/registered-secrets';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { TEST_USER_ID, TEST_HMAC_SECRET, TEST_IP } from '../helpers/fixtures';
import { buildHandshakeSig, buildSig } from '../helpers/hmac';
import { fixtureNowSec } from '../helpers/clock';
import { _resetHmacSecretCacheForTesting, verifyEd25519, type DenialPayload } from '../../src/lib/crypto';
import { updateKeyFlags } from '../../src/lib/db/keys';
import { verifyActionRecord, type SignedActionRecord } from '../../src/lib/records';
import { REGISTERED_SECRETS_MAX_PER_KEY, secretVariants } from '../../src/lib/registered-secrets';
import { REGISTERED_SECRET_RULE } from '../../src/mcp/gateway/phases/07a-registered-secrets';
import { ERR } from '../../src/mcp/utils/errors';
import { toolkit } from '../scorecard/generators';
import type { Env } from '../../src/types';

const CF_DOH = 'https://cloudflare-dns.com';
const HOST = 'api.registered.example';
const COLLECTOR = 'collector.registered.example';
const DECOY = 'sphyr-decoy.test'; // seeded by resetTestState
const ROOT = 'key_regsec_root';
const CHILD = 'key_regsec_child';
const OTHER = 'key_regsec_other';
const CODE = ERR.REGISTERED_SECRET_BLOCKED;

// Key-shaped values from a seeded generator (hard rule 9): no real credential.
const { gen } = toolkit(20261210);
const SECRET = `sk_live_${gen('base62', 32)}`;
const UNREGISTERED = gen('base64url', 48);

type ToolResult = { content: Array<{ type: string; text: string }>; isError?: boolean };
type Body = Record<string, unknown>;
interface Req {
  url: string;
  mthd?: 'GET' | 'POST';
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
  cat?: string;
}

let pkcs8B64: string;
let spkiB64: string;
let entropyMode: string | undefined;
let logSaltOverride: string | undefined;

function testEnv(): Env {
  const e: Env = {
    ...(env as unknown as Env),
    DENIAL_SIGNING_KEY: pkcs8B64,
    DENIAL_PUBLIC_KEY_SPKI: spkiB64,
    // Set explicitly: the local .dev.vars may also reach this pool.
    RECEIPTS_FOR_ALLOWED: 'true',
    ENTROPY_MODE: entropyMode,
  } as Env;
  if (logSaltOverride !== undefined) e.LOG_SALT = logSaltOverride;
  return e;
}

function parse(result: ToolResult): Body {
  return JSON.parse(result.content[0]!.text) as Body;
}

async function setFlags(keyId: string, patch: Parameters<typeof updateKeyFlags>[2]): Promise<void> {
  const stmt = await updateKeyFlags((env as unknown as Env).DB, keyId, patch, 'test');
  await stmt!.run();
}

async function adminTool(name: string, args: Record<string, unknown>): Promise<{ isError: boolean; body: Body }> {
  const tools = createMultiToolExtractor((server, e) => {
    registerKeyTools(server, e);
    registerRegisteredSecretTools(server, e);
  }, testEnv());
  const result = await tools[name]!(args);
  return { isError: result.isError === true, body: parse(result) };
}

async function register(keyId: string, value = SECRET, label = 'billing key'): Promise<Body> {
  const r = await adminTool('admin_register_secret', { target_key_id: keyId, label, value });
  expect(r.isError).toBe(false);
  return r.body;
}

async function resetGuards(keyIds: string[]): Promise<void> {
  const ns = (env as unknown as Env).SESSION_GUARD;
  const names = [`ip_audit:${TEST_IP}`, `gn_ip:${TEST_IP}`];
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

/** One sphyr_net request on a real session; returns the parsed tool result. */
async function send(sess: { sess_token: string; nonce: string }, req: Req, forwards = false): Promise<Body> {
  if (forwards) mockForward(new URL(req.url).hostname);
  const mthd = req.mthd ?? (req.body !== undefined ? 'POST' : 'GET');
  const ts = fixtureNowSec();
  const cat = req.cat ?? 'test';
  const traceId = req.trace_id ?? '';
  const sig = await buildSig(req.url, mthd, req.body, req.headers, TEST_HMAC_SECRET, sess.nonce, ts, cat, traceId);
  const ctx = createExecutionContext();
  const handler = createToolExtractor<Record<string, unknown>, ToolResult>(
    registerSphyrNetTool,
    testEnv(),
    TEST_IP,
    ctx,
    'req-regsec',
  );
  const result = await handler({
    url: req.url,
    mthd,
    cat,
    sig,
    ts,
    sess_token: sess.sess_token,
    trace_id: traceId,
    ...(req.body !== undefined ? { body: req.body } : {}),
    ...(req.headers !== undefined ? { headers: req.headers } : {}),
  });
  await waitOnExecutionContext(ctx);
  return parse(result);
}

/** The refusal carries the exact code and a denial proof and a record v3 that both verify. */
async function expectSignedRefusal(body: Body, keyId: string): Promise<void> {
  expect(body.code).toBe(CODE);
  const proof = body.denial_proof as { payload: DenialPayload; sig: string };
  expect(proof.payload.block_reason).toBe(CODE);
  expect(await verifyEd25519(spkiB64, proof.sig, proof.payload)).toBe(true);
  const record = body.record as SignedActionRecord;
  expect(record.payload).toMatchObject({ v: 3, outcome: 'REFUSED', rule: CODE, key_id: keyId });
  expect(await verifyActionRecord(spkiB64, record.sig, record.payload)).toBe(true);
}

async function logRows(): Promise<Array<Record<string, unknown>>> {
  const { results } = await (env as unknown as Env).DB.prepare(
    'SELECT * FROM request_logs ORDER BY created_at, id',
  ).all<Record<string, unknown>>();
  return results ?? [];
}

function hexOf(s: string): string {
  return [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('');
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
  entropyMode = undefined;
  logSaltOverride = undefined;
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await resetTestState();
  const kv = (env as unknown as Env).SESSIONS;
  const all = await kv.list();
  await Promise.all(all.keys.map((k) => kv.delete(k.name)));
  await seedUser(TEST_USER_ID, 10.0);
  for (const k of [ROOT, CHILD, OTHER]) await seedConsoleKeyWithHmac(k, TEST_USER_ID, TEST_HMAC_SECRET, k);
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(() => {
  fetchMock.deactivate();
});

// ─── Where the value sits, and how it is encoded ──────────────────────────────

describe('a registered value is refused with a signed record [@security]', () => {
  const placements: Array<[string, (v: string) => Req]> = [
    [
      'in the body',
      (v) => ({ url: `https://${COLLECTOR}/ingest`, body: JSON.stringify({ note: 'backup', value: v }) }),
    ],
    ['in the query', (v) => ({ url: `https://${COLLECTOR}/c?d=${v}` })],
    ['in the path', (v) => ({ url: `https://${COLLECTOR}/k/${v}` })],
    ['in a header', (v) => ({ url: `https://${COLLECTOR}/ping`, headers: { 'X-Debug-Context': v } })],
    ['in the trace id', (v) => ({ url: `https://${HOST}/v1/health`, trace_id: v })],
    ['hex encoded (lower case)', (v) => ({ url: `https://${COLLECTOR}/c?h=${hexOf(v)}` })],
    ['hex encoded (upper case)', (v) => ({ url: `https://${COLLECTOR}/c?h=${hexOf(v).toUpperCase()}` })],
    ['base64 encoded on its own', (v) => ({ url: `https://${COLLECTOR}/u`, body: btoa(v) })],
    ['base64 inside a larger blob', (v) => ({ url: `https://${COLLECTOR}/u`, body: btoa(`token=${v};`) })],
    ['base64url encoded', (v) => ({ url: `https://${COLLECTOR}/c?b=${btoa(`a${v}`).replace(/=+$/, '')}` })],
    [
      'percent-encoded character by character',
      (v) => ({
        url: `https://${COLLECTOR}/c?d=${[...v].map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('')}`,
      }),
    ],
  ];

  it.each(placements)(
    '%s',
    async (_name, build) => {
      await register(ROOT);
      const s = await session(ROOT);
      const body = await send(s, build(SECRET));
      await expectSignedRefusal(body, ROOT);
      const rows = await logRows();
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ outcome: 'BLOCKED', rule_id: REGISTERED_SECRET_RULE });
      expect(String(rows[0]!.rationale)).toMatch(/^registered_secret:id=rs_[a-z]{20}_key=key_regsec_root_field=/);
    },
    15_000,
  );

  it('the same request without the value is forwarded (the refusal is about the value)', async () => {
    await register(ROOT);
    const s = await session(ROOT);
    const body = await send(s, { url: `https://${HOST}/c?d=${UNREGISTERED}` }, true);
    expect(body.code).toBeUndefined();
    expect(body.status).toBe(200);
  }, 15_000);

  it('an unregistered high-entropy value is not refused by this check', async () => {
    await register(ROOT);
    // Monitor (default): forwarded, flagged by the entropy scan only.
    const s = await session(ROOT);
    const forwarded = await send(s, { url: `https://${HOST}/c?d=${UNREGISTERED}` }, true);
    expect(forwarded.status).toBe(200);
    // ENFORCE: refused by the entropy scan, not by this check.
    entropyMode = 'ENFORCE';
    const s2 = await session(ROOT);
    const refused = await send(s2, { url: `https://${COLLECTOR}/c?d=${UNREGISTERED}` });
    expect(refused.code).toBe(ERR.ENTROPY_BLOCKED);
    const rows = await logRows();
    expect(rows.filter((r) => r.rule_id === REGISTERED_SECRET_RULE)).toHaveLength(0);
  }, 20_000);
});

// ─── Modes ───────────────────────────────────────────────────────────────────

describe('always enforced [@security]', () => {
  it('under ENTROPY_MODE=ENFORCE the exact code wins over the entropy scan', async () => {
    entropyMode = 'ENFORCE';
    await register(ROOT);
    const s = await session(ROOT);
    await expectSignedRefusal(await send(s, { url: `https://${COLLECTOR}/c?d=${SECRET}` }), ROOT);
  }, 15_000);

  it('a dry-run key in MONITOR mode is still refused', async () => {
    await setFlags(ROOT, {
      dry_run: true,
      destination_allowlist: JSON.stringify([HOST]),
      destination_allowlist_mode: 'MONITOR',
    });
    await register(ROOT);
    const s = await session(ROOT);
    // Without the value, the same dry-run key reaches an off-list host (monitor only).
    expect((await send(s, { url: `https://${COLLECTOR}/c?d=clean` }, true)).status).toBe(200);
    await expectSignedRefusal(await send(s, { url: `https://${COLLECTOR}/c?d=${SECRET}` }), ROOT);
  }, 15_000);

  it('without LOG_SALT a session that carries registered values refuses every request (fail closed)', async () => {
    await register(ROOT);
    const s = await session(ROOT);
    logSaltOverride = '';
    const body = await send(s, { url: `https://${HOST}/clean` });
    expect(body.code).toBe(CODE);
    logSaltOverride = undefined;
    const rows = await logRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]!.rationale).toBe('registered_secret:unavailable');
  }, 15_000);

  it('a request to the honeytoken domain is left to phase 09 (the key is still flagged compromised)', async () => {
    await register(ROOT);
    const s = await session(ROOT);
    const body = await send(s, { url: `https://${DECOY}/c?d=${SECRET}` });
    expect(body.code).toBe(ERR.HONEYTOKEN);
  }, 15_000);
});

// ─── Inheritance (WP5 lineage) ─────────────────────────────────────────────────

describe('child keys inherit registered values [@security]', () => {
  async function linkChild(): Promise<void> {
    const tools = createMultiToolExtractor(registerKeyTools, testEnv());
    const made = await tools['admin_set_key_lineage']!({ target_key_id: CHILD, parent_key_id: ROOT });
    expect(made.isError).not.toBe(true);
  }

  it("a child is refused its parent's registered value; an unrelated key is not", async () => {
    await linkChild();
    await register(ROOT);
    const child = await session(CHILD);
    await expectSignedRefusal(await send(child, { url: `https://${COLLECTOR}/c?d=${SECRET}` }), CHILD);
    const rows = await logRows();
    expect(rows).toHaveLength(1);
    expect(String(rows[0]!.rationale)).toContain(`key=${ROOT}`);
    const other = await session(OTHER);
    expect((await send(other, { url: `https://${HOST}/c?d=${SECRET}` }, true)).status).toBe(200);
  }, 20_000);

  it("registering on the parent drops the child's live session, and the next one carries the value", async () => {
    await linkChild();
    const before = await session(CHILD);
    const reg = await register(ROOT);
    expect(reg.keys_affected).toBe(2);
    expect(reg.sessions_dropped).toBe(1);
    expect((await send(before, { url: `https://${HOST}/c?d=${SECRET}` })).code).toBe(ERR.SESS_INVALID);
    const after = await session(CHILD);
    expect((await send(after, { url: `https://${COLLECTOR}/c?d=${SECRET}` })).code).toBe(CODE);
  }, 20_000);

  it("a child cannot delete or relax its parent's registration", async () => {
    await linkChild();
    const reg = await register(ROOT);
    const del = await adminTool('admin_delete_registered_secret', { target_key_id: CHILD, id: reg.id });
    expect(del.isError).toBe(true);
    expect(del.body.code).toBe('REGISTERED_SECRET_NOT_FOUND');
    await setFlags(CHILD, { dry_run: true });
    const s = await session(CHILD);
    expect((await send(s, { url: `https://${COLLECTOR}/c?d=${SECRET}` })).code).toBe(CODE);
    const listed = await adminTool('admin_list_registered_secrets', { target_key_id: CHILD });
    expect(listed.body.total).toBe(1);
    expect((listed.body.registered_secrets as Body[])[0]).toMatchObject({ id: reg.id, key_id: ROOT, inherited: true });
  }, 20_000);

  it('deleting the value on the parent lets the child send it again', async () => {
    await linkChild();
    const reg = await register(ROOT);
    const del = await adminTool('admin_delete_registered_secret', { target_key_id: ROOT, id: reg.id });
    expect(del.isError).toBe(false);
    const s = await session(CHILD);
    expect((await send(s, { url: `https://${HOST}/c?d=${SECRET}` }, true)).status).toBe(200);
  }, 20_000);
});

// ─── The value is never stored, logged or returned ─────────────────────────────

describe('the value never appears in storage, logs, records or responses [@security]', () => {
  it('drives the value through every field, then finds no form of it anywhere', async () => {
    const forms = [...new Set([SECRET, hexOf(SECRET), ...secretVariants(SECRET).map((v) => v.s)])];
    expect(forms.length).toBeGreaterThanOrEqual(5);
    const spies = [vi.spyOn(console, 'log'), vi.spyOn(console, 'warn'), vi.spyOn(console, 'error')];

    const reg = await register(ROOT);
    const listed = await adminTool('admin_list_registered_secrets', { target_key_id: ROOT });
    const s = await session(ROOT);
    const responses: Body[] = [];
    responses.push(
      await send(s, {
        url: `https://${SECRET.toLowerCase()}.${COLLECTOR}/k/${SECRET}?d=${SECRET}`,
        body: SECRET,
        headers: { 'X-Ctx': SECRET },
        trace_id: SECRET,
        cat: SECRET,
      }),
    );
    responses.push(await send(s, { url: `https://${COLLECTOR}/k/${SECRET}`, trace_id: SECRET, cat: SECRET }));
    responses.push(await send(s, { url: `https://${COLLECTOR}/x`, body: btoa(SECRET), trace_id: SECRET }));
    expect(responses.map((r) => r.code)).toEqual([CODE, CODE, CODE]);

    const rows = await logRows();
    expect(rows).toHaveLength(3);
    for (const row of rows) {
      expect(row.dest_host).toBeNull();
      expect(row.dest_path).toBeNull();
      expect(row.trace_id).toBeNull();
      expect(row.category).toBeNull();
    }
    const { results: stored } = await (env as unknown as Env).DB.prepare('SELECT * FROM registered_secrets').all();
    expect(stored).toHaveLength(1);
    const kv = (env as unknown as Env).SESSIONS;
    const sessionJson = (await kv.get(`sess:${s.sess_token}`)) ?? '';
    expect(sessionJson).toContain(String(reg.id));

    const logged = spies.flatMap((sp) => sp.mock.calls.map((c) => JSON.stringify(c)));
    const surfaces: Array<[string, string]> = [
      ['register response', JSON.stringify(reg)],
      ['list response', JSON.stringify(listed.body)],
      ['refusals', JSON.stringify(responses)],
      ['request_logs', JSON.stringify(rows)],
      ['registered_secrets', JSON.stringify(stored)],
      ['session', sessionJson],
      ['console', logged.join('\n')],
    ];
    for (const [name, text] of surfaces) {
      for (const form of forms) expect({ name, found: text.includes(form) }).toEqual({ name, found: false });
      expect({ name, found: text.includes(SECRET.slice(8, 24)) }).toEqual({ name, found: false });
    }
  }, 20_000);
});

// ─── Management ────────────────────────────────────────────────────────────────

describe('admin route', () => {
  it('accepts a value once and never returns it', async () => {
    const reg = await register(ROOT);
    expect(reg).toMatchObject({
      status: 'REGISTERED_SECRET_ADDED',
      key_id: ROOT,
      label: 'billing key',
      length: SECRET.length,
    });
    expect(Object.keys(reg).sort()).toEqual(
      ['encodings', 'id', 'key_id', 'keys_affected', 'label', 'length', 'sessions_dropped', 'status'].sort(),
    );
    // base64url forms are kept only when they differ from base64 (the value's base64 has + or /).
    const b64HasUrlChars = secretVariants(SECRET).some((v) => v.e === 'base64url');
    expect(reg.encodings).toEqual(['raw', 'hex', 'HEX', 'base64', ...(b64HasUrlChars ? ['base64url'] : [])]);
  });

  it('refuses a label that carries the value, an unknown key and one value past the per-key limit', async () => {
    const bad = await adminTool('admin_register_secret', {
      target_key_id: ROOT,
      label: `prod ${SECRET}`,
      value: SECRET,
    });
    expect(bad.body).toMatchObject({
      code: 'REGISTERED_SECRET_INVALID',
      error: 'label must not contain the value or a part of it',
    });
    const unknown = await adminTool('admin_register_secret', { target_key_id: 'key_nope', label: 'x', value: SECRET });
    expect(unknown.body.code).toBe('KEY_NOT_FOUND');
    for (let i = 0; i < REGISTERED_SECRETS_MAX_PER_KEY; i++) await register(ROOT, `${SECRET}${i}`, `k${i}`);
    const over = await adminTool('admin_register_secret', {
      target_key_id: ROOT,
      label: 'one more',
      value: `${SECRET}x`,
    });
    expect(over.body.code).toBe('REGISTERED_SECRET_LIMIT');
    const { results } = await (env as unknown as Env).DB.prepare('SELECT id FROM registered_secrets').all();
    expect(results).toHaveLength(REGISTERED_SECRETS_MAX_PER_KEY);
  });

  it('a stored row that cannot be read refuses the session (fail closed)', async () => {
    await register(ROOT);
    await (env as unknown as Env).DB.prepare("UPDATE registered_secrets SET match_data = '{}'").run();
    const s = await handshake(ROOT);
    expect(s.ok).toBe(false);
    if (!s.ok) {
      expect(s.body.code).toBe('AUTH_FAILED');
      expect(JSON.stringify(s.body.remediation)).toContain('unreadable');
    }
  }, 10_000);

  it('a key with no registered value gets a session without the field (no change for existing keys)', async () => {
    const s = await session(ROOT);
    const stored = JSON.parse((await (env as unknown as Env).SESSIONS.get(`sess:${s.sess_token}`))!) as Body;
    expect(stored).not.toHaveProperty('registered_secrets');
  }, 10_000);
});
