/**
 * app.fetch() end-to-end dispatch smoke test.
 *
 * Unlike extractHandler()-based tests (sphyr_net_hardening, chaos_replay),
 * this file exercises the full HTTP dispatch chain:
 *   Hono /mcp route -> cold-start checks -> rate limiter -> StreamableHTTPServerTransport -> JSON-RPC parse
 *
 * fetchMock is NOT needed here — the malformed body is rejected before any
 * outbound HTTP call (parse fails at the transport layer, before tool dispatch).
 * If future tests in this file need outbound mocking, add the full fetchMock
 * lifecycle from sphyr_net_hardening.test.ts lines 51-73.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_SESS_TOKEN,
  TEST_HMAC_SECRET,
  TEST_IP,
  clearKvForKey,
  seedSession,
} from '../helpers/fixtures';
import * as pipelineModule from '../../src/mcp/gateway/pipeline';
import * as refundModule from '../../src/mcp/gateway/refund';
import { sessionReference, verifyEd25519 } from '../../src/lib/crypto';
import { generateId } from '../../src/lib/crypto';
import type { GatewayContext } from '../../src/mcp/gateway/context';
import type { Env } from '../../src/types';
import { parseSession } from '../../src/types';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { createToolExtractor } from '../helpers/mcp';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await clearKvForKey();
  await seedSession();
});

describe('PIPE-04 — app.fetch() end-to-end dispatch (smoke test)', () => {
  it('routes a malformed JSON body to the MCP transport and returns parse error -32700 [@security]', async () => {
    const req = new Request('http://localhost/mcp', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        // MCP StreamableHTTP transport requires Accept to include both application/json
        // and text/event-stream; without this header the transport returns 406 before
        // reaching JSON parsing. (webStandardStreamableHttp.js lines 377-380)
        Accept: 'application/json, text/event-stream',
      },
      body: 'not-valid-json',
    });
    const ctx = createExecutionContext();
    const res = await app.fetch(req, env, ctx);
    await waitOnExecutionContext(ctx);

    // WebStandardStreamableHTTPServerTransport returns HTTP 400 for JSON parse errors
    // (verified from node_modules/@modelcontextprotocol/sdk/dist/esm/server/webStandardStreamableHttp.js:402)
    expect(res.status).toBe(400);
    const body = (await res.json()) as { jsonrpc: string; error: { code: number; message: string }; id: null };
    expect(body.jsonrpc).toBe('2.0');
    expect(body.error.code).toBe(-32700);
  });
});

// ─── test SPKI constant ────────────────────────────────────────────
//
// A structurally valid Ed25519 SPKI in base64. This is a DIFFERENT value from
// the vitest.config.mts / wrangler.api.toml dev placeholder ("MCowBQYDK2VwAyEA000...").
// Used in tests to assert that public_key in the receipt matches what was injected
// via the env var override — it does NOT correspond to any production signing key.
// hardcoded test keypair; test-key-bleed guard asserts this value
// does not match any production-shape SPKI prefix.
const TEST_SPKI_PUBLIC_KEY = 'MCowBQYDK2VwAyEAffffffffffffffffffffffffffffffffffffffffffffffff';
const TEST_KEY_URL = 'https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub';

// ─── Post-session denial signing tests ──────────────────────────────
//
// These tests call runGatewayPipeline directly with a constructed gctx so that
// DENIAL_SIGNING_KEY can be overridden per-test with a freshly generated keypair
// (giving us both the private and public keys for signature verification).
//
// Phase exit strategy:
//   Post-session (Tests 1, 2, 5): Send invalid HMAC sig ('a'.repeat(64)).
//     Phase 01 passes (current ts). Phase 02 verifies HMAC against seeded secret,
//     sets sigValid=false, returns null. Phase 03 (index 2) sees sigValid=false
//     and returns SIG_INVALID with gctx.session non-null.
//     Gate: i=2, isError=true, session !== null → attachDenialProof fires.
//   Pre-session null-session (Test 3): gctx.session = null.
//     Phase 02 (index 1) returns SESS_INVALID. Gate: i=1 < 2 → no signing.
//   Pre-session timestamp (Test 4): gctx.args.ts set 600s in the past.
//     Phase 01 (index 0) returns SIG_EXPIRED. Gate: i=0 < 2 → no signing.

describe('post-session denial signing', () => {
  let pkcs8B64: string;
  let spkiB64: string;

  beforeAll(async () => {
    // Generate a fresh Ed25519 keypair for this test suite.
    // Using a fresh keypair (not the hardcoded vitest.config.mts key) means we have
    // both private and public keys for sign + verify assertions.
    const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const pkRaw = (await crypto.subtle.exportKey('pkcs8', kp.privateKey)) as ArrayBuffer;
    const spkiRaw = (await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer;
    pkcs8B64 = btoa(String.fromCharCode(...new Uint8Array(pkRaw)));
    spkiB64 = btoa(String.fromCharCode(...new Uint8Array(spkiRaw)));
  });

  // Shared beforeAll for DB schema is handled by the file-level beforeAll above.
  // Per-test beforeEach re-seeds data to avoid cross-test contamination.
  beforeEach(async () => {
    await cleanData();
    await seedUser(TEST_USER_ID, 10.0);
    // Seed console_keys with TEST_HMAC_SECRET so phase 02 can look up the HMAC secret.
    await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
    await clearKvForKey();
    await seedSession();
  });

  /**
   * Helper: build a minimal GatewayContext for pipeline testing.
   * - overrideEnv: partial Env overrides (e.g. { DENIAL_SIGNING_KEY: pkcs8B64 })
   * - sessionOverride: if 'null', pre-sets gctx.session = null; otherwise loads from KV
   * - tsOverride: override args.ts (default: current unix seconds)
   */
  async function buildGctx(
    options: {
      overrideEnv?: Partial<Env>;
      forceNullSession?: boolean;
      tsOverride?: number;
    } = {},
  ): Promise<GatewayContext> {
    const realEnv = env as unknown as Env;
    const mergedEnv: Env = { ...realEnv, ...options.overrideEnv };

    const now = fixtureNowMs();
    const ts = options.tsOverride ?? Math.floor(now / 1000);
    const sess_token = TEST_SESS_TOKEN;

    // Load session from KV (same as sphyr_net.ts does) unless forced null.
    let session = null;
    if (!options.forceNullSession) {
      const rawSession = await realEnv.SESSIONS.get(`sess:${sess_token}`);
      session = parseSession(rawSession);
    }

    return {
      env: mergedEnv,
      ip: TEST_IP,
      ctx: createExecutionContext(),
      now,
      hourBucket: Math.floor(now / 3600000),
      logId: generateId(),
      rawPurgeAt: now + 7 * 86_400_000,
      retainUntil: now + 30 * 86_400_000,
      request_id: generateId(),
      args: {
        url: 'https://example.com/test',
        mthd: 'GET',
        cat: 'test-call',
        // Intentionally invalid HMAC sig — causes phase 02 to set sigValid=false,
        // which makes phase 03 (index 2, with non-null session) return SIG_INVALID.
        // This is the post-session error exit used by Tests 1, 2, and 5.
        sig: 'a'.repeat(64),
        ts,
        sess_token,
        preflight: false,
      },
      session,
      urlForHash: 'https://example.com/test',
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
    };
  }

  it('attaches denial_proof to post-session error (phase >= 2, session non-null) [@security]', async () => {
    const gctx = await buildGctx({ overrideEnv: { DENIAL_SIGNING_KEY: pkcs8B64 } });
    // session must be non-null for the signing gate to fire
    expect(gctx.session).not.toBeNull();

    const result = await pipelineModule.runGatewayPipeline(gctx);
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;

    expect(body.denial_proof).toBeDefined();
    const dp = body.denial_proof as { payload: Record<string, unknown>; sig: string };
    expect(dp.payload).toBeDefined();
    expect(dp.payload.kid).toBe('k1');
    // WP4b: the receipt names the session by its salted reference, never by the bearer token.
    expect(dp.payload.session_id).toBe(await sessionReference(TEST_SESS_TOKEN, (env as unknown as Env).LOG_SALT));
    expect(dp.payload.session_id).not.toBe(TEST_SESS_TOKEN);
    expect(dp.payload.timestamp).toBe(Math.floor(gctx.now / 1000));
    // request_id comes from gctx.request_id (not the JSON envelope — )
    expect(typeof dp.payload.request_id).toBe('string');
    expect(typeof dp.sig).toBe('string');
    // Ed25519 base64url signature is 86 chars (64 bytes, no padding)
    expect(dp.sig.length).toBe(86);
  });

  it('signature on post-session denial verifies with the correct public key [@security]', async () => {
    const gctx = await buildGctx({ overrideEnv: { DENIAL_SIGNING_KEY: pkcs8B64 } });
    const result = await pipelineModule.runGatewayPipeline(gctx);
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;

    const dp = body.denial_proof as { payload: Record<string, unknown>; sig: string };
    expect(dp).toBeDefined();

    // verifyEd25519 checks the canonical JSON (SORTED_KEYS) of the payload — must match signEd25519
    const valid = await verifyEd25519(spkiB64, dp.sig, dp.payload as unknown as Parameters<typeof verifyEd25519>[2]);
    expect(valid).toBe(true);
  });

  it('does NOT attach denial_proof to phase 02 null-session error (pre-session) [@security]', async () => {
    // Phase 02 (index 1) returns SESS_INVALID when session is null.
    // Gate i >= 2 is NOT satisfied → no signing regardless of DENIAL_SIGNING_KEY.
    const gctx = await buildGctx({
      overrideEnv: { DENIAL_SIGNING_KEY: pkcs8B64 },
      forceNullSession: true,
    });
    expect(gctx.session).toBeNull();

    const result = await pipelineModule.runGatewayPipeline(gctx);
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.denial_proof).toBeUndefined();
    // Confirm this is indeed the null-session SESS_INVALID error
    expect(body.code).toBe('SESS_INVALID');
  });

  it('does NOT attach denial_proof to phase 01 timestamp error (pre-session) [@security]', async () => {
    // Phase 01 (index 0) returns SIG_EXPIRED when ts is outside ±300s.
    // Gate i >= 2 is NOT satisfied → no signing.
    const staleTs = fixtureNowSec() - 600; // 600s in the past
    const gctx = await buildGctx({
      overrideEnv: { DENIAL_SIGNING_KEY: pkcs8B64 },
      tsOverride: staleTs,
    });

    const result = await pipelineModule.runGatewayPipeline(gctx);
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.denial_proof).toBeUndefined();
    // Confirm this is the SIG_EXPIRED error from phase 01
    expect(body.code).toBe('SIG_EXPIRED');
  });

  it('returns original result when DENIAL_SIGNING_KEY is empty (fail-open) [@security]', async () => {
    // attachDenialProof returns original result unchanged when DENIAL_SIGNING_KEY is empty.
    // The block decision (SIG_INVALID from phase 03) still applies — proof is omitted.
    const gctx = await buildGctx({ overrideEnv: { DENIAL_SIGNING_KEY: '' } });
    expect(gctx.session).not.toBeNull();

    const result = await pipelineModule.runGatewayPipeline(gctx);
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.denial_proof).toBeUndefined();
    // The block itself still happened — SIG_INVALID or HMAC_INVALID code is present
    expect(result.isError).toBe(true);
  });

  // ─── public_key + key_url embedding tests ──────────────────────
  //
  // These three tests verify that attachDenialProof embeds the new envelope fields
  // when env vars are set (production path per revised), omits the affected
  // field on empty-string (defense-in-depth per revised), and does NOT include
  // public_key / key_url in the canonical signing payload.

  it('includes public_key and key_url in denial_proof when both env vars are set (production path per revised) [@security]', async () => {
    // Normal production deployment: both DENIAL_PUBLIC_KEY_SPKI and DENIAL_KEY_URL
    // are populated (validate-config gates boot on this Task 1.2).
    const gctx = await buildGctx({
      overrideEnv: {
        DENIAL_SIGNING_KEY: pkcs8B64,
        DENIAL_PUBLIC_KEY_SPKI: TEST_SPKI_PUBLIC_KEY,
        DENIAL_KEY_URL: TEST_KEY_URL,
      },
    });
    expect(gctx.session).not.toBeNull();

    const result = await pipelineModule.runGatewayPipeline(gctx);
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    const dp = body.denial_proof as Record<string, unknown>;

    expect(dp).toBeDefined();
    expect(dp.public_key).toBe(TEST_SPKI_PUBLIC_KEY);
    expect(dp.key_url).toBe(TEST_KEY_URL);
    // sig and payload must still be present
    expect(typeof dp.sig).toBe('string');
    expect(dp.sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(dp.payload).toBeDefined();
  });

  it('OMITS public_key when DENIAL_PUBLIC_KEY_SPKI is empty-string at runtime (defense-in-depth per revised) [@security]', async () => {
    // Verifies the emission-layer omit branch remains operational. Production code
    // should never hit this path (validate-config strict-mode gates boot on these vars
    // being non-empty Task 1.2), but the check is defense-in-depth for
    // partial-deploy or config-drift scenarios. The branch MUST keep the block decision
    // intact (still emits a sig) even if a field is omitted.
    const gctx = await buildGctx({
      overrideEnv: {
        DENIAL_SIGNING_KEY: pkcs8B64,
        DENIAL_PUBLIC_KEY_SPKI: '',
        DENIAL_KEY_URL: TEST_KEY_URL,
      },
    });
    expect(gctx.session).not.toBeNull();

    const result = await pipelineModule.runGatewayPipeline(gctx);
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    const dp = body.denial_proof as Record<string, unknown>;

    expect(dp).toBeDefined();
    // sig is present — block decision stands
    expect(dp.sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
    // public_key MUST be absent (empty-string SPKI omit branch fired)
    expect(dp.public_key).toBeUndefined();
    // key_url is still present (only the SPKI field was empty)
    expect(dp.key_url).toBe(TEST_KEY_URL);
  });

  it('signed bytes are UNCHANGED — public_key and key_url are NOT in the canonical signing payload [@security]', async () => {
    // Two runs with identical request_id — one with DENIAL_PUBLIC_KEY_SPKI+DENIAL_KEY_URL set,
    // one without. The canonical 5-field payload and the resulting sig MUST be byte-equal,
    // proving that envelope additions do not leak into the signed bytes.
    //
    // request_id is the only non-deterministic field in the payload; all others come from the
    // seeded session (session_id, a salted reference to it), the current ts (which is consistent within buildGctx because
    // args.ts = Math.floor(gctx.now / 1000) by default), and the fixed kid + block_reason.
    // We override request_id after construction — gctx.now stays consistent with args.ts.
    const FIXED_REQUEST_ID = 'req_phase134_deterministic';

    const envWithKeys: Partial<Env> = {
      DENIAL_SIGNING_KEY: pkcs8B64,
      DENIAL_PUBLIC_KEY_SPKI: TEST_SPKI_PUBLIC_KEY,
      DENIAL_KEY_URL: TEST_KEY_URL,
    };
    const envWithoutKeys: Partial<Env> = {
      DENIAL_SIGNING_KEY: pkcs8B64,
      DENIAL_PUBLIC_KEY_SPKI: '',
      DENIAL_KEY_URL: '',
    };

    // Build two contexts, fix only request_id so the 5-field payload is byte-equal.
    // Each context MUST use a distinct HMAC sig value ('a'.repeat(64) vs 'b'.repeat(64))
    // to avoid the replay-detection gate in phaseHmac: the first run claims 'a'*64 in
    // the DO shard; if the second run reuses it, phaseHmac returns SIG_INVALID at
    // index 1 (< 2) — before the signing gate — and no denial_proof is emitted.
    const gctxWith = await buildGctx({ overrideEnv: envWithKeys });
    Object.assign(gctxWith, { request_id: FIXED_REQUEST_ID });

    const gctxWithout = await buildGctx({ overrideEnv: envWithoutKeys });
    // Align timestamps so both contexts use the same signing epoch.
    // Use a different sig value to avoid the DO replay-cache collision.
    // Both are invalid HMACs (sigValid=false), so both still trigger the signing gate.
    Object.assign(gctxWithout, {
      request_id: FIXED_REQUEST_ID,
      now: gctxWith.now,
      args: { ...gctxWithout.args, ts: gctxWith.args.ts, sig: 'b'.repeat(64) },
    });

    const resultWith = await pipelineModule.runGatewayPipeline(gctxWith);
    const resultWithout = await pipelineModule.runGatewayPipeline(gctxWithout);

    const bodyWith = JSON.parse(resultWith.content[0]!.text) as Record<string, unknown>;
    const bodyWithout = JSON.parse(resultWithout.content[0]!.text) as Record<string, unknown>;

    const dpWith = bodyWith.denial_proof as Record<string, unknown>;
    const dpWithout = bodyWithout.denial_proof as Record<string, unknown>;

    // Both runs must produce a denial_proof (DENIAL_SIGNING_KEY is set in both).
    expect(dpWith).toBeDefined();
    expect(dpWithout).toBeDefined();

    // payload and sig must be byte-equal across both envs — proves envelope additions
    // do not leak into the signed bytes.
    expect(dpWith.payload).toEqual(dpWithout.payload);
    expect(dpWith.sig).toBe(dpWithout.sig);

    // Sanity: only the envelope fields differ
    expect(dpWith.public_key).toBe(TEST_SPKI_PUBLIC_KEY);
    expect(dpWithout.public_key).toBeUndefined();
  });
});

// ─── sphyr_net pipeline-level recovery (Pt 2) ──────────────────────
//
// These tests exercise the try/catch around runGatewayPipeline in sphyr_net.ts.
// Strategy: use createToolExtractor to extract the registered handler, then
// spy on pipelineModule.runGatewayPipeline and refundModule.refundCredits.
// The runGatewayPipeline mock both sets creditCost on the gctx (simulating
// credits charged before the throw) and rejects — matching real pipeline
// behavior where credits are debited in an early phase before a later phase throws.

describe('sphyr_net pipeline-level recovery (Pt 2)', () => {
  // Shared guard args — sess_token only needs to be present; the pipeline is mocked.
  const GUARD_ARGS = {
    url: 'https://example.com/test',
    mthd: 'GET' as const,
    cat: 'test-call',
    sig: 'a'.repeat(64),
    ts: fixtureNowSec(),
    sess_token: TEST_SESS_TOKEN,
    preflight: false,
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('refunds credits when pipeline throws and credits were charged [@billing]', async () => {
    // Mock runGatewayPipeline to simulate credits charged then pipeline throw.
    // Setting creditCost on the gctx before throwing mirrors real pipeline phase 07
    // (deductCredits) setting creditCost before a later phase throws.
    vi.spyOn(pipelineModule, 'runGatewayPipeline').mockImplementation(async (gctx) => {
      gctx.creditCost = 1000;
      gctx.creditFailSafe = false;
      gctx.creditRefunded = false;
      throw new Error('synthetic pipeline failure');
    });
    const refundSpy = vi.spyOn(refundModule, 'refundCredits').mockResolvedValue(undefined);

    const handler = createToolExtractor(registerSphyrNetTool, env as any, TEST_IP, createExecutionContext());

    await expect(handler(GUARD_ARGS)).rejects.toThrow('synthetic pipeline failure');
    expect(refundSpy).toHaveBeenCalledTimes(1);
    expect(refundSpy).toHaveBeenCalledWith(expect.objectContaining({ creditCost: 1000 }), 'refund_pipeline_error');
  });

  it('does NOT refund when creditFailSafe is true (credits were never charged) [@billing]', async () => {
    vi.spyOn(pipelineModule, 'runGatewayPipeline').mockImplementation(async (gctx) => {
      gctx.creditCost = 1000;
      gctx.creditFailSafe = true; // credits were never actually charged
      gctx.creditRefunded = false;
      throw new Error('synthetic pipeline failure');
    });
    const refundSpy = vi.spyOn(refundModule, 'refundCredits').mockResolvedValue(undefined);

    const handler = createToolExtractor(registerSphyrNetTool, env as any, TEST_IP, createExecutionContext());

    await expect(handler(GUARD_ARGS)).rejects.toThrow('synthetic pipeline failure');
    expect(refundSpy).not.toHaveBeenCalled();
  });

  it('does NOT refund when creditRefunded is already true (credits already refunded earlier) [@billing]', async () => {
    vi.spyOn(pipelineModule, 'runGatewayPipeline').mockImplementation(async (gctx) => {
      gctx.creditCost = 1000;
      gctx.creditFailSafe = false;
      gctx.creditRefunded = true; // already refunded by an earlier pipeline phase
      throw new Error('synthetic pipeline failure');
    });
    const refundSpy = vi.spyOn(refundModule, 'refundCredits').mockResolvedValue(undefined);

    const handler = createToolExtractor(registerSphyrNetTool, env as any, TEST_IP, createExecutionContext());

    await expect(handler(GUARD_ARGS)).rejects.toThrow('synthetic pipeline failure');
    expect(refundSpy).not.toHaveBeenCalled();
  });

  it('does NOT refund when creditCost is 0 (nothing to refund) [@billing]', async () => {
    vi.spyOn(pipelineModule, 'runGatewayPipeline').mockImplementation(async (gctx) => {
      gctx.creditCost = 0; // no credits were charged (creditCost stays 0)
      gctx.creditFailSafe = false;
      gctx.creditRefunded = false;
      throw new Error('synthetic pipeline failure');
    });
    const refundSpy = vi.spyOn(refundModule, 'refundCredits').mockResolvedValue(undefined);

    const handler = createToolExtractor(registerSphyrNetTool, env as any, TEST_IP, createExecutionContext());

    await expect(handler(GUARD_ARGS)).rejects.toThrow('synthetic pipeline failure');
    expect(refundSpy).not.toHaveBeenCalled();
  });

  it('swallows refundCredits errors and re-throws original pipeline error (best-effort semantics) [@billing]', async () => {
    vi.spyOn(pipelineModule, 'runGatewayPipeline').mockImplementation(async (gctx) => {
      gctx.creditCost = 1000;
      gctx.creditFailSafe = false;
      gctx.creditRefunded = false;
      throw new Error('original pipeline err');
    });
    // refundCredits also throws — must NOT surface to the caller
    vi.spyOn(refundModule, 'refundCredits').mockRejectedValue(new Error('refund also failed'));

    const handler = createToolExtractor(registerSphyrNetTool, env as any, TEST_IP, createExecutionContext());

    // Caller must see the original pipeline error, NOT the inner refund error
    await expect(handler(GUARD_ARGS)).rejects.toThrow('original pipeline err');
  });
});
