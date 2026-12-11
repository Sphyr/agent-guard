import { env } from 'cloudflare:test';
import type { SessionData } from '../../src/types';

export const TEST_USER_ID    = 'user_test_01';
export const TEST_KEY_ID     = 'key_test_abc123';
// TEST_HMAC_SECRET must be 64 lowercase hex chars to match the
// format produced by generateHmacSecret() and satisfy the length-64 guard in phaseHmac.
// Previously 36 chars for the old entropy gate (HMAC_SECRET was env-level); now stored
// in D1 console_keys.hmac_secret and seeded via seedConsoleKeyWithHmac.
// Uses a distinct pattern from HIGH_ENTROPY_TRACE_ID to avoid confusion.
export const TEST_HMAC_SECRET = 'deadbeefcafe1234deadbeefcafe1234deadbeefcafe1234deadbeefcafe1234';
export const TEST_SESS_TOKEN  = '00000000-0000-4000-a000-000000000001';
// Stable session nonce — matches the value seeded by seedSession().
// Tests use this to build expected HMAC payloads without round-tripping through audit_sess.
// @security Finding #1 (Context Smuggling — session nonce binding)
export const TEST_NONCE       = '00000000-0000-4000-a000-000000000099';
// TEST-NET-3 (203.0.113.0/24) — documentation range, publicly routable, not private.
export const TEST_IP          = '203.0.113.42';
// Per-agent identifier used in handshake tests and per-agent key_sess index writes.
// Format matches the ^[A-Za-z0-9_-]{1,64}$ pattern in AUDIT_SESS_INPUT_SCHEMA.
export const TEST_AGENT_ID    = 'test-agent-01';

// A 32-char random-looking base64 string with entropy well above 4.5 bits/char.
// Used to trigger the entropy scanner. Not a real secret.
export const HIGH_ENTROPY_PAYLOAD = 'aB3xQ7mK9wR2nL5vT8cF1hJ4pD6eG0sZ';

// A 64-char hex string with all 16 distinct hex digits (Shannon entropy ≈ 4.0 bits/char).
// Used to trigger the HEX_ENTROPY_THRESHOLD (3.1) in the entropy scanner via trace_id.
// '0123456789abcdef'.repeat(4) has 16 unique chars → entropy = log₂(16) = 4.0 bits/char.
// Do NOT use a repeating pattern like 'a3f9c1d2'.repeat(8) — only 8 unique chars → 3.0 bits/char,
// which is below the 3.1 threshold and would false-pass.
export const HIGH_ENTROPY_TRACE_ID = '0123456789abcdef'.repeat(4);

export async function seedSession(overrides: Partial<SessionData> = {}, agentId = TEST_AGENT_ID): Promise<void> {
  const session: SessionData = {
    key_id:     TEST_KEY_ID,
    user_id:    TEST_USER_ID,
    risk_score: 0,
    created_at: Date.now(),
    // Stable test nonce — constant so tests can construct expected HMAC payloads
    // without needing to round-trip through audit_sess.
    nonce:      '00000000-0000-4000-a000-000000000099',
    bound_ip:   TEST_IP,
    dry_run:    false,
    agent_id:   agentId,
    ...overrides,
  };
  const keyId = session.key_id;
  await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN}`, JSON.stringify(session), {
    expirationTtl: 1800,
  });
  // Per-agent secondary index — written alongside primary session so
  // 03-session-checks.ts coherence check (key_sess:{keyId}:{agentId}) resolves.
  // clearKvForKey() uses prefix scan on key_sess:{keyId} which captures this shape.
  await env.SESSIONS.put(`key_sess:${keyId}:${agentId}`, TEST_SESS_TOKEN, {
    expirationTtl: 1800,
  });
  // Compat: current production code (03-session-checks, emergency_stop, admin) still
  // reads key_sess:{keyId} (old format). Dual-write until ships the fan-out
  // pattern. clearKvForKey prefix scan on key_sess:{keyId} deletes both forms.
  await env.SESSIONS.put(`key_sess:${keyId}`, TEST_SESS_TOKEN, {
    expirationTtl: 1800,
  });
}

/**
 * Clears all KV keys scoped to the test key ID across all known namespaces.
 *
 * @security This list MUST include every KV prefix that production code writes
 * during audit_sess / sphyr_net flows. Missing a prefix causes cross-test cache
 * bleed — particularly dangerous for auth caches (unkey_v:) where a stale
 * "valid" result can make a broken auth check appear to pass.
 *
 * When adding new KV key patterns to production code, add the corresponding
 * prefix here, or tests will have hidden ordering dependencies.
 *
 * Covered prefixes:
 * - `sess:{token}`    — primary session token for TEST_SESS_TOKEN
 * - `key_sess:{keyId}`— session secondary index (Sess-Bust) scoped to keyId
 * - `dns:`            — DNS resolution cache
 * - `config:`         — system_config read-through cache
 * - `key_paused:`     — per-key pause state cache
 * - `frag:`           — request fragment aggregation
 * - `ip_audit:`       — audit_sess per-IP rate limiter
 * - `unkey_v:`        — Unkey verification result cache
 * - `replay_usage:`   — usage_summary HMAC replay-prevention cache
 *
 * Rate-limit and replay state is now owned by SESSION_GUARD DO,
 * not KV. The rl:* KV prefixes and the replay: KV prefix
 * (migrated to SessionGuardDO) are
 * removed from this list. SESSION_GUARD resets happen below via _resetForTest().
 */
export async function clearKvForKey(keyId = TEST_KEY_ID): Promise<void> {
  // SAFETY GUARD: This function deletes global KV prefixes (dns:, config:,
  // key_paused:, frag:, ip_audit:, unkey_v:, replay_usage:) that are NOT
  // scoped to keyId. It also resets three SessionGuardDO shards keyed by
  // keyId (hot-path, ent:{keyId}, hmac:{keyId}) via _resetForTest() below.
  //
  // If called with a non-default keyId the global KV deletes would stomp on
  // state owned by the default test key, corrupting parallel/concurrent tests.
  // Fail loudly here rather than silently corrupt state mid-suite.
  if (keyId !== TEST_KEY_ID) {
    throw new Error(
      `clearKvForKey is not safe for non-default keys. ` +
      `Called with keyId="${keyId}" but TEST_KEY_ID="${TEST_KEY_ID}". ` +
      `Global KV prefixes (dns:, config:, key_paused:, frag:, ip_audit:, ` +
      `unkey_v:, replay_usage:) are not scoped to keyId and would corrupt ` +
      `shared test state. Add a scoped cleanup helper for non-default keys.`
    );
  }
  const prefixes = [
    `sess:${TEST_SESS_TOKEN}`, `key_sess:${keyId}`,
    // WARNING: The following prefixes are NOT scoped to keyId — see guard above.
    // Only safe under sequential (single-key) test execution.
    `dns:`, `config:`, `key_paused:`, `frag:`,
    `ip_audit:`, `unkey_v:`, `replay_usage:`,
  ];
  for (const prefix of prefixes) {
    let cursor: string | undefined;
    let done = false;
    while (!done) {
      const result = await env.SESSIONS.list({ prefix, ...(cursor ? { cursor } : {}) });
      await Promise.all(result.keys.map((k: { name: string }) => env.SESSIONS.delete(k.name)));
      done = result.list_complete;
      cursor = result.list_complete ? undefined : result.cursor;
    }
  }
  // Reset the SessionGuardDO shards for this key.
  // SessionGuardDO consolidates replay detection (sig:*) and rate limiting (rps:*, w:*)
  // into a single shard. _resetForTest() wipes ALL ctx.storage for that instance.
  // Blast radius per shard:
  //   idFromName(keyId)              → hot-path RPS counter (rps:*) + replay entries (sig:*)
  //   idFromName('ent:{keyId}')      → entropy auto-pause counter (rps:*)
  //   idFromName('hmac:{keyId}')     → HMAC failure auto-pause counter (rps:*)
  //   idFromName('gn_agent:{id}') → per-agent RPS counter (three-tier rate limiter)
  //   idFromName('gn_ip:{ip}') → per-IP RPS counter (three-tier rate limiter)
  // The first three are keyed by keyId. The last two are keyed by fixed test constants
  // (TEST_AGENT_ID, TEST_IP) — they must be reset globally so fake-timer tests don't
  // accumulate stale counts across tests within the same frozen 1-second window.
  if (env.SESSION_GUARD) {
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(keyId))._resetForTest();
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`ent:${keyId}`))._resetForTest();
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`hmac:${keyId}`))._resetForTest();
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`gn_agent:${TEST_AGENT_ID}`))._resetForTest();
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`gn_ip:${TEST_IP}`))._resetForTest();
  }
}
