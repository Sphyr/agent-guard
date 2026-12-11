import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { env, createExecutionContext } from 'cloudflare:test';
import { scanForEntropy } from '../../src/lib/entropy';
import { scrubPii } from '../../src/lib/pii';
import { fetchMock } from '../helpers/fetch-mock';
import { createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { fixtureNowSec } from '../helpers/clock';
import { DEFAULT_BODY_LIMIT } from '../../src/lib/constants';
import { TEST_USER_ID, TEST_HMAC_SECRET, TEST_SESS_TOKEN, TEST_NONCE, TEST_AGENT_ID } from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';

const CF_DOH = 'https://cloudflare-dns.com';
const DOH_RESPONSE = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
const DOH_AAAA_EMPTY = JSON.stringify({ Status: 0, Answer: [] });

describe('EDoS Benchmarks', () => {
  it('Sliding Window CPU Exhaustion (1MB string)', () => {
    // Create a 1MB string of low-entropy repeating pattern
    // 'abcd1234abcd1234' has low entropy, so no window will trigger early exit.
    // The loop will run for the entire 1,000,000 chars.
    // Pattern with non-hex: 16 unique chars, contains +, /, _, g
    const pattern = 'ABCD1234g+/_5678'; // 16 chars
    const length = 1024 * 1024; // 1MB
    const repeatCount = Math.floor(length / pattern.length);
    const largeStr = pattern.repeat(repeatCount);

    const start = performance.now();
    const hit = scanForEntropy({ body: largeStr });
    const end = performance.now();

    console.log(`[BENCH] scanForEntropy on 1MB string took ${end - start}ms`);
    // Real regression gate — fails if scan exceeds CPU budget (50ms Workers limit × 4x Vitest/Node overhead).
    expect(end - start).toBeLessThan(200);
    expect(hit).toBeNull(); // Should not hit if entropy is low
  });

  it('SECRET_PARAM_RE ReDoS test', () => {
    // pattern: /([?&][a-zA-Z0-9_%-]*(token|code|secret|key|apikey|api_key|password|pass|auth)[a-zA-Z0-9_%-]*=)[^&\s#"'<>]{4,}/gi
    // Trigger string: ?auth auth auth ... auth (no =)
    // This forces matching [a-zA-Z0-9_%-]* then group then [a-zA-Z0-9_%-]*
    const keyword = 'auth';
    const repeatCount = 5000;
    const attackStr = '?' + (keyword + '_').repeat(repeatCount) + 'value'; // no '=' at the end of the keyword sequence to force failure and backtracking

    const start = performance.now();
    scrubPii(attackStr);
    const end = performance.now();

    console.log(`[BENCH] scrubPii ReDoS took ${end - start}ms`);
    expect(end - start).toBeLessThan(1000);
  });

  it('Nested JWT Stack/Memory Test', () => {
    // Build a nested JWT
    function createNestedJwt(depth: number): string {
      let currentPayload = JSON.stringify({ sub: '123' });
      for (let i = 0; i < depth; i++) {
        const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).replace(/=/g, '');
        const payload = btoa(JSON.stringify({ nested: currentPayload })).replace(/=/g, '');
        const sig = 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
        currentPayload = `${header}.${payload}.${sig}`;
      }
      return currentPayload;
    }

    const deepJwt = createNestedJwt(10); // 10 levels deep
    const start = performance.now();
    const hit = scanForEntropy({ url: `https://api.example.com/?t=${deepJwt}` });
    const end = performance.now();

    console.log(`[BENCH] Nested JWT (10 levels) took ${end - start}ms`);
    expect(hit).not.toBeNull(); // high-entropy base64 payload must be detected
    expect(end - start).toBeLessThan(5000);
  });

  it('Branching Nested JWT Test', () => {
    // Build a branching tree of JWTs
    // To fit in 256KB, we can only do limited depth, but we can verify performance.
    function createBranchingJwt(depth: number, width: number): string {
      if (depth === 0) return 'clean';

      const subJwts = [];
      for (let i = 0; i < width; i++) {
        const sub = createBranchingJwt(depth - 1, width);
        // Create a JWT with the subJwt in the payload
        const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).replace(/=/g, '');
        const payload = btoa(JSON.stringify({ nested: sub })).replace(/=/g, '');
        const sig = 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
        subJwts.push(`${header}.${payload}.${sig}`);
      }

      return subJwts.join(' '); // Separate by space so regex finds them as separate tokens
    }

    // Depth 4, Width 3 -> 3^4 = 81 leaves.
    const treeJwt = createBranchingJwt(4, 3);
    const start = performance.now();
    const hit = scanForEntropy({ body: treeJwt });
    const end = performance.now();

    console.log(`[BENCH] Branching JWT (D4,W3) took ${end - start}ms`);
    expect(hit).not.toBeNull(); // high-entropy base64 payload must be detected
    expect(end - start).toBeLessThan(5000);
  });
});

// ─── Body-size DoS assertion (regression gate) ───────────────────────────────
//
// Converts the benchmark-only file into a real regression gate for the BLOCK +
// truncated path in src/mcp/gateway/phases/12-response.ts:174-198.
//
// RESEARCH.md Pitfall 3: The correct error code is INBOUND_SAFETY_BLOCKED.
// No alternative error code exists for this path (verified in RESEARCH.md).

describe('Body-size DoS assertion', () => {
  beforeAll(async () => {
    await applySchema();
  });

  beforeEach(async () => {
    await resetTestState();
    await seedUser(TEST_USER_ID, 10.0);
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterEach(() => {
    fetchMock.deactivate();
  });

  it('body at DEFAULT_BODY_LIMIT in BLOCK mode returns INBOUND_SAFETY_BLOCKED [@security]', async () => {
    // Converts the benchmark-only file into a regression gate for the BLOCK +
    // truncated path (src/mcp/gateway/phases/12-response.ts:174-198). Error code is
    // INBOUND_SAFETY_BLOCKED (see RESEARCH.md Pitfall 3 for alternative code analysis).

    const keyId = 'test-key-d10-body-dos';
    const testSession = {
      key_id: keyId,
      user_id: TEST_USER_ID,
      nonce: TEST_NONCE,
      inbound_safety_mode: 'BLOCK',
      agent_id: TEST_AGENT_ID,
    };

    await env.SESSIONS.put('sess:' + TEST_SESS_TOKEN, JSON.stringify(testSession));
    await env.SESSIONS.put(`key_sess:${keyId}:${TEST_AGENT_ID}`, TEST_SESS_TOKEN); // shape
    await env.SESSIONS.put('key_sess:' + keyId, TEST_SESS_TOKEN); // compat: current coherence check; removed when ships
    await seedConsoleKeyWithHmac(keyId, TEST_USER_ID, TEST_HMAC_SECRET);

    // DOH interceptors — DNS must resolve so the SSRF check passes
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /dns-query/ })
      .reply(200, DOH_RESPONSE);
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /dns-query/ })
      .reply(200, DOH_AAAA_EMPTY);

    // Payload one byte over DEFAULT_BODY_LIMIT triggers truncation → BLOCK path
    const oversizedBody = 'a'.repeat(DEFAULT_BODY_LIMIT + 1);
    fetchMock
      .get('https://external.example.com')
      .intercept({ path: /.*/ })
      .reply(200, oversizedBody, {
        headers: { 'content-type': 'text/plain' },
      });

    const url = 'https://external.example.com/api';
    const ts = fixtureNowSec();
    const sig = await buildSig(url, 'GET', undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, ts, 'test');

    const handler = createToolExtractor(registerSphyrNetTool, env, '203.0.113.42', createExecutionContext());

    const result = await handler({ url, mthd: 'GET', cat: 'test', sig, ts, sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain('INBOUND_SAFETY_BLOCKED');
  });
});
