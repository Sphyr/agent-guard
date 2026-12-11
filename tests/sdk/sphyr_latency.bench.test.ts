// tests/sdk/sphyr_latency.bench.test.ts
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { AgentGuardClient as SphyrClient } from '../../sdk/agent_guard_utils.js';

// ── Config ──────────────────────────────────────────────────────────────────
const N = 100; // iterations
const WARMUP_ITERATIONS = 5;          // Pitfall 1: warm session before timing
const TARGET_URL = 'https://api.github.com/zen';  // preflight URL — no real fetch
const MCP_URL = process.env.BENCH_SDK_MCP_URL || 'http://127.0.0.1:8787/mcp';
const API_KEY = process.env.BENCH_SDK_API_KEY || 'test_api_key_123';
const HMAC_SECRET = process.env.BENCH_SDK_HMAC_SECRET || 'test_hmac_secret_456_padded_xxxxxxxx';

// Pitfall 2: preflight check — skip gracefully if wrangler dev is down OR env unset
async function wranglerDevReachable(): Promise<boolean> {
  if (!API_KEY || !HMAC_SECRET) return false;
  try {
    const ping = await fetch(MCP_URL.replace('/mcp', '/'), { method: 'GET' });
    return ping.status < 500;
  } catch {
    return false;
  }
}

describe('SDK Latency Baseline', () => {
  let client: SphyrClient;
  let reachable = false;
  const timings: number[] = [];

  beforeAll(async () => {
    reachable = await wranglerDevReachable();
    if (!reachable) return;
    client = new SphyrClient({
      apiKey:     API_KEY!,
      hmacSecret: HMAC_SECRET!,
      mcpUrl:     MCP_URL,
      allowDegradedMode: false, // fail fast if gateway unreachable
    });
    // Warmup — session acquisition happens on first call (Pitfall 1)
    for (let i = 0; i < WARMUP_ITERATIONS; i++) {
      try {
        await client.sphyrNet({
          url: TARGET_URL,
          method: 'GET',
          category: 'bench-warmup',
          traceId: `warmup-${i}`,
          preflight: true, // Open Question #2: preflight = no external fetch
        });
      } catch (err) {
        // First failure during warmup → disable the run with a clear skip
        console.log('sphyrNet warmup failed:', err);
        reachable = false;
        return;
      }
    }
  }, 60_000);

  it.runIf(typeof process !== 'undefined')('captures p50/p95/p99/min/max over N=100 iterations', async () => {
    if (!reachable) {
      console.log('[BENCH] Skipping: wrangler dev unreachable OR BENCH_SDK_API_KEY/HMAC_SECRET unset');
      console.log('[BENCH] To run: export BENCH_SDK_API_KEY=... BENCH_SDK_HMAC_SECRET=... && npx wrangler dev --port 8787');
      return;
    }

    for (let i = 0; i < N; i++) {
      const t0 = performance.now();
      await client.sphyrNet({
        url: TARGET_URL,
        method: 'GET',
        category: 'bench',
        traceId: `bench-${i}`,
        preflight: true,
      });
      timings.push(performance.now() - t0);
    }

    timings.sort((a, b) => a - b);
    const p50 = timings[Math.floor(N * 0.50)];
    const p95 = timings[Math.floor(N * 0.95)];
    const p99 = timings[Math.floor(N * 0.99)];
    const min = timings[0];
    const max = timings[N - 1];

    const result = {
      captured:   new Date().toISOString(),
      iterations: N,
      target:     TARGET_URL,
      mcp_url:    MCP_URL,
      js: { p50, p95, p99, min, max },
    };

    // Emit to stdout unconditionally (always captured by wrapper script / CI log)
    console.log('[BENCH_RESULT_JSON]' + JSON.stringify(result));

    // Attempt direct fs write (Open Question #1). If the Workers pool blocks node:fs,
    // the afterAll catches and the wrapper npm script parses stdout instead.
    try {
      const fs = await import('node:fs');
      const path = await import('node:path');
      const outPath = path.resolve(__dirname, 'sdk-baseline.json');
      // Preserve python block if it already exists — merge instead of overwrite.
      let existing: any = {};
      try { existing = JSON.parse(fs.readFileSync(outPath, 'utf-8')); } catch {}
      const merged = { ...existing, ...result };
      fs.writeFileSync(outPath, JSON.stringify(merged, null, 2) + '\n');
      console.log('[BENCH] Wrote baseline to ' + outPath);
    } catch (err) {
      console.log('[BENCH] fs.writeFileSync unavailable in this test pool: ' + String(err));
      console.log('[BENCH] Parse stdout [BENCH_RESULT_JSON] marker instead (see package.json bench:sdk script)');
    }

    // Sanity assertions — not a gate, just floor guards
    expect(p95!).toBeGreaterThan(0);
    expect(p99!).toBeGreaterThanOrEqual(p95!);
    expect(max!).toBeGreaterThanOrEqual(p99!);
  }, 120_000);
});
