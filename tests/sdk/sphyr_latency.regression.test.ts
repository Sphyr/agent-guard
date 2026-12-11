// tests/sdk/sphyr_latency.regression.test.ts
import { describe, it, expect, beforeAll } from 'vitest';
import { AgentGuardClient as SphyrClient } from '../../sdk/agent_guard_utils.js';

// ── Constants (MUST match sphyr_latency.bench.test.ts exactly) ──────────
const N = 100;
const WARMUP_ITERATIONS = 5;
const TARGET_URL = 'https://api.github.com/zen';  // matches bench file exactly
const MCP_URL = process.env.BENCH_SDK_MCP_URL || 'http://127.0.0.1:8787/mcp';
const API_KEY = process.env.BENCH_SDK_API_KEY;
const HMAC_SECRET = process.env.BENCH_SDK_HMAC_SECRET;
const REGRESSION_MULTIPLIER = 2; // fail if current p95 > 2x baseline p95

async function wranglerDevReachable(): Promise<boolean> {
  if (!API_KEY || !HMAC_SECRET) return false;
  try {
    const ping = await fetch(MCP_URL.replace('/mcp', '/'), { method: 'GET' });
    return ping.status < 500;
  } catch {
    return false;
  }
}

async function loadBaseline(): Promise<{ js: { p95: number } } | null> {
  try {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const baselinePath = path.resolve(__dirname, 'sdk-baseline.json');
    const raw = fs.readFileSync(baselinePath, 'utf-8');
    const parsed = JSON.parse(raw);
    if (!parsed || !parsed.js || typeof parsed.js.p95 !== 'number' || parsed.js.p95 <= 0) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

describe('SDK Latency Regression Gate', () => {
  let client: SphyrClient;
  let reachable = false;
  let baseline: { js: { p95: number } } | null = null;

  beforeAll(async () => {
    baseline = await loadBaseline();
    reachable = await wranglerDevReachable();
    if (!reachable || !baseline) return;
    client = new SphyrClient({
      apiKey:     API_KEY!,
      hmacSecret: HMAC_SECRET!,
      mcpUrl:     MCP_URL,
      allowDegradedMode: false,
    });
    for (let i = 0; i < WARMUP_ITERATIONS; i++) {
      try {
        await client.sphyrNet({
          url: TARGET_URL,
          method: 'GET',
          category: 'regression-warmup',
          preflight: true,
        });
      } catch {
        reachable = false;
        return;
      }
    }
  }, 60_000);

  it('JS SDK p95 does not regress beyond 2x baseline', async () => {
    if (!baseline) {
      console.log('[REGRESSION] SKIP: tests/sdk/sdk-baseline.json missing or invalid — run `npm run bench:sdk` first');
      return;
    }
    if (!reachable) {
      console.log('[REGRESSION] SKIP: wrangler dev unreachable OR BENCH_SDK_API_KEY/HMAC_SECRET unset');
      console.log('[REGRESSION] To run: export BENCH_SDK_API_KEY=... BENCH_SDK_HMAC_SECRET=... && npx wrangler dev --port 8787');
      return;
    }

    const timings: number[] = [];
    for (let i = 0; i < N; i++) {
      const t0 = performance.now();
      await client.sphyrNet({
        url: TARGET_URL,
        method: 'GET',
        category: 'regression',
        preflight: true,
      });
      timings.push(performance.now() - t0);
    }
    timings.sort((a, b) => a - b);
    const currentP95 = timings[Math.floor(N * 0.95)]!;
    const threshold = baseline.js.p95 * REGRESSION_MULTIPLIER;

    console.log(`[REGRESSION] current_p95=${currentP95.toFixed(2)}ms baseline_p95=${baseline.js.p95.toFixed(2)}ms threshold=${threshold.toFixed(2)}ms`);

    // fail if current p95 > 2x baseline p95
    expect(currentP95).toBeLessThanOrEqual(threshold);
  }, 120_000);
});
