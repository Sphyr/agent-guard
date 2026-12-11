// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Pipeline phase latency benchmark suite.
 *
 * Two modes:
 *   1. Baseline generation: UPDATE_BASELINE=1 npx vitest run tests/mcp/pipeline_bench.test.ts
 *      Runs 50 iterations, writes p50/p95/p99 to benchmarks/baseline.json, commits with caveat.
 *   2. CI regression gate: npx vitest run --config vitest.bench.config.mts
 *      Runs 20 iterations, asserts each phase p95 does not exceed 2x the committed baseline.
 *      Excluded from default suite (vitest.config.mts) — full-suite parallel load causes
 *      false failures against the tightened 2ms threshold. Use vitest.bench.config.mts.
 *
 * NOTE: Miniflare in-process KV/D1 — local numbers are 30-70ms lower than production.
 * See BENCH-04: this caveat MUST appear in all benchmark output and in baseline.json.
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { env, createExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { applySchema, cleanData, seedUser } from '../helpers/db';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';
import { TEST_USER_ID, TEST_KEY_ID, TEST_HMAC_SECRET, TEST_IP, clearKvForKey } from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';
import { runGatewayPipeline } from '../../src/mcp/gateway/pipeline';
import type { GatewayContext } from '../../src/mcp/gateway/context';
import { generateId } from '../../src/lib/crypto';
import { DEFAULTS } from '../../src/lib/constants';
import { parseSession } from '../../src/types';
import * as fs from 'node:fs';
import * as path from 'node:path';
// Resolved by Vite at transform time — inlined before the bundle reaches Miniflare.
// Avoids Miniflare's runtime fs sandbox (which blocks project-path reads/writes).
import BASELINE_JSON from '../../benchmarks/baseline.json';

// ─── Constants ────────────────────────────────────────────────────────────────

const MINIFLARE_CAVEAT = 'Miniflare in-process KV/D1 — local numbers are 30-70ms lower than production';
// Use process.cwd() (Miniflare uses the project root as cwd) rather than __dirname
// which points to the worktree path that may be outside Miniflare's fs sandbox.
const BASELINE_PATH = path.resolve(process.cwd(), 'benchmarks/baseline.json');
const N_BASELINE = 50; // iterations for baseline generation
const N_REGRESSION = 20; // iterations for CI regression check

// ─── Percentile helper ────────────────────────────────────────────────────────

function percentile(sortedAsc: number[], p: number): number {
  if (sortedAsc.length === 0) return 0;
  const idx = Math.ceil((p / 100) * sortedAsc.length) - 1;
  return sortedAsc[Math.max(0, idx)]!;
}

// ─── DoH + Proxy fetch mocks ──────────────────────────────────────────────────

const CF_DOH = 'https://cloudflare-dns.com';
const DOH_RESPONSE = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
const DOH_AAAA_EMPTY = JSON.stringify({ Status: 0, Answer: [] });

function mockDoh(hostname = 'external.example.com'): void {
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(hostname)}`) })
    .reply(200, DOH_RESPONSE);
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(hostname)}`) })
    .reply(200, DOH_AAAA_EMPTY);
}

function mockUpstream(status = 200, body = '{"ok":true}'): void {
  fetchMock.get('https://93.184.216.34').intercept({ path: /.*/ }).reply(status, body);
}

// ─── Suite setup ──────────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await clearKvForKey();
});

afterAll(() => {
  fetchMock.deactivate();
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

const TEST_URL = 'https://external.example.com/api/data';

/** Seed a session for a given token+nonce into KV and return the session object. */
async function seedIterSession(sessToken: string, nonce: string) {
  const sessionData = {
    key_id: TEST_KEY_ID,
    user_id: TEST_USER_ID,
    risk_score: 0,
    created_at: fixtureNowMs(),
    nonce,
    bound_ip: TEST_IP,
    dry_run: false,
  };
  const kv = env as unknown as { SESSIONS: { put: (k: string, v: string, opts?: object) => Promise<void> } };
  await kv.SESSIONS.put(`sess:${sessToken}`, JSON.stringify(sessionData), { expirationTtl: 1800 });
  return sessionData;
}

async function buildValidArgs(sessToken: string, nonce: string) {
  const ts = fixtureNowSec();
  const sig = await buildSig(TEST_URL, 'GET', undefined, undefined, TEST_HMAC_SECRET, nonce, ts, 'bench-call', '');
  return {
    url: TEST_URL,
    mthd: 'GET' as const,
    cat: 'bench-call',
    sig,
    ts,
    sess_token: sessToken,
    preflight: false,
  };
}

async function buildGatewayContext(
  args: Awaited<ReturnType<typeof buildValidArgs>>,
  timings: Record<string, number>,
): Promise<GatewayContext> {
  const now = fixtureNowMs();
  // Pre-load session from KV exactly as sphyr_net.ts does before building context
  const typedEnv = env as unknown as Parameters<typeof runGatewayPipeline>[0]['env'];
  const rawSession = await typedEnv.SESSIONS.get(`sess:${args.sess_token}`);
  const session = parseSession(rawSession);

  const gctx: GatewayContext = {
    env: typedEnv,
    ip: TEST_IP,
    ctx: createExecutionContext(),
    now,
    hourBucket: Math.floor(now / 3600000),
    logId: generateId(),
    rawPurgeAt:
      now +
      (parseInt((typedEnv as unknown as Record<string, string | undefined>).LOG_RAW_TTL_DAYS ?? '', 10) ||
        DEFAULTS.LOG_RAW_TTL_DAYS) *
        86_400_000,
    retainUntil:
      now +
      (parseInt((typedEnv as unknown as Record<string, string | undefined>).LOG_RETAIN_DAYS ?? '', 10) ||
        DEFAULTS.LOG_RETAIN_DAYS) *
        86_400_000,
    args,
    session,
    urlForHash: args.url,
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
    timings,
  };
  return gctx;
}

// ─── Run benchmark helper ─────────────────────────────────────────────────────

type PhaseStats = { p50: number; p95: number; p99: number };
type BenchResult = Record<string, PhaseStats>;

async function runPipelineBenchmark(n: number): Promise<BenchResult> {
  const samples: Record<string, number[]> = {};

  for (let i = 0; i < n; i++) {
    // Use a unique session token per iteration to prevent replay cache collisions.
    // UUIDs must be in RFC 4122 format: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
    const iHex = i.toString(16).padStart(4, '0');
    const iterSessToken = `00000000-0000-4000-a0${iHex}-000000000001`;
    const iterNonce = `00000000-0000-4000-b0${iHex}-000000000001`;

    // Clear KV rate-limit state to prevent accumulation across iterations.
    // Must happen before seeding new session so the session isn't cleared.
    await clearKvForKey();

    // Seed session for this iteration's unique token
    await seedIterSession(iterSessToken, iterNonce);

    // Re-seed user credits (clearKvForKey doesn't touch D1; cleanData did that once in beforeEach)
    // Credits are in D1 (not KV), so they persist across iterations.

    // Re-mock DoH and upstream for each iteration (mocks are consumed on use)
    mockDoh();
    mockUpstream();

    const args = await buildValidArgs(iterSessToken, iterNonce);
    const timings: Record<string, number> = {};
    const gctx = await buildGatewayContext(args, timings);

    await runGatewayPipeline(gctx);

    // Collect per-phase samples
    for (const [phase, ms] of Object.entries(timings)) {
      if (!samples[phase]) samples[phase] = [];
      samples[phase]!.push(ms);
    }
  }

  // Compute percentiles
  const result: BenchResult = {};
  for (const [phase, vals] of Object.entries(samples)) {
    const sorted = [...vals].sort((a, b) => a - b);
    result[phase] = {
      p50: percentile(sorted, 50),
      p95: percentile(sorted, 95),
      p99: percentile(sorted, 99),
    };
  }
  return result;
}

// ─── Benchmark tests ──────────────────────────────────────────────────────────

describe('Pipeline phase latency benchmarks', () => {
  it('pipeline phase latency baseline', async () => {
    const phases = await runPipelineBenchmark(N_BASELINE);

    const baseline = {
      caveat: MINIFLARE_CAVEAT,
      generated_at: new Date().toISOString(),
      iterations: N_BASELINE,
      phases,
    };

    // Log results table — caveat must appear in all benchmark output
    console.log(`[BENCH] ${MINIFLARE_CAVEAT}`);
    console.log('[BENCH] Phase latency results (ms):');
    console.log('[BENCH] Phase                    | p50    | p95    | p99');
    console.log('[BENCH] ─────────────────────────┼────────┼────────┼────────');
    for (const [phase, stats] of Object.entries(phases)) {
      const p = phase.padEnd(24);
      console.log(
        `[BENCH] ${p} | ${stats.p50.toFixed(3).padStart(6)} | ${stats.p95.toFixed(3).padStart(6)} | ${stats.p99.toFixed(3).padStart(6)}`,
      );
    }
    console.log(`[BENCH] NOTE: ${MINIFLARE_CAVEAT}`);

    // Write baseline.json when UPDATE_BASELINE=1 is set, or on first run (no baseline yet).
    // Miniflare's nodejs_compat fs module allows writes to /tmp but restricts writes to
    // arbitrary project paths. We write to /tmp first, then the shell copies to benchmarks/.
    // Alternatively: run `UPDATE_BASELINE=1 npx vitest run ...` and manually copy the output.
    //
    // Strategy: write to /tmp/pipeline_bench_baseline.json (always writable),
    // then print the path so the developer can copy it into benchmarks/.
    const shouldWrite = process.env['UPDATE_BASELINE'] === '1' || !fs.existsSync(BASELINE_PATH);
    if (shouldWrite) {
      const tmpPath = '/tmp/pipeline_bench_baseline.json';
      try {
        // Try writing to BASELINE_PATH first (works if Miniflare fs allows it)
        fs.writeFileSync(BASELINE_PATH, JSON.stringify(baseline, null, 2) + '\n');
        console.log(`[BENCH] Wrote baseline to ${BASELINE_PATH}`);
      } catch {
        // Fallback: write to /tmp and report for manual copy
        fs.writeFileSync(tmpPath, JSON.stringify(baseline, null, 2) + '\n');
        console.log(`[BENCH] Wrote baseline to ${tmpPath} (copy to benchmarks/baseline.json)`);
      }
    }

    // Sanity assertions: all 12 phases must have timing data recorded
    expect(Object.keys(phases).length).toBe(12);
    // p50 may be 0ms for extremely fast phases (e.g. phaseTimestamp does only arithmetic).
    // Verify that p95 is >= 0 (i.e. the timing key was populated for every phase).
    for (const [phase, stats] of Object.entries(phases)) {
      expect(stats.p95, `Phase ${phase} p95 must be >= 0 (timing key was recorded)`).toBeGreaterThanOrEqual(0);
    }
  }, 120_000);
});

describe('Regression Gate', () => {
  it('p95 must not exceed 2x committed baseline for any phase', async () => {
    // BASELINE_JSON is inlined by Vite at transform time from benchmarks/baseline.json.
    // If the file does not exist yet, the import fails at compile time — run
    // UPDATE_BASELINE=1 to generate it first.
    const baselinePhases = (BASELINE_JSON as { phases: Record<string, PhaseStats> }).phases;

    const current = await runPipelineBenchmark(N_REGRESSION);

    console.log(`[BENCH] ${MINIFLARE_CAVEAT}`);
    console.log('[BENCH] Regression gate results:');

    const regressions: string[] = [];
    for (const [phase, stats] of Object.entries(current)) {
      const base = baselinePhases[phase];
      if (!base) {
        console.log(`[BENCH] Phase ${phase}: no baseline entry, skipping`);
        continue;
      }
      // If baseline p95 is 0ms (sub-millisecond phase), use a floor of 2ms to avoid
      // spurious failures when the phase occasionally rounds up to 1ms.
      const baselineP95 = base.p95;
      // Gate threshold formula (max(p95*2, 2ms)) applied
      // against the post-consolidation baseline (phaseHmac p95: 5ms → 1ms, phaseRateLimit
      // p95: 5ms → 1ms). This reduces the isolation-mode threshold from 10ms to 2ms — 5x
      // tighter. The improvement is locked in via baseline.json; a future change that
      // re-serializes DO round-trips will push isolated p95 back above 1ms and trigger the gate.
      // NOTE: under full-suite parallel execution (68 files, shared Miniflare process),
      // Miniflare latency spikes to ~6ms for phaseHmac even post-consolidation. This is a
      // pre-existing measurement-environment limitation. Run this test file in isolation
      // (npx vitest run tests/mcp/pipeline_bench.test.ts) for reliable gate results.
      const threshold = Math.max(baselineP95 * 2, 2);
      console.log(
        `[BENCH] ${phase}: p95=${stats.p95.toFixed(3)}ms baseline=${baselineP95.toFixed(3)}ms threshold=${threshold.toFixed(3)}ms`,
      );
      if (stats.p95 > threshold) {
        regressions.push(
          `Phase ${phase}: p95 ${stats.p95.toFixed(2)}ms > 2x baseline ${(baselineP95 * 2).toFixed(2)}ms (threshold=${threshold.toFixed(2)}ms)`,
        );
      }
    }

    if (regressions.length > 0) {
      throw new Error(
        `Pipeline latency regression detected!\n` + regressions.join('\n') + '\n' + `NOTE: ${MINIFLARE_CAVEAT}`,
      );
    }

    console.log('[BENCH] Regression gate PASSED — all phases within 2x committed baseline');
    console.log(`[BENCH] NOTE: ${MINIFLARE_CAVEAT}`);
  }, 120_000);
});
