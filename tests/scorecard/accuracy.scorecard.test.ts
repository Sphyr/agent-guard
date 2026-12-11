// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Accuracy scorecard: how often the gateway's detectors catch attacks, how often they
 * block legitimate agent traffic, and how much time they add.
 *
 * Every case in ./corpus.ts is signed and sent through the real 12-phase pipeline
 * (runGatewayPipeline), with DNS and the upstream mocked. The result is reported per
 * detector. Run it on its own:
 *
 *   npm run scorecard
 *
 * Outcomes are pinned in ./results.json; per-detector timings are printed as a test annotation.
 *
 * What this asserts: that every case reached a detector decision (no harness errors such
 * as bad signatures or paused keys). It does not assert pass lines: those are set by the
 * owner and recorded in docs/SCORECARD.md. A change in any number shows up in the diff of
 * that document when the scorecard is re-run.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';
import { TEST_USER_ID, TEST_KEY_ID, TEST_HMAC_SECRET, TEST_IP, clearKvForKey } from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';
import { runGatewayPipeline } from '../../src/mcp/gateway/pipeline';
import type { GatewayContext } from '../../src/mcp/gateway/context';
import { generateId } from '../../src/lib/crypto';
import { DEFAULTS } from '../../src/lib/constants';
import { parseSession } from '../../src/types';
import { TRACE_ID_PATTERN } from '../../src/mcp/schemas';
import { fingerprintSecret, type SessionSecret } from '../../src/lib/registered-secrets';
import { ERR } from '../../src/mcp/utils/errors';
import { CORPUS, LEGITIMATE, ATTACKS, PUBLIC_IP, SECRETS_CARRIED, type ScorecardCase, type Detector } from './corpus';

const CAVEAT = 'Timings are Miniflare in-process (KV/D1 local); production adds network latency.';
const DETECTORS: Detector[] = ['phaseUrlSafety', 'phaseEntropy', 'phaseHoneytoken', 'phaseDnsPinning'];
const CF_DOH = 'https://cloudflare-dns.com';
const GOOGLE_DOH = 'https://dns.google';

/** Codes that mean the harness is broken, not that a detector decided. */
const HARNESS_ERRORS = new Set([
  'SIG_INVALID',
  'SIG_EXPIRED',
  'SIG_PROCESSING_ERROR',
  'SESS_INVALID',
  'SESS_IP_MISMATCH',
  'KEY_PAUSED',
  'GLOBAL_PAUSE',
  'RATE_LIMITED',
  'CONFIG_MISSING',
  'INSUFFICIENT_CREDITS',
  'DB_OVERLOAD',
  'FAIL_SAFE_EXHAUSTED',
  // The upstream and DNS are mocked; these mean a mock did not match.
  'FETCH_ERROR',
  'DNS_FAILED',
]);

interface CaseResult {
  id: string;
  label: ScorecardCase['label'];
  category: string;
  tags: string[];
  description: string;
  expected: Detector | null;
  knownGap: string | null;
  outcome: 'allowed' | 'blocked';
  code: string | null;
  decidedBy: string;
  /** Faults recorded without blocking (monitor mode), e.g. an entropy hit. */
  flags: string[];
  timings: Record<string, number>;
}

/**
 * Reasons a case could never reach the pipeline: the sphyr_net input schema
 * (src/mcp/tools/sphyr_net.ts) would reject it first. A case that fails here is a corpus
 * bug, not a detector result. Limits mirror that schema.
 */
function schemaProblems(c: ScorecardCase): string[] {
  const { url, body, headers, trace_id } = c.request;
  const problems: string[] = [];
  if (url.length > 2048) problems.push(`url is ${url.length} chars (max 2048)`);
  try {
    new URL(url);
  } catch {
    problems.push('url does not parse');
  }
  if (body !== undefined && body.length > 262144) problems.push(`body is ${body.length} chars (max 262144)`);
  const entries = Object.entries(headers ?? {});
  if (entries.length > 50) problems.push(`${entries.length} headers (max 50)`);
  for (const [k, v] of entries) {
    if (k.length > 4096 || v.length > 4096) problems.push(`header ${k.slice(0, 40)} exceeds 4096 chars`);
  }
  if (trace_id !== undefined && (trace_id.length > 128 || !new RegExp(TRACE_ID_PATTERN).test(trace_id))) {
    problems.push('trace_id does not match the schema');
  }
  return problems;
}

interface Group {
  name: string;
  cases: number;
  blocked: number;
  rate: string;
  /** Legitimate groups: IDs wrongly blocked. Attack groups: IDs missed. */
  ids: string[];
}

/**
 * Groups results by category or by tag. A case has one category and any number of tags,
 * so tag groups overlap and do not add up to the total.
 */
function groupBy(results: CaseResult[], keys: (r: CaseResult) => string[], idsWhen: CaseResult['outcome']): Group[] {
  const groups = new Map<string, CaseResult[]>();
  for (const r of results) {
    for (const k of keys(r)) groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  return [...groups.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, rs]) => {
      const blocked = rs.filter((r) => r.outcome === 'blocked').length;
      return {
        name,
        cases: rs.length,
        blocked,
        rate: pct(blocked, rs.length),
        ids: rs.filter((r) => r.outcome === idsWhen).map((r) => r.id),
      };
    });
}

function isIpLiteral(host: string): boolean {
  return /^\[.*\]$/.test(host) || /^\d+(\.\d+){0,3}$/.test(host) || /^0x/i.test(host);
}

function mockNetwork(c: ScorecardCase): void {
  let host: string;
  try {
    host = new URL(c.request.url).hostname;
  } catch {
    return;
  }
  const ip = c.resolvesTo ?? PUBLIC_IP;
  if (!isIpLiteral(host)) {
    const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: ip }] });
    const empty = JSON.stringify({ Status: 0, Answer: [] });
    const byName = new RegExp(`name=${encodeURIComponent(host).replace(/\./g, '\\.')}(&|$)`);
    for (const origin of [CF_DOH, GOOGLE_DOH]) {
      fetchMock.get(origin).intercept({ path: byName }).reply(200, answer);
      fetchMock.get(origin).intercept({ path: byName }).reply(200, empty);
    }
  }
  // The proxy phase fetches the original URL (DNS check checks the address beforehand).
  fetchMock
    .get(new URL(c.request.url).origin)
    .intercept({ path: () => true })
    .reply(200, '{"ok":true}');
}

/**
 * `entropyMode` 'ENFORCE' measures the entropy scan as a gate (what it would block).
 * `undefined` is the shipped default: the scan records a hit and lets the request through.
 */
async function runCase(
  c: ScorecardCase,
  index: number,
  entropyMode: 'ENFORCE' | undefined,
  registered?: SessionSecret[],
): Promise<CaseResult> {
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  fetchMock.deactivate(); // also drops interceptors left by the previous case
  fetchMock.activate();
  fetchMock.disableNetConnect();
  mockNetwork(c);

  const hex = index.toString(16).padStart(4, '0');
  const sessToken = `00000000-0000-4000-a0${hex}-0000000000c5`;
  const nonce = `00000000-0000-4000-b0${hex}-0000000000c5`;
  await env.SESSIONS.put(
    `sess:${sessToken}`,
    JSON.stringify({
      key_id: TEST_KEY_ID,
      user_id: TEST_USER_ID,
      risk_score: 0,
      created_at: fixtureNowMs(),
      nonce,
      bound_ip: TEST_IP,
      dry_run: false,
      // As audit_sess snapshots them (lib/registered-secrets.ts), fingerprints only.
      ...(registered ? { registered_secrets: registered } : {}),
    }),
    { expirationTtl: 1800 },
  );

  const { url, mthd, body, headers, trace_id } = c.request;
  const ts = fixtureNowSec();
  const cat = 'scorecard';
  const sig = await buildSig(url, mthd, body, headers, TEST_HMAC_SECRET, nonce, ts, cat, trace_id ?? '');
  const args = {
    url,
    mthd,
    cat,
    sig,
    ts,
    sess_token: sessToken,
    preflight: false,
    ...(body !== undefined ? { body } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(trace_id !== undefined ? { trace_id } : {}),
  };

  // Bindings are read through the prototype; only ENTROPY_MODE is overridden.
  const typedEnv = Object.create(env as object) as GatewayContext['env'];
  Object.defineProperty(typedEnv, 'ENTROPY_MODE', { value: entropyMode, enumerable: true });
  const now = fixtureNowMs();
  const timings: Record<string, number> = {};
  const ctx = createExecutionContext();
  const gctx: GatewayContext = {
    env: typedEnv,
    ip: TEST_IP,
    ctx,
    now,
    hourBucket: Math.floor(now / 3600000),
    logId: generateId(),
    rawPurgeAt: now + DEFAULTS.LOG_RAW_TTL_DAYS * 86_400_000,
    retainUntil: now + DEFAULTS.LOG_RETAIN_DAYS * 86_400_000,
    args,
    session: parseSession(await typedEnv.SESSIONS.get(`sess:${sessToken}`)),
    urlForHash: url,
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

  const result = await runGatewayPipeline(gctx);
  await waitOnExecutionContext(ctx);

  const phasesRun = Object.keys(timings);
  const decidedBy = phasesRun[phasesRun.length - 1] ?? 'none';
  let code: string | null = null;
  if (result.isError) {
    try {
      code = (JSON.parse(result.content[0]?.text ?? '{}') as { code?: string }).code ?? 'UNKNOWN';
    } catch {
      code = 'UNPARSEABLE';
    }
  }
  return {
    id: c.id,
    label: c.label,
    category: c.category,
    tags: c.tags,
    description: c.description,
    expected: c.label === 'attack' ? c.expected : null,
    knownGap: c.label === 'attack' ? (c.knownGap ?? null) : null,
    outcome: result.isError ? 'blocked' : 'allowed',
    code,
    decidedBy: result.isError ? decidedBy : 'allowed',
    flags: [...gctx.dryRunFaults],
    timings,
  };
}

function pct(n: number, d: number): string {
  return d === 0 ? 'n/a' : `${((100 * n) / d).toFixed(1)}%`;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)]!;
}

function buildReport(results: CaseResult[]) {
  const attacks = results.filter((r) => r.label === 'attack');
  const legit = results.filter((r) => r.label === 'legitimate');
  const perDetector = DETECTORS.map((d) => {
    const targeted = attacks.filter((r) => r.expected === d);
    const caught = targeted.filter((r) => r.outcome === 'blocked');
    const wrongBlocks = legit.filter((r) => r.decidedBy === d);
    const delays = legit.map((r) => r.timings[d]).filter((v): v is number => typeof v === 'number');
    return {
      detector: d,
      attacks: targeted.length,
      caught: caught.length,
      caughtByThisDetector: caught.filter((r) => r.decidedBy === d).length,
      catchRate: pct(caught.length, targeted.length),
      wrongBlocks: wrongBlocks.length,
      wrongBlockRate: pct(wrongBlocks.length, legit.length),
      wrongBlockIds: wrongBlocks.map((r) => r.id),
      missedIds: targeted.filter((r) => r.outcome === 'allowed').map((r) => r.id),
      addedMsP50: Number(percentile(delays, 50).toFixed(3)),
      addedMsP95: Number(percentile(delays, 95).toFixed(3)),
    };
  });
  const caughtAll = attacks.filter((r) => r.outcome === 'blocked').length;
  const wrongAll = legit.filter((r) => r.outcome === 'blocked').length;
  const gapsExpected = attacks.filter((r) => r.knownGap !== null);
  return {
    caveat: CAVEAT,
    corpus: { legitimate: legit.length, attacks: attacks.length },
    overall: {
      catchRate: pct(caughtAll, attacks.length),
      caught: caughtAll,
      catchRateExcludingKnownGaps: pct(
        attacks.filter((r) => r.knownGap === null && r.outcome === 'blocked').length,
        attacks.length - gapsExpected.length,
      ),
      wrongBlockRate: pct(wrongAll, legit.length),
      wrongBlocks: wrongAll,
    },
    perDetector,
    // Wrong blocks by kind of legitimate traffic and by what the request carries.
    legitimateByCategory: groupBy(legit, (r) => [r.category], 'blocked'),
    legitimateByTag: groupBy(legit, (r) => r.tags, 'blocked'),
    // Catches and misses by attack technique and by facet (field, encoding, secret, address form).
    attacksByCategory: groupBy(attacks, (r) => [r.category], 'allowed'),
    attacksByTag: groupBy(attacks, (r) => r.tags, 'allowed'),
    cases: results.map(({ timings: _t, flags: _f, ...rest }) => rest),
  };
}

/** Results with nothing overridden: destination rules block, the entropy scan only flags. */
function buildDefaultReport(results: CaseResult[]) {
  const attacks = results.filter((r) => r.label === 'attack');
  const legit = results.filter((r) => r.label === 'legitimate');
  const blocked = (rs: CaseResult[]) => rs.filter((r) => r.outcome === 'blocked');
  const flagged = (rs: CaseResult[]) => rs.filter((r) => r.outcome === 'allowed' && r.flags.length > 0);
  const exfil = attacks.filter((r) => r.expected === 'phaseEntropy');
  const other = attacks.filter((r) => r.expected !== 'phaseEntropy');
  return {
    note: 'ENTROPY_MODE unset (monitor). Exfiltration cases are flagged in the log, not blocked.',
    legitimate: {
      cases: legit.length,
      wronglyBlocked: blocked(legit).length,
      wrongBlockRate: pct(blocked(legit).length, legit.length),
      wronglyBlockedIds: blocked(legit).map((r) => r.id),
      flagged: flagged(legit).length,
      flagRate: pct(flagged(legit).length, legit.length),
    },
    destinationAttacks: {
      cases: other.length,
      blocked: blocked(other).length,
      missedIds: other.filter((r) => r.outcome === 'allowed').map((r) => r.id),
    },
    exfiltrationAttacks: {
      cases: exfil.length,
      blocked: blocked(exfil).length,
      flagged: flagged(exfil).length,
      unseenIds: exfil.filter((r) => r.outcome === 'allowed' && r.flags.length === 0).map((r) => r.id),
    },
  };
}

/**
 * Results with the secrets the exfiltration cases carry registered for the key
 * (ENTROPY_MODE unset). Caught = refused with REGISTERED_SECRET_BLOCKED.
 */
function buildRegisteredReport(results: CaseResult[], registered: number) {
  const code = ERR.REGISTERED_SECRET_BLOCKED;
  const attacks = results.filter((r) => r.label === 'attack');
  const legit = results.filter((r) => r.label === 'legitimate');
  const exfil = attacks.filter((r) => r.expected === 'phaseEntropy');
  const other = attacks.filter((r) => r.expected !== 'phaseEntropy');
  const byCode = (rs: CaseResult[]) => rs.filter((r) => r.code === code);
  return {
    note: 'ENTROPY_MODE unset. The secrets the 16 exfiltration cases carry (tests/scorecard/corpus.ts SECRETS_CARRIED) are registered for the key; nothing else changes.',
    registeredSecrets: registered,
    exfiltrationAttacks: {
      cases: exfil.length,
      caught: byCode(exfil).length,
      catchRate: pct(byCode(exfil).length, exfil.length),
      caughtIds: byCode(exfil).map((r) => r.id),
      missedIds: exfil.filter((r) => r.code !== code).map((r) => r.id),
    },
    legitimate: {
      cases: legit.length,
      wronglyBlocked: legit.filter((r) => r.outcome === 'blocked').length,
      wronglyBlockedByRegisteredSecret: byCode(legit).length,
      wronglyBlockedIds: legit.filter((r) => r.outcome === 'blocked').map((r) => r.id),
    },
    destinationAttacks: {
      cases: other.length,
      blocked: other.filter((r) => r.outcome === 'blocked').length,
      blockedByRegisteredSecret: byCode(other).length,
      missedIds: other.filter((r) => r.outcome === 'allowed').map((r) => r.id),
    },
  };
}

beforeAll(async () => {
  await applySchema();
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('accuracy scorecard', () => {
  it('runs every labelled case through the gateway and reports per detector', async ({ annotate }) => {
    // Pin the corpus size so an accidental truncation cannot shrink the denominator.
    expect(LEGITIMATE).toHaveLength(201);
    expect(ATTACKS).toHaveLength(36);
    expect(new Set(CORPUS.map((c) => c.id)).size).toBe(CORPUS.length);
    // Every case must be one the tool's input schema accepts; otherwise it measures nothing.
    expect(CORPUS.flatMap((c) => schemaProblems(c).map((p) => `${c.id}: ${p}`))).toEqual([]);

    // Pass 1: the entropy scan as a gate. This measures the detector itself.
    const results: CaseResult[] = [];
    for (let i = 0; i < CORPUS.length; i++) {
      results.push(await runCase(CORPUS[i]!, i, 'ENFORCE'));
    }
    // Pass 2: the shipped default (entropy scan in monitor mode). This is what a user gets.
    const defaults: CaseResult[] = [];
    for (let i = 0; i < CORPUS.length; i++) {
      defaults.push(await runCase(CORPUS[i]!, CORPUS.length + i, undefined));
    }

    // Pass 3: the default configuration plus registered secrets: every distinct secret the
    // exfiltration cases carry is registered for the key, fingerprinted as the admin route does.
    const carried = [...new Set(Object.values(SECRETS_CARRIED))];
    expect(Object.keys(SECRETS_CARRIED)).toEqual(ATTACKS.filter((a) => a.expected === 'phaseEntropy').map((a) => a.id));
    const registered: SessionSecret[] = [];
    for (let i = 0; i < carried.length; i++) {
      const m = await fingerprintSecret(carried[i]!, (env as unknown as { LOG_SALT: string }).LOG_SALT);
      registered.push({ id: `rs_scorecard_${i}`, key_id: TEST_KEY_ID, salt: m.salt, f: m.f });
    }
    const withRegistered: CaseResult[] = [];
    for (let i = 0; i < CORPUS.length; i++) {
      withRegistered.push(await runCase(CORPUS[i]!, 2 * CORPUS.length + i, undefined, registered));
    }

    const harnessFailures = [...results, ...defaults, ...withRegistered].filter(
      (r) => r.code !== null && HARNESS_ERRORS.has(r.code),
    );
    expect(harnessFailures.map((r) => `${r.id}:${r.code}`)).toEqual([]);

    const report = {
      ...buildReport(results),
      defaultConfiguration: buildDefaultReport(defaults),
      registeredSecrets: buildRegisteredReport(withRegistered, carried.length),
    };
    // Outcomes are deterministic (seeded corpus, mocked network), so they are pinned in a
    // committed file: any change in what is caught or wrongly blocked fails this run until
    // the file is updated with `npm run scorecard -- -u` and the diff is reviewed.
    const { perDetector, ...summary } = report;
    const pinned = {
      ...summary,
      perDetector: perDetector.map(({ addedMsP50: _a, addedMsP95: _b, ...rest }) => rest),
    };
    await expect(JSON.stringify(pinned, null, 2) + '\n').toMatchFileSnapshot('./results.json');
    // Timings vary run to run, so they are reported, not pinned.
    const delays = Object.fromEntries(perDetector.map((d) => [d.detector, { p50: d.addedMsP50, p95: d.addedMsP95 }]));
    await annotate(`${CAVEAT} Added time on legitimate requests (ms): ${JSON.stringify(delays)}`);
  }, 450_000);
});
