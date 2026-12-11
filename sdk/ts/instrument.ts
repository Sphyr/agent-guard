// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * sdk/ts/instrument.ts
 *
 * TypeScript SDK auto-instrumentation. Patches globalThis.fetch
 * and axios.defaults.adapter so all outbound HTTP from a Node.js agent
 * routes through Sphyr without per-call sphyr.call() wrapping.
 *
 * Critical research findings incorporated:
 *  - CRITICAL fix #2: Symbol.for('sphyr_original_fetch') on globalThis
 *    prevents double-capture when instrument() is called twice. The naive
 *    `let _originalFetch = null` approach silently stored the patched
 *    fetch as the "original" on the second call.
 *  - CRITICAL fix #3: axios.defaults.adapter is an ARRAY ['xhr','http','fetch']
 *    in axios v1.x. The original must be stored AND restored as an array.
 */

import { createRequire } from 'node:module';

import type { SphyrClient } from './client.js';
import { SphyrNetworkError } from './errors.js';
import { maybeCheckToolDrift } from './tool-drift.js';

// ───────────────────────── Symbol.for idempotency guards ─────────────────────────

export const SPHYR_ORIGINAL_FETCH = Symbol.for('sphyr_original_fetch');
export const SPHYR_ORIGINAL_AXIOS_ADAPTER = Symbol.for('sphyr_original_axios_adapter');

// ───────────────────────── Exclusion logic (Pattern 5) ─────────────────────────

// Ranges that bypass the gateway (routed directly to the real transport).
// Link-local (IPv4 169.254/16, IPv6 fe80::/10) is intentionally absent — it is
// forced through the gateway by mustRouteThroughGateway() below, which runs
// first in buildExclusionCheck. IPv6 ULA (fc/fd) stays here as it is genuinely
// private, with the ec2 IMDS ULA literal carved back out in GATEWAY_FORCED_LITERALS.
const PRIVATE_IPV4_PREFIXES: readonly RegExp[] = [
  /^127\./, // loopback (127/8)
  /^10\./, // RFC 1918 class A
  /^192\.168\./, // RFC 1918 class C
  /^172\.(1[6-9]|2[0-9]|3[01])\./, // RFC 1918 class B (172.16/12)
];
// A leading '[' cannot occur in a DNS name, so these only ever match IPv6 literals.
const PRIVATE_IPV6_PATTERNS: readonly RegExp[] = [
  /^\[fc/i, // IPv6 ULA [fc...] (fc00::/7 fc block, with brackets)
  /^\[fd/i, // IPv6 ULA [fd...] (fd00::/8 fd block, with brackets)
];
// URL.hostname serialises every IPv4 literal as a dotted quad (the WHATWG parser
// normalises hex, octal, short and integer forms), so a private-range prefix only
// counts when the WHOLE hostname is a dotted quad. Matching the prefix alone let
// DNS names such as 10.attacker.com or 127.0.0.1.nip.io bypass the gateway.
const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** True only for a private-range IP literal, never for a DNS name that merely starts like one. */
function isPrivateIpLiteral(hostname: string): boolean {
  if (IPV4_LITERAL.test(hostname)) return PRIVATE_IPV4_PREFIXES.some((p) => p.test(hostname));
  return PRIVATE_IPV6_PATTERNS.some((p) => p.test(hostname));
}

// REVIEW.md W-7 (2026-06-09) + 2026-06-10 follow-up: link-local addresses are
// deliberately NOT excluded even though they fall inside the ranges above —
// link-local is where cloud metadata services live (the #1 SSRF target an
// injected agent probes). Routing them through sphyr_net means the gateway
// BLOCKS and LOGS the attempt instead of silently handing it to the real
// transport unguarded.
//
// Enumerating individual metadata IPs proved fragile: 169.254.169.254 (IMDS)
// was covered, but the AWS ECS task-credentials endpoint 169.254.170.2 (and ECS
// IMDSv2 169.254.170.23) fell through to the link-local *bypass* and reached the
// real transport unscreened. So the WHOLE link-local range is forced through the
// gateway: IPv4 169.254.0.0/16 and IPv6 fe80::/10. IPv6 ULA (fc00::/7) stays
// bypassed since it is otherwise legitimately private, with the ec2 IMDS ULA
// literal carved back in explicitly. Mirrored in sdk/python/sphyr_sdk/_instrument.py
// (parity). URL.hostname keeps IPv6 literals bracketed, hence the bracketed forms.
const GATEWAY_FORCED_PATTERNS: readonly RegExp[] = [
  /^169\.254\./, // IPv4 link-local 169.254.0.0/16 (all metadata)
  /^\[fe80:/i, // IPv6 link-local [fe80::...] (URL.hostname keeps brackets)
];
const GATEWAY_FORCED_LITERALS: ReadonlySet<string> = new Set(['[fd00:ec2::254]']); // ec2 IMDS IPv6 ULA

/** True when a hostname is link-local or a known cloud-metadata literal and must route through the gateway. */
function mustRouteThroughGateway(hostname: string): boolean {
  if (GATEWAY_FORCED_LITERALS.has(hostname)) return true;
  return GATEWAY_FORCED_PATTERNS.some((p) => p.test(hostname));
}

export function buildExclusionCheck(sphyrHost: string = 'api.sphyr.io'): (url: string) => boolean {
  return (url: string): boolean => {
    try {
      const u = new URL(String(url));
      // The configured gateway's own host always bypasses — checked FIRST so it
      // wins over mustRouteThroughGateway, preventing a self-loop if the gateway
      // is ever hosted on a link-local address.
      if (u.hostname === sphyrHost) return true;
      if (mustRouteThroughGateway(u.hostname)) return false;
      if (u.hostname === 'localhost' || u.hostname === '[::1]') return true;
      return isPrivateIpLiteral(u.hostname);
    } catch {
      return false;
    }
  };
}

// ───────────────────────── Internal helpers ─────────────────────────

type PatchOptions = { failClosed?: boolean };

type GlobalSymbols = Record<symbol, unknown>;

/** Detect whether a thrown error is a Sphyr gateway-unreachable error. */
function _isGatewayUnreachable(err: unknown): boolean {
  if (err instanceof SphyrNetworkError) return true;
  if (err && typeof err === 'object') {
    const e = err as { name?: string; code?: string };
    if (e.name === 'SphyrNetworkError') return true;
    if (e.code === 'GATEWAY_UNREACHABLE') return true;
  }
  return false;
}

function _logUnguarded(method: string, url: string): void {
  // Log only scheme://host/path — never query string or fragment.
  // Query parameters (e.g. ?token=sk-xxx) and fragments must not appear in
  // log aggregators where they could expose API keys or session tokens.
  let safeUrl = url;
  try {
    const u = new URL(url);
    safeUrl = `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    // If URL parsing fails, fall back to the raw url (safer than crashing).
  }
  // eslint-disable-next-line no-console
  console.warn(`[sphyr] UNGUARDED request: ${method} ${safeUrl} — Sphyr unreachable, fail-open mode`);
}

function _failClosedError(): SphyrNetworkError {
  return new SphyrNetworkError('Sphyr unreachable — fail-closed mode blocks this request', {
    code: 'GATEWAY_UNREACHABLE',
    retryable: false,
    requestId: '',
    docsUrl: 'https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE',
  });
}

// ───────────────────────── globalThis.fetch patching (CRITICAL fix #2) ─────────────────────────

/**
 * Patch globalThis.fetch so all non-excluded outbound calls route through
 * sphyrClient.call(). Stores the true original under Symbol.for so a
 * second patchFetch() does NOT overwrite it (idempotency).
 */
export function patchFetch(
  sphyrClient: SphyrClient,
  exclusionCheck: (url: string) => boolean,
  options: PatchOptions = {},
): void {
  const failClosed = options.failClosed ?? true; // fail-closed by default (security posture)
  const g = globalThis as unknown as GlobalSymbols;
  if (g[SPHYR_ORIGINAL_FETCH] !== undefined) {
    // Already patched — Symbol.for idempotency guard. Do NOT overwrite.
    return;
  }
  g[SPHYR_ORIGINAL_FETCH] = globalThis.fetch;

  globalThis.fetch = async function patchedFetch(
    input: Parameters<typeof globalThis.fetch>[0],
    init?: Parameters<typeof globalThis.fetch>[1],
  ): Promise<Response> {
    const url =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : (input as { url: string }).url;
    const original = (globalThis as unknown as GlobalSymbols)[SPHYR_ORIGINAL_FETCH] as typeof globalThis.fetch;

    if (exclusionCheck(url)) {
      // Excluded — bypass Sphyr entirely
      return original(input, init);
    }
    const reqInput = input instanceof Request ? input : null;
    const method = (init?.method ?? reqInput?.method ?? 'GET').toUpperCase() as
      | 'GET'
      | 'POST'
      | 'PUT'
      | 'PATCH'
      | 'DELETE'
      | 'HEAD';
    const body: string | undefined =
      init?.body != null ? String(init.body) : reqInput?.body ? await reqInput.clone().text() : undefined;
    const headers: Record<string, string> | undefined = init?.headers
      ? Object.fromEntries(new Headers(init.headers as ConstructorParameters<typeof Headers>[0]))
      : reqInput?.headers
        ? Object.fromEntries(reqInput.headers)
        : undefined;
    try {
      const result = (await sphyrClient.call({
        url,
        mthd: method,
        cat: 'auto-instrument',
        ...(body !== undefined ? { body } : {}),
        ...(headers !== undefined ? { headers } : {}),
      })) as { body?: unknown; status?: number; headers?: Record<string, string> };
      // Tool-drift check. Async — MUST await (losing await breaks BLOCK mode).
      let driftBody: unknown = result.body;
      if (typeof driftBody === 'string') {
        try {
          driftBody = JSON.parse(driftBody);
        } catch {
          /* non-JSON body — leave as string, drift check will skip */
        }
      }
      await maybeCheckToolDrift(driftBody, url, sphyrClient);
      return new Response(result.body !== undefined && result.body !== null ? String(result.body) : '', {
        status: typeof result.status === 'number' ? result.status : 200,
      });
    } catch (err) {
      if (_isGatewayUnreachable(err)) {
        if (failClosed) {
          throw _failClosedError();
        }
        _logUnguarded(method, url);
        return original(input, init);
      }
      throw err;
    }
  };
}

export function unpatchFetch(): void {
  const g = globalThis as unknown as GlobalSymbols;
  const stored = g[SPHYR_ORIGINAL_FETCH];
  if (stored !== undefined) {
    globalThis.fetch = stored as typeof globalThis.fetch;
    delete g[SPHYR_ORIGINAL_FETCH];
  }
}

// ───────────────────────── axios patching (CRITICAL fix #3) ─────────────────────────

type AxiosLike = {
  defaults: { adapter: unknown };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (config: any): Promise<any>;
};

/** @internal Exported for Plan 04's guard-verify.ts axios-installed detection only; not public API. */
export function tryRequireAxios(): AxiosLike | null {
  try {
    // Use createRequire so dynamic import works in both ESM and CJS bundles.
    // axios is an optional peerDep — silent return null if not installed.
    const require = createRequire(import.meta.url);
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const mod = require('axios');
    // axios v1.x default export shape: { default: <axios>, ... }
    return (mod.default ?? mod) as AxiosLike;
  } catch {
    return null;
  }
}

const HTTP_STATUS_TEXT: Record<number, string> = {
  200: 'OK',
  201: 'Created',
  204: 'No Content',
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
};

function statusText(status: number): string {
  return HTTP_STATUS_TEXT[status] ?? String(status);
}

/**
 * Patch axios.defaults.adapter — replace the array ['xhr','http','fetch']
 * with a custom function. Original ARRAY stored under Symbol.for so
 * unpatchAxios() restores it as an array (NOT a function) — CRITICAL fix #3.
 */
export function patchAxios(
  sphyrClient: SphyrClient,
  exclusionCheck: (url: string) => boolean,
  options: PatchOptions = {},
): void {
  const failClosed = options.failClosed ?? true; // fail-closed by default (security posture)
  const axios = tryRequireAxios();
  if (!axios) {
    // eslint-disable-next-line no-console
    console.debug('[sphyr] axios not installed — axios patching skipped');
    return;
  }
  const g = globalThis as unknown as GlobalSymbols;
  if (g[SPHYR_ORIGINAL_AXIOS_ADAPTER] !== undefined) {
    // Already patched — idempotency guard
    return;
  }
  // Store original ARRAY (NOT a function) — CRITICAL fix #3
  g[SPHYR_ORIGINAL_AXIOS_ADAPTER] = axios.defaults.adapter;

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const patchedAdapter = async (config: any): Promise<any> => {
    const url = String(config?.url ?? '');
    if (exclusionCheck(url)) {
      // Excluded — call axios with the original adapter set on this config only.
      // CRITICAL: do NOT swap axios.defaults.adapter globally;
      // that approach is racy under concurrency (concurrent non-excluded requests
      // would see the original adapter during the swap window and bypass Sphyr).
      // Instead, pass the original adapter through config.adapter so
      // dispatchRequest resolves it per-call without touching the global.
      const original = (globalThis as unknown as GlobalSymbols)[SPHYR_ORIGINAL_AXIOS_ADAPTER];
      return await axios({ ...config, adapter: original as never });
    }
    const method = String(config?.method ?? 'GET').toUpperCase() as
      | 'GET'
      | 'POST'
      | 'PUT'
      | 'PATCH'
      | 'DELETE'
      | 'HEAD';
    const body = config?.data !== undefined ? JSON.stringify(config.data) : undefined;
    const headers = config?.headers as Record<string, string> | undefined;
    try {
      const result = (await sphyrClient.call({
        url,
        mthd: method,
        cat: 'auto-instrument',
        ...(body !== undefined ? { body } : {}),
        ...(headers !== undefined ? { headers } : {}),
      })) as { body?: unknown; status?: number };
      // Tool-drift check. Async — MUST await (losing await breaks BLOCK mode).
      let driftBody: unknown = result.body;
      if (typeof driftBody === 'string') {
        try {
          driftBody = JSON.parse(driftBody);
        } catch {
          /* fall through */
        }
      }
      await maybeCheckToolDrift(driftBody, url, sphyrClient);
      return {
        data: result.body,
        status: typeof result.status === 'number' ? result.status : 200,
        statusText: statusText(typeof result.status === 'number' ? result.status : 200),
        headers: {},
        config,
        request: {},
      };
    } catch (err) {
      if (_isGatewayUnreachable(err)) {
        if (failClosed) {
          throw _failClosedError();
        }
        _logUnguarded(method, url);
        // Fail-open: call axios with original adapter scoped to this config only.
        // Do NOT swap axios.defaults.adapter globally — same concurrency hazard as
        // the exclusion path.
        const original = (globalThis as unknown as GlobalSymbols)[SPHYR_ORIGINAL_AXIOS_ADAPTER];
        return await axios({ ...config, adapter: original as never });
      }
      throw err;
    }
  };

  axios.defaults.adapter = patchedAdapter as never;
}

/**
 * Restore axios.defaults.adapter to its original ARRAY value — CRITICAL fix #3.
 */
export function unpatchAxios(): void {
  const axios = tryRequireAxios();
  if (!axios) return;
  const g = globalThis as unknown as GlobalSymbols;
  const stored = g[SPHYR_ORIGINAL_AXIOS_ADAPTER];
  if (stored !== undefined) {
    // Restore ARRAY (not a function) — CRITICAL fix #3
    axios.defaults.adapter = stored as never;
    delete g[SPHYR_ORIGINAL_AXIOS_ADAPTER];
  }
}
