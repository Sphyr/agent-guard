// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { sha256, generateId, getHmacSecret, getUnresolvableSecret, buildKeyring } from '../../../lib/crypto';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import { TIMEOUTS } from '../../../lib/constants';
import type { GatewayContext } from '../context';
import log from '../../../lib/log';
import { SphyrError } from '../../../lib/server-error';

/**
 * Deterministic lexicographic canonicalization of request headers for HMAC signing.
 * Returns sha256('') for empty or absent headers, preserving cross-SDK hash parity.
 *
 * Sort is lexicographic on lowercased keys to avoid locale-dependent localeCompare,
 * which can produce different orderings across V8/Node.js/Go/Python runtimes.
 * Length-prefixing prevents injection collisions (embedding \n in values to simulate
 * multiple headers). UTF-8 byte length guarantees cross-runtime parity.
 */
async function computeHeadersHash(headers: Record<string, string> | null | undefined): Promise<string> {
  if (!headers || Object.keys(headers).length === 0) {
    return sha256('');
  }
  const sortedKeys = Object.keys(headers).sort((a, b) => {
    const aLower = a.toLowerCase();
    const bLower = b.toLowerCase();
    return aLower < bLower ? -1 : aLower > bLower ? 1 : 0;
  });
  const encoder = new TextEncoder();
  const canonicalHeaders = sortedKeys
    .map((k) => {
      const kLen = encoder.encode(k).length;
      const vLen = encoder.encode(headers[k]).length;
      return `${kLen}:${k.toLowerCase()}:${vLen}:${headers[k]}`;
    })
    .join('');
  return sha256(canonicalHeaders);
}

/**
 * Phase 02 — HMAC verification (constant-time, session-bound) + replay detection.
 *
 * Payload formula (v2, length-prefixed — unambiguous by construction):
 *   "sphyr-net-v2:" + LP(nonce) + LP(ts) + LP(url) + LP(mthd)
 *                   + LP(bodyHash) + LP(headersHash) + LP(cat) + LP(trace_id)
 *   where LP(f) = byteLen_utf8(f) + ":" + f  (segments abut; absent trace_id -> "0:")
 *
 * The nonce is read from the KV session and binds the signature to this specific
 * session — a signature cannot be replayed in any other session.
 *
 * Timing-oracle defence: HMAC runs regardless of whether the session exists.
 * If session is null, a dummy nonce is used and the sig check always fails,
 * but both paths take the same amount of time. SESS_INVALID is returned
 * after the HMAC completes, not before.
 * @security Finding #1 (Context Smuggling — Session-Agnostic Perpetual Signatures)
 *
 * claim() and verifyHmac() run concurrently via Promise.all.
 * timing-oracle defense preserved — null-session path uses sentinel key
 * so claim() executes with the same timing as the valid-session path.
 */
export async function phaseHmac(gctx: GatewayContext): Promise<McpToolResult | null> {
  const { env } = gctx;
  const { url, mthd, body, headers, cat, trace_id, sig, ts } = gctx.args;

  const bodyHash = await sha256(body ?? '');
  const headersHash = await computeHeadersHash(headers);

  const nonce = gctx.session?.nonce ?? generateId();
  // v2 canonical encoding: length-prefix every top-level field so the payload is
  // unambiguous by construction (no field validator is load-bearing). Each field
  // becomes `<utf-8 byteLen>:<value>`, segments abut (length prefix self-delimits),
  // mirroring computeHeadersHash above. The leading `sphyr-net-v2:` literal versions
  // the format and domain-separates it from the handshake / tool-call-log payloads.
  // MUST match sdk/python/sphyr_sdk/_signing.py, sdk/ts/guard-crypto.ts, and
  // sdk/agent_guard_utils.js byte-for-byte. `mthd` is already uppercase (zod enum);
  // `trace_id ?? ''` preserves the absent-trace_id semantics (→ `0:`).
  const lp = (f: string): string => `${new TextEncoder().encode(f).length}:${f}`;
  const sigPayload =
    'sphyr-net-v2:' +
    lp(nonce) +
    lp(String(ts)) +
    lp(url) +
    lp(mthd) +
    lp(bodyHash) +
    lp(headersHash) +
    lp(cat) +
    lp(trace_id ?? '');

  // ── Replay detection + HMAC (parallel) ──────────────────────────────────────
  // claim() and verifyHmac() are concurrent: neither is predicated on the other.
  // launch both in Promise.all; short-circuit only after both resolve.
  // timing-oracle defense preserved — HMAC always runs regardless of session existence.
  //       Sentinel key used when gctx.session is null so claim() executes with the
  //       same timing as the valid-session path; session null check deferred to AFTER
  //       Promise.all so an attacker cannot distinguish null-session from HMAC failure
  //       by measuring response time.
  // always-write rationale — claim() writes the replay entry unconditionally.
  //       If !sigValid: entry was written but expires naturally (TTL-bounded self-DoS only,
  //       strictly within the attacker's own per-key shard; cross-key impact impossible).
  //       If sigValid && !notReplay: replay detected; entry already existed.
  //       This is intentional — not a regression from  /.
  const normalizedSig = sig.toLowerCase();
  // TTL must be 2× the timestamp validation window: a signature valid at ts−300
  // can be replayed until ts+300 — the cache entry must cover the full 600 s span.
  const ttlSec = TIMEOUTS.CLOCK_SKEW_WINDOW_SEC * 2;

  // Use sentinel key when session is null — ensures DO stub creation succeeds and
  // claim() executes with the same timing as the valid-session path (timing-oracle defense).
  // The sentinel DO instance is isolated per shard — no cross-key state contamination.
  const shardKey = gctx.session?.key_id ?? '__timing_sentinel__';
  const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(shardKey));

  // HMAC secret — valid-session timing: cache hit ~0.1ms, D1 miss ~60ms (see getHmacSecret).
  // Null-session path uses the random unresolvable-secret dummy inline without calling
  // getHmacSecret, so the HMAC computation still runs on an unguessable key.
  // KNOWN LIMITATION: a first-request-per-key (cold isolate cache) does a D1
  // read + decrypt (~60ms) that the null-session path does NOT, so a valid-but-cold session
  // is timing-distinguishable from an invalid one on that first request. The gap is masked by
  // the concurrent Promise.all(claim, verifyHmac) and by internet RTT jitter, but it is NOT
  // "sub-ms" — do not rely on this path being timing-flat. A full fix (equalize the I/O or add
  // a delay floor) is deferred; both have trade-offs (D1 amplification / added rejection latency).
  const hmacSecret = gctx.session
    ? await getHmacSecret(gctx.session.key_id, env.DB, buildKeyring(env), gctx.request_id)
    : getUnresolvableSecret();

  let notReplay: boolean;
  let sigValid: boolean;
  try {
    // The per-key secret is resolved through the versioned keyring via
    // getHmacSecret(buildKeyring(env)) above — rotation is handled there
    // by version-stamped envelopes; this path needs no rotation-specific branching.
    // claim() and verifyHmac() run concurrently via Promise.all. The HMAC
    // verification path runs regardless of session existence — sentinel above ensures
    // the call cost is identical so an attacker cannot distinguish null-session from
    // invalid-signature by response timing.
    // HMAC verification is performed inline (fresh importKey per call), which keeps the
    // per-request HMAC cost visible at the security boundary.
    // Hex pre-filter: normalizedSig is always lowercase (line 80). Bail if non-hex
    // or odd-length before attempting to build the byte buffer.
    if (!normalizedSig || !/^[0-9a-f]+$/.test(normalizedSig) || normalizedSig.length % 2 !== 0) {
      log.warn('sphyr_net.sig_malformed_hex', { request_id: gctx.request_id });
      sigValid = false;
      notReplay = true; // malformed sig is structurally unreplayable — skip DO write to protect sentinel shard
    } else {
      const hmacEnc = new TextEncoder();
      const importedKey = await crypto.subtle.importKey(
        'raw',
        hmacEnc.encode(hmacSecret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['verify'],
      );
      const sigBuf = new Uint8Array(normalizedSig.match(/.{1,2}/g)!.map((b) => parseInt(b, 16)));
      const hmacCheck = crypto.subtle.verify('HMAC', importedKey, sigBuf, hmacEnc.encode(sigPayload));
      [notReplay, sigValid] = await Promise.all([stub.claim(normalizedSig, ttlSec), hmacCheck]);
    }
  } catch (doErr) {
    // Fail-closed: claim() throws → cannot guarantee non-replay.
    log.error('sphyr_net.replay_cache_error', {
      request_id: gctx.request_id,
      error:
        doErr instanceof SphyrError
          ? doErr
          : new SphyrError('GUARD_NET_REPLAY_CACHE_ERROR', {
              caught: true,
              errName: doErr?.constructor?.name ?? 'UnknownError',
            }),
    });
    // tag outcome for emitLatency
    gctx.pipelineOutcome = 'DO_UNAVAILABLE';
    return makeErr(ERR.SIG_PROCESSING_ERROR, 'Request validation failed. Please retry.', {
      remediation: {
        action: 'RESIGN',
        description:
          'Context: An internal error occurred during signature verification. The request was not processed. Instruction: Wait 500 ms and retry the call once with a fresh signature. If the error persists, the gateway may be degraded.',
      },
    });
  }

  gctx.sigValid = sigValid;

  // SESS_INVALID deferred until after Promise.all to preserve timing-oracle defense.
  if (!gctx.session) {
    gctx.pipelineOutcome = 'HMAC_INVALID';
    return makeErr(ERR.SESS_INVALID, 'Invalid or expired session. Call audit_sess first.', {
      remediation: {
        action: 'REAUTHENTICATE',
        description:
          'Context: Session tokens expire after 30 minutes or are invalidated by a key rotation. Instruction: Call audit_sess with your API key to obtain a new sess_token and nonce, then retry this call.',
      },
    });
  }

  // HMAC failures (sigValid=false) are handled by phase03 (phaseSessionChecks) which
  // emits HMAC_INVALID analytics, logs the request, and returns SIG_INVALID.
  // phaseHmac returns null here to let the pipeline continue to phase03.

  if (!notReplay) {
    gctx.pipelineOutcome = 'HMAC_INVALID';
    return makeErr(ERR.SIG_INVALID, 'Signature already used. Re-sign the request with a fresh timestamp.', {
      remediation: {
        action: 'RESIGN',
        description:
          'Context: This signature has already been used. Each request must carry a unique ts value to prevent replays. Instruction: Increment ts by at least 1 second (or use the current epoch), re-sign, and retry.',
      },
    });
  }

  // session is non-null from here — TypeScript narrowing applies.
  return null;
}
