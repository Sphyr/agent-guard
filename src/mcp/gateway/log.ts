// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { saltedHash, sessionReference } from '../../lib/crypto';
import { scrubPii, sanitizeRationale, EMAIL_RE, IPV4_RE, IPV6_RE } from '../../lib/pii';
import { insertRequestLog } from '../../lib/db/keys';
import { scanForEntropy } from '../../lib/entropy';
import { ENTROPY_THRESHOLD } from '../../lib/constants';
import type { RequestOutcome } from '../../types';
import type { GatewayContext } from './context';

/**
 * Masks EVERY part (hostname label or path segment) that carries the flagged
 * high-entropy token or independently exceeds the entropy threshold (SC-2
 * secret-non-persistence). Deliberately does not stop at the first hit — a
 * smuggled secret split across multiple labels/segments must never persist
 * in plaintext. Surrounding clean parts remain readable.
 *
 * Per part:
 *  1. PRIMARY: decoded-or-raw form contains tokenPrefix (first 16 raw chars of the
 *     flagged token). For hostname labels the prefix comparison is exact-case safe:
 *     the entropy scan runs on the URL serialization, where the hostname is already
 *     lowercased, so a host-channel tokenPrefix matches URL.hostname labels directly.
 *  2. FALLBACK: per-part scanForEntropy — catches additional secret-shaped parts
 *     beyond the one the gate fail-fasted on.
 */
function maskHighEntropyParts(value: string, delimiter: '.' | '/', bits: number, tokenPrefix: string | null): string {
  const parts = value.split(delimiter);
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!;
    if (!part) continue; // skip empty parts (leading slash produces empty first element)
    let matched = false;
    if (tokenPrefix) {
      matched = part.includes(tokenPrefix);
      if (!matched) {
        try {
          matched = decodeURIComponent(part).includes(tokenPrefix);
        } catch {
          /* percent-decode error — raw form already checked above */
        }
      }
    }
    let partBits = bits;
    if (!matched) {
      const hit = scanForEntropy({ url: part }, ENTROPY_THRESHOLD);
      if (hit) {
        matched = true;
        partBits = hit.entropy;
      }
    }
    if (matched) parts[i] = `[REDACTED · ${partBits.toFixed(1)} bits/char]`;
  }
  return parts.join(delimiter);
}

/**
 * Writes a salted log entry to D1.
 *
 * Multiple calls per request are safe: `logIndex` generates unique IDs
 * (`logId`, `logId-1`, `logId-2`, …) so there is no PRIMARY KEY collision
 * even when dry-run mode produces a DRY_RUN_BLOCKED entry followed by ALLOWED.
 *
 * `trace_id` is truncated defensively to 128 chars before insertion as a
 * belt-and-suspenders guard beyond the Zod .max(128) schema validation.
 * @security Finding #5 (Telemetry De-Optimization — trace_id)
 */
export async function writeLog(
  gctx: GatewayContext,
  opts: {
    outcome: RequestOutcome;
    riskScore: number;
    creditsUsed: number;
    rationale: string | null;
    denialProofPayload?: string | null;
    denialProofSig?: string | null;
    rule_id?: string | null;
    entropy_param?: string | null;
    entropy_field?: string | null;
    entropy_bits?: number | null;
    tokenPrefix?: string | null;
    /**
     * Do not store dest_host, dest_path, trace_id or category on this row. Set by
     * the registered-secret refusal: the registered value may sit in any of them.
     */
    withholdSecretBearingFields?: boolean;
  },
): Promise<void> {
  const session = gctx.session!;
  const { env, ip, logId, now, rawPurgeAt, retainUntil } = gctx;
  const { trace_id, mthd, cat } = gctx.args;

  [gctx.cachedUrlHash, gctx.cachedIpHash, gctx.cachedSessTokenHash, gctx.cachedUserIdHash] = await Promise.all([
    gctx.cachedUrlHash ?? saltedHash(gctx.urlForHash, env.LOG_SALT, 'url'),
    gctx.cachedIpHash ?? saltedHash(ip, env.LOG_SALT, 'ip'),
    gctx.cachedSessTokenHash ?? sessionReference(gctx.args.sess_token, env.LOG_SALT),
    gctx.cachedUserIdHash ?? saltedHash(session.user_id, env.LOG_SALT, 'user_id'),
  ]);

  const dbLogId = gctx.logIndex === 0 ? logId : `${logId}-${gctx.logIndex}`;
  gctx.logIndex++;

  // Defensive truncation — Zod .max(128) is the primary guard, but callers
  // of insertRequestLog that bypass the schema layer are also protected.
  const safeTraceId = trace_id && !opts.withholdSecretBearingFields ? trace_id.slice(0, 128) : null;

  // ── Destination visibility ──────────────────────
  // dest_host: url.hostname only — strips userinfo AND non-standard ports to prevent
  //   userinfo/credential leakage. Port drop is intentional per A4.
  //   Capped at RFC-1035 maximum hostname length (253 chars).
  // dest_path: url.pathname only — query string always absent. Capped at 1024 chars.
  // privacy_mode is read once at audit_sess handshake and cached in SessionData
  //   (no per-request D1 read —). Up-to-session-TTL lag after opt-in is accepted
  //   and documented in audit_sess.ts. The retroactive scrub covers already-stored
  //   rows; in-flight sessions may write plaintext until renewal (Pitfall 1).
  // Masking precondition: mask ONLY when resolvedField.startsWith('url') AND resolvedBits != null.
  //   Masking is per-part and unconditional on entropy_param attribution: EVERY hostname label
  //   and EVERY path segment that carries the flagged token (tokenPrefix) or is independently
  //   secret-shaped (per-part scanForEntropy) is redacted (SC-2 secret-non-persistence).
  //   resolvedParam != null (query-param hit) does NOT skip path masking — a path segment can
  //   mirror the query token or be independently high-entropy; clean segments stay readable.
  //   There is no 'url.query' field in this codebase; entropy_field is always 'url', 'body',
  //   'headers', or 'trace_id'. An entropy hit on body/headers does NOT mask host or path (Pitfall 2).
  const DEST_PATH_CAP = 1024;
  const DEST_HOST_CAP = 253; // RFC 1035 maximum hostname length
  let dest_host: string | null = null;
  let dest_path: string | null = null;

  if (!session.privacy_mode && !opts.withholdSecretBearingFields && gctx.urlObj) {
    let host = gctx.urlObj.hostname; // hostname only — userinfo/port stripped by URL parse
    let path = gctx.urlObj.pathname; // pathname only — query already absent

    // Coalesce entropy signals: opts (non-dry-run spread from entropyCols) takes precedence
    // over gctx.entropyContext (dry-run path written by phase 07, read by phase 12).
    const resolvedField = opts.entropy_field ?? gctx.entropyContext?.entropy_field ?? null;
    const resolvedBits = opts.entropy_bits ?? gctx.entropyContext?.entropy_bits ?? null;
    const resolvedPrefix = opts.tokenPrefix ?? gctx.entropyContext?.tokenPrefix ?? null;

    if (resolvedField?.startsWith('url') && resolvedBits != null) {
      // Hostname-channel smuggling: redact every secret-bearing DNS label.
      host = maskHighEntropyParts(host, '.', resolvedBits, resolvedPrefix);
      // Path hygiene runs regardless of resolvedParam: even when the fail-fast scan
      // attributed the hit to a query param, a path segment mirroring the same token —
      // or an independently secret-shaped segment — must never persist.
      path = maskHighEntropyParts(path, '/', resolvedBits, resolvedPrefix);
    }

    dest_host = host.slice(0, DEST_HOST_CAP);

    // per-segment email/IP masking — strips low-entropy PII (email addresses,
    // IPv4, IPv6) from path segments before storage so the "no PII in forensic logs"
    // claim stays accurate for the masked classes. UUID segments are intentionally
    // preserved (owner's own pseudonymous resource IDs — exemption).
    // Shared /g regexes — use .replace only; never .test/.exec here (lastIndex statefulness).
    // scrubPii() is deliberately NOT called on segments — it fires UUID_RE/PHONE_RE which
    // would mask UUID resource IDs and degrade feature value (Pitfall 5).
    if (path !== '/') {
      const maskedSegments = path.split('/').map((seg) => {
        if (!seg) return seg;
        return seg.replace(EMAIL_RE, '[EMAIL]').replace(IPV4_RE, '[IPv4]').replace(IPV6_RE, '[IPv6]');
      });
      path = maskedSegments.join('/');
    }

    dest_path = path.slice(0, DEST_PATH_CAP);
  }

  await insertRequestLog(env.DB, {
    id: dbLogId,
    key_id: session.key_id,
    user_id_hash: gctx.cachedUserIdHash!,
    url_hash: gctx.cachedUrlHash!,
    domain_hash: gctx.domainHash,
    method: mthd,
    category: opts.withholdSecretBearingFields ? null : scrubPii(cat),
    outcome: opts.outcome,
    risk_score: Math.round(opts.riskScore),
    credits_used: opts.creditsUsed,
    rationale: opts.rationale ? sanitizeRationale(opts.rationale) : null,
    caller_ip: gctx.cachedIpHash!,
    trace_id: safeTraceId,
    sess_token_hash: gctx.cachedSessTokenHash!,
    product: 'gateway',
    raw_purge_at: rawPurgeAt,
    retain_until: retainUntil,
    created_at: now,
    denial_proof_payload: opts.denialProofPayload ?? null,
    denial_proof_sig: opts.denialProofSig ?? null,
    rule_id: opts.rule_id ?? null,
    agent_id: session.agent_id ?? null,
    entropy_param: opts.entropy_param ?? null,
    entropy_field: opts.entropy_field ?? null,
    entropy_bits: opts.entropy_bits ?? null,
    dest_host,
    dest_path,
  });
}
