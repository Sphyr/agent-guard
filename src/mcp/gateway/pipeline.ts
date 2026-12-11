// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { GatewayContext } from './context';
import type { McpToolResult } from '../utils/errors';
import { emitLatency } from '../../lib/analytics';
import { DENIAL_KEY_ID, saltedHash, sessionReference, signEd25519, type DenialPayload } from '../../lib/crypto';
import { RECORD_VERSION, allocateRecordSeq, signActionRecord, type ActionRecordPayload } from '../../lib/records';
import { updateRequestLogDenialProof } from '../../lib/db/keys';
import { phaseTimestamp } from './phases/01-timestamp';
import { phaseHmac } from './phases/02-hmac';
import { phaseSessionChecks } from './phases/03-session-checks';
import { phaseRateLimit } from './phases/04-rate-limit';
import { phasePauseChecks } from './phases/05-pause-checks';
import { phaseUrlSafety } from './phases/06-url-safety';
import { phaseEntropy } from './phases/07-entropy';
import { phaseDnsPinning } from './phases/08-dns-pinning';
import { phaseHoneytoken } from './phases/09-honeytoken';
import { phaseCredits } from './phases/10-credits';
import { phaseProxy } from './phases/11-proxy';
import { phaseResponse } from './phases/12-response';
import { SphyrError } from '../../lib/server-error';

const PHASES = [
  phaseTimestamp, // index 0 — pre-session, never sign
  phaseHmac, // index 1 — pre-session ; never sign (replay exits at index 1 are out of scope)
  phaseSessionChecks, // index 2 — first signable phase (post-session )
  phaseRateLimit,
  phasePauseChecks,
  phaseUrlSafety,
  phaseEntropy,
  phaseHoneytoken, // Before DNS resolution: canary domains are intentionally NXDOMAIN
  phaseDnsPinning,
  phaseCredits,
  phaseProxy,
  phaseResponse, // index 11 — INBOUND_SAFETY_BLOCKED is in scope (phase 3+)
];

/**
 * Attach a signed denial_proof to a post-session block.
 *
 * Mutates the JSON envelope in result.content[0].text by adding a `denial_proof: { payload, sig }`
 * nested object. Signature is over the canonical JSON serialization of payload (alphabetical key
 * order via SORTED_KEYS replacer in src/lib/crypto.ts).
 *
 * Fail-open: if signing throws (missing/malformed DENIAL_SIGNING_KEY, JSON parse error), return
 * the original result unchanged. The block decision is the authoritative security action; the
 * proof is an enhancement.
 *
 * Caller is responsible for the gate: i >= 2 (post-session phase) AND gctx.session !== null
 * AND result.isError === true. This helper assumes those preconditions and reads gctx.args.sess_token
 * (only to derive the salted session reference), gctx.now, gctx.request_id directly (the JSON does not carry request_id).
 *
 * Returns both the augmented McpToolResult AND a `persisted` field for the caller to fire-and-forget
 * the DB UPDATE. persisted is non-null only on signing success; null on fail-open paths.
 */
async function attachDenialProof(
  result: McpToolResult,
  gctx: GatewayContext,
): Promise<{ result: McpToolResult; persisted: { payload: string; sig: string } | null }> {
  const signingKey = gctx.env.DENIAL_SIGNING_KEY;
  if (!signingKey || signingKey.length === 0) return { result, persisted: null };
  if (!result.content[0]?.text) return { result, persisted: null }; // explicit guard — makes precondition visible
  // The receipt names the session by reference, never by its token: the token is a bearer
  // credential, and a receipt is meant to be handed to outsiders and is stored in request_logs.
  // Without the salt there is no safe reference, so no proof (the block still stands).
  const logSalt = gctx.env.LOG_SALT;
  if (!logSalt || logSalt.length === 0) return { result, persisted: null };
  try {
    const existing = JSON.parse(result.content[0].text) as Record<string, unknown>;
    const blockReason = typeof existing.code === 'string' ? existing.code : '';
    const payload: DenialPayload = {
      block_reason: blockReason,
      kid: DENIAL_KEY_ID,
      request_id: gctx.request_id ?? '',
      session_id: await sessionReference(gctx.args.sess_token, logSalt),
      timestamp: Math.floor(gctx.now / 1000),
    };
    const sig = await signEd25519(signingKey, payload);
    // embed public_key and key_url so receipts are self-verifying.
    // Both are envelope metadata; the canonical signing payload (5 fields) is unchanged.
    //
    // Defense-in-depth per revised production cold-start cannot reach the omit branch
    // because validate-config (src/lib/validate-config.ts) gates worker boot on both vars
    // being non-empty. This check guards against an empty-string runtime load (partial-deploy
    // / config-drift state) — block decision still stands, affected field is omitted.
    const publicKey = gctx.env.DENIAL_PUBLIC_KEY_SPKI;
    const keyUrl = gctx.env.DENIAL_KEY_URL;
    const denialProof: Record<string, unknown> = { payload, sig };
    if (publicKey && publicKey.length > 0) denialProof.public_key = publicKey;
    if (keyUrl && keyUrl.length > 0) denialProof.key_url = keyUrl;
    const augmented = { ...existing, denial_proof: denialProof };
    const augmentedResult: McpToolResult = {
      content: [{ type: 'text' as const, text: JSON.stringify(augmented) }],
      isError: true as const,
    };
    // DB column stores JSON-stringified payload blob
    return { result: augmentedResult, persisted: { payload: JSON.stringify(payload), sig } };
  } catch {
    // Fail-open: block stands, proof omitted. Do not log key contents (timing-oracle defense).
    return { result, persisted: null };
  }
}

/**
 * Attach a signed action record (src/lib/records.ts) to a tool result, as a `record`
 * field next to the existing fields. Used for refusals (next to `denial_proof`) and,
 * when RECEIPTS_FOR_ALLOWED is "true", for forwarded requests.
 *
 * The field is appended to the JSON text rather than re-serialising the whole result:
 * a forwarded result carries the upstream body, which can be large.
 *
 * Fail-open like attachDenialProof: if signing fails the result is returned unchanged.
 * The record carries no URL, body, header value or session token (F-18).
 */
async function attachActionRecord(
  result: McpToolResult,
  gctx: GatewayContext,
  outcome: string,
  rule: string | null,
): Promise<McpToolResult> {
  const signingKey = gctx.env.DENIAL_SIGNING_KEY;
  const session = gctx.session;
  const text = result.content[0]?.text;
  if (!signingKey || !session || !text || !text.startsWith('{') || !text.endsWith('}') || text === '{}') return result;
  // Without the salt there is no safe session reference (as for denial_proof): no record.
  if (!gctx.env.LOG_SALT) return result;
  try {
    // Same value as request_logs.url_hash, so a record can be matched to its log row.
    const urlHash = gctx.cachedUrlHash ?? (await saltedHash(gctx.urlForHash, gctx.env.LOG_SALT, 'url'));
    gctx.cachedUrlHash = urlHash;
    // v3: the session by reference (never the token), and this record's place in it.
    // Numbered last, after everything that can fail, so a number is not used up by a
    // record that is never issued.
    const sessionRef = await sessionReference(gctx.args.sess_token, gctx.env.LOG_SALT);
    const seq = await allocateRecordSeq(gctx.env.SESSION_GUARD, session.key_id, sessionRef);
    const payload: ActionRecordPayload = {
      v: RECORD_VERSION,
      kid: DENIAL_KEY_ID,
      outcome,
      rule,
      key_id: session.key_id,
      request_id: gctx.request_id ?? '',
      ts: Math.floor(gctx.now / 1000),
      method: gctx.args.mthd,
      url_hash: urlHash,
      upstream_status: gctx.proxyRes?.status ?? null,
      card_fingerprint: session.card_fingerprint ?? null,
      owner: session.owner ?? null,
      ancestor_key_id: gctx.ancestorKeyId ?? null,
      session_ref: sessionRef,
      seq,
      scope: gctx.env.RECEIPTS_FOR_ALLOWED === 'true' ? 'all' : 'refused',
      // Only on a refusal caused by a cancelled key or ancestor (lib/cancellation.ts).
      // Optional and signed like every other field, so v3 verifiers accept it.
      ...(gctx.cancellationId !== undefined ? { cancellation_id: gctx.cancellationId } : {}),
      // Only for a child key labelled with a skill (lib/skill-label.ts). Optional and
      // signed, so v3 verifiers accept it and records without it are unchanged.
      ...(session.skill !== undefined ? { skill: session.skill } : {}),
    };
    const sig = await signActionRecord(signingKey, payload);
    const record: Record<string, unknown> = { payload, sig };
    const publicKey = gctx.env.DENIAL_PUBLIC_KEY_SPKI;
    const keyUrl = gctx.env.DENIAL_KEY_URL;
    if (publicKey && publicKey.length > 0) record.public_key = publicKey;
    if (keyUrl && keyUrl.length > 0) record.key_url = keyUrl;
    const augmented = `${text.slice(0, -1)},"record":${JSON.stringify(record)}}`;
    return { ...result, content: [{ type: 'text' as const, text: augmented }] };
  } catch {
    return result;
  }
}

/** Code of a refusal result, read from its JSON envelope. */
function refusalCode(result: McpToolResult): string {
  try {
    const parsed = JSON.parse(result.content[0]?.text ?? '{}') as { code?: unknown };
    return typeof parsed.code === 'string' ? parsed.code : '';
  } catch {
    return '';
  }
}

/**
 * Runs the gateway pipeline phases in order.
 * Each phase returns null to continue or a McpToolResult to short-circuit.
 * Phase 12 (phaseResponse) always returns a non-null result.
 *
 * post-session error exits (phase index >= 2 with non-null session) get a
 * denial_proof and a signed action record attached to the JSON envelope before return.
 * A forwarded request gets an action record when RECEIPTS_FOR_ALLOWED is "true".
 */
export async function runGatewayPipeline(gctx: GatewayContext): Promise<McpToolResult> {
  for (let i = 0; i < PHASES.length; i++) {
    const phase = PHASES[i]!;
    const t0 = gctx.timings !== undefined ? performance.now() : 0;
    const result = await phase(gctx);
    if (gctx.timings !== undefined) {
      gctx.timings[phase.name] = performance.now() - t0;
    }
    if (result !== null) {
      // fire-and-forget AE emit on every pipeline exit.
      // emitLatency NEVER throws — guard is inside the function body.
      emitLatency(gctx.env.PIPELINE_LATENCY, gctx, result);

      // post-session signing gate.
      // i >= 2 = phaseSessionChecks or later. gctx.session !== null excludes phase 02
      // null-session exits . result.isError filters phase 12 happy path.
      if (i >= 2 && result.isError && gctx.session !== null) {
        const { result: enhanced, persisted } = await attachDenialProof(result, gctx);
        if (persisted) {
          // persist denial_proof to request_logs fire-and-forget (must NOT block the response).
          // dbLogId derivation mirrors src/mcp/gateway/log.ts:41 inverse:
          //   log.ts sets dbLogId = logIndex === 0 ? logId : `${logId}-${logIndex}`, then logIndex++.
          //   After writeLog returns, logIndex is one MORE than the index used for the row just written.
          //   Most-recent row's id: logIndex was 0 → row id is gctx.logId; logIndex was N>0 → `${gctx.logId}-${N}`.
          //   After the increment, logIndex is N+1, so: lastLogId = logIndex <= 1 ? gctx.logId : `${gctx.logId}-${logIndex - 1}`.
          const lastLogId = gctx.logIndex <= 1 ? gctx.logId : `${gctx.logId}-${gctx.logIndex - 1}`;
          gctx.ctx.waitUntil(updateRequestLogDenialProof(gctx.env.DB, lastLogId, persisted.payload, persisted.sig));
        }
        return attachActionRecord(enhanced, gctx, 'REFUSED', refusalCode(result));
      }
      // A forwarded request (phase 12 success) gets a record only when the gateway opts in.
      if (!result.isError && gctx.proxyRes !== null && gctx.env.RECEIPTS_FOR_ALLOWED === 'true') {
        return attachActionRecord(result, gctx, gctx.pipelineOutcome ?? 'ALLOWED', null);
      }
      return result;
    }
  }
  throw new SphyrError('PIPELINE_FELL_THROUGH', { source: 'sphyr_net' });
}
