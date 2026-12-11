// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { scanForEntropy } from '../../../lib/entropy';
import { isAllowedSignedUrlParam, BUILTIN_ALLOW_RULES, parseOperatorAllowRules } from '../../../lib/allow-rules';
import type { AllowRule } from '../../../lib/allow-rules';
import { autoPauseOnRepeatedViolation } from '../../../lib/auto-pause';
import { enqueueNotificationEvent } from '../../../lib/webhooks';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import { ENTROPY_THRESHOLD } from '../../../lib/constants';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { checkRegisteredSecrets } from './07a-registered-secrets';

/**
 * Phase 07 — Shannon entropy scan on URL/body/headers/trace_id.
 *
 * Scans for high-entropy substrings that could be smuggled secrets
 * (API keys, private keys, session tokens). JWT tokens (eyJ prefix)
 * are automatically excluded — they're legitimate.
 *
 * Mode: the scan blocks only when env.ENTROPY_MODE is exactly "ENFORCE". Otherwise
 * (the default) a hit is recorded as a fault on the request's log row and the
 * request goes through, the same path a dry-run key takes. The scan cannot tell an
 * agent's own credential from a stolen one, so on its own it is a signal, not a gate.
 */
/**
 * Returns a URL string for entropy scanning with the values of allow-listed signed-URL
 * params (e.g. a well-formed AWS SigV4 `X-Amz-Signature`) blanked, so a benign signature
 * is not flagged as a smuggled secret. Operates on a clone — never mutates `gctx.urlObj`.
 * A value is blanked only when host + required siblings + exact value shape all match
 * (see `allow-rules.ts`), so a stuffed secret (wrong shape / missing siblings) is still
 * scanned. Built-in rules only; operator-authored rules are added with the rule store.
 */
/**
 * Best-effort reverse lookup: which query param's value contains the flagged token?
 * Captured into the block rationale (the param NAME only — structural, not PII) so the
 * weekly hash-blind learning job can cluster entropy events by stable context
 * (domain_hash, field, param name) instead of by the random token value.
 * Returns null for non-URL fields or when the token spans no single param.
 */
export function queryParamForToken(urlObj: URL | null | undefined, field: string, tokenPrefix: string): string | null {
  if (!urlObj || !field.startsWith('url') || !tokenPrefix) return null;
  for (const [name, value] of urlObj.searchParams.entries()) {
    // searchParams decodes values; the scanner tokenizes the serialized URL — check both forms.
    if (value.includes(tokenPrefix) || encodeURIComponent(value).includes(tokenPrefix)) return name;
  }
  return null;
}

function buildEntropyScanUrl(urlObj: URL, rules: readonly AllowRule[]): string {
  if (rules.length === 0) return urlObj.toString();
  const host = urlObj.hostname;
  const present = new Set(urlObj.searchParams.keys());
  let modified = false;
  const clone = new URL(urlObj.toString());
  for (const [name, value] of urlObj.searchParams.entries()) {
    if (isAllowedSignedUrlParam(host, name, value, present, rules)) {
      clone.searchParams.set(name, '');
      modified = true;
    }
  }
  return modified ? clone.toString() : urlObj.toString();
}

export async function phaseEntropy(gctx: GatewayContext): Promise<McpToolResult | null> {
  // Registered secrets first: an exact match, enforced whatever ENTROPY_MODE says.
  const registered = await checkRegisteredSecrets(gctx);
  if (registered) return registered;

  const session = gctx.session!;
  const { env, ctx } = gctx;
  const { url, body, headers, trace_id } = gctx.args;

  // Headers are joined as "key:value\n" so the scanner treats them as a single field.
  const headersStr = headers
    ? Object.entries(headers)
        .map(([k, v]) => `${k}:${v}`)
        .join('\n')
    : '';

  // entropy_allowlist is pre-fetched by phase 05 into gctx.
  let allowlistPrefixes: string[] = [];
  try {
    const raw = gctx.entropyAllowlist;
    if (raw) allowlistPrefixes = JSON.parse(raw) as string[];
  } catch {
    /* degrade to empty allowlist */
  }

  // Allow-listed signed-URL signatures (e.g. AWS SigV4) are blanked before scanning so a
  // benign presigned URL is not flagged. gctx.urlObj is set by phase 06 (runs before 07).
  // Per-key allow rules, snapshotted into the session at audit_sess (zero per-request I/O):
  // built-ins (unless this key disabled them) + this key's operator-authored rules.
  const allowRules: AllowRule[] = [
    ...(session.entropy_builtin_rules_enabled !== false ? BUILTIN_ALLOW_RULES : []),
    ...parseOperatorAllowRules(session.entropy_allow_rules),
  ];
  const scanUrl = gctx.urlObj ? buildEntropyScanUrl(gctx.urlObj, allowRules) : url;

  const entropyHit = scanForEntropy(
    {
      url: scanUrl,
      ...(body ? { body } : {}),
      ...(headersStr ? { headers: headersStr } : {}),
      ...(trace_id ? { trace_id } : {}),
    },
    ENTROPY_THRESHOLD,
    undefined,
    allowlistPrefixes,
  );

  if (entropyHit) {
    // Param NAME (not value) gives the learning job its stable context key; the comma-free
    // encoding keeps the rationale's `key=value,` grammar parseable.
    const hitParam = queryParamForToken(gctx.urlObj, entropyHit.field, entropyHit.tokenPrefix);
    // Human-readable audit string ONLY — the weekly learning job reads the
    // structured entropy_* columns below, never this string (migration 0039).
    // Cap the RAW param name before encoding so a multibyte/escaped name can
    // never be sliced mid-%XX escape (fixes review #4).
    // The rationale is PERSISTED (request_logs.rationale), so it must never carry
    // token material: it used to include `prefix=<first 16 chars of the token>`,
    // which stored up to half of a blocked secret (F-18). tokenPrefix stays
    // in-memory only, as the segment locator for maskEntropySegment below.
    const rationale =
      `entropy_violation:field=${entropyHit.field},bits=${entropyHit.entropy}` +
      (hitParam ? `,param=${encodeURIComponent(hitParam.slice(0, 64))}` : '');
    // Structured learning channel (migration 0039): raw param NAME (no encoding,
    // capped), field class, entropy bits. NULL param ⇒ non-query hit, not learnable.
    // tokenPrefix (first 16 raw chars of the flagged token) is the segment locator
    // used by maskEntropySegment in writeLog to identify the offending path segment.
    // It flows to BOTH non-dry-run writeLog opts (via spread) and gctx.entropyContext
    // (dry-run path via phase 12). The key name matches writeLog's opts.tokenPrefix — no rename needed.
    const entropyCols = {
      entropy_param: hitParam ? hitParam.slice(0, 128) : null, // 128 = allow-rule param_name cap (emergency.ts)
      entropy_field: entropyHit.field,
      entropy_bits: entropyHit.entropy,
      tokenPrefix: entropyHit.tokenPrefix,
    };
    if (session.dry_run || env.ENTROPY_MODE !== 'ENFORCE') {
      gctx.dryRunFaults.push(rationale);
      gctx.entropyContext = entropyCols; // phase 12 writes the DRY_RUN_BLOCKED row
      // Dry-run key or monitor mode: skip the auto-pause counter and the block
      // notification, and allow the request through. The hit is still logged.
    } else {
      await writeLog(gctx, {
        outcome: 'BLOCKED',
        riskScore: 90,
        creditsUsed: 0,
        rationale,
        rule_id: 'entropy_violation',
        ...entropyCols,
      });

      // V3: Auto-pause key after 3 entropy blocks in 60s (anti-RL training loop)
      await autoPauseOnRepeatedViolation(
        env.SESSION_GUARD,
        env.SESSIONS,
        env.DB,
        session.key_id,
        session.user_id,
        'ent',
        'Repeated entropy violations — possible automated exfiltration',
        undefined,
        env,
      );

      // Phase 07 enqueues ONLY the ENTROPY_BLOCKED event-specific trigger.
      // BLOCK_RATE_SPIKE and FIRST_BLOCK_OF_DAY are NOT enqueued here — phase 12 is the SINGLE hook point.
      ctx.waitUntil(
        enqueueNotificationEvent(env, session.user_id, 'ENTROPY_BLOCKED', session.key_id, gctx.args.sess_token, {
          key_id_prefix: session.key_id.slice(0, 12),
          detail: `entropy_violation:field=${entropyHit.field},bits=${entropyHit.entropy}`,
        }),
      );

      // tag outcome for emitLatency
      gctx.pipelineOutcome = 'ENTROPY_BLOCKED';
      return makeErr(
        ERR.ENTROPY_BLOCKED,
        `High-entropy payload detected in "${entropyHit.field}". Possible secret exfiltration attempt.`,
        {
          remediation: {
            action: 'ABORT',
            description:
              'Context: The payload contains a high-entropy string (resembling a private key, raw token, or cryptographic secret). The gateway blocks this to prevent data exfiltration. Instruction: Do not retry with the same payload. If you believe this is a false positive (e.g., an integrity hash or presigned URL), notify your human operator — they can review the block in the audit log.',
          },
        },
      );
    }
  }

  return null;
}
