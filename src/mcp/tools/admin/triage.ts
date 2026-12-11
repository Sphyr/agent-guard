// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { Env } from '../../../types';
import { makeErr, type McpToolResult } from '../../utils/errors';

// ── Types ─────────────────────────────────────────────────────────────────────

interface CustomerContext {
  key_prefix: string | null;
  user_id_prefix: string | null;
  status: string;
  primary_blocker: string | null;
  credits_remaining: number | null;
  _internal: {
    resolved_key_id: string | null;
    resolved_user_id: string | null;
    is_paused: boolean;
    is_compromised: boolean;
    raw_violations: string[];
  };
}

const CustomerContextSchema = z.object({
  key_prefix: z.string().nullable(),
  user_id_prefix: z.string().nullable(),
  status: z.string(),
  primary_blocker: z.string().nullable(),
  credits_remaining: z.number().nullable(),
  _internal: z.object({
    resolved_key_id: z.string().nullable(),
    resolved_user_id: z.string().nullable(),
    is_paused: z.boolean(),
    is_compromised: z.boolean(),
    raw_violations: z.array(z.string()),
  }),
});

// ── Rule engine ───────────────────────────────────────────────────────────────

type Confidence = 'high' | 'medium' | 'low';

interface Recommendation {
  action: string;
  confidence: Confidence;
  message: string;
  steps: string[];
  safeToResume: boolean;
  escalate: boolean;
  escalateReason: string | null;
  toolToCall: { name: string; args: Record<string, unknown> } | null;
}

// eslint-disable-next-line max-lines-per-function -- Severity-ordered rule engine; the linear if-else chain IS the decision tree — splitting into 9+ micro-functions would fragment control flow without improving readability
function buildRecommendation(ctx: CustomerContext): Recommendation {
  const { _internal: internal, credits_remaining: creditsRemaining } = ctx;
  const rawViolations = internal.raw_violations ?? [];
  const isPaused = internal.is_paused ?? false;
  const isCompromised = internal.is_compromised ?? false;
  const resolvedKeyId = internal.resolved_key_id ?? null;

  const hasViolation = (...prefixes: string[]): boolean =>
    rawViolations.some((v) => prefixes.some((p) => v.startsWith(p)));

  const resumeStep =
    isPaused && resolvedKeyId
      ? `Call admin_resume_key with target_key_id: "${resolvedKeyId}" once the user confirms the fix.`
      : 'Key is not currently paused — no resume needed, user can retry immediately.';

  if (isCompromised || hasViolation('honeytoken_triggered')) {
    return {
      action: 'escalate_compromised',
      confidence: 'high',
      escalate: true,
      escalateReason:
        'Key triggered the honeytoken domain. Indicates the key is leaked or the user is probing the system.',
      safeToResume: false,
      toolToCall: null,
      message:
        '🚨 ESCALATE — DO NOT resume. This key hit the decoy domain (honeytoken). ' +
        "The user's API key is likely exposed in a public repo or third-party tool. " +
        'Revoke the key and contact the user to issue a replacement.',
      steps: [
        'Do NOT call admin_resume_key.',
        'Go to the /admin dashboard → Compromised Keys section.',
        'Click [Revoke] next to the key to permanently revoke it.',
        'Contact the user: their key is compromised and must be rotated.',
        'Ask them to audit their codebase for hardcoded secrets (check GitHub, CI env vars).',
        'Issue a new key only after they confirm the exposure vector is closed.',
      ],
    };
  }

  if (hasViolation('ssrf_hostname_match', 'ssrf_dns_pinned')) {
    return {
      action: 'escalate_ssrf',
      confidence: 'high',
      escalate: true,
      escalateReason: 'Active SSRF attack pattern. Requires owner review before any resume.',
      safeToResume: false,
      toolToCall: null,
      message:
        '🚨 ESCALATE — SSRF attack pattern detected. The agent attempted to route a ' +
        'request to a private or internal IP address. This is an active security threat.',
      steps: [
        'Do NOT resume the key.',
        'Review the trigger_url_hash in the compromised_keys table for the specific target URL.',
        "Determine if the user's agent code has been tampered with.",
        'If confirmed malicious: revoke the key permanently.',
        'If accidental misconfiguration: ask the user to fix their target URL, then re-issue.',
        'Escalate to the owner with the full context_json attached.',
      ],
    };
  }

  if (hasViolation('entropy_violation')) {
    const entropyViolation = rawViolations.find((v) => v.startsWith('entropy_violation')) ?? '';
    const field = entropyViolation.match(/field=([^,]+)/)?.[1] ?? 'unknown';
    return {
      action: 'advise_clean_entropy',
      confidence: 'high',
      escalate: false,
      escalateReason: null,
      safeToResume: isPaused,
      toolToCall:
        isPaused && resolvedKeyId ? { name: 'admin_resume_key', args: { target_key_id: resolvedKeyId } } : null,
      message:
        `High-entropy content detected in field '${field}'. The user's agent is ` +
        'likely embedding a secret, base64 blob, or compressed data in the request body, which trips the entropy scanner.',
      steps: [
        `Ask the user to inspect the '${field}' field in their request body.`,
        'Common causes: embedded API keys, base64-encoded files, JWTs, compressed payloads.',
        'Fix: move the high-entropy content out of the proxied body, or pre-process it.',
        'If this is a legitimate use case, escalate to the owner to adjust the entropy threshold.',
        resumeStep,
      ],
    };
  }

  if (hasViolation('sess_ip_mismatch')) {
    return {
      action: 'advise_audit_sess',
      confidence: 'high',
      escalate: false,
      escalateReason: null,
      safeToResume: isPaused,
      toolToCall:
        isPaused && resolvedKeyId ? { name: 'admin_resume_key', args: { target_key_id: resolvedKeyId } } : null,
      message:
        "IP address mismatch is the primary blocker. The user's session was bound to " +
        'a different IP than the current caller. Common causes: VPN toggle, mobile data switch, or NAT rotation.',
      steps: [
        'Advise the user to call the audit_sess MCP tool from their current IP address.',
        'This re-binds the session token to the new IP without requiring a new API key.',
        'If IP changes more than 4 times per hour, suggest the user contact support to disable strict IP binding for their key.',
        resumeStep,
      ],
    };
  }

  if (hasViolation('hmac_invalid')) {
    return {
      action: 'advise_resign_headers',
      confidence: 'high',
      escalate: false,
      escalateReason: null,
      safeToResume: isPaused,
      toolToCall:
        isPaused && resolvedKeyId ? { name: 'admin_resume_key', args: { target_key_id: resolvedKeyId } } : null,
      message:
        'HMAC signature failures are the primary blocker. The request headers are not being signed correctly. ' +
        'Most common causes: wrong HMAC_SECRET, outdated SDK version, or a request body being mutated between signing and sending.',
      steps: [
        'Ask the user for their SDK version. If outdated, advise upgrade.',
        'Confirm the user is signing headers before any middleware that mutates the body.',
        'Confirm the user is using the correct HMAC_SECRET (not a stale or test value).',
        'If they recently rotated secrets, they must redeploy with the new value.',
        resumeStep,
      ],
    };
  }

  if (hasViolation('insufficient_credits')) {
    return {
      action: 'advise_topup',
      confidence: 'high',
      escalate: false,
      escalateReason: null,
      safeToResume: false,
      toolToCall: null,
      message:
        `Insufficient credits. Balance: $${(creditsRemaining ?? 0).toFixed(4)}. ` +
        'All non-free requests will continue to be blocked until the user tops up.',
      steps: [
        'Advise the user to top up via the Stripe payment portal.',
        'Confirm their payment method is valid and not expired.',
        "If they believe they were charged incorrectly, escalate to the owner to review the credit_ledger for this user's transactions.",
        'Once topped up, the key will unblock automatically — no resume action needed.',
      ],
    };
  }

  if (hasViolation('rate_limit', 'agent_rate_limit', 'key_rate_limit', 'ip_rate_limit')) {
    return {
      action: 'advise_rate_limit',
      confidence: 'high',
      escalate: false,
      escalateReason: null,
      safeToResume: isPaused,
      toolToCall:
        isPaused && resolvedKeyId ? { name: 'admin_resume_key', args: { target_key_id: resolvedKeyId } } : null,
      message:
        'Rate limit is the primary blocker. The agent is making requests faster than the per-key RPS quota allows.',
      steps: [
        'Advise the user to add request throttling or a queue in their agent.',
        'Rate limits are hardcoded security policy (PER_KEY_MAX_RPS=100 req/s per key, PER_AGENT_MAX_RPS=10 req/s per agent) — changes require a code deployment and code review.',
        'Once they confirm throttling is in place (or quota is raised): ' + resumeStep,
      ],
    };
  }

  if (hasViolation('global_pause')) {
    return {
      action: 'check_kill_switch',
      confidence: 'high',
      escalate: false,
      escalateReason: null,
      safeToResume: false,
      toolToCall: null,
      message:
        'The global kill switch is active. ALL keys are blocked system-wide — this is not specific to this user. ' +
        'Check the Kill Switch status in the /admin dashboard.',
      steps: [
        'Go to /admin → Kill Switch section.',
        'If the pause is intentional (maintenance, active incident), advise the user to wait.',
        'If the pause was accidental, click [Re-activate Shield].',
        'Confirm with the owner before re-activating — it affects ALL users simultaneously.',
      ],
    };
  }

  if (isPaused && rawViolations.length === 0) {
    return {
      action: 'resume_key',
      confidence: 'high',
      escalate: false,
      escalateReason: null,
      safeToResume: true,
      toolToCall: resolvedKeyId ? { name: 'admin_resume_key', args: { target_key_id: resolvedKeyId } } : null,
      message: 'Key is paused with no recent security violations in the log window. Safe to resume.',
      steps: [
        resolvedKeyId
          ? `Call admin_resume_key with target_key_id: "${resolvedKeyId}".`
          : 'No key_id resolved — re-run admin_get_customer_context with the explicit key_id.',
      ],
    };
  }

  return {
    action: 'escalate_unknown',
    confidence: 'low',
    escalate: true,
    escalateReason: 'Mixed or unrecognized violation pattern. Manual review required.',
    safeToResume: false,
    toolToCall: null,
    message: 'The violation pattern is unclear or mixed. Escalate to the owner with the full context.',
    steps: [
      'Forward the full output of admin_get_customer_context to the owner.',
      'Do NOT resume the key until the owner reviews the violation history.',
      'Suggest the user check their agent logs for the time window of violations.',
    ],
  };
}

// ── Handler ───────────────────────────────────────────────────────────────────

async function handleRecommendAction(args: { context_json: string }): Promise<McpToolResult> {
  let ctx: CustomerContext;
  try {
    ctx = CustomerContextSchema.parse(JSON.parse(args.context_json));
  } catch {
    return makeErr(
      'INVALID_CONTEXT',
      'context_json is not valid JSON. Pass the raw text output from admin_get_customer_context without modification.',
    );
  }

  const rec = buildRecommendation(ctx);

  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(
          {
            action: rec.action,
            confidence: rec.confidence,
            safe_to_resume: rec.safeToResume,
            escalate: rec.escalate,
            escalate_reason: rec.escalateReason,
            message: rec.message,
            steps: rec.steps,
            tool_to_call: rec.toolToCall,
            key_prefix: ctx.key_prefix,
            user_id_prefix: ctx.user_id_prefix,
          },
          null,
          2,
        ),
      },
    ],
  };
}

// ── Registrator ───────────────────────────────────────────────────────────────

export function registerTriageTools(server: McpServer, _env: Env): void {
  server.tool(
    'admin_recommend_action',
    '(Admin Only) Analyzes the output of admin_get_customer_context and returns a ' +
      'specific, step-by-step remediation recommendation. Pass the full JSON text ' +
      'from admin_get_customer_context as the context_json parameter. ' +
      'The tool applies a severity-ordered rule engine and tells you exactly what to do next.',
    {
      context_json: z
        .string()
        .min(1)
        .describe(
          'The full JSON text output from admin_get_customer_context. ' +
            'Do not modify it — the _internal fields drive the decision logic.',
        ),
    },
    ({ context_json }) => handleRecommendAction({ context_json }),
  );
}
