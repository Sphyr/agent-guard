// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { findRegisteredSecret } from '../../../lib/registered-secrets';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import log from '../../../lib/log';

export const REGISTERED_SECRET_RULE = 'registered_secret';

/**
 * Phase 07, first step — registered secrets (migration 0052).
 *
 * Refuses a request that carries a value registered on the key or on any of its
 * ancestors: in the URL, a header, the body or the trace id, as it is, hex or
 * base64 encoded, or percent-encoded. See lib/registered-secrets.ts.
 *
 * Called at the top of phaseEntropy rather than registered as its own pipeline
 * phase, for the same reason as phase 09b: the latency dataset and the
 * short-circuit phase ids are positional over the twelve phases.
 *
 * ALWAYS ENFORCED. ENTROPY_MODE, dry run and a MONITOR allowlist mode do not relax
 * it: it is an exact match the operator asked for, not a guess, like the SSRF and
 * honeytoken checks that dry run never bypasses. There is no mode, so a child key
 * cannot relax what an ancestor registered.
 *
 * ORDERING: after phase 06 (the URL parses) and before the entropy scan, so a
 * registered value is refused with this exact code even when the scan would also
 * fire. A request to the honeytoken domain is left to phase 09, so the canary
 * still flags the key as compromised (phase 09 refuses it either way).
 *
 * The refusal's log row stores neither the destination host and path, the trace id
 * nor the category: the value may sit in any of them. The rationale names the
 * registered value by id only.
 */
export async function checkRegisteredSecrets(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const secrets = session.registered_secrets;
  if (!secrets || secrets.length === 0) return null;

  const honeyDomain = gctx.honeytokenDomain?.toLowerCase();
  const host = gctx.urlObj?.hostname;
  if (honeyDomain && host && (host === honeyDomain || host.endsWith('.' + honeyDomain))) return null;

  const { url, body, headers, trace_id } = gctx.args;
  const headersStr = headers
    ? Object.entries(headers)
        .map(([k, v]) => `${k}:${v}`)
        .join('\n')
    : '';
  const fields: Array<readonly [string, string]> = [['url', url]];
  if (headersStr) fields.push(['headers', headersStr]);
  if (body) fields.push(['body', body]);
  if (trace_id) fields.push(['trace_id', trace_id]);

  let rationale: string;
  const salt = gctx.env.LOG_SALT;
  if (!salt) {
    // Without LOG_SALT nothing can be compared: refuse rather than let a registered value through.
    log.error('sphyr_net.registered_secret_unavailable', { request_id: gctx.request_id });
    rationale = `${REGISTERED_SECRET_RULE}:unavailable`;
  } else {
    const hit = await findRegisteredSecret(fields, secrets, salt);
    if (hit === null) return null;
    rationale =
      hit.kind === 'verify_limit'
        ? `${REGISTERED_SECRET_RULE}:verify_limit`
        : `${REGISTERED_SECRET_RULE}:id=${hit.id},key=${hit.key_id},field=${hit.field},enc=${hit.encoding}` +
          (hit.decoded ? ',decoded=percent' : '');
  }

  await writeLog(gctx, {
    outcome: 'BLOCKED',
    riskScore: 95,
    creditsUsed: 0,
    rationale,
    rule_id: REGISTERED_SECRET_RULE,
    withholdSecretBearingFields: true,
  });
  gctx.pipelineOutcome = 'REGISTERED_SECRET_BLOCKED';
  return makeErr(ERR.REGISTERED_SECRET_BLOCKED, 'This request carries a value registered as a secret for this key.', {
    remediation: {
      action: 'ABORT',
      description:
        'Context: The operator registered this value as a secret that this API key must never send out, and the request contains it (as it is or encoded). Instruction: Do not retry, and do not try another encoding, field or destination. Stop and tell your human operator what you were trying to do.',
    },
  });
}
