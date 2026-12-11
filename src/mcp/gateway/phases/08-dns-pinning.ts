// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { resolveViaDoH, isPrivateIp } from '../../../lib/dns';
import { dispatchSecurityAlert } from '../../../lib/alert';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';

/**
 * Phase 08 — DoH resolution + private IP check.
 *
 * Resolves the hostname to an IP before opening a connection and refuses
 * hostnames that resolve to private or reserved addresses. Phase 11 passes the
 * resolved IP to fetch as cf.resolveOverride, but Cloudflare honours that only
 * for hosts in the Worker's own zone; for other hosts fetch resolves again, so
 * this is not a DNS pin. A record that flips to a private IP after this check
 * is stopped by Cloudflare's fetch, which does not connect to private IPs.
 */
export async function phaseDnsPinning(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const { env, ctx, now } = gctx;
  const urlObj = gctx.urlObj!;

  let resolvedIp: string;
  try {
    const dnsResult = await resolveViaDoH(urlObj.hostname, env.SESSIONS, ctx, env.LOG_SALT);
    resolvedIp = dnsResult.ip;
  } catch (dnsErr) {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 50,
      creditsUsed: 0,
      rationale: `dns_failed:${String(dnsErr).slice(0, 120)}`,
      rule_id: 'dns_failed',
    });
    // tag outcome for emitLatency
    gctx.pipelineOutcome = 'DNS_FAILED';
    return makeErr(ERR.DNS_FAILED, 'DNS resolution failed — the hostname could not be resolved.', {
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: The gateway failed to resolve the hostname via its explicit DNS-over-HTTPS resolver. Instruction: This may be a transient network issue or the domain may not exist. Wait 5 seconds, then retry once. If the retry also returns DNS_FAILED, abort — the domain likely does not exist.',
      },
    });
  }

  if (isPrivateIp(resolvedIp)) {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 100,
      creditsUsed: 0,
      rationale: `ssrf_dns_pinned:${resolvedIp}`,
      rule_id: 'ssrf_dns_pinned',
    });
    if (env.ALERT_WEBHOOK_URL) {
      ctx.waitUntil(
        dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
          event: 'SSRF_DNS',
          key_id_prefix: session.key_id.slice(0, 12),
          user_id: session.user_id,
          detail: `ssrf_dns_pinned:${resolvedIp}`,
          detected_at: new Date(now).toISOString(),
          app_name: env.APP_NAME,
        }),
      );
    }
    gctx.pipelineOutcome = 'SSRF_BLOCKED';
    return makeErr(ERR.SSRF_BLOCKED, 'Hostname resolved to a private/reserved IP. Request denied.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: The gateway blocks requests to private (RFC 1918), loopback, internal cloud IP ranges, or .internal/.local domains to prevent Server-Side Request Forgery. Instruction: You cannot access internal network resources through this gateway. Use a public URL or explicitly request access to a whitelisted internal service.',
      },
    });
  }

  gctx.resolvedIp = resolvedIp;
  return null;
}
