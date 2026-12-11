// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { scrubPii } from '../../../lib/pii';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import { TIMEOUTS, RETRY_MS_TRANSIENT_BACKOFF } from '../../../lib/constants';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { refundCredits } from '../refund';
import { HOP_BY_HOP_HEADERS, DANGEROUS_PROXY_HEADERS } from '../constants';
import { outboundSignatureHeaders } from '../../../lib/http-signature';

const METHODS_WITH_BODY = ['POST', 'PUT', 'PATCH', 'DELETE'];

/**
 * Phase 11 — Header stripping, outbound fetch, redirect blocking.
 * Sets gctx.proxyRes.
 */
export async function phaseProxy(gctx: GatewayContext): Promise<McpToolResult | null> {
  const { env } = gctx;
  const resolvedIp = gctx.resolvedIp!;
  const { url, mthd, body, headers } = gctx.args;

  // ── Proxy ───────────────────────────────────────────────────────────────────
  // The fetch passes the phase-08 IP as cf.resolveOverride. Cloudflare honours
  // that only for hosts in the Worker's own zone; for third-party hosts it is
  // ignored and fetch resolves the hostname again, so this is NOT a DNS pin.
  // A rebinding flip to a private IP is stopped by Cloudflare's fetch, which
  // does not connect to private addresses, not by this option.

  // Strip hop-by-hop and connection-specific headers before forwarding.
  // Prevents header injection attacks (Connection, Transfer-Encoding, Host override, etc.)
  // CF-* headers are also blocked: they carry Cloudflare platform metadata that upstream
  // Cloudflare-protected services may trust for IP attribution or access control.
  // Header keys are normalized to lowercase before forwarding — aligns the forwarded
  // form with the canonical form used in HMAC signing and with HTTP/2 convention.
  const safeHeaders = headers
    ? Object.fromEntries(
        Object.entries(headers)
          .filter(([k]) => {
            //  + Cursor review finding #3: reject keys containing CRLF/NUL.
            // The Zod schema (src/mcp/tools/sphyr_net.ts:109-113) accepts any string up to 4096 chars
            // including \r, \n, \0. RFC 7230 §3.2.6 forbids these in header field-names; rejecting
            // them at the proxy boundary closes the HTTP response splitting / header smuggling primitive.
            if (/[\r\n\0]/.test(k)) return false;
            const lower = k.toLowerCase();
            return !HOP_BY_HOP_HEADERS.has(lower) && !DANGEROUS_PROXY_HEADERS.has(lower) && !lower.startsWith('cf-');
          })
          //  Direction A: strip CRLF from agent-supplied header values so attacker-controlled
          // values cannot smuggle additional headers via request splitting.
          .map(([k, v]) => [k.toLowerCase(), v.replace(/[\r\n]/g, '')]),
      )
    : undefined;

  // The body exactly as it will be sent. Computed once so the signed
  // Content-Digest and the forwarded body cannot diverge.
  const sentBody = METHODS_WITH_BODY.includes(mthd) ? body : undefined;

  // RFC 9421 signature over method, host, path, query and body. Returns {} when
  // signing is not configured. Spread AFTER the caller's headers below so a
  // caller cannot supply or override the gateway's signature headers.
  const signatureHeaders = await outboundSignatureHeaders(env, {
    method: mthd,
    url,
    body: sentBody,
    nowSec: Math.floor(gctx.now / 1000),
  });

  // Phase 11 fetch configuration is optimal for the Cloudflare Workers
  // runtime — HTTP/2 connection reuse is automatic for HTTPS, no manual keep-alive header
  // is required, and the 15s AbortSignal timeout is the correct bound for the Worker
  // isolate budget.
  let proxyRes: Response;
  try {
    proxyRes = await fetch(url, {
      method: mthd,
      // SECURITY: never auto-follow redirects. A redirect to an internal address
      // (e.g. 301 → http://169.254.169.254/) would escape all SSRF protections
      // because the new destination would skip phases 06–09 entirely.
      redirect: 'manual',
      // 15-second hard deadline: prevents a slow/hung upstream from holding the
      // Worker open until Cloudflare's wall-clock limit.
      signal: AbortSignal.timeout(TIMEOUTS.FETCH_FORWARD_MS),
      // Ignored by Cloudflare for hosts outside the Worker's zone (see above).
      cf: { resolveOverride: resolvedIp },
      headers: {
        'User-Agent': `Sphyr-AgentGuard/${env.AGENT_GUARD_VERSION} (Security Gateway)`,
        ...safeHeaders,
        ...signatureHeaders,
      },
      body: sentBody,
    });
  } catch (fetchErr) {
    // @security Finding #2 (compensating increment on failure)
    await refundCredits(gctx, 'refund_network_error');
    await writeLog(gctx, {
      outcome: 'ERR_BLOCK',
      riskScore: 0,
      creditsUsed: 0,
      rationale: `fetch_error:${String(fetchErr).slice(0, 120)}`,
    });
    // tag outcome for emitLatency
    gctx.pipelineOutcome = 'ERR_BLOCK';
    // Do not expose the resolved IP (or any internal detail) to the agent.
    // String(fetchErr) can include the resolved IP, e.g. "connect ECONNREFUSED 10.0.0.1:443".
    // The full error is already captured in the rationale log above (analytics-only).
    return makeErr(ERR.FETCH_ERROR, 'Network error reaching the target server.', {
      request_id: gctx.request_id,
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: A network-level error occurred while forwarding the request. Instruction: Back off for retry_after_ms milliseconds before retrying. The destination may be temporarily unavailable.',
        parameters: { retry_after_ms: RETRY_MS_TRANSIENT_BACKOFF },
      },
    });
  }

  //  Direction B: rebuild proxyRes with CRLF-stripped headers (defense-in-depth
  // user-confirmed revision-1 scope). Prevents a malicious upstream from smuggling headers
  // via CRLF response splitting. Body/status preserved; only header values are sanitized.
  // Cursor review confirmed: phase 11 does not consume proxyRes.body before this rebuild,
  // so no double-read occurs (the downstream consumer is readResponseBody in phase 12).
  const sanitizedResponseHeaders = new Headers();
  proxyRes.headers.forEach((value, key) => {
    sanitizedResponseHeaders.set(key, value.replace(/[\r\n]/g, ''));
  });
  proxyRes = new Response(proxyRes.body, {
    status: proxyRes.status,
    statusText: proxyRes.statusText,
    headers: sanitizedResponseHeaders,
  });

  // Block redirects — do not follow them. An upstream server issuing a 3xx
  // could redirect to a private IP or honeytoken domain that passed SSRF checks
  // only because we evaluated the original URL, not the redirect target.
  if (proxyRes.status >= 300 && proxyRes.status < 400) {
    const location = proxyRes.headers.get('Location') ?? '';
    await refundCredits(gctx, 'refund_redirect_blocked');
    const truncated = location.length > 2048; // ISR-IN-06: detect truncation before capping
    const capLocation = location.slice(0, 2048); // Defend against ReDoS on unbounded strings
    const scrubbedLocation = scrubPii(capLocation);
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 75,
      creditsUsed: 0,
      // scrubPii() strips OAuth codes, tokens, API keys, and other secrets
      // that upstream services commonly embed in redirect Location URLs.
      // [truncated] tag (ISR-IN-06) signals forensics that the captured URL was incomplete.
      rationale: `redirect_blocked${truncated ? '[truncated]' : ''}:${scrubbedLocation}`.slice(0, 120),
    });
    gctx.pipelineOutcome = 'REDIRECT_BLOCKED';
    return makeErr(
      ERR.REDIRECT_BLOCKED,
      `Upstream issued a ${proxyRes.status} redirect. Redirects are not followed for security.`,
      {
        remediation: {
          action: 'RETRY_WITH_URL',
          description:
            'Context: The gateway does not auto-follow redirects because the target URL might bypass SSRF or safety checks. Instruction: Evaluate the redirect_location parameter. If it is a safe, intended destination, re-run your sphyr_net call using that new URL instead.',
          parameters: { redirect_location: capLocation || null },
        },
      },
    );
  }

  gctx.proxyRes = proxyRes;
  return null;
}
