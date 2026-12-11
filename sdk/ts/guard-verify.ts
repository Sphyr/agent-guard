// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/guard-verify.ts
//
// Implements the `sphyr-mcp verify` subcommand.
//
// Performs:
//   1. Credential resolution (env → ~/.sphyr/config.json → friendly error)
//   2. Instrumentation probe: autoInstrument() → PatchReport, then uninstrument() before network (RESEARCH Pitfall 5)
//   3. AUTH-08 audit_sess handshake: key_id, agent_id, ts, client_nonce, sig (/ interfaces spec)
//   4. agent_guard_up round-trip (both ACTIVE and DEGRADED count as ok — per plan)
//   5. Human-readable or --json output
//
// Security:
//   - signingSecret never printed in any output statement
//   - only status/ok fields read from agent_guard_up response
//   - AbortSignal.timeout(10_000) on callToolOnce
//   - uninstrument() BEFORE any MCP fetch to avoid routing loop
//   - AUTH-08 payload — no api_key field

import { autoInstrument, type PatchReport, type LibStatus } from './index.js';
import { resolveCredentials, parseCredential } from './client.js';
import { hmacSha256 } from './guard-crypto.js';
import { unpatchFetch, unpatchAxios } from './instrument.js';

const DEFAULT_MCP_URL = 'https://api.sphyr.io/mcp';

// eslint-disable-next-line max-lines-per-function -- guard-verify main: credential chain → instrument probe → AUTH-08 handshake → agent_guard_up → render; ordering invariant breaks if split (teardown must precede network; handshake fields must be computed before callToolOnce)
export async function main(argv: string[]): Promise<number> {
  const jsonMode = argv.includes('--json');

  // ── Step 1: Resolve credential ──────────────────────────────────────────────
  const { credential, mcpUrl } = resolveCredentials({});
  if (!credential) {
    process.stderr.write("No credential found. Run 'npx @sphyr/cli login' first.\n");
    return 1;
  }

  // ── Step 2: Probe instrumentation, then uninstrument BEFORE any network call ─
  // autoInstrument patches fetch/axios; we capture the PatchReport, then immediately
  // tear down BEFORE any MCP fetch to avoid routing all MCP traffic through Sphyr.
  let report: PatchReport;
  try {
    report = autoInstrument({ credential, mcpUrl });
  } finally {
    // Teardown runs even if autoInstrument throws (unlikely, but safe).
    unpatchFetch();
    unpatchAxios();
  }

  // ── Step 3: Local callToolOnce (JSON-RPC envelope — pattern from guard.ts lines 169-197) ─
  // DO NOT mirror guard.ts refreshSession() — its { api_key } audit_sess shape is STALE.
  async function callToolOnce(
    url: string,
    name: string,
    args: Record<string, unknown>,
  ): Promise<{ content: Array<{ type: string; text: string }> }> {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        method: 'tools/call',
        params: { name, arguments: args },
        id: '1',
      }),
      signal: AbortSignal.timeout(10_000), // DoS protection — no indefinite hang
    });
    if (!response.ok) throw new Error(`MCP HTTP ${response.status}`);
    const envelope = (await response.json()) as {
      result?: { content?: Array<{ type: string; text: string }> };
      error?: { message?: string };
    };
    if (envelope.error) throw new Error(envelope.error.message ?? 'MCP error');
    return envelope.result as { content: Array<{ type: string; text: string }> };
  }

  // ── Step 4: AUTH-08 handshake + agent_guard_up round-trip ───────────────────
  let gatewayReachable = false;
  let handshakeOk = false;
  let agentGuardUpOk = false;
  // balance sourced from THIS function's own audit_sess response
  // (per review W5 — guard-verify does its own handshake, NOT guard.ts module vars).
  let sessBalanceFromHandshake: number | null = null;

  // Parse credential BEFORE the network try block so a malformed SPHYR_CREDENTIAL
  // (wrong prefix, missing dot) surfaces with a clear parse error rather than being
  // silently swallowed as "gateway unreachable".
  const { keyId, signingSecret } = parseCredential(credential);

  try {
    // Build AUTH-08 payload (src/mcp/tools/audit_sess.ts lines 53-78).
    // NO api_key field — that is the stale pre-AUTH-08 shape.
    const agent_id = crypto.randomUUID();
    const ts = Math.floor(Date.now() / 1000).toString();
    const client_nonce = crypto.randomUUID();
    // sig = HMAC-SHA256(key_id:agent_id:ts:client_nonce, signingSecret) — lowercase hex
    const sig = await hmacSha256(`${keyId}:${agent_id}:${ts}:${client_nonce}`, signingSecret);

    const auditSessResult = await callToolOnce(mcpUrl ?? DEFAULT_MCP_URL, 'audit_sess', {
      key_id: keyId,
      agent_id,
      ts,
      client_nonce,
      sig,
    });

    const auditSessText = auditSessResult?.content?.[0]?.text;
    if (!auditSessText) throw new Error('Empty audit_sess result');

    const auditSessData = JSON.parse(auditSessText) as {
      sess_token?: string;
      nonce?: string;
      error?: string;
      balance?: number | null;
    };

    // Capture balance from THIS handshake response (W5: own response, not guard.ts module vars)
    if (typeof auditSessData.balance === 'number') {
      sessBalanceFromHandshake = auditSessData.balance;
    }

    gatewayReachable = true; // audit_sess responded (even if error)

    if (auditSessData.sess_token) {
      handshakeOk = true;

      // Call agent_guard_up with the obtained sess_token.
      // Both ACTIVE and DEGRADED (HTTP 200 + parseable JSON) count as agentGuardUpOk = true.
      // Only a fetch rejection/throw → agentGuardUpOk = false.
      try {
        const guardUpResult = await callToolOnce(mcpUrl ?? DEFAULT_MCP_URL, 'agent_guard_up', {
          sess_token: auditSessData.sess_token,
        });
        // parse only status field — never echo raw response body
        const guardUpText = guardUpResult?.content?.[0]?.text;
        if (guardUpText) {
          const guardUpData = JSON.parse(guardUpText) as { status?: string };
          if (guardUpData.status === 'ACTIVE' || guardUpData.status === 'DEGRADED') {
            agentGuardUpOk = true;
          }
        }
      } catch {
        // agent_guard_up threw — agentGuardUpOk stays false
        agentGuardUpOk = false;
      }
    }
  } catch {
    // fetch rejected, HTTP error, or JSON parse failure — gateway unreachable / handshake failed
    // gatewayReachable, handshakeOk, agentGuardUpOk remain false
  }

  // ── Step 5: Compute overall pass/fail ────────────────────────────────────────
  // not_installed libs do NOT affect ok — only the gateway path determines pass/fail.
  const ok = gatewayReachable && handshakeOk && agentGuardUpOk;

  // ── Step 6: Render output ────────────────────────────────────────────────────
  const effectiveMcpUrl = mcpUrl ?? DEFAULT_MCP_URL;

  if (jsonMode) {
    // machine-readable JSON schema
    const output = {
      ok,
      gateway: { reachable: gatewayReachable, url: effectiveMcpUrl },
      //  (reverses 137-03): emit balance: null explicitly instead of omitting,
      // for JSON consistency — consumers must check handshake.balance !== null, not 'balance' in handshake.
      // Sourced from THIS verify's own handshake response (review W5 — not guard.ts module vars).
      handshake: {
        ok: handshakeOk,
        balance: sessBalanceFromHandshake ?? null,
      },
      agent_guard_up: { ok: agentGuardUpOk },
      instrumentation: {
        fetch: report.fetch satisfies LibStatus,
        axios: report.axios satisfies LibStatus,
      },
    };
    process.stdout.write(JSON.stringify(output) + '\n');
  } else {
    // Human-readable output
    // signingSecret never printed — only key_id fragment at most
    process.stdout.write('✓ Credential loaded\n');

    if (gatewayReachable) {
      const host = (() => {
        try {
          return new URL(effectiveMcpUrl).hostname;
        } catch {
          return effectiveMcpUrl;
        }
      })();
      process.stdout.write(`✓ Gateway reachable (${host})\n`);
    } else {
      process.stdout.write('✗ Gateway unreachable\n');
    }

    if (handshakeOk) {
      process.stdout.write('✓ Handshake succeeded\n');
    } else {
      process.stdout.write('✗ Handshake failed\n');
    }

    if (agentGuardUpOk) {
      process.stdout.write('✓ agent_guard_up responded\n');
    } else {
      process.stdout.write('✗ agent_guard_up did not respond\n');
    }

    // Per-lib status: 'patched' → ✓, 'not_installed' → '-' (informational, VERIFY-02)
    for (const [libName, status] of [
      ['fetch', report.fetch],
      ['axios', report.axios],
    ] as [string, LibStatus][]) {
      if (status.status === 'patched') {
        process.stdout.write(`✓ ${libName}: patched\n`);
      } else {
        process.stdout.write(`- ${libName}: not installed\n`);
      }
    }

    process.stdout.write('\n');
    process.stdout.write(ok ? 'sphyr-mcp: OK\n' : 'sphyr-mcp: FAILED\n');
  }

  // ── Step 7: Return exit code ─────────────────────────────────────────────────
  return ok ? 0 : 1;
}
