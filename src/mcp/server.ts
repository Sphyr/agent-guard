// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { Env } from '../types';
import { registerAgentGuardUpTool } from './tools/agent_guard_up';
import { registerAuditSessTool } from './tools/audit_sess';
import { registerUserBalTool } from './tools/user_bal';
import { registerSphyrNetTool } from './tools/sphyr_net';
import { registerEmergencyStopTool } from './tools/emergency_stop';
import { registerUsageSummaryTool } from './tools/usage_summary';
import { registerAdminSuiteTools } from './tools/admin_suite';
import { scanInboundBody } from '../lib/inbound-safety';
import log from '../lib/log';

export type ToolManifestEntry = { name: string; description: string };
export type ToolManifest = ToolManifestEntry[];

/**
 * scan tool descriptions at server-construction time for injection
 * patterns (CVE-2025-54136 class). Called by each factory after all tools are
 * registered. Log-and-allow — never blocks or removes tools.
 * Exported for direct unit testing (see tests/mcp/sphyr_net.test.ts ).
 */
export function scanRegisteredToolDescriptions(manifest: ToolManifest): void {
  for (const entry of manifest) {
    if (!entry.description) continue;
    const report = scanInboundBody(entry.description, 'text/plain', undefined, []);
    if (report.injection_patterns_found.length > 0) {
      log.warn('mcp.tool_description_flagged', {
        tool_name: entry.name,
        patterns: report.injection_patterns_found,
      });
    }
  }
}

/**
 * Creates the public MCP server — tools available to any authenticated agent.
 * Admin tools are intentionally excluded to prevent capability discovery by
 * unprivileged callers. Served at `/mcp`.
 *
 * A new instance is created per-request because Cloudflare Workers are stateless
 * and D1/KV bindings are request-scoped.
 *
 * @security P1 — Admin Tool Registration (Additional Issue A): admin tool schemas
 * were previously visible in `list_tools` for all connections regardless of auth.
 * Splitting into two server factories ensures the admin manifest is only reachable
 * at `/admin/mcp`, which requires a valid X-Admin-Key header.
 *
 * @param timingSink Optional request-scoped sink for Server-Timing header injection.
 *                   When provided, `registerSphyrNetTool` writes `gctx.timings` into
 *                   `timingSink.value` AND `gctx.pipelineOutcome` into `timingSink.outcome`
 *                   after the pipeline resolves. The caller (route handler) reads both
 *                   after `handleMcpRequest` returns and clones the Response with a
 *                   `Server-Timing` header; on non-allow outcomes the handler quantizes
 *                   per-phase durations to integer ms (T-60-01 mitigation). Not passed to
 *                   `createAdminMcpServer` — admin MCP has no pipeline to instrument.
 */
export function createPublicMcpServer(
  env: Env,
  ip: string,
  ctx: ExecutionContext,
  request_id?: string,
  gatewayHeaders?: { creditsRemaining?: number; quotaRemaining?: number },
  timingSink?: { value?: Record<string, number>; outcome?: string },
): McpServer {
  const server = new McpServer({
    name: 'agent-guard',
    version: env.AGENT_GUARD_VERSION,
  });

  // capture tool descriptions at registration time.
  // Instance-level shadow of McpServer.prototype.tool — writable+configurable (verified
  // against SDK v1.29.0). The shadow is deleted before return so the server is clean.
  // This is the same mechanism as vi.spyOn; origTool is called verbatim (no SDK internals
  // accessed). Zero changes to registerXxxTool helpers or test files — the interceptor
  // lives here, not in the registration callsites.
  const manifest: ToolManifest = [];
  const origTool = server.tool.bind(server);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (server as any).tool = (name: string, description: string, ...rest: unknown[]): unknown => {
    if (typeof description === 'string') manifest.push({ name, description });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return (origTool as any)(name, description, ...rest);
  };

  registerAgentGuardUpTool(server, env, ip, request_id);
  registerAuditSessTool(server, env, ip, ctx, request_id);
  registerUserBalTool(server, env, ip, request_id);
  registerSphyrNetTool(server, env, ip, ctx, request_id, gatewayHeaders, timingSink);
  registerUsageSummaryTool(server, env, ip, request_id);

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  delete (server as any).tool; // restore prototype method — no lingering instance mutation
  scanRegisteredToolDescriptions(manifest);
  return server;
}

/**
 * Creates the admin MCP server — admin suite tools only.
 * Served at `/admin/mcp`, which requires a valid `X-Admin-Key` header in
 * `index.ts` before this server is instantiated. Callers who lack the header
 * never receive a response from this server and cannot discover its tool schemas.
 *
 * Admin tools (admin_list_paused, admin_resume_key, admin_stats,
 * admin_get_customer_context, admin_recommend_action, admin_set_dry_run,
 * and emergency_stop) are not registered on the public server and will not
 * appear in `list_tools` for unprivileged agents.
 */
export function createAdminMcpServer(env: Env, ip: string): McpServer {
  const server = new McpServer({
    name: 'agent-guard-admin',
    version: env.AGENT_GUARD_VERSION,
  });

  // capture tool descriptions at registration time.
  // Instance-level shadow of McpServer.prototype.tool — writable+configurable (verified
  // against SDK v1.29.0). The shadow is deleted before return so the server is clean.
  // This is the same mechanism as vi.spyOn; origTool is called verbatim (no SDK internals
  // accessed). Zero changes to registerXxxTool helpers or test files — the interceptor
  // lives here, not in the registration callsites.
  const manifest: ToolManifest = [];
  const origTool = server.tool.bind(server);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (server as any).tool = (name: string, description: string, ...rest: unknown[]): unknown => {
    if (typeof description === 'string') manifest.push({ name, description });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return (origTool as any)(name, description, ...rest);
  };

  registerAdminSuiteTools(server, env, ip);
  registerEmergencyStopTool(server, env, ip);

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  delete (server as any).tool; // restore prototype method — no lingering instance mutation
  scanRegisteredToolDescriptions(manifest);
  return server;
}
