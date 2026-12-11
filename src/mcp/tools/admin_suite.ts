// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Admin MCP tool suite — thin orchestrator.
 *
 * Each domain's tools live in src/mcp/tools/admin/ and are registered via a
 * register<Domain>Tools(server, env) function. This file composes them into
 * the single registerAdminSuiteTools public entry-point that src/mcp/server.ts
 * calls.
 */

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { Env } from '../../types';

import { registerKeyTools } from './admin/keys';
import { registerRegisteredSecretTools } from './admin/registered-secrets';
import { registerTriageTools } from './admin/triage';
import { registerMonitoringTools } from './admin/monitoring';
import { registerEmergencyTools } from './admin/emergency';
import { registerErrorIntelTools } from './admin/error-intel';

export function registerAdminSuiteTools(server: McpServer, env: Env, _ip: string): void {
  registerKeyTools(server, env);
  registerRegisteredSecretTools(server, env);
  registerTriageTools(server, env);
  registerMonitoringTools(server, env);
  registerEmergencyTools(server, env, _ip);
  registerErrorIntelTools(server, env);
}
