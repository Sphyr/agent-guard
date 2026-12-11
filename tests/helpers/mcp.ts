// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

/**
 * Standard MCP tool result shape — every `server.tool(...)` handler returns this.
 */
export type ToolResult = {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
};

/**
 * Single-tool extractor factory.
 *
 * Use when a registration function registers exactly ONE tool. Returns the
 * captured handler typed as `(args: TArgs) => Promise<TResult>`.
 *
 * Usage:
 *   const handler = createToolExtractor<MyArgs, MyResult>(
 *     registerMyTool, // (server, env, ...extras) => void
 *     env,
 *     '127.0.0.1',
 *   );
 *   const result = await handler({ ... });
 *
 * The variadic `...registerArgs` are passed to registerFn AFTER the mock server.
 * This matches the existing signatures (server, env, ip) and (server, env, ip, ctx).
 */
export function createToolExtractor<TArgs, TResult extends ToolResult = ToolResult>(
  registerFn: (server: McpServer, ...rest: any[]) => void,
  ...registerArgs: any[]
): (args: TArgs) => Promise<TResult> {
  let captured!: (args: TArgs) => Promise<TResult>;
  const mockServer = {
    tool: (
      _name: string,
      _desc: string,
      _schema: unknown,
      handler: (args: TArgs) => Promise<TResult>,
    ) => {
      captured = handler;
    },
  } as unknown as McpServer;
  registerFn(mockServer, ...registerArgs);
  return captured;
}

/**
 * Multi-tool extractor factory.
 *
 * Use when a registration function registers MULTIPLE tools at once (e.g.,
 * registerAdminSuiteTools). Returns a dictionary keyed by tool name.
 *
 * Usage:
 *   const handlers = createMultiToolExtractor(
 *     registerAdminSuiteTools,
 *     env,
 *     '127.0.0.1',
 *   );
 *   const result = await handlers['admin_list_paused']({});
 *
 * Return type is a permissive `Record<string, (args: any) => Promise<ToolResult>>`.
 * Callers can narrow by passing an explicit generic or by asserting per-tool.
 */
export function createMultiToolExtractor(
  registerFn: (server: McpServer, ...rest: any[]) => void,
  ...registerArgs: any[]
): Record<string, (args: any) => Promise<ToolResult>> {
  const handlers: Record<string, (args: any) => Promise<ToolResult>> = {};
  const mockServer = {
    tool: (
      name: string,
      _desc: string,
      _schema: unknown,
      handler: (args: any) => Promise<ToolResult>,
    ) => {
      handlers[name] = handler;
    },
  } as unknown as McpServer;
  registerFn(mockServer, ...registerArgs);
  return handlers;
}
