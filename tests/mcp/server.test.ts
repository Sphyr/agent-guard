// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll } from 'vitest';
import { env, createExecutionContext } from 'cloudflare:test';
import { applySchema } from '../helpers/db';
import { createPublicMcpServer, createAdminMcpServer } from '../../src/mcp/server';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

beforeAll(async () => {
  await applySchema();
});

describe('createPublicMcpServer()', () => {
  it('returns a truthy McpServer instance', () => {
    const ctx = createExecutionContext();
    const server = createPublicMcpServer(env as unknown as Parameters<typeof createPublicMcpServer>[0], '1.2.3.4', ctx);
    expect(server).toBeTruthy();
    expect(server).toBeInstanceOf(McpServer);
  });

  it('has a connect method (McpServer interface)', () => {
    const ctx = createExecutionContext();
    const server = createPublicMcpServer(env as unknown as Parameters<typeof createPublicMcpServer>[0], '1.2.3.4', ctx);
    expect(typeof server.connect).toBe('function');
  });
});

describe('createAdminMcpServer()', () => {
  it('returns a truthy McpServer instance', () => {
    const server = createAdminMcpServer(env as unknown as Parameters<typeof createAdminMcpServer>[0], '1.2.3.4');
    expect(server).toBeTruthy();
    expect(server).toBeInstanceOf(McpServer);
  });

  it('has a connect method (McpServer interface)', () => {
    const server = createAdminMcpServer(env as unknown as Parameters<typeof createAdminMcpServer>[0], '1.2.3.4');
    expect(typeof server.connect).toBe('function');
  });
});

describe('createPublicMcpServer() vs createAdminMcpServer()', () => {
  it('public and admin servers are distinct instances', () => {
    const ctx = createExecutionContext();
    const publicServer = createPublicMcpServer(
      env as unknown as Parameters<typeof createPublicMcpServer>[0],
      '1.2.3.4',
      ctx,
    );
    const adminServer = createAdminMcpServer(env as unknown as Parameters<typeof createAdminMcpServer>[0], '1.2.3.4');
    expect(publicServer).not.toBe(adminServer);
  });
});
