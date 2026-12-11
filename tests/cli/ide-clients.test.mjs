// SPDX-License-Identifier: MIT
// tests/cli/ide-clients.test.mjs
//
// buildServerEntry signature update — sphyr-guard binary + SDK_VERSION pin (covers INIT-02).
// Run with: npx vitest run --config vitest.config.node.mts tests/cli/ide-clients.test.mjs
import { createRequire } from 'node:module';
import { describe, it, expect } from 'vitest';
import { buildServerEntry } from '../../packages/cli/src/lib/ide-clients.js';

// Read SDK version and CLI version at test time — avoids hardcoding version literals
// and ensures the Pitfall-1 regression test reflects the real published versions.
const _req = createRequire(import.meta.url);
const sdkVer = _req('@sphyr/sdk/package.json').version;
const cliVer = _req('../../packages/cli/package.json').version;

describe('→139: buildServerEntry — sphyr-mcp + SDK_VERSION + SPHYR_CREDENTIAL + SPHYR_DOWNSTREAM', () => {
  it('writes sphyr-mcp command with SPHYR_CREDENTIAL and SPHYR_DOWNSTREAM (cursor — no entryExtra)', () => {
    const client = { id: 'cursor', topLevelKey: 'mcpServers', entryExtra: undefined };
    const entry = buildServerEntry(client, 'sphyr_v1_abc.def', '[]');
    expect(entry.command).toBe('npx');
    expect(entry.args).toEqual(['-y', '-p', `@sphyr/sdk@${sdkVer}`, 'sphyr-mcp']);
    expect(entry.env).toEqual({
      SPHYR_CREDENTIAL: 'sphyr_v1_abc.def',
      SPHYR_DOWNSTREAM: '[]',
    });
    // Must NOT contain legacy two-secret env vars
    expect(entry.env).not.toHaveProperty('SPHYR_API_KEY');
    expect(entry.env).not.toHaveProperty('SPHYR_HMAC_SECRET');
  });

  it('merges entryExtra (vscode — type: stdio)', () => {
    const client = { id: 'vscode', topLevelKey: 'servers', entryExtra: { type: 'stdio' } };
    const entry = buildServerEntry(client, 'sphyr_v1_key1.secret1', '[]');
    expect(entry.type).toBe('stdio');
    expect(entry.command).toBe('npx');
    expect(entry.env.SPHYR_CREDENTIAL).toBe('sphyr_v1_key1.secret1');
    expect(entry.env).not.toHaveProperty('SPHYR_API_KEY');
    expect(entry.env).not.toHaveProperty('SPHYR_HMAC_SECRET');
    expect(entry.env.SPHYR_DOWNSTREAM).toBe('[]');
  });

  it('passes downstreamJson through as SPHYR_DOWNSTREAM unchanged', () => {
    const client = { id: 'claude-desktop', topLevelKey: 'mcpServers', entryExtra: undefined };
    const downstream = JSON.stringify([{ name: 'github', command: 'gh-mcp', args: [] }]);
    const entry = buildServerEntry(client, 'sphyr_v1_k.s', downstream);
    expect(entry.env.SPHYR_DOWNSTREAM).toBe(downstream);
  });

  it('uses sphyr-mcp binary in args (at index 3)', () => {
    const client = { id: 'claude-desktop', topLevelKey: 'mcpServers', entryExtra: undefined };
    const entry = buildServerEntry(client, 'sphyr_v1_k.s', '[]');
    expect(entry.args[3]).toBe('sphyr-mcp');
    // args must be exactly the 4-element npx invocation pattern
    expect(entry.args).toHaveLength(4);
    expect(entry.args[0]).toBe('-y');
    expect(entry.args[1]).toBe('-p');
  });

  it('does NOT contain legacy guard or @sphyr/guard package (regression)', () => {
    const client = { id: 'claude-desktop', topLevelKey: 'mcpServers', entryExtra: undefined };
    const entry = buildServerEntry(client, 'sphyr_v1_k.s', '[]');
    const argsStr = entry.args.join(' ');
    expect(argsStr).not.toContain('@sphyr/guard');
    // Positive assertion: entry.args[3] is 'sphyr-mcp' (the current binary name)
    expect(entry.args[3]).toBe('sphyr-mcp');
  });

  it('buildServerEntry pins @sphyr/sdk@SDK_VERSION (Pitfall 1)', () => {
    const client = { id: 'cursor', topLevelKey: 'mcpServers', entryExtra: undefined };
    const entry = buildServerEntry(client, 'sphyr_v1_k.s', '[]');

    // args[2] must be the pinned @sphyr/sdk package string using SDK_VERSION
    expect(entry.args[2]).toBe(`@sphyr/sdk@${sdkVer}`);

    // Pitfall-1 discrimination (must NOT pin the CLI version) is only observable
    // when the two versions differ. They converged at the umbrella restructure
    // (both 2.0.0-beta.3), so guard the negative assertion so it stays meaningful
    // if SDK and CLI versions ever diverge again.
    if (sdkVer !== cliVer) {
      expect(entry.args[2]).not.toContain(cliVer);
    }
  });
});
