// SPDX-License-Identifier: MIT
// tests/cli/init-rewrite.test.mjs
//
// sphyr init rewrite — pure unit tests (write-path coverage).
// Run with: npx vitest run --config vitest.config.node.mts tests/cli/init-rewrite.test.mjs

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { readMcpServersForIde, buildServerEntry, replaceWithGuardEntry } from '../../packages/cli/src/lib/ide-clients.js';
import { parseDownstreamConfig } from '@sphyr/sdk/guard-config';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// Temp-dir helpers
// ---------------------------------------------------------------------------

let tmpDir;

beforeEach(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphyr-test-'));
});

afterEach(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

/**
 * Build a fake IDE client object with the minimal surface that readMcpServersForIde uses.
 * @param {string} topLevelKey  — e.g. 'mcpServers', 'servers', 'context_servers'
 * @param {string} configPathStr — absolute path to the fixture file
 */
function fakeClient(topLevelKey, configPathStr) {
  return {
    id: 'fake',
    name: 'Fake IDE',
    configPath: () => configPathStr,
    topLevelKey,
    entryExtra: undefined,
  };
}

/**
 * Write a JSON fixture to a temp config path inside tmpDir.
 * @param {string} filename
 * @param {object} data
 * @returns {string} absolute path to the written fixture
 */
function writeFixture(filename, data) {
  const p = path.join(tmpDir, filename);
  fs.writeFileSync(p, JSON.stringify(data, null, 2), 'utf-8');
  return p;
}

// ---------------------------------------------------------------------------
// Sample guardEntry used across replaceWithGuardEntry tests
// ---------------------------------------------------------------------------
const SAMPLE_GUARD_ENTRY = {
  command: 'npx',
  args: ['-y', '-p', '@sphyr/sdk@1.1.0-beta.1', 'sphyr-mcp'],
  env: {
    SPHYR_CREDENTIAL: 'sphyr_v1_testkey.testhmacsecret',
    SPHYR_DOWNSTREAM: '[]',
  },
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('sphyr init rewrite', () => {

  // ─────────────────────────────────────────────────────────────────────────
  //  read/merge/exclusion semantics
  // ─────────────────────────────────────────────────────────────────────────
  describe('readMcpServersForIde + parseDownstreamConfig', () => {

    it('case 1: N non-sphyr entries → all N entries in result.all', () => {
      const configPath = writeFixture('case1.json', {
        mcpServers: {
          github: { command: 'npx', args: ['gh-mcp'] },
          filesystem: { command: 'fs-mcp', args: [] },
          postgres: { command: 'pg-mcp', args: [], env: { PG_URL: 'postgres://localhost/db' } },
        },
      });
      const result = readMcpServersForIde(fakeClient('mcpServers', configPath));

      expect(result.all.length).toBe(3);
      const names = result.all.map((e) => e.name).sort();
      expect(names).toEqual(['filesystem', 'github', 'postgres']);
      // env passthrough preserved
      const pg = result.all.find((e) => e.name === 'postgres');
      expect(pg).toBeDefined();
      expect(pg.env).toEqual({ PG_URL: 'postgres://localhost/db' });
      // warnings should be empty
      expect(result.warnings).toEqual([]);
    });

    it('case 2: sphyr-prefixed keys are excluded (case-insensitive)', () => {
      const configPath = writeFixture('case2.json', {
        mcpServers: {
          Sphyr: { command: 'npx', args: ['-y', 'sphyr-proxy'] },
          'sphyr-guard': { command: 'npx', args: ['-y', '-p', '@sphyr/sdk', 'sphyr-guard'], env: { SPHYR_API_KEY: 'k', SPHYR_HMAC_SECRET: 's', SPHYR_DOWNSTREAM: '[]' } },
          SPHYR_OLD: { command: 'old-sphyr', args: [] },
          github: { command: 'gh-mcp', args: [] },
        },
      });
      const result = readMcpServersForIde(fakeClient('mcpServers', configPath));

      // Only 'github' survives — Sphyr, sphyr-guard, and SPHYR_OLD are all sphyr-prefixed
      const names = result.all.map((e) => e.name);
      expect(names).toEqual(['github']);
      expect(result.newIndividual.length).toBe(1);
      expect(result.newIndividual[0].name).toBe('github');
    });

    it('case 3: entries with sphyr binary in command/args are excluded', () => {
      const configPath = writeFixture('case3.json', {
        mcpServers: {
          weirdname: { command: 'npx', args: ['-y', 'sphyr-proxy'] },
          alsoweird: { command: '/path/to/sphyr-guard', args: [] },
          github: { command: 'gh-mcp', args: [] },
        },
      });
      const result = readMcpServersForIde(fakeClient('mcpServers', configPath));

      // Only 'github' survives — the others have sphyr binaries in command/args
      const names = result.all.map((e) => e.name);
      expect(names).toEqual(['github']);
    });

    it('case 4: re-run merges existing SPHYR_DOWNSTREAM with new individual; new wins on collision', async () => {
      // Simulates a second `sphyr init` run: sphyr-guard entry already present with
      // existing SPHYR_DOWNSTREAM wrapping github + filesystem. A new individual
      // github entry is also present (re-run). New github wins.
      const existingDownstream = JSON.stringify([
        { name: 'github', command: 'old-gh', args: [] },
        { name: 'filesystem', command: 'fs-mcp', args: [] },
      ]);
      const configPath = writeFixture('case4.json', {
        mcpServers: {
          'sphyr-guard': {
            command: 'npx',
            args: ['-y', '-p', '@sphyr/sdk@1.1.0-beta.1', 'sphyr-guard'],
            env: {
              SPHYR_API_KEY: 'k',
              SPHYR_HMAC_SECRET: 's',
              SPHYR_DOWNSTREAM: existingDownstream,
            },
          },
          github: { command: 'NEW-gh', args: ['--flag'] },
          postgres: { command: 'pg-mcp', args: [] },
        },
      });
      const result = readMcpServersForIde(fakeClient('mcpServers', configPath));

      // existingWrapped: 2 entries from SPHYR_DOWNSTREAM (github + filesystem)
      expect(result.existingWrapped.length).toBe(2);
      const existingNames = result.existingWrapped.map((e) => e.name).sort();
      expect(existingNames).toEqual(['filesystem', 'github']);

      // newIndividual: 2 entries (github + postgres; sphyr-guard filtered out)
      expect(result.newIndividual.length).toBe(2);
      const newNames = result.newIndividual.map((e) => e.name).sort();
      expect(newNames).toEqual(['github', 'postgres']);

      // Merged all: 3 unique names (github wins via new overwrites existing on collision)
      expect(result.all.length).toBe(3);
      const allNames = result.all.map((e) => e.name).sort();
      expect(allNames).toEqual(['filesystem', 'github', 'postgres']);

      //  collision resolution: new 'github' wins (command = 'NEW-gh')
      const mergedGithub = result.all.find((e) => e.name === 'github');
      expect(mergedGithub).toBeDefined();
      expect(mergedGithub.command).toBe('NEW-gh');
    });

    it('case 5: empty mcpServers → SPHYR_DOWNSTREAM []', () => {
      const configPath = writeFixture('case5a.json', { mcpServers: {} });
      const result = readMcpServersForIde(fakeClient('mcpServers', configPath));
      expect(result.all.length).toBe(0);
      expect(JSON.stringify(result.all)).toBe('[]');

      // Also: sphyr-only mcpServers → empty result
      const configPath2 = writeFixture('case5b.json', {
        mcpServers: {
          'sphyr-guard': {
            command: 'npx',
            args: ['-y', '-p', '@sphyr/sdk@1.1.0-beta.1', 'sphyr-guard'],
            env: { SPHYR_API_KEY: 'k', SPHYR_HMAC_SECRET: 's', SPHYR_DOWNSTREAM: '[]' },
          },
        },
      });
      const result2 = readMcpServersForIde(fakeClient('mcpServers', configPath2));
      expect(result2.all.length).toBe(0);
      expect(JSON.stringify(result2.all)).toBe('[]');
    });

    it('case 6: path-traversal command skipped with warn; rest proceed (retry)', () => {
      // Build 3 entries: github (valid), evil (path-traversal), filesystem (valid).
      // The retry loop: try parseDownstreamConfig → catch → find bad index → splice → retry.
      const candidates = [
        { name: 'github', command: 'gh-mcp', args: [] },
        { name: 'evil', command: '../../../usr/bin/evil', args: [] },
        { name: 'filesystem', command: 'fs-mcp', args: [] },
      ];

      // Run retry loop manually (as init.js does)
      let remaining = [...candidates];
      let validated = [];
      let lastError = null;
      while (remaining.length > 0) {
        try {
          validated = parseDownstreamConfig(JSON.stringify(remaining));
          break; // success
        } catch (err) {
          lastError = err;
          // Extract the index from the error message: SPHYR_DOWNSTREAM[N]...
          const idxMatch = err.message.match(/SPHYR_DOWNSTREAM\[(\d+)\]/);
          if (!idxMatch) break; // unrecoverable
          const badIdx = parseInt(idxMatch[1], 10);
          remaining.splice(badIdx, 1); // remove the bad entry
        }
      }

      expect(validated.length).toBe(2);
      const validatedNames = validated.map((e) => e.name);
      expect(validatedNames).toContain('github');
      expect(validatedNames).toContain('filesystem');
      expect(validatedNames).not.toContain('evil');

      // The error that triggered the splice mentioned the path-traversal entry
      expect(lastError).not.toBeNull();
      expect(lastError.message).toMatch(/\.\.|evil/i);
    });

    it('case 7: JSON.parse(SPHYR_DOWNSTREAM_value) round-trips correctly (INIT-03)', () => {
      const configPath = writeFixture('case7.json', {
        mcpServers: {
          github: { command: 'gh-mcp', args: ['--repo', 'my/repo'] },
          postgres: { command: 'pg-mcp', args: [], env: { PG_URL: 'postgres://localhost/db' } },
        },
      });

      const result = readMcpServersForIde(fakeClient('mcpServers', configPath));
      const downstreamJson = JSON.stringify(result.all);

      const client = { id: 'cursor', topLevelKey: 'mcpServers', entryExtra: undefined };
      const entry = buildServerEntry(client, 'sphyr_v1_apikey.hmacsec', downstreamJson);

      // SPHYR_DOWNSTREAM round-trips through JSON.parse without escaping issues
      const parsed = JSON.parse(entry.env.SPHYR_DOWNSTREAM);
      expect(parsed).toEqual(result.all);

      // buildServerEntry uses sphyr-mcp binary
      expect(entry.args[3]).toBe('sphyr-mcp');
      // buildServerEntry pins SDK version
      expect(entry.args[2]).toMatch(/^@sphyr\/sdk@\d+\./);
    });

    it('topLevelKey other than mcpServers (vscode "servers", zed "context_servers") is honored (Pitfall 6)', () => {
      // Test with 'servers' (VS Code topLevelKey)
      const configPath = writeFixture('topLevelKey-servers.json', {
        servers: {
          mything: { command: 'mcp', args: ['--flag'] },
        },
      });
      const result = readMcpServersForIde({ configPath: () => configPath, topLevelKey: 'servers' });
      expect(result.all.length).toBe(1);
      expect(result.all[0].name).toBe('mything');

      // Also test with 'context_servers' (Zed topLevelKey)
      const configPath2 = writeFixture('topLevelKey-context_servers.json', {
        context_servers: {
          zedsrv: { command: 'zed-mcp', args: [] },
          zedsrv2: { command: 'zed-mcp-2', args: ['--mode', 'fast'] },
        },
      });
      const result2 = readMcpServersForIde({ configPath: () => configPath2, topLevelKey: 'context_servers' });
      expect(result2.all.length).toBe(2);
    });

    it('malformed existing SPHYR_DOWNSTREAM in sphyr-guard entry yields a warning, no throw (Gemini LOW)', () => {
      const configPath = writeFixture('malformed-downstream.json', {
        mcpServers: {
          'sphyr-guard': {
            command: 'npx',
            args: [],
            env: {
              SPHYR_API_KEY: 'k',
              SPHYR_HMAC_SECRET: 's',
              SPHYR_DOWNSTREAM: '{not valid json',
            },
          },
          github: { command: 'gh', args: [] },
        },
      });

      let thrownErr = null;
      let result;
      try {
        result = readMcpServersForIde(fakeClient('mcpServers', configPath));
      } catch (err) {
        thrownErr = err;
      }

      // (a) Should NOT throw
      expect(thrownErr).toBeNull();
      // (b) existingWrapped is empty (the malformed SPHYR_DOWNSTREAM was discarded)
      expect(result.existingWrapped.length).toBe(0);
      // (c) At least one warning mentioning SPHYR_DOWNSTREAM or parse failure
      expect(result.warnings.length).toBeGreaterThanOrEqual(1);
      const warningText = result.warnings.join(' ');
      expect(warningText).toMatch(/SPHYR_DOWNSTREAM|parse/i);
      // (d) 'github' new individual entry is still read (malformed legacy doesn't block new reads)
      expect(result.all.some((e) => e.name === 'github')).toBe(true);
    });

  }); // describe('readMcpServersForIde + parseDownstreamConfig')

  // ─────────────────────────────────────────────────────────────────────────
  // replaceWithGuardEntry write-path cases
  // ─────────────────────────────────────────────────────────────────────────
  describe('replaceWithGuardEntry (write path — INIT-02)', () => {

    it('case 10: creates the canonical "sphyr" entry in the target config', () => {
      const configPath = writeFixture('case10.json', { mcpServers: {} });

      replaceWithGuardEntry(configPath, 'mcpServers', SAMPLE_GUARD_ENTRY, []);

      const parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      expect(parsed.mcpServers['sphyr']).toEqual(SAMPLE_GUARD_ENTRY);
    });

    it('case 11: removes specified wrappedKeys from existing mcpServers', () => {
      const configPath = writeFixture('case11.json', {
        mcpServers: {
          github: { command: 'gh-mcp', args: [] },
          filesystem: { command: 'fs-mcp', args: [] },
          linear: { command: 'linear-mcp', args: [] },
        },
      });

      replaceWithGuardEntry(configPath, 'mcpServers', SAMPLE_GUARD_ENTRY, ['github', 'filesystem']);

      const parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      // github and filesystem were in wrappedKeys → removed
      expect(parsed.mcpServers.github).toBeUndefined();
      expect(parsed.mcpServers.filesystem).toBeUndefined();
      // linear was NOT in wrappedKeys and is NOT sphyr-prefixed → preserved
      expect(parsed.mcpServers.linear).toBeDefined();
      // canonical sphyr entry is now present
      expect(parsed.mcpServers['sphyr']).toBeDefined();
    });

    it('case 12: removes any other sphyr-prefixed keys even when NOT in wrappedKeys (upgrade-from-sphyr-proxy)', () => {
      const configPath = writeFixture('case12.json', {
        mcpServers: {
          'sphyr-proxy': { command: 'old-proxy', args: [] },
          'sphyr': { command: 'older-sphyr', args: [] },
          github: { command: 'gh-mcp', args: [] },
        },
      });

      // github is in wrappedKeys; sphyr-proxy and sphyr are NOT
      replaceWithGuardEntry(configPath, 'mcpServers', SAMPLE_GUARD_ENTRY, ['github']);

      const parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      // Legacy sphyr-prefixed key (sphyr-proxy) removed even though NOT in wrappedKeys
      expect(parsed.mcpServers['sphyr-proxy']).toBeUndefined();
      // github was in wrappedKeys → removed
      expect(parsed.mcpServers.github).toBeUndefined();
      // The legacy 'sphyr' entry ('older-sphyr') is replaced by the new canonical entry
      expect(parsed.mcpServers['sphyr']).toEqual(SAMPLE_GUARD_ENTRY);
    });

    it('case 13: writes the file with 0o600 permissions AND preserves unrelated non-sphyr entries', () => {
      const configPath = writeFixture('case13.json', {
        mcpServers: {
          github: { command: 'gh-mcp', args: [] },
          linear: { command: 'linear-mcp', args: [] },
          notion: { command: 'notion-mcp', args: [] },
        },
      });

      replaceWithGuardEntry(configPath, 'mcpServers', SAMPLE_GUARD_ENTRY, ['github']);

      const parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      // github was wrapped → removed
      expect(parsed.mcpServers.github).toBeUndefined();
      // linear and notion are NOT in wrappedKeys and NOT sphyr-prefixed → preserved
      expect(parsed.mcpServers.linear).toBeDefined();
      expect(parsed.mcpServers.notion).toBeDefined();
      // canonical sphyr entry written
      expect(parsed.mcpServers['sphyr']).toEqual(SAMPLE_GUARD_ENTRY);

      // File mode must be 0o600 (skip on Windows — POSIX permissions don't apply)
      if (process.platform !== 'win32') {
        const stat = fs.statSync(configPath);
        expect(stat.mode & 0o777).toBe(0o600);
      }
    });

  }); // describe('replaceWithGuardEntry (write path — INIT-02)')

}); // describe('sphyr init rewrite')
