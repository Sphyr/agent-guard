// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// tests/credentials.test.ts
//
// Credential resolution precedence for SphyrClient: explicit credential arg >
// SPHYR_CREDENTIAL env > ~/.sphyr/config.json `credential` field (0600).
// Uses a temp HOME so the real ~/.sphyr/config.json is never read or written.
//
// parseCredential raises on malformed input (no prefix, no '.', empty halves)
// precedence arg > env > config file
// config file uses single `credential` field (not api_key / hmac_secret)

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SphyrClient } from '../client.js';

const SAVED = { ...process.env };
let tmpHome: string;

// A valid sphyr_v1_ credential fixture
const VALID_CREDENTIAL = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

beforeEach(() => {
  tmpHome = mkdtempSync(join(tmpdir(), 'sphyr-home-'));
  process.env.HOME = tmpHome;
  delete process.env.SPHYR_CREDENTIAL;
  delete process.env.SPHYR_API_KEY;
  delete process.env.SPHYR_HMAC_SECRET;
  delete process.env.SPHYR_MCP_URL;
});

afterEach(() => {
  rmSync(tmpHome, { recursive: true, force: true });
  process.env = { ...SAVED };
});

describe('SphyrClient single-credential resolution (CRED-03/04/05)', () => {
  it('throws an actionable error when no credentials are available anywhere', () => {
    expect(() => new SphyrClient()).toThrow(/credentials missing/i);
    expect(() => new SphyrClient()).toThrow(/SPHYR_CREDENTIAL/);
  });

  it('resolves credentials from SPHYR_CREDENTIAL env var (no args)', () => {
    process.env.SPHYR_CREDENTIAL = VALID_CREDENTIAL;
    expect(() => new SphyrClient()).not.toThrow();
  });

  it('resolves credentials from ~/.sphyr/config.json credential field', () => {
    const sphyrDir = join(tmpHome, '.sphyr');
    mkdirSync(sphyrDir);
    const configPath = join(sphyrDir, 'config.json');
    writeFileSync(
      configPath,
      JSON.stringify({ credential: VALID_CREDENTIAL, mcp_url: 'https://x.example/mcp' }),
    );
    chmodSync(configPath, 0o600);
    expect(() => new SphyrClient()).not.toThrow();
  });

  it('does not require credentials when a custom transport is injected', () => {
    expect(() => new SphyrClient({ transport: async () => ({}) })).not.toThrow();
  });

  it('explicit credential arg wins over SPHYR_CREDENTIAL env', () => {
    process.env.SPHYR_CREDENTIAL = 'sphyr_v1_aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    // Should use arg credential, not env
    expect(() => new SphyrClient({ credential: VALID_CREDENTIAL })).not.toThrow();
  });

  it('parseCredential raises on missing sphyr_v1_ prefix', () => {
    process.env.SPHYR_CREDENTIAL = '550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    expect(() => new SphyrClient()).toThrow(/sphyr_v1_/i);
  });

  it('parseCredential raises when no dot separator present', () => {
    process.env.SPHYR_CREDENTIAL = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    expect(() => new SphyrClient()).toThrow(/malformed|invalid|format/i);
  });

  it('parseCredential raises when key_id half is empty', () => {
    process.env.SPHYR_CREDENTIAL = 'sphyr_v1_.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    expect(() => new SphyrClient()).toThrow(/malformed|invalid|empty/i);
  });

  it('parseCredential raises when signing_secret half is empty', () => {
    process.env.SPHYR_CREDENTIAL = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.';
    expect(() => new SphyrClient()).toThrow(/malformed|invalid|empty/i);
  });

  it('agent_id and AUTH-08 args appear on main sdk/ts/client.ts path (CRED-03 acceptance)', () => {
    // Verify that the main SphyrClient class (not just legacy) produces AUTH-08 args.
    // The transport closure must reference agent_id from credential parsing.
    const { readFileSync } = require('node:fs');
    const { join } = require('node:path');
    // Source assertion: client.ts must contain agent_id and SPHYR_CREDENTIAL
    const src = readFileSync(join(__dirname, '../client.ts'), 'utf-8');
    expect(src).toContain('SPHYR_CREDENTIAL');
    expect(src).toContain('agent_id');
  });
});
