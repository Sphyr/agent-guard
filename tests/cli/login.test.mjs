// Automated UAT for sphyr-guard login
// Covers the manual test plan Tests 1 and 3 without interactive device flow.
// Test 2 (browser URL pre-fill) is covered by device-flow.test.mjs —
// 'opens verification_uri_complete (pre-filled code) when present in initiation response'.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Module-scope capture arrays — reset in beforeEach.
// Must be module-scope: vi.mock factories are hoisted before any const declarations;
// factories cannot close over block-scoped variables (temporal dead zone).
let warnCalls = [];
let successCalls = [];

vi.mock('@clack/prompts', () => ({
  log: {
    warn: vi.fn((msg) => { warnCalls.push(msg); }),
    success: vi.fn((msg) => { successCalls.push(msg); }),
    message: vi.fn(),
    step: vi.fn(),
    info: vi.fn(),
    error: vi.fn(),
  },
  outro: vi.fn(),
}));

vi.mock('../../packages/cli/src/commands/init.js', () => ({
  runDeviceFlow: vi.fn(),
}));

import { runLogin } from '../../packages/cli/src/commands/login.js';
import { runDeviceFlow } from '../../packages/cli/src/commands/init.js';

// ─────────────────────────────────────────────────────────────────────────────
// Test 1 — login writes { credential, mcp_url } to config (no api_key/hmac_secret)
// Covers the manual test plan Test 1
// ─────────────────────────────────────────────────────────────────────────────
describe('Test 1 — login writes { credential, mcp_url } to config', () => {
  let tmpDir;
  let origHome;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphyr-uat-139-'));
    origHome = process.env.HOME;
    process.env.HOME = tmpDir;
    warnCalls = [];
    successCalls = [];
    runDeviceFlow.mockResolvedValue({ credential: 'sphyr_v1_testkey.testhmacsecret' });
  });

  afterEach(() => {
    process.env.HOME = origHome;
    fs.rmSync(tmpDir, { recursive: true, force: true });
    runDeviceFlow.mockClear();
  });

  it('creates ~/.sphyr/config.json after successful login', async () => {
    await runLogin();
    expect(fs.existsSync(path.join(tmpDir, '.sphyr', 'config.json'))).toBe(true);
  });

  it('config contains credential and mcp_url, no api_key or hmac_secret', async () => {
    await runLogin();
    const config = JSON.parse(
      fs.readFileSync(path.join(tmpDir, '.sphyr', 'config.json'), 'utf-8'),
    );
    expect(config).toHaveProperty('credential', 'sphyr_v1_testkey.testhmacsecret');
    expect(config).toHaveProperty('mcp_url');
    expect(config).not.toHaveProperty('api_key');
    expect(config).not.toHaveProperty('hmac_secret');
  });

  it('config file has 0600 permissions', async () => {
    await runLogin();
    if (process.platform === 'win32') return;
    const mode = fs.statSync(path.join(tmpDir, '.sphyr', 'config.json')).mode & 0o777;
    expect(mode).toBe(0o600);
  });

  it('mcp_url defaults to https://api.sphyr.io/mcp when SPHYR_MCP_URL is unset', async () => {
    const saved = process.env.SPHYR_MCP_URL;
    delete process.env.SPHYR_MCP_URL;
    try {
      await runLogin();
      const config = JSON.parse(
        fs.readFileSync(path.join(tmpDir, '.sphyr', 'config.json'), 'utf-8'),
      );
      expect(config.mcp_url).toBe('https://api.sphyr.io/mcp');
    } finally {
      if (saved !== undefined) process.env.SPHYR_MCP_URL = saved;
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Test 3 — legacy { api_key, hmac_secret } config triggers re-auth migration message
// Covers the manual test plan Test 3
// ─────────────────────────────────────────────────────────────────────────────
describe('Test 3 — legacy config triggers re-auth migration message', () => {
  let tmpDir;
  let origHome;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphyr-uat-139-legacy-'));
    origHome = process.env.HOME;
    process.env.HOME = tmpDir;
    warnCalls = [];
    successCalls = [];
    // Place the legacy two-secret config before login runs
    const dir = path.join(tmpDir, '.sphyr');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'config.json'),
      JSON.stringify({ api_key: 'k', hmac_secret: 's', mcp_url: 'https://api.sphyr.io/mcp' }),
      { mode: 0o600 },
    );
    runDeviceFlow.mockResolvedValue({ credential: 'sphyr_v1_new.credential' });
  });

  afterEach(() => {
    process.env.HOME = origHome;
    fs.rmSync(tmpDir, { recursive: true, force: true });
    runDeviceFlow.mockClear();
  });

  it('p.log.warn is called referencing old format and re-authentication', async () => {
    await runLogin();
    const allWarns = warnCalls.join('\n');
    expect(allWarns).toMatch(/old.*format/i);
    expect(allWarns).toMatch(/re-authenticate/i);
  });

  it('login completes without crashing after migration warning', async () => {
    await runLogin(); // throws ⇒ test fails automatically
  });

  it('legacy config is overwritten with new credential, old keys absent', async () => {
    await runLogin();
    const configPath = path.join(tmpDir, '.sphyr', 'config.json');
    expect(fs.existsSync(configPath)).toBe(true);
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    expect(config).toHaveProperty('credential', 'sphyr_v1_new.credential');
    expect(config).not.toHaveProperty('api_key');
    expect(config).not.toHaveProperty('hmac_secret');
  });
});
