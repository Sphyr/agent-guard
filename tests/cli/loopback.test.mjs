// SPDX-License-Identifier: MIT
// tests/cli/loopback.test.mjs
//
// H-07: Loopback flow deprecation tests.
// Verifies that runInit() always routes to runDeviceFlow() and never binds a
// localhost server. The --loopback flag emits a deprecation warning but still
// routes to device flow.
//
// Run with: npx vitest run --config vitest.config.node.mts tests/cli/loopback.test.mjs
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

// ---------------------------------------------------------------------------
// Mock @clack/prompts before importing the module under test so the mock is
// in place when the module is first loaded.
// ---------------------------------------------------------------------------
let warnCalls = [];

vi.mock('@clack/prompts', () => ({
  log: {
    warn: vi.fn((msg) => {
      warnCalls.push(msg);
    }),
    message: vi.fn(),
    step: vi.fn(),
    info: vi.fn(),
    success: vi.fn(),
    error: vi.fn(),
  },
  spinner: vi.fn(() => ({ start: vi.fn(), stop: vi.fn(), message: vi.fn() })),
  intro: vi.fn(),
  outro: vi.fn(),
  isCancel: vi.fn(() => false),
  multiselect: vi.fn(async () => ['test-ide']),
  cancel: vi.fn(),
}));

// Mock ide-clients.js with a test-friendly client (null configPath, no filesystem reads).
// selectAndPrepareIdes() uses these to build the IDE list — with null configPath the
// rawEntryCount stays 0 and readMcpServersForIde returns empty, giving the fresh-install
// path (allEmpty && !anyHadRawEntries) which proceeds to runDeviceFlow().
vi.mock('../../packages/cli/src/lib/ide-clients.js', () => ({
  // configPath returns a non-existent path so availableClients filter passes (not null)
  // but fs.existsSync returns false → rawEntryCount = 0 → fresh-install path → proceeds to auth.
  IDE_CLIENTS: [{ id: 'test-ide', name: 'Test IDE', configPath: () => '/tmp/loopback-test-mcp-nonexistent.json', topLevelKey: 'mcpServers', entryExtra: undefined }],
  detectInstalledClients: vi.fn(() => new Set(['test-ide'])),
  readMcpServersForIde: vi.fn(() => ({ all: [], existingWrapped: [], newIndividual: [], warnings: [] })),
  isSphyrEntry: vi.fn(() => false),
  replaceWithGuardEntry: vi.fn(),
  buildServerEntry: vi.fn(() => ({ command: 'sphyr-guard', args: [] })),
  mergeClientConfig: vi.fn(),
}));

// Mock `open` so no browser is launched
vi.mock('open', () => ({ default: vi.fn(async () => {}) }));

// ---------------------------------------------------------------------------
// Import the module after mocks are in place
// ---------------------------------------------------------------------------
const { runInit } = await import('../../packages/cli/src/commands/init.js');

beforeEach(() => {
  warnCalls = [];
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// H-07: runInit() always routes to device flow — no localhost server binding
// ---------------------------------------------------------------------------
describe('H-07: runInit() routes to runDeviceFlow(), never binds a localhost server', () => {
  it('calls runDeviceFlow() (initiates device_auth fetch) and does NOT bind a localhost server (no flags)', async () => {
    const originalArgv = process.argv;
    process.argv = ['node', 'sphyr', 'init'];

    // Stub fetch: initiation succeeds, polling stays pending forever.
    // We only advance a small amount so the initiation fetch fires but the
    // poll loop never reaches the expiry timeout — avoiding process.exit.
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url) => {
        if (String(url).includes('/v1/device_auth') && !String(url).includes('token')) {
          return Promise.resolve({
            ok: true,
            status: 200,
            headers: new Headers(),
            json: async () => ({
              device_code: 'dc_test',
              user_code: 'XXXX-YYYY',
              verification_uri: 'https://console.sphyr.io/device',
              expires_in: 900,
              interval: 5,
            }),
          });
        }
        // polling: stay pending — never resolve
        return new Promise(() => {});
      }),
    );

    const flowPromise = runInit();
    flowPromise.catch(() => {}); // pre-attach to avoid unhandled rejection warnings

    // Let the initiation fetch complete
    await vi.advanceTimersByTimeAsync(200);

    // Verify device flow was initiated (fetch called for /v1/device_auth)
    expect(fetch).toHaveBeenCalledWith(
      expect.stringContaining('/v1/device_auth'),
      expect.anything(),
    );

    // No deprecation warning should have been emitted (no --loopback flag).
    // Filter out sphyr-init preview messages — only loopback deprecation warnings matter.
    const loopbackWarnings = warnCalls.filter((m) => /deprecated/i.test(m));
    expect(loopbackWarnings).toHaveLength(0);

    process.argv = originalArgv;
    vi.restoreAllMocks();
  });

  it('emits a deprecation warning when --loopback is passed and still routes to device flow', async () => {
    const originalArgv = process.argv;
    process.argv = ['node', 'sphyr', 'init', '--loopback'];

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url) => {
        if (String(url).includes('/v1/device_auth') && !String(url).includes('token')) {
          return Promise.resolve({
            ok: true,
            status: 200,
            headers: new Headers(),
            json: async () => ({
              device_code: 'dc_loopback_test',
              user_code: 'AAAA-BBBB',
              verification_uri: 'https://console.sphyr.io/device',
              expires_in: 900,
              interval: 5,
            }),
          });
        }
        // polling: stay pending — never resolve
        return new Promise(() => {});
      }),
    );

    const flowPromise = runInit();
    flowPromise.catch(() => {}); // pre-attach to avoid unhandled rejection warnings

    // Let the initiation fetch complete
    await vi.advanceTimersByTimeAsync(200);

    // A deprecation warning must have been emitted
    expect(warnCalls.length).toBeGreaterThan(0);
    expect(warnCalls[0]).toMatch(/deprecated/i);

    // Device flow must still have been initiated
    expect(fetch).toHaveBeenCalledWith(
      expect.stringContaining('/v1/device_auth'),
      expect.anything(),
    );

    process.argv = originalArgv;
    vi.restoreAllMocks();
  });

  it('findAndHoldPort and waitForCallback are no longer exported from init.js', async () => {
    const initModule = await import('../../packages/cli/src/commands/init.js');
    expect(initModule.findAndHoldPort).toBeUndefined();
    expect(initModule.waitForCallback).toBeUndefined();
  });
});
