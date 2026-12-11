// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr

/**
 * sphyr guard verify
 *
 * Delegates to the SDK's sphyr-mcp verify subcommand via a version-pinned npx
 * invocation, inheriting stdio and propagating the exit code.
 *
 * Using the SDK's verify (not a reimplementation) ensures a single source of
 * truth for the credential-resolution → handshake → agent_guard_up probe logic.
 * The SDK version is pinned using the same SDK_VERSION value that buildServerEntry
 * in ide-clients.js uses for generated IDE configs (supply-chain requirement).
 */

import { spawn } from 'node:child_process';
import { SDK_VERSION } from '../lib/ide-clients.js';

export function runVerify() {
  const child = spawn(
    'npx',
    ['-y', '-p', `@sphyr/sdk@${SDK_VERSION}`, 'sphyr-mcp', 'verify', ...process.argv.slice(3)],
    { stdio: 'inherit' },
  );

  child.on('error', (err) => {
    process.stderr.write(`sphyr guard verify: failed to start — ${err.message}\n`);
    process.exit(1);
  });

  child.on('close', (code) => {
    process.exit(code ?? 1);
  });
}
