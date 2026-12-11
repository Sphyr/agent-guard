#!/usr/bin/env node

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr

/**
 * Sphyr platform CLI
 *
 * Top-level commands:
 *   login       — platform-wide device-flow sign-in (cross-product)
 *   guard       — Agent Guard subcommand group
 *
 * Agent Guard subcommands (sphyr guard <subcommand>):
 *   init        — interactive setup wizard (configures IDE MCP configs)
 *   verify      — connectivity check (delegates to @sphyr/sdk sphyr-mcp)
 *   run         — STDIO↔HTTP bridge (used in IDE MCP config entries)
 *
 * Reserved (products not yet available):
 *   box         — future product placeholder
 *
 * Usage in IDE MCP config:
 *   "command": "npx",
 *   "args": ["-y", "-p", "@sphyr/sdk@<version>", "sphyr-mcp"]
 */

import { runGuard } from './src/commands/guard.js';
import { runInit } from './src/commands/init.js';
import { runLogin } from './src/commands/login.js';
import { runVerify } from './src/commands/verify.js';

const [, , topLevel, subCommand] = process.argv;

switch (topLevel) {
  case 'login':
    runLogin();
    break;

  case 'guard':
    switch (subCommand) {
      case 'init':
        runInit();
        break;
      case 'verify':
        runVerify();
        break;
      case 'run':
        runGuard();
        break;
      case undefined:
        process.stderr.write(
          'Usage: sphyr guard <subcommand>\n\n' +
          'Subcommands:\n' +
          '  init     Interactive setup wizard — configures IDE MCP configs\n' +
          '  verify   Check connectivity to Sphyr Agent Guard\n' +
          '  run      Start the STDIO↔HTTP MCP bridge\n',
        );
        process.exit(1);
        break;
      default:
        process.stderr.write(
          `Unknown subcommand: sphyr guard ${subCommand}\n` +
          'Run "sphyr guard" for available subcommands.\n',
        );
        process.exit(1);
    }
    break;

  case 'box':
    process.stderr.write('sphyr box: not yet available.\n');
    process.exit(1);
    break;

  case undefined:
    process.stderr.write(
      'Usage: sphyr <command>\n\n' +
      'Commands:\n' +
      '  login    Sign in to Sphyr (device flow)\n' +
      '  guard    Agent Guard commands (init, verify, run)\n',
    );
    process.exit(1);
    break;

  default:
    process.stderr.write(
      `Unknown command: sphyr ${topLevel}\n` +
      'Run "sphyr" for available commands.\n',
    );
    process.exit(1);
}
