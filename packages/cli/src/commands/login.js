// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr

/**
 * login.js — `sphyr login`
 *
 * Authenticates via the RFC 8628 device flow (reusing runDeviceFlow from init.js) and
 * writes the resulting credentials to ~/.sphyr/config.json with 0600 permissions.
 *
 * The SDKs (SphyrClient / auto_instrument / autoInstrument) auto-load this file when no
 * constructor args and no SPHYR_* env vars are present — so `sphyr login` plus one
 * line of code is the whole setup, with zero manual copy-paste of secrets.
 *
 * Security: the file holds the credential (sphyr_v1_<keyId>.<signingSecret>), so the
 * directory is created 0700 and the file written 0600 (chmod re-applied in case the file
 * pre-existed with looser perms).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as p from '@clack/prompts';
import { runDeviceFlow } from './init.js';
import { requireTrustedEndpoint } from '../lib/url-guard.js';

const DEFAULT_MCP_URL = 'https://api.sphyr.io/mcp';

export async function runLogin() {
  // Honor HOME/USERPROFILE before the passwd DB so the write location matches where the
  // SDK reads (and respects an explicit HOME override).
  const home = process.env.HOME || process.env.USERPROFILE || os.homedir();
  const dir = path.join(home, '.sphyr');
  const configPath = path.join(dir, 'config.json');

  // REVIEWS Finding 7: detect legacy { api_key, hmac_secret } config and surface a clear
  // re-auth migration message. The old two-secret format cannot be losslessly converted to
  // a sphyr_v1_<keyId>.<signingSecret> credential (the signing-secret derivation is
  // server-side), so re-authentication is required. A silent shim is not feasible without
  // a server round-trip — the detection + message is the correct UX.
  // We do NOT crash and do NOT delete the old config; the device flow will overwrite it.
  try {
    if (fs.existsSync(configPath)) {
      const existing = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      if (
        typeof existing.api_key === 'string' && existing.api_key.length > 0 &&
        typeof existing.hmac_secret === 'string' && existing.hmac_secret.length > 0 &&
        !existing.credential
      ) {
        p.log.warn(
          'Your ~/.sphyr/config.json uses the old two-secret format. ' +
            'Run `sphyr login` to re-authenticate with the new single-credential format.',
        );
      }
    }
  } catch {
    // If we cannot read/parse the existing config, proceed silently — login will overwrite it.
  }

  const credentials = await runDeviceFlow();
  const { credential } = credentials;

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const payload = {
    credential,
    // W-10: validated before persisting — this value is auto-loaded by the SDK
    // for all future credentialed traffic, so an http:// or attacker-host
    // override must fail loudly here, not silently survive into config.json.
    mcp_url: requireTrustedEndpoint(process.env.SPHYR_MCP_URL || DEFAULT_MCP_URL, 'SPHYR_MCP_URL', DEFAULT_MCP_URL),
  };
  fs.writeFileSync(configPath, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
  // writeFileSync's `mode` is ignored when the file already exists on some platforms —
  // re-apply 0600 explicitly so a pre-existing looser-permission file is tightened.
  try {
    fs.chmodSync(configPath, 0o600);
  } catch {
    /* best-effort — non-POSIX filesystems may not support chmod */
  }

  p.log.success(`Credentials saved to ${configPath} (0600).`);
  p.outro(
    [
      'You are signed in. The SDK picks these up automatically — no keys to copy:',
      '',
      '  Python:  from sphyr_sdk import auto_instrument; auto_instrument()',
      '  Node:    import { autoInstrument } from "@sphyr/sdk"; autoInstrument()',
      '',
      'auto_instrument() reads ~/.sphyr/config.json when no arguments or SPHYR_* env',
      'vars are set. Manage usage and billing → console.sphyr.io',
    ].join('\n'),
  );
}
