// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr

/**
 * sphyr guard — STDIO-to-HTTP MCP bridge
 *
 * Proxies JSON-RPC lines from stdin to the Sphyr Agent Guard HTTP endpoint
 * and writes responses to stdout. Invoked as `sphyr guard run`.
 *
 * The recommended IDE MCP config uses the SDK's `sphyr-mcp` binary, written
 * automatically by `sphyr guard init`:
 *
 *   "command": "npx",
 *   "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"]
 *
 * This bridge (`sphyr guard run`) is a simpler dev/advanced-setup alternative.
 */

import readline from 'node:readline';
import { URL as NURL } from 'node:url';

const AGENT_GUARD_URL = process.env.AGENT_GUARD_MCP_URL || 'https://api.sphyr.io/mcp';

function safeUrl(raw) {
  try {
    const u = new NURL(raw);
    u.username = '';
    u.password = '';
    return u.toString();
  } catch {
    return '<invalid url>';
  }
}

if (!AGENT_GUARD_URL.startsWith('https://')) {
  throw new Error(
    `AGENT_GUARD_MCP_URL must use HTTPS. Refusing to proxy over insecure connection: ${safeUrl(AGENT_GUARD_URL)}`,
  );
}

const AGENT_GUARD_SAFE_URL = safeUrl(AGENT_GUARD_URL);

/**
 * Runs the STDIO-to-HTTP MCP bridge.
 * Reads JSON-RPC lines from stdin, proxies each to the MCP HTTP endpoint,
 * and writes the response to stdout as a single line.
 */
export function runGuard() {
  const rl = readline.createInterface({
    input: process.stdin,
    terminal: false,
  });

  rl.on('close', () => {
    // stdin closed (IDE shut down or pipe ended) — event loop drains naturally
    process.exit(0);
  });

  let inFlight = 0;
  const MAX_CONCURRENT = 10;

  rl.on('line', async (line) => {
    const content = line.trim();
    if (!content) return;

    if (inFlight >= MAX_CONCURRENT) {
      // Drop the request and emit a JSON-RPC error to avoid unbounded concurrency.
      let requestId = null;
      try {
        requestId = JSON.parse(content).id ?? null;
      } catch {
        /* ignore */
      }
      const errMessage = JSON.stringify({
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Agent Guard CLI Bridge Error: too many concurrent requests' },
        id: requestId,
      });
      process.stdout.write(errMessage + '\n');
      return;
    }

    inFlight = inFlight + 1;

    try {
      // Attempt to extract the request ID for well-formed error responses
      let requestId = null;
      try {
        const parsed = JSON.parse(content);
        requestId = parsed.id ?? null;
      } catch {
        // Ignore parse errors here, let the upstream gateway handle it
      }

      try {
        const response = await fetch(AGENT_GUARD_URL, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: content,
        });

        const body = await response.text();
        if (!response.ok) {
          // Non-2xx response — emit a proper JSON-RPC error instead of forwarding
          // a raw HTML error page that would corrupt the JSON-RPC stream.
          process.stderr.write(`[guard] upstream error ${response.status}: ${body.slice(0, 200)}\n`);
          const errMessage = JSON.stringify({
            jsonrpc: '2.0',
            error: {
              code: -32000,
              message: `Agent Guard CLI Bridge Error: upstream returned ${response.status}`,
            },
            id: requestId,
          });
          process.stdout.write(errMessage + '\n');
          return;
        }
        // Ensure the response is written to stdout as a single line
        process.stdout.write(body.replace(/\r?\n/g, '') + '\n');
      } catch (networkError) {
        // Log raw error (may contain credentials) to stderr only — never stdout
        process.stderr.write(`[guard] network error: ${networkError.message}\n`);
        // Ensure STDIO JSON-RPC clients get a properly formatted message on failure
        const errMessage = JSON.stringify({
          jsonrpc: '2.0',
          error: {
            code: -32000,
            message: `Agent Guard CLI Bridge Error: Could not reach gateway at ${AGENT_GUARD_SAFE_URL}`,
          },
          id: requestId,
        });
        process.stdout.write(errMessage + '\n');
      }
    } catch (fatalError) {
      // Write the real error to stderr for operator visibility; never expose it to the agent.
      process.stderr.write(`[agent-guard] fatal: ${fatalError?.message ?? fatalError}\n`);
      const fatalMsg = JSON.stringify({
        jsonrpc: '2.0',
        error: { code: -32603, message: 'Internal agent guard error. Check stderr for details.' },
        id: null,
      });
      process.stdout.write(fatalMsg + '\n');
    } finally {
      inFlight = inFlight - 1;
    }
  });
}
