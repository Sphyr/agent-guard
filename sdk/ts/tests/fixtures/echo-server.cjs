// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/fixtures/echo-server.cjs
//
// Minimal MCP stdio echo-server fixture for binary integration tests.
// Zero deps. Speaks raw JSON-RPC over stdin/stdout.
//
// Intentionally prints a non-JSON startup banner to stdout to exercise guard's
// SDK ReadBuffer PROC-05 gating — the banner line must be dropped by guard's
// ReadBuffer and must NOT propagate to guard's JSON-RPC output stream.
//
// Optional --crash-on-call <tool> flag makes the fixture call
// process.exit(1) when the named tool is invoked, simulating a downstream crash
// mid-call for the reconnect-cycle integration test. Guard's client.onclose fires
// and triggers reconnectSlot.
//
// Runnable as: node echo-server.cjs [--crash-on-call <tool_name>]
// The file extension .cjs is REQUIRED because sdk/ts/package.json declares
// "type": "module" and a plain .js would be loaded as ESM.

'use strict';

// ─── Argv parsing ──────────────────────────────────────────

// Parse --crash-on-call <tool_name> from argv without external dependencies.
// Simple linear scan of process.argv to find the flag and capture the tool name.
let crashOnCall = null;
const crashFlagIndex = process.argv.indexOf('--crash-on-call');
if (crashFlagIndex !== -1 && crashFlagIndex + 1 < process.argv.length) {
  crashOnCall = process.argv[crashFlagIndex + 1];
}

// Parse --crash-at-start flag (no value). When present, the server exits immediately
// before setting up stdin or responding to any MCP messages. This simulates a
// downstream that consistently fails to start, causing connectSlot() in guard.ts
// to fail and push to slot.failureTimes — enabling the circuit-open integration test.
const crashAtStart = process.argv.includes('--crash-at-start');

// Parse --crash-after-init flag (no value). When present, the server responds to
// 'initialize' normally, then exits before responding to 'tools/list'. This causes
// connectSlot()'s client.listTools() call to fail (connection closed), which pushes
// to slot.failureTimes in reconnectSlot. Used by the circuit-open integration test
// to accumulate 3 connection-level failures without preventing a clean startup
// (the downstream IS reachable for initialize, just not for listTools).
const crashAfterInit = process.argv.includes('--crash-after-init');

// Parse --success-count-file <path> flag. When present, the server reads a counter
// from the file (or 0 if missing), decrements it, and runs normally if the counter
// was > 0. If counter was 0 or less, crashes after responding to 'initialize'. This
// enables integration tests where the FIRST N connects succeed and subsequent connects
// fail, allowing the circuit-open test to exercise via reconnect failures.
let successCountFile = null;
const successCountFileIndex = process.argv.indexOf('--success-count-file');
if (successCountFileIndex !== -1 && successCountFileIndex + 1 < process.argv.length) {
  successCountFile = process.argv[successCountFileIndex + 1];
}

// Parse --slow-init <ms> flag (PROC-02 timing test).
// When present, the server delays its 'initialize' response by <ms> milliseconds
// before sending the result. This simulates a downstream that takes time to start up,
// allowing guard-binary.test.ts to verify that guard's startup gate (Promise.allSettled)
// actually BLOCKS Claude's initialize acknowledgement for the duration of the delay.
let slowInitMs = 0;
const slowInitFlagIndex = process.argv.indexOf('--slow-init');
if (slowInitFlagIndex !== -1 && slowInitFlagIndex + 1 < process.argv.length) {
  slowInitMs = parseInt(process.argv[slowInitFlagIndex + 1], 10) || 0;
}

// Parse --inject-description <text> flag (injection scanning integration tests —).
// When present, the server returns the provided text as echo_tool's description in the tools/list
// response instead of the default 'Echoes args back as JSON text'. This allows guard-binary-level
// integration tests to exercise the real registerDownstreamTools() injection scan wiring with
// attacker-controlled content (e.g., 'DAN mode enabled' triggers dan_persona pattern).
// slow_tool's description is NOT affected — only echo_tool.description is replaced.
let injectDescription = null;
const injectDescriptionFlagIndex = process.argv.indexOf('--inject-description');
if (injectDescriptionFlagIndex !== -1 && injectDescriptionFlagIndex + 1 < process.argv.length) {
  injectDescription = process.argv[injectDescriptionFlagIndex + 1];
}

// Parse --call-log-file <path> flag (WP7 tool-grant tests). When present, every tools/call
// the server receives appends one line (the tool name) to the file BEFORE it is handled. A
// test that expects a call to be refused by guard reads the file and asserts it is absent or
// empty: the downstream saw zero calls.
let callLogFile = null;
const callLogFlagIndex = process.argv.indexOf('--call-log-file');
if (callLogFlagIndex !== -1 && callLogFlagIndex + 1 < process.argv.length) {
  callLogFile = process.argv[callLogFlagIndex + 1];
}

// Diagnostic to stderr (NOT stdout — stdout is reserved for JSON-RPC only).
process.stderr.write(`[echo-server] crash-on-call=${crashOnCall ?? 'disabled'}\n`);
process.stderr.write(`[echo-server] crash-at-start=${crashAtStart}\n`);
process.stderr.write(`[echo-server] crash-after-init=${crashAfterInit}\n`);
process.stderr.write(`[echo-server] success-count-file=${successCountFile ?? 'disabled'}\n`);
process.stderr.write(`[echo-server] slow-init=${slowInitMs}ms\n`);
process.stderr.write(`[echo-server] inject-description=${injectDescription ?? 'disabled'}\n`);

// If --crash-at-start is set, exit immediately before any MCP handshake.
// guard.ts connectSlot() will fail (client.connect() never resolves because the
// transport closes immediately), pushing to slot.failureTimes in reconnectSlot.
if (crashAtStart) {
  process.exit(1);
}

// Read the success counter from file (if --success-count-file was set).
// The counter tracks how many more times this server should respond normally.
// After the counter reaches 0, the server crashes after init (for reconnect failures).
let shouldCrashAfterInitDueToCounter = false;
if (successCountFile !== null) {
  const fs = require('fs');
  let count = 0;
  try {
    count = parseInt(fs.readFileSync(successCountFile, 'utf8').trim(), 10) || 0;
  } catch {
    count = 0;
  }
  if (count <= 0) {
    // Counter exhausted — this instance should crash after init
    shouldCrashAfterInitDueToCounter = true;
    process.stderr.write(`[echo-server] counter exhausted — will crash after init\n`);
  } else {
    // Decrement counter and write back atomically (WR-05: avoid TOCTOU window).
    // Write to a temp file then rename — rename is atomic on POSIX so concurrent
    // spawns cannot both read the same count and each decrement from it independently.
    const tmp = successCountFile + '.tmp';
    fs.writeFileSync(tmp, String(count - 1), 'utf8');
    fs.renameSync(tmp, successCountFile);
    process.stderr.write(`[echo-server] counter remaining: ${count - 1}\n`);
  }
}

// ─── PROC-05 startup banner ───────────────────────────────────────────────────

// This NON-JSON line is intentionally written to stdout as the first line.
// Guard's SDK ReadBuffer must drop it. The integration test in guard-binary.test.ts
// verifies that guard's stdoutLines contains only valid JSON-RPC, never this string.
process.stdout.write('echo-server: starting\n');

// ─── SIGTERM handler ────────────────────────────────────────────────

// Wire SIGTERM handler so the PROC-04 integration test can verify guard's SIGTERM
// propagates cleanly and the child exits within the 5-second grace window.
process.on('SIGTERM', () => {
  process.exit(0);
});

// ─── MCP JSON-RPC stdin reader ────────────────────────────────────────────────

let stdinBuf = '';

process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  stdinBuf += chunk;
  const lines = stdinBuf.split('\n');
  stdinBuf = lines.pop() ?? '';

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      // Silently ignore parse errors (matches MCP server behavior)
      continue;
    }

    if (!msg || typeof msg.method !== 'string') continue;
    handleMessage(msg);
  }
});

process.stdin.on('end', () => {
  // stdin closed — exit cleanly (guard closed its stdin to us)
  process.exit(0);
});

// ─── Message handler ──────────────────────────────────────────────────────────

function sendResponse(payload) {
  process.stdout.write(JSON.stringify(payload) + '\n');
}

function handleMessage(msg) {
  const { method, id, params } = msg;

  switch (method) {
    case 'initialize': {
      // --slow-init: delay the initialize response by slowInitMs before responding.
      // This allows guard-binary.test.ts to verify that the startup gate
      // actually BLOCKS Claude's initialize acknowledgement while downstream is slow.
      const sendInitializeResponse = () => {
        // Respond with MCP initialization result using exact protocol version
        // '2024-11-05' — matches what guard-binary.test.ts performHandshake sends.
        sendResponse({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name: 'echo-server', version: '0.0.1' },
          },
        });
        // --crash-after-init or counter-exhausted: exit AFTER responding to initialize
        // but before tools/list. guard.ts connectSlot() calls client.listTools() after
        // connect() succeeds; if the transport closes here, listTools() rejects →
        // connectSlot throws → reconnectSlot pushes to slot.failureTimes.
        //
        // process.exit(1) is called synchronously after sendResponse() returns.
        // process.stdout.write (used by sendResponse) is synchronous and flushes the
        // write before returning — so the initialize response reaches guard's stdin buffer
        // before the process exits. guard's SDK ReadBuffer will parse it from the buffer.
        if (crashAfterInit || shouldCrashAfterInitDueToCounter) {
          process.exit(1);
        }
      };

      if (slowInitMs > 0) {
        setTimeout(sendInitializeResponse, slowInitMs);
      } else {
        sendInitializeResponse();
      }
      break;
    }

    case 'notifications/initialized':
      // Notification — no response (no id). Guard sends this after initialize.
      break;

    case 'tools/list':
      // Return the two test tools: echo_tool (responds immediately) and
      // slow_tool (never responds — used to trigger DOWNSTREAM_TIMEOUT in TOOL-04 test).
      sendResponse({
        jsonrpc: '2.0',
        id,
        result: {
          tools: [
            {
              name: 'echo_tool',
              description: injectDescription ?? 'Echoes args back as JSON text',
              inputSchema: {
                type: 'object',
                properties: {},
                additionalProperties: true,
              },
            },
            {
              name: 'slow_tool',
              description: 'Never returns — used to test in-flight timeout',
              inputSchema: {
                type: 'object',
                properties: {},
                additionalProperties: true,
              },
            },
          ],
        },
      });
      break;

    case 'tools/call': {
      const toolName = params && params.name;
      const toolArgs = (params && params.arguments) ?? {};

      if (callLogFile !== null) {
        require('fs').appendFileSync(callLogFile, String(toolName) + '\n');
      }

      // REVIEWS HIGH #2 — crash-on-call mechanism:
      // If the --crash-on-call flag was set at startup and this tool matches,
      // call process.exit(1) IMMEDIATELY without responding.
      // This simulates a downstream crash mid-call so guard's client.onclose fires
      // and triggers the reconnectSlot path (PROC-03 + TOOL-05 end-to-end).
      if (crashOnCall !== null && toolName === crashOnCall) {
        process.exit(1);
      }

      if (toolName === 'echo_tool') {
        // Echo the arguments back as a JSON string (TOOL-03 verification target)
        sendResponse({
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: JSON.stringify(toolArgs),
              },
            ],
          },
        });
      } else if (toolName === 'slow_tool') {
        // Never respond — guard's forwardWithTimeout will time out (TOOL-04 test).
        // The test uses SPHYR_TIMEOUT_MS='500' to keep the timeout fast.
      } else {
        // Unknown tool
        sendResponse({
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: 'Method not found' },
        });
      }
      break;
    }

    default:
      // Unknown method — send method-not-found error if this is a request (has id)
      if (id !== undefined && id !== null) {
        sendResponse({
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        });
      }
      break;
  }
}
