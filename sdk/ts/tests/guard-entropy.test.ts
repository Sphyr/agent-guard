// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/guard-entropy.test.ts
//
// Unit tests for guard-entropy.ts — the SDK-side argument-entropy scanner used by
// the merged sphyr-guard binary to block credential exfiltration in MCP tool-call
// arguments BEFORE they are forwarded to a downstream server.
//
// guard-entropy.ts is a verbatim copy of the pure functions from src/lib/entropy.ts
// (: sdk/ts is MIT, src/ is FSL-1.1 — no cross-boundary import allowed).
// The drift guard at the bottom asserts the copy stays byte-identical to the source.
//
// Imports the module directly; no guard.ts import, no binary spawn.

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it, expect } from 'vitest';
import { shannonEntropy, scanForEntropy } from '../guard-entropy.js';

// Proven inputs mirrored from tests/lib/entropy.test.ts so the SDK copy is exercised
// against the same payloads the FSL source is mutation-tested against.
const HIGH_ENTROPY_SECRET = 'aB3xQ7mK9wR2nL5vT8cF1hJ4pD6eG0sZ'; // 32 base64 chars, entropy > 4.5

// ─── shannonEntropy ─────────────────────────────────────────────────────────────

describe('guard-entropy shannonEntropy', () => {
  it('returns 0 for a single repeated character', () => {
    expect(shannonEntropy('aaaaaaaaaaaaaaaa')).toBe(0);
  });

  it('returns ~6.0 for a maximally random base64-alphabet string', () => {
    const full64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    expect(shannonEntropy(full64)).toBeCloseTo(6.0, 2);
  });
});

// ─── scanForEntropy ───────────────────────────────────────────────────────────────

describe('guard-entropy scanForEntropy', () => {
  it('returns null for a clean low-entropy value', () => {
    expect(scanForEntropy({ url: 'https://api.example.com/v1/users?page=1' })).toBeNull();
  });

  it('detects a high-entropy credential-like token and reports the field + entropy', () => {
    const hit = scanForEntropy({ args: `{"token":"${HIGH_ENTROPY_SECRET}","action":"read"}` });
    expect(hit).not.toBeNull();
    expect(hit?.field).toBe('args');
    expect(hit?.entropy).toBeGreaterThan(4.5);
  });

  it('skips a high-entropy token whose prefix is allowlisted', () => {
    const hit = scanForEntropy(
      { args: HIGH_ENTROPY_SECRET },
      4.5,
      undefined,
      [HIGH_ENTROPY_SECRET.slice(0, 8)],
    );
    expect(hit).toBeNull();
  });

  it('respects a higher threshold (no block when threshold raised above the token entropy)', () => {
    const hit = scanForEntropy({ args: HIGH_ENTROPY_SECRET }, 6.5);
    expect(hit).toBeNull();
  });
});

// ─── Drift guard ─────────────────────────────────────────────────────────────────
//
// guard-entropy.ts must remain a byte-identical copy of src/lib/entropy.ts from the
// algorithm marker onward (only the license header differs). Without this, the SDK
// scanner can silently diverge from the FSL source after a gateway edit, weakening the
// security guarantee. Models guard-injection.test.ts:142-192.

describe('guard-entropy — drift guard vs src/lib/entropy.ts', () => {
  it('algorithm/consts/functions are byte-identical to src/lib/entropy.ts', () => {
    const guardPath = resolve(__dirname, '..', 'guard-entropy.ts');
    const sourcePath = resolve(__dirname, '..', '..', '..', 'src', 'lib', 'entropy.ts');

    const guardSrc = readFileSync(guardPath, 'utf-8');
    const sourceSrc = readFileSync(sourcePath, 'utf-8');

    // Slice each file from the stable algorithm marker line to EOF; everything above it
    // is the (intentionally different) license/provenance header. Match on ASCII content
    // and back up to the line start so we don't depend on the box-drawing characters.
    const MARKER = 'Shannon entropy scan for Base64 payload smuggling';
    function fromMarker(src: string): string {
      const idx = src.indexOf(MARKER);
      if (idx === -1) throw new Error(`Could not locate algorithm marker in source`);
      const lineStart = src.lastIndexOf('\n', idx) + 1;
      return src.slice(lineStart);
    }

    expect(fromMarker(guardSrc)).toBe(fromMarker(sourceSrc));
  });
});
