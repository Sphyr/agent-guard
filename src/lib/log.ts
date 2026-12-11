// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { scrubPii } from './pii';
import { SphyrError } from './server-error';

interface LogExtras {
  request_id?: string;
  /**
   * HMAC-SHA256 pseudonym of session.user_id. Raw `user_id` MUST NOT be
   * passed to log.* — compute `await saltedHash(userId, env.LOG_SALT, 'user_id')`
   * once per handler/loop scope and reuse for all log calls in scope.
   */
  user_id_hash?: string;
  /**
   * Server-side structured error. Passing `error: String(err)` is now a
   * TypeScript compile error. Use `new SphyrError(code, { context })` from
   * src/lib/server-error.ts at every catch site. The logger reads only
   * `.code` + `.context` — never `.message`.
   */
  error?: SphyrError;
  [key: string]: unknown;
}

const RESERVED_FIELDS = new Set(['severity', 'event', 'ts']);
const MAX_SCRUB_DEPTH = 5;

/**
 * Recursive PII scrubber. Descends into nested objects
 * and arrays, applying scrubPii() to every string node up to MAX_SCRUB_DEPTH=5.
 * Mutates `entry` in place. NOT exported — emit-only helper.
 *
 * - Skips RESERVED_FIELDS at every level (severity/event/ts are code-controlled).
 * - Bounded depth prevents pathological traversal cost.
 * - Circular-reference guard via Set<object> identity tracking.
 * - Delegates regex matching to scrubPii() in pii.ts — no new regex here (reuse).
 */
function scrubEntry(entry: Record<string, unknown>, depth: number = 0, seen: Set<object> = new Set()): void {
  if (depth > MAX_SCRUB_DEPTH) return;
  for (const key of Object.keys(entry)) {
    if (RESERVED_FIELDS.has(key)) continue;
    const v = entry[key];
    if (typeof v === 'string') {
      entry[key] = scrubPii(v);
    } else if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        const item = v[i];
        if (typeof item === 'string') {
          v[i] = scrubPii(item);
        } else if (item !== null && typeof item === 'object') {
          if (seen.has(item)) {
            v[i] = '[Circular]';
            continue;
          }
          seen.add(item);
          scrubEntry(item as Record<string, unknown>, depth + 1, seen);
        }
      }
    } else if (v !== null && typeof v === 'object') {
      if (seen.has(v as object)) {
        entry[key] = '[Circular]';
        continue;
      }
      seen.add(v as object);
      scrubEntry(v as Record<string, unknown>, depth + 1, seen);
    }
  }
}

function emit(severity: 'error' | 'warn' | 'info', event: string, extras?: LogExtras): void {
  const entry: Record<string, unknown> = {
    ...extras, // user fields first
    severity, // reserved fields always win
    event,
    ts: new Date().toISOString(),
  };
  // omit request_id entirely when undefined or null — never serialize "request_id": null
  if (entry['request_id'] === undefined || entry['request_id'] === null) {
    delete entry['request_id'];
  }
  // serialize SphyrError BEFORE scrubEntry() runs.
  // If reversed, scrubEntry() would recurse into the SphyrError prototype chain
  // rather than the plain { code, context } object.
  // Only.code +.context are read — NOT the Error prototype fields.
  if (entry['error'] instanceof SphyrError) {
    const e = entry['error'] as SphyrError;
    entry['error'] = { code: e.code, context: e.context };
  }
  // recursive scrub replaces the previous flat scrubPii loop.
  // Catches PII in nested fields (e.g. error.context.email) that the flat loop bypassed.
  scrubEntry(entry);
  console.log(JSON.stringify(entry));
}

const log = {
  error: (event: string, extras?: LogExtras) => emit('error', event, extras),
  warn: (event: string, extras?: LogExtras) => emit('warn', event, extras),
  info: (event: string, extras?: LogExtras) => emit('info', event, extras),
};

export default log;
