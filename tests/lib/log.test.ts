// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import log from '../../src/lib/log';
import { SphyrError } from '../../src/lib/server-error';

describe('log', () => {
  let consoleSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
  });

  afterEach(() => {
    consoleSpy.mockRestore();
  });

  it('emits JSON with severity, event, request_id, and extra fields', () => {
    log.info('test.event', { request_id: 'abc-123', key_id: 'xyz' });
    const raw = consoleSpy.mock.calls[0][0] as string;
    const entry = JSON.parse(raw);
    expect(entry.severity).toBe('info');
    expect(entry.event).toBe('test.event');
    expect(entry.request_id).toBe('abc-123');
    expect(entry.key_id).toBe('xyz');
    expect(typeof entry.ts).toBe('string');
  });

  it('emits severity=error for log.error and severity=warn for log.warn', () => {
    log.error('test.error_event', {});
    const errorEntry = JSON.parse(consoleSpy.mock.calls[0][0] as string);
    expect(errorEntry.severity).toBe('error');

    log.warn('test.warn_event', {});
    const warnEntry = JSON.parse(consoleSpy.mock.calls[1][0] as string);
    expect(warnEntry.severity).toBe('warn');
  });

  it('omits request_id key entirely when not provided', () => {
    log.info('test.event', {});
    const entry = JSON.parse(consoleSpy.mock.calls[0][0] as string);
    expect('request_id' in entry).toBe(false);
  });

  it('omits request_id key entirely when request_id is undefined', () => {
    log.info('test.event', { request_id: undefined });
    const entry = JSON.parse(consoleSpy.mock.calls[0][0] as string);
    expect('request_id' in entry).toBe(false);
  });

  it('ts field matches ISO 8601 format', () => {
    log.info('test.event', {});
    const entry = JSON.parse(consoleSpy.mock.calls[0][0] as string);
    expect(entry.ts).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
  });

  it('spreads extra fields into top-level log entry', () => {
    log.error('e', { user_id: 'u1', custom: 42 });
    const entry = JSON.parse(consoleSpy.mock.calls[0][0] as string);
    expect(entry.user_id).toBe('u1');
    expect(entry.custom).toBe(42);
  });

  it('omits request_id key entirely when request_id is null', () => {
    log.info('test.event', { request_id: null as any });
    const entry = JSON.parse(consoleSpy.mock.calls[0][0] as string);
    expect('request_id' in entry).toBe(false);
  });

  it('reserved fields (severity, event, ts) cannot be overridden by extras', () => {
    log.warn('real.event', { severity: 'critical', event: 'injected', ts: 'bad' });
    const entry = JSON.parse(consoleSpy.mock.calls[0][0] as string);
    expect(entry.severity).toBe('warn');
    expect(entry.event).toBe('real.event');
    expect(entry.ts).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
  });

  describe('scrubPii in emit()', () => {
    it('scrubs email addresses in string field values (via SphyrError context)', () => {
      // error field is typed SphyrError; PII scrubbing runs on serialized { code, context }.
      log.info('test', {
        error: new SphyrError('TEST_CODE', { caught: true, detail: 'failed: user@example.com' }),
      });
      const raw = consoleSpy.mock.calls[0][0] as string;
      const entry = JSON.parse(raw);
      expect(JSON.stringify(entry.error)).not.toContain('user@example.com');
      expect(JSON.stringify(entry.error)).toContain('[EMAIL]');
    });

    it('scrubs IPv4 addresses in string field values (via SphyrError context)', () => {
      // error field is typed SphyrError; PII scrubbing runs on serialized { code, context }.
      log.info('test', {
        error: new SphyrError('TEST_CODE', { caught: true, detail: 'connection failed for 192.168.1.1' }),
      });
      const raw = consoleSpy.mock.calls[0][0] as string;
      const entry = JSON.parse(raw);
      expect(JSON.stringify(entry.error)).not.toContain('192.168.1.1');
      expect(JSON.stringify(entry.error)).toContain('[IPv4]');
    });

    it('preserves user_id_hash field verbatim (already-hashed, no scrub match)', () => {
      log.info('test', { user_id_hash: 'abc123def456' });
      const raw = consoleSpy.mock.calls[0][0] as string;
      const entry = JSON.parse(raw);
      expect(entry.user_id_hash).toBe('abc123def456');
    });

    it('does not apply scrubPii to non-string fields (numbers, booleans, objects)', () => {
      log.info('test', { count: 42, ok: true, meta: { foo: 'bar' } });
      const raw = consoleSpy.mock.calls[0][0] as string;
      const entry = JSON.parse(raw);
      expect(typeof entry.count).toBe('number');
      expect(entry.count).toBe(42);
      expect(typeof entry.ok).toBe('boolean');
      expect(entry.ok).toBe(true);
      expect(typeof entry.meta).toBe('object');
      expect(entry.meta).toEqual({ foo: 'bar' });
    });
  });
});

describe('SphyrError (— //)', () => {
  it('stores code field readonly', () => {
    const e = new SphyrError('FOO');
    expect(e.code).toBe('FOO');
  });

  it('stores context field when provided', () => {
    const e = new SphyrError('FOO', { a: 1, nested: { b: 2 } });
    expect(e.context).toEqual({ a: 1, nested: { b: 2 } });
  });

  it('context is undefined when omitted', () => {
    const e = new SphyrError('FOO');
    expect(e.context).toBeUndefined();
  });

  it('is instanceof SphyrError and Error', () => {
    const e = new SphyrError('FOO');
    expect(e).toBeInstanceOf(SphyrError);
    expect(e).toBeInstanceOf(Error);
  });

  it('has name "SphyrError"', () => {
    const e = new SphyrError('FOO');
    expect(e.name).toBe('SphyrError');
  });
});

describe('emit() SphyrError serialization ( — turns these green)', () => {
  let captured: string[];
  let originalLog: typeof console.log;

  beforeEach(() => {
    captured = [];
    originalLog = console.log;
    console.log = (s: string) => {
      captured.push(s);
    };
  });

  afterEach(() => {
    console.log = originalLog;
  });

  it('serializes SphyrError as {code, context} when context provided', () => {
    log.error('evt', { error: new SphyrError('TEST_CODE', { foo: 'bar' }) });
    expect(captured).toHaveLength(1);
    const parsed = JSON.parse(captured[0]!) as { error: { code: string; context: Record<string, unknown> } };
    expect(parsed.error.code).toBe('TEST_CODE');
    expect(parsed.error.context).toEqual({ foo: 'bar' });
  });

  it('serializes SphyrError as {code} when context omitted', () => {
    log.error('evt', { error: new SphyrError('TEST_CODE') });
    const parsed = JSON.parse(captured[0]!) as { error: { code: string; message?: string } };
    expect(parsed.error.code).toBe('TEST_CODE');
    expect(parsed.error.message).toBeUndefined();
  });

  it('NEVER emits.message field from SphyrError into output ( PII guard)', () => {
    log.error('evt', { error: new SphyrError('TEST_CODE', { safe: 'value' }) });
    const parsed = JSON.parse(captured[0]!) as { error: Record<string, unknown> };
    expect(parsed.error).not.toHaveProperty('message');
    expect(parsed.error).not.toHaveProperty('stack');
    expect(parsed.error).not.toHaveProperty('name');
  });
});

describe('scrubEntry() recursive PII scrubbing ( through )', () => {
  let captured: string[];
  let originalLog: typeof console.log;

  beforeEach(() => {
    captured = [];
    originalLog = console.log;
    console.log = (s: string) => {
      captured.push(s);
    };
  });

  afterEach(() => {
    console.log = originalLog;
  });

  it('scrubs PII in 1-level nested object', () => {
    log.error('evt', { extra: { email: 'a@b.com', note: 'safe' } });
    const parsed = JSON.parse(captured[0]!) as { extra: { email: string; note: string } };
    expect(parsed.extra.email).not.toContain('a@b.com');
    expect(parsed.extra.note).toBe('safe');
  });

  it('scrubs PII in 3-level nested object (at MAX_SCRUB_DEPTH)', () => {
    log.error('evt', { l1: { l2: { l3: { email: 'a@b.com' } } } });
    const parsed = JSON.parse(captured[0]!) as { l1: { l2: { l3: { email: string } } } };
    expect(parsed.l1.l2.l3.email).not.toContain('a@b.com');
  });

  it('scrubs PII in 5-level nested object (at MAX_SCRUB_DEPTH)', () => {
    log.error('evt', { l1: { l2: { l3: { l4: { l5: { email: 'a@b.com' } } } } } });
    const parsed = JSON.parse(captured[0]!) as { l1: { l2: { l3: { l4: { l5: { email: string } } } } } };
    expect(parsed.l1.l2.l3.l4.l5.email).not.toContain('a@b.com');
  });

  it('does NOT scrub PII in 6-level nested object (exceeds MAX_SCRUB_DEPTH=5)', () => {
    log.error('evt', { l1: { l2: { l3: { l4: { l5: { l6: { email: 'a@b.com' } } } } } } });
    const parsed = JSON.parse(captured[0]!) as {
      l1: { l2: { l3: { l4: { l5: { l6: { email: string } } } } } };
    };
    // Depth 6 is past the bound — email survives. This is the intentional cost ceiling.
    expect(parsed.l1.l2.l3.l4.l5.l6.email).toBe('a@b.com');
  });

  it('scrubs PII in array elements', () => {
    log.error('evt', { items: ['a@b.com', { nested: 'c@d.com' }, 'plain'] });
    const parsed = JSON.parse(captured[0]!) as { items: [string, { nested: string }, string] };
    expect(parsed.items[0]).not.toContain('a@b.com');
    expect(parsed.items[1].nested).not.toContain('c@d.com');
    expect(parsed.items[2]).toBe('plain');
  });

  it('guards against circular references', () => {
    const circular: Record<string, unknown> = { name: 'root' };
    circular.self = circular;
    // MUST NOT throw or hang
    expect(() => log.error('evt', { circular })).not.toThrow();
    expect(captured).toHaveLength(1);
  });

  it('does NOT scrub reserved fields severity/event/ts', () => {
    // Use an event name that matches EMAIL_RE to prove RESERVED_FIELDS exclusion.
    log.error('user@example.com', { request_id: 'rid-1' });
    const parsed = JSON.parse(captured[0]!) as { event: string; severity: string; ts: string };
    // event is reserved — must NOT be scrubbed
    expect(parsed.event).toBe('user@example.com');
    expect(parsed.severity).toBe('error');
    expect(typeof parsed.ts).toBe('string');
  });

  it('scrubs PII inside SphyrError.context ( +  integration)', () => {
    log.error('evt', { error: new SphyrError('CODE', { email: 'a@b.com', safe: 'x' }) });
    const parsed = JSON.parse(captured[0]!) as {
      error: { code: string; context: { email: string; safe: string } };
    };
    expect(parsed.error.code).toBe('CODE');
    expect(parsed.error.context.email).not.toContain('a@b.com');
    expect(parsed.error.context.safe).toBe('x');
  });
});
