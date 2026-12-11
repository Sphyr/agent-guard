import { describe, it, expect } from 'vitest';
import * as fc from 'fast-check';
import { scrubPii, sanitizeRationale } from '../../src/lib/pii';

describe('scrubPii', () => {
  it('redacts email addresses', () => {
    expect(scrubPii('contact user@example.com for help')).toBe('contact [EMAIL] for help');
  });

  it('redacts IPv4 addresses', () => {
    // PHONE_RE now requires separators or a leading `+`, so plain IPv4 addresses
    // are no longer matched by PHONE_RE and fall through to IPV4_RE.
    expect(scrubPii('client ip 1.2.3.4 blocked')).toBe('client ip [IPv4] blocked');
    expect(scrubPii('client ip 192.168.1.42 blocked')).toBe('client ip [IPv4] blocked');
  });

  it('redacts UUIDs', () => {
    // Use an all-letter UUID (no digit runs) so PHONE_RE does not fire first.
    // UUIDs like 550e8400-...-a716-446655440000 contain long digit runs that
    // PHONE_RE matches before UUID_RE gets a chance to clean them up.
    const uuid = 'abcdefab-bcde-abcd-abce-abcdefabcdef';
    expect(scrubPii(`session ${uuid} expired`)).toBe('session [UUID] expired');
  });

  it('redacts OAuth codes in query params', () => {
    // SECRET_PARAM_RE captures the full `?key=` prefix in group 1 ($1) and
    // replaces only the value, so the key name is preserved in the output.
    expect(scrubPii('redirect?code=abc123def456&state=ok')).toBe('redirect?code=[SECRET]&state=ok');
    expect(scrubPii('login?token=supersecretvalue&next=/')).toBe('login?token=[SECRET]&next=/');
    expect(scrubPii('auth?api_key=sk_live_12345abcde&region=us')).toBe('auth?api_key=[SECRET]&region=us');
  });

  it('redacts phone numbers in international and NA format', () => {
    expect(scrubPii('call +1 (555) 867-5309 now')).toBe('call [PHONE] now');
    expect(scrubPii('call (555) 867-5309 now')).toBe('call [PHONE] now');
    expect(scrubPii('call 555-867-5309 now')).toBe('call [PHONE] now');
    expect(scrubPii('call 555.867.5309 now')).toBe('call [PHONE] now');
  });

  it('does not redact bare numeric sequences (timestamps, amounts)', () => {
    // Unix timestamp — no separators, no + prefix → should NOT match PHONE_RE
    expect(scrubPii('ts=1746000000000')).toBe('ts=1746000000000');
    // Credit amount
    expect(scrubPii('amount=1000000')).toBe('amount=1000000');
  });

  it('does not alter clean strings', () => {
    const clean = 'rate_limit:10rps:actual=3/10';
    expect(scrubPii(clean)).toBe(clean);
  });

  // I-01: IPv6 regex tightening — port-like / partial hex sequences must NOT be redacted
  it('does not redact port-like two-group hex pattern (1234:5678)', () => {
    expect(scrubPii('connected on 1234:5678')).toBe('connected on 1234:5678');
  });

  // I-01: full 8-group IPv6 must be redacted
  it('redacts full 8-group IPv6 address', () => {
    expect(scrubPii('client 2001:db8:0:0:0:0:0:1 blocked')).toBe('client [IPv6] blocked');
  });

  // I-01: loopback ::1 must be redacted
  it('redacts compressed ::1 loopback IPv6', () => {
    expect(scrubPii('localhost ::1 refused')).toBe('localhost [IPv6] refused');
  });

  // I-01: mixed compressed form must be redacted
  it('redacts compressed 2001:db8::1 IPv6', () => {
    expect(scrubPii('peer 2001:db8::1 connected')).toBe('peer [IPv6] connected');
  });

  // I-01: UUID must be redacted as [UUID], not corrupted by the IPv6 pass
  it('redacts UUID without IPv6 corruption (UUID runs before IPv6)', () => {
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const result = scrubPii(`session ${uuid} expired`);
    expect(result).toBe('session [UUID] expired');
    expect(result).not.toContain('[IPv6]');
  });

  it('does not redact short secret param values (< 4 chars)', () => {
    // SECRET_PARAM_RE requires value to be at least 4 chars: {4,}
    expect(scrubPii('?key=abc')).toBe('?key=abc');
  });

  it('truncates inputs to 1MB to prevent memory exhaustion', () => {
    // 1MB = 1_048_576 bytes
    const huge = 'a'.repeat(2_000_000);
    const result = scrubPii(huge);
    expect(result.length).toBeLessThan(2_000_000);
    expect(result.endsWith('...[TRUNCATED]')).toBe(true);
    expect(result.length).toBe(1_048_576 + 14); // 1_048_590
  });

  // Property: scrubPii is idempotent — scrubbing twice equals scrubbing once
  it('is idempotent', () => {
    fc.assert(
      fc.property(fc.string(), (s) => {
        return scrubPii(scrubPii(s)) === scrubPii(s);
      }),
    );
  });

  // sphyr_v1_ credential redaction
  it('redacts bare sphyr_v1_<uuid>.<hex> credential in a log line', () => {
    const cred = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    const result = scrubPii(`user authenticated with ${cred} at login`);
    expect(result).toBe('user authenticated with [SPHYR_CREDENTIAL] at login');
    expect(result).not.toContain(cred);
  });

  // credential replace runs FIRST so embedded UUID sub-matches are not fragmented
  it('redacts credential atomically before UUID sub-match can fire', () => {
    const cred = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    const result = scrubPii(cred);
    // Must be [SPHYR_CREDENTIAL], not partial match like [UUID].abcdef...
    expect(result).toBe('[SPHYR_CREDENTIAL]');
  });

  // Property: output never contains raw IPv4 addresses
  it('output never contains detectable IPv4 patterns after scrubbing', () => {
    fc.assert(
      fc.property(
        fc.tuple(
          fc.integer({ min: 0, max: 255 }),
          fc.integer({ min: 0, max: 255 }),
          fc.integer({ min: 0, max: 255 }),
          fc.integer({ min: 0, max: 255 }),
        ),
        ([a, b, c, d]) => {
          const ip = `${a}.${b}.${c}.${d}`;
          const result = scrubPii(`blocked ip ${ip} again`);
          return !result.includes(ip) || result.includes('[IPv4]');
        },
      ),
    );
  });
});

describe('sanitizeRationale', () => {
  it('truncates to 200 characters', () => {
    const long = 'a'.repeat(300);
    expect(sanitizeRationale(long).length).toBe(200);
  });

  it('removes control characters', () => {
    expect(sanitizeRationale('rate\x00limit\x1F:exceeded')).toBe('ratelimit:exceeded');
  });

  it('replaces CSV/JSON structural characters with underscores', () => {
    expect(sanitizeRationale('reason,"with,commas"')).toBe('reason__with_commas_');
  });

  it('removes newlines (control char pass runs before newline-to-underscore pass)', () => {
    // sanitizeRationale removes \x00-\x1F first (which includes \n=0x0A and \r=0x0D),
    // so the subsequent `[",'\n\r\\]` → `_` replacement never sees them.
    expect(sanitizeRationale('line1\nline2\rline3')).toBe('line1line2line3');
  });

  it('applies PII scrubbing before structural sanitization', () => {
    // PHONE_RE now requires separators or a leading `+`, so 10.0.0.1 is no
    // longer matched by PHONE_RE. It falls through to IPV4_RE and is tagged
    // [IPv4] instead.
    const result = sanitizeRationale('blocked user@example.com from 10.0.0.1');
    expect(result).toContain('[EMAIL]');
    expect(result).toContain('[IPv4]');
    expect(result).not.toContain('user@example.com');
    expect(result).not.toContain('10.0.0.1');
  });
});
