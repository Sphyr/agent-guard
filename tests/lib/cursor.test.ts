import { describe, it, expect } from 'vitest';
import { encodeCursor, decodeCursor } from '../../src/lib/cursor';

describe('cursor helpers', () => {
  describe('encodeCursor / decodeCursor round-trip', () => {
    it('round-trips a normal ts + key pair', () => {
      const ts = 1700000000000;
      const key = 'abc123';
      const encoded = encodeCursor(ts, key);
      const decoded = decodeCursor(encoded);
      expect(decoded).toEqual({ ts, key });
    });

    it('produces URL-safe base64 (no +, /, or =)', () => {
      const encoded = encodeCursor(1700000000000, 'some-key');
      expect(encoded).not.toMatch(/[+/=]/);
    });

    it('round-trips a key containing underscores after the separator', () => {
      const ts = 1_000;
      const key = 'user_abc_def';
      expect(decodeCursor(encodeCursor(ts, key))).toEqual({ ts, key });
    });
  });

  describe('decodeCursor error cases', () => {
    it('returns null on empty string', () => {
      expect(decodeCursor('')).toBeNull();
    });

    it('returns null on invalid base64', () => {
      expect(decodeCursor('!!!not-base64!!!')).toBeNull();
    });

    it('returns null when separator is missing', () => {
      // base64url of a string with no underscore
      const noSep = btoa('12345678').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      expect(decodeCursor(noSep)).toBeNull();
    });

    it('returns null when ts is not a positive integer', () => {
      const zeroTs = btoa('0_key').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      expect(decodeCursor(zeroTs)).toBeNull();
    });

    it('returns null when key component is empty', () => {
      const noKey = btoa('12345_').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      expect(decodeCursor(noKey)).toBeNull();
    });
  });
});
