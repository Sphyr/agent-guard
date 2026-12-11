import { describe, it, expect } from 'vitest';
import { safeDecodeURIComponent } from '../../src/lib/url-safety';

describe('safeDecodeURIComponent', () => {
  it('decodes a normal percent-encoded string', () => {
    expect(safeDecodeURIComponent('hello%20world')).toBe('hello world');
  });

  it('returns the original string when there is nothing to decode', () => {
    expect(safeDecodeURIComponent('plain')).toBe('plain');
  });

  it('returns null for a malformed percent sequence', () => {
    expect(safeDecodeURIComponent('%')).toBeNull();
  });

  it('returns null for a truncated percent sequence', () => {
    expect(safeDecodeURIComponent('%2')).toBeNull();
  });

  it('returns null for an invalid percent-encoded UTF-8 continuation byte', () => {
    expect(safeDecodeURIComponent('%80')).toBeNull();
  });

  it('decodes a path segment with multiple encoded characters', () => {
    expect(safeDecodeURIComponent('foo%2Fbar%3Fbaz')).toBe('foo/bar?baz');
  });
});
