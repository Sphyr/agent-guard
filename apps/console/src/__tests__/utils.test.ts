import { fixtureNowMs } from './clock';
import { describe, it, expect } from 'vitest';
import { timeAgo, formatDuration } from '@/lib/utils';

describe('timeAgo', () => {
  const NOW = fixtureNowMs();

  it('returns "Never" for null', () => {
    expect(timeAgo(null)).toBe('Never');
  });

  it('returns "Just now" for timestamps within the last minute', () => {
    expect(timeAgo(NOW - 30_000)).toBe('Just now');
  });

  it('returns "X min ago" for timestamps between 1 and 59 minutes ago', () => {
    expect(timeAgo(NOW - 5 * 60_000)).toBe('5 min ago');
  });

  it('returns "Xh ago" for timestamps between 1 and 23 hours ago', () => {
    expect(timeAgo(NOW - 3 * 3_600_000)).toBe('3h ago');
  });

  it('returns "Xd ago" for timestamps between 1 and 6 days ago', () => {
    expect(timeAgo(NOW - 3 * 86_400_000)).toBe('3d ago');
  });

  it('returns a localized date string for timestamps older than 7 days', () => {
    const old = new Date('2020-01-01').getTime();
    expect(timeAgo(old)).toBe(new Date(old).toLocaleDateString());
  });
});

describe('formatDuration', () => {
  it('returns "< 1s" for 0 ms', () => {
    expect(formatDuration(0)).toBe('< 1s');
    // Also assert the -100 (negative) case per spec behavior
    expect(formatDuration(-100)).toBe('< 1s');
  });

  it('returns "< 1s" for negative ms', () => {
    expect(formatDuration(-1)).toBe('< 1s');
    expect(formatDuration(-999)).toBe('< 1s');
  });

  it('returns "Xs" for durations under 60s', () => {
    expect(formatDuration(45_000)).toBe('45s');
    expect(formatDuration(59_999)).toBe('59s');
    expect(formatDuration(1_000)).toBe('1s');
  });

  it('returns "Xm Ys" for durations 60s+ with remainder seconds', () => {
    expect(formatDuration(90_000)).toBe('1m 30s');
    expect(formatDuration(134_000)).toBe('2m 14s');
  });

  it('returns "Xm" for exact minute durations', () => {
    expect(formatDuration(60_000)).toBe('1m');
    expect(formatDuration(120_000)).toBe('2m');
  });
});
