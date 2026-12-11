// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import {
  TIMEOUTS,
  DEFAULTS,
  ENTROPY_THRESHOLD,
  INBOUND_FRAGMENT_SIZE,
  DEFAULT_BODY_LIMIT,
  MAX_BODY_LIMIT,
  MIN_BODY_LIMIT,
  CREDIT_BASE,
  SIGNUP_BONUS_CREDITS,
  MICROCENTS_PER_DOLLAR,
  MICROCENTS_PER_CREDIT,
  CREDIT_SCALE,
  MS_PER_DAY,
  MS_PER_WEEK,
  MS_PER_30_DAYS,
  MS_PER_YEAR,
  SEC_PER_DAY,
  RETRY_MS_AUTO_TOPUP_WINDOW,
  RETRY_MS_TRANSIENT_BACKOFF,
  PER_AGENT_MAX_RPS,
  PER_KEY_MAX_RPS,
  IP_BACKSTOP_RPS,
  GN_IP_MAX_RPS,
} from '../../src/lib/constants';

describe('TIMEOUTS', () => {
  it('holds expected gateway timeout values', () => {
    expect(TIMEOUTS.FETCH_FORWARD_MS).toBe(15_000);
    expect(TIMEOUTS.CLIENT_STALL_MS).toBe(5_000);
    expect(TIMEOUTS.CLOCK_SKEW_WINDOW_SEC).toBe(300);
  });

  it('has exactly the expected keys', () => {
    expect(Object.keys(TIMEOUTS).sort()).toEqual(['CLIENT_STALL_MS', 'CLOCK_SKEW_WINDOW_SEC', 'FETCH_FORWARD_MS']);
  });
});

describe('DEFAULTS', () => {
  it('holds expected session and log retention defaults', () => {
    expect(DEFAULTS.SESSION_TTL_SEC).toBe(1_800);
    expect(DEFAULTS.LOG_RAW_TTL_DAYS).toBe(30);
    expect(DEFAULTS.LOG_RETAIN_DAYS).toBe(180);
    // 7 years (internal admin-audit retention schedule — runbooks/DECISIONS.md)
    expect(DEFAULTS.AUDIT_LOG_RETAIN_DAYS).toBe(2_557);
  });

  it('has exactly the expected keys', () => {
    expect(Object.keys(DEFAULTS).sort()).toEqual([
      'AUDIT_LOG_RETAIN_DAYS',
      'LOG_RAW_TTL_DAYS',
      'LOG_RETAIN_DAYS',
      'SESSION_TTL_SEC',
    ]);
  });
});

describe('security threshold constants', () => {
  it('holds expected entropy and fragment size values', () => {
    expect(ENTROPY_THRESHOLD).toBe(4.5);
    expect(INBOUND_FRAGMENT_SIZE).toBe(512);
  });

  it('holds expected rate-limit constants', () => {
    expect(PER_AGENT_MAX_RPS).toBe(10);
    expect(PER_KEY_MAX_RPS).toBe(100);
    expect(IP_BACKSTOP_RPS).toBe(500);
    expect(GN_IP_MAX_RPS).toBe(300);
  });
});

describe('pricing constants', () => {
  it('holds expected credit pricing values', () => {
    expect(CREDIT_BASE).toBe(0.0002);
    expect(SIGNUP_BONUS_CREDITS).toBe(1_000);
  });
});

describe('microcent scaling constants', () => {
  it('holds expected microcent conversion values', () => {
    expect(MICROCENTS_PER_DOLLAR).toBe(1_000_000);
    expect(MICROCENTS_PER_CREDIT).toBe(200);
    expect(CREDIT_SCALE).toBe(MICROCENTS_PER_CREDIT);
  });

  it('MICROCENTS_PER_CREDIT is consistent with CREDIT_BASE * MICROCENTS_PER_DOLLAR', () => {
    expect(MICROCENTS_PER_CREDIT).toBe(Math.round(CREDIT_BASE * MICROCENTS_PER_DOLLAR));
  });
});

describe('time-duration constants', () => {
  it('MS_PER_DAY equals 24 * 60 * 60 * 1000', () => {
    expect(MS_PER_DAY).toBe(24 * 60 * 60 * 1000);
  });

  it('MS_PER_WEEK equals 7 * MS_PER_DAY', () => {
    expect(MS_PER_WEEK).toBe(7 * MS_PER_DAY);
  });

  it('MS_PER_YEAR equals 365 * MS_PER_DAY', () => {
    expect(MS_PER_YEAR).toBe(365 * MS_PER_DAY);
  });

  it('MS_PER_30_DAYS equals 30 * MS_PER_DAY', () => {
    expect(MS_PER_30_DAYS).toBe(30 * MS_PER_DAY);
  });

  it('SEC_PER_DAY equals 86_400', () => {
    expect(SEC_PER_DAY).toBe(86_400);
  });
});

describe('retry-duration constants', () => {
  it('holds expected retry window values', () => {
    expect(RETRY_MS_AUTO_TOPUP_WINDOW).toBe(45_000);
    expect(RETRY_MS_TRANSIENT_BACKOFF).toBe(30_000);
  });
});

describe('body-limit constants', () => {
  it('maintains ordering: MIN < DEFAULT < MAX', () => {
    expect(MIN_BODY_LIMIT).toBeLessThan(DEFAULT_BODY_LIMIT);
    expect(DEFAULT_BODY_LIMIT).toBeLessThan(MAX_BODY_LIMIT);
  });

  it('DEFAULT_BODY_LIMIT is exactly 65536 (64 KB)', () => {
    expect(DEFAULT_BODY_LIMIT).toBe(65_536);
  });

  it('MIN_BODY_LIMIT is 4096 (4 KB) and MAX_BODY_LIMIT is 524288 (512 KB)', () => {
    expect(MIN_BODY_LIMIT).toBe(4_096);
    expect(MAX_BODY_LIMIT).toBe(524_288);
  });
});
