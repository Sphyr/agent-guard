// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

// ─── Mocks ────────────────────────────────────────────────────────────────────

// Mock checkWebhookUrlSafety — safe with a pin IP by default; override per test
// (REVIEW.md W-1: dispatchCustomerAlert pins delivery fetches to the validated IP).
vi.mock('../../src/lib/webhooks', () => ({
  isWebhookUrlSafe: vi.fn().mockResolvedValue(true),
  checkWebhookUrlSafety: vi.fn().mockResolvedValue({ safe: true, resolveOverride: '93.184.216.34' }),
}));

// Mock signHmac — returns deterministic signature
vi.mock('../../src/lib/crypto', () => ({
  signHmac: vi.fn().mockResolvedValue('mock-hmac-signature-hex'),
  saltedHash: vi.fn().mockResolvedValue('mock-salted-hash'),
}));

// Mock log to assert warn/error behavior
vi.mock('../../src/lib/log', () => {
  const warn = vi.fn();
  const error = vi.fn();
  const info = vi.fn();
  return { default: { warn, error, info } };
});

import {
  dispatchCustomerAlert,
  buildDeepLinkUrl,
  humanizeTriggerType,
  type CustomerAlertEvent,
} from '../../src/lib/customer-alert';
import { isWebhookUrlSafe, checkWebhookUrlSafety } from '../../src/lib/webhooks';
import { signHmac } from '../../src/lib/crypto';
import log from '../../src/lib/log';
import type { NotificationRule } from '../../src/lib/db/console-webhooks';
import { fixtureNowMs } from '../helpers/clock';

// ─── Test fixtures ────────────────────────────────────────────────────────────

const CONSOLE_URL = 'https://console.sphyr.io';

const mockEnv = {
  CONSOLE_URL,
  HMAC_ENCRYPTION_KEY: 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=',
  // keyring fields — DispatchEnv now carries these; keep in sync to prevent drift
  //. The tests don't exercise decrypt but the mock must
  // match the type contract so future callers compile correctly.
  HMAC_KEY_V1: 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=',
  HMAC_CURRENT_VERSION: '1',
  SESSIONS: {} as KVNamespace,
  LOG_SALT: 'test-log-salt',
} as unknown as import('../../src/types').Env;

function makeRule(overrides: Partial<NotificationRule> = {}): NotificationRule {
  return {
    id: 'nr_rule01',
    user_id: 'user_test',
    channel_id: 'wh_channel01',
    trigger_type: 'BLOCK_RATE_SPIKE',
    key_id: 'sph_key123456789012',
    threshold_value: 5,
    window_seconds: 300,
    dedup_window_seconds: 300,
    last_fired_at: null,
    created_at: fixtureNowMs(),
    active: 1,
    ...overrides,
  };
}

function makeChannel(overrides: Partial<{ id: string; url: string; kind: 'webhook' | 'slack'; secret: string }> = {}) {
  return {
    id: 'wh_channel01',
    url: 'https://hooks.example.com/webhook',
    kind: 'webhook' as const,
    secret: 'test-secret-32chars-padded!!!!!!',
    ...overrides,
  };
}

function makeEvent(overrides: Partial<CustomerAlertEvent> = {}): CustomerAlertEvent {
  return {
    trigger_type: 'BLOCK_RATE_SPIKE',
    key_id: 'sph_key123456789012',
    session_hash: 'sess_abc123',
    event_data: { count: 7, threshold: 5 },
    denial_proof_payload: null,
    denial_proof_sig: null,
    ...overrides,
  };
}

// ─── buildDeepLinkUrl ─────────────────────────────────────────────────────────

describe('buildDeepLinkUrl', () => {
  it('session+key → /trace with outcome=BLOCKED, key and session params', () => {
    const url = buildDeepLinkUrl(CONSOLE_URL, {
      trigger_type: 'BLOCK_RATE_SPIKE',
      key_id: 'k1',
      session_hash: 's1',
    });
    expect(url).toContain('period=24h');
    expect(url).toContain('outcome=BLOCKED');
    expect(url).toContain('key=k1');
    expect(url).toContain('session=s1');
    expect(url).toMatch(/^https:\/\/console\.sphyr\.io\/trace/);
  });

  it('key only (no session) → /trace with key but no session param', () => {
    const url = buildDeepLinkUrl(CONSOLE_URL, {
      trigger_type: 'FIRST_BLOCK_OF_DAY',
      key_id: 'k2',
      session_hash: null,
    });
    expect(url).toContain('period=24h');
    expect(url).toContain('key=k2');
    expect(url).not.toContain('session=');
    expect(url).not.toContain('outcome=BLOCKED');
  });

  it('account-level triggers (LOW_BALANCE) → /overview', () => {
    const url = buildDeepLinkUrl(CONSOLE_URL, {
      trigger_type: 'LOW_BALANCE',
      key_id: null,
      session_hash: null,
    });
    expect(url).toBe(`${CONSOLE_URL}/overview`);
  });

  it('account-level triggers (CREDIT_EXPIRY_WARNING) → /overview', () => {
    const url = buildDeepLinkUrl(CONSOLE_URL, {
      trigger_type: 'CREDIT_EXPIRY_WARNING',
      key_id: null,
      session_hash: null,
    });
    expect(url).toBe(`${CONSOLE_URL}/overview`);
  });

  it('account-level triggers (KEY_BUDGET_EXCEEDED) → /overview', () => {
    const url = buildDeepLinkUrl(CONSOLE_URL, {
      trigger_type: 'KEY_BUDGET_EXCEEDED',
      key_id: null,
      session_hash: null,
    });
    expect(url).toBe(`${CONSOLE_URL}/overview`);
  });
});

// ─── humanizeTriggerType ──────────────────────────────────────────────────────

describe('humanizeTriggerType', () => {
  it('maps all 8 trigger types to human-readable labels', () => {
    expect(humanizeTriggerType('BLOCK_RATE_SPIKE')).toBe('Block rate spike');
    expect(humanizeTriggerType('FIRST_BLOCK_OF_DAY')).toBe('First block of the day');
    expect(humanizeTriggerType('CREDIT_EXPIRY_WARNING')).toBe('Credit expiry warning');
    expect(humanizeTriggerType('LOW_BALANCE')).toBe('Low balance');
    expect(humanizeTriggerType('KEY_BUDGET_EXCEEDED')).toBe('Key budget exceeded');
    expect(humanizeTriggerType('HONEYTOKEN')).toBe('Honeytoken detected');
    expect(humanizeTriggerType('KEY_PAUSED')).toBe('Key paused');
    expect(humanizeTriggerType('ENTROPY_BLOCKED')).toBe('Entropy block');
  });
});

// ─── dispatchCustomerAlert ────────────────────────────────────────────────────

describe('dispatchCustomerAlert', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(isWebhookUrlSafe).mockResolvedValue(true);
    vi.mocked(checkWebhookUrlSafety).mockResolvedValue({ safe: true, resolveOverride: '93.184.216.34' });
    vi.mocked(signHmac).mockResolvedValue('mock-hmac-signature-hex');
    // Default fetch mock: returns 200
    fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}', { status: 200 }));
  });

  afterEach(() => {
    fetchSpy.mockRestore();
  });

  // ─── webhook kind ───────────────────────────────────────────────────────────

  it('webhook kind: posts JSON with correct headers including X-Sphyr-Event and X-Sphyr-Signature', async () => {
    const channel = makeChannel({ kind: 'webhook' });
    const rule = makeRule();
    const event = makeEvent();

    const result = await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(fetchSpy).toHaveBeenCalledOnce();
    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/json');
    expect(headers['X-Sphyr-Event']).toBe('BLOCK_RATE_SPIKE');
    expect(headers['X-Sphyr-Signature']).toBe('mock-hmac-signature-hex');
    expect(result).toEqual({ statusCode: 200 });
  });

  it('webhook kind: request body is valid JSON with all expected envelope fields', async () => {
    const channel = makeChannel({ kind: 'webhook' });
    const rule = makeRule();
    const event = makeEvent();

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(body.event).toBe('BLOCK_RATE_SPIKE');
    expect(body.rule_id).toBe('nr_rule01');
    expect(body.key_id).toBe('sph_key123456789012');
    expect(typeof body.timestamp).toBe('number');
    expect(typeof body.summary).toBe('string');
    expect(body.deep_link_url).toContain('trace');
  });

  it('webhook kind: HMAC is computed over the serialized body', async () => {
    const channel = makeChannel({ kind: 'webhook', secret: 'my-secret' });
    const rule = makeRule();
    const event = makeEvent();

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(signHmac).toHaveBeenCalledOnce();
    const [body, secret] = vi.mocked(signHmac).mock.calls[0]!;
    expect(secret).toBe('my-secret');
    // body should be valid JSON
    expect(() => JSON.parse(body)).not.toThrow();
  });

  it('webhook kind: denial_proof included when both payload and sig are non-null', async () => {
    const channel = makeChannel({ kind: 'webhook' });
    const rule = makeRule();
    const event = makeEvent({
      denial_proof_payload: 'eyJraWQiOiJrMSJ9',
      denial_proof_sig: 'sig-base64url',
    });

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(body.denial_proof).toEqual({
      payload: 'eyJraWQiOiJrMSJ9',
      sig: 'sig-base64url',
    });
    expect(body.verification_url).toBe('https://api.sphyr.io/v1/verify-denial');
  });

  // ─── slack kind ─────────────────────────────────────────────────────────────

  it('slack kind: posts {text: "..."} body without event or signature fields', async () => {
    const channel = makeChannel({ kind: 'slack' });
    const rule = makeRule({ trigger_type: 'BLOCK_RATE_SPIKE' });
    const event = makeEvent({ trigger_type: 'BLOCK_RATE_SPIKE' });

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(typeof body.text).toBe('string');
    expect(body.event).toBeUndefined();
    expect(body.signature).toBeUndefined();
    expect(body.text as string).toContain('Block rate spike');
  });

  it('slack kind: footer contains deep_link_url when key_id + session_hash present', async () => {
    const channel = makeChannel({ kind: 'slack' });
    const rule = makeRule({ trigger_type: 'BLOCK_RATE_SPIKE' });
    const event = makeEvent({
      trigger_type: 'BLOCK_RATE_SPIKE',
      key_id: 'k1',
      session_hash: 's1',
    });

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(body.text as string).toContain('View in Trace');
    expect(body.text as string).toContain('console.sphyr.io');
  });

  it('slack kind: footer becomes Verify link when denial_proof present', async () => {
    const channel = makeChannel({ kind: 'slack' });
    const rule = makeRule({ trigger_type: 'BLOCK_RATE_SPIKE' });
    const event = makeEvent({
      trigger_type: 'BLOCK_RATE_SPIKE',
      denial_proof_payload: 'eyJraWQiOiJrMSJ9',
      denial_proof_sig: 'sig-base64url',
    });

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(body.text as string).toContain('Verify this block');
    expect(body.text as string).toContain('https://api.sphyr.io/v1/verify-denial');
  });

  // ─── SSRF re-check ──────────────────────────────────────────────────────────

  it('SSRF re-check: returns {statusCode: null} without fetching when checkWebhookUrlSafety rejects', async () => {
    vi.mocked(checkWebhookUrlSafety).mockResolvedValue({ safe: false });
    const channel = makeChannel();
    const rule = makeRule();
    const event = makeEvent();

    const result = await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(result).toEqual({ statusCode: null });
    expect(fetchSpy.mock.calls.length).toBe(0);
    expect(log.warn).toHaveBeenCalledWith(
      'customer_alert.ssrf_rejected',
      expect.objectContaining({
        channel_id: 'wh_channel01',
      }),
    );
  });

  it('delivery fetch is pinned with cf.resolveOverride from the safety check', async () => {
    const channel = makeChannel();
    const rule = makeRule();
    const event = makeEvent();

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(fetchSpy).toHaveBeenCalledOnce();
    const [, init] = fetchSpy.mock.calls[0] as [string, RequestInit & { cf?: { resolveOverride?: string } }];
    expect(init.cf).toEqual({ resolveOverride: '93.184.216.34' });
  });

  it('no cf pin when the target is a public IP literal (resolveOverride null)', async () => {
    vi.mocked(checkWebhookUrlSafety).mockResolvedValue({ safe: true, resolveOverride: null });
    const channel = makeChannel();
    const rule = makeRule();
    const event = makeEvent();

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(fetchSpy).toHaveBeenCalledOnce();
    const [, init] = fetchSpy.mock.calls[0] as [string, RequestInit & { cf?: unknown }];
    expect(init.cf).toBeUndefined();
  });

  // ─── redirect: 'manual' ─────────────────────────────────────────────────────

  it('3xx redirect: returns {statusCode: null} and logs warn customer_alert.redirect_rejected', async () => {
    fetchSpy.mockResolvedValue(new Response('', { status: 302 }));
    const channel = makeChannel();
    const rule = makeRule();
    const event = makeEvent();

    const result = await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(result).toEqual({ statusCode: null });
    expect(log.warn).toHaveBeenCalledWith('customer_alert.redirect_rejected', expect.any(Object));
  });

  // ─── network error ──────────────────────────────────────────────────────────

  it('network error: returns {statusCode: null} and logs warn customer_alert.dispatch_failed', async () => {
    fetchSpy.mockRejectedValue(new TypeError('fetch failed'));
    const channel = makeChannel();
    const rule = makeRule();
    const event = makeEvent();

    const result = await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(result).toEqual({ statusCode: null });
    expect(log.warn).toHaveBeenCalledWith('customer_alert.dispatch_failed', expect.any(Object));
  });

  it('network error: never logs error (must be warn-only for customer-controlled failures)', async () => {
    fetchSpy.mockRejectedValue(new TypeError('fetch failed'));
    const channel = makeChannel();
    const rule = makeRule();
    const event = makeEvent();

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    expect(log.error).not.toHaveBeenCalled();
  });

  // ─── fetch options (redirect manual, signal) ────────────────────────────────

  it('fetch is called with redirect: manual', async () => {
    const channel = makeChannel({ kind: 'webhook' });
    const rule = makeRule();
    const event = makeEvent();

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(init.redirect).toBe('manual');
  });

  it('fetch is called with an AbortSignal', async () => {
    const channel = makeChannel({ kind: 'webhook' });
    const rule = makeRule();
    const event = makeEvent();

    await dispatchCustomerAlert(channel, rule, event, mockEnv);

    const [_url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(init.signal).toBeTruthy();
  });

  // ─── non-2xx responses ───────────────────────────────────────────────────────

  it('4xx response returns {statusCode: 429}', async () => {
    fetchSpy.mockResolvedValue(new Response('Too Many', { status: 429 }));
    const channel = makeChannel({ kind: 'webhook' });
    const rule = makeRule();
    const event = makeEvent();

    const result = await dispatchCustomerAlert(channel, rule, event, mockEnv);
    expect(result).toEqual({ statusCode: 429 });
  });
});
