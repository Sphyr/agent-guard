// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, afterEach, afterAll } from 'vitest';
import { dispatchSecurityAlert, type SecurityAlertPayload } from '../../src/lib/alert';
import { fetchMock } from '../helpers/fetch-mock';

const WEBHOOK_ORIGIN = 'https://hooks.slack.com';
const WEBHOOK_PATH = '/services/test';
const WEBHOOK_URL = `${WEBHOOK_ORIGIN}${WEBHOOK_PATH}`;

const SAMPLE_PAYLOAD: SecurityAlertPayload = {
  event: 'HONEYTOKEN',
  key_id_prefix: 'key_abc12345',  // EXACTLY 12 chars per source comment src/lib/alert.ts:24
  user_id: 'user_test_01',
  detail: 'honeytoken:trap.internal',
  detected_at: new Date('2026-05-06T00:00:00.000Z').toISOString(),
  app_name: 'Sphyr Agent Guard',
};

describe('dispatchSecurityAlert', () => {
  beforeAll(() => {
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterEach(() => {
    fetchMock.assertNoPendingInterceptors();
    fetchMock.deactivate();
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterAll(() => {
    fetchMock.deactivate();
  });

  it('POSTs Slack-formatted message containing all alert fields on HTTP 200', async () => {
    fetchMock.get(WEBHOOK_ORIGIN)
      .intercept({ path: WEBHOOK_PATH, method: 'POST' })
      .reply(200, '');

    await dispatchSecurityAlert(WEBHOOK_URL, SAMPLE_PAYLOAD);

    const init = fetchMock.getLastReceivedInit();
    expect(init).toBeDefined();
    expect(init?.headers).toMatchObject({ 'Content-Type': 'application/json' });
    const body = JSON.parse(init?.body as string);
    // Slack Incoming Webhook format: payload must have a top-level `text` field.
    expect(typeof body.text).toBe('string');
    // All alert fields must be present in the rendered message.
    expect(body.text).toContain('HONEYTOKEN');
    expect(body.text).toContain('key_abc12345');
    expect(body.text).toContain('user_test_01');
    expect(body.text).toContain('honeytoken:trap.internal');
    expect(body.text).toContain('2026-05-06T00:00:00.000Z');
    expect(body.text).toContain('Sphyr Agent Guard');
  });

  it('returns void (does not throw) on HTTP 500', async () => {
    fetchMock.get(WEBHOOK_ORIGIN)
      .intercept({ path: WEBHOOK_PATH, method: 'POST' })
      .reply(500, 'Internal Server Error');
    await expect(dispatchSecurityAlert(WEBHOOK_URL, SAMPLE_PAYLOAD))
      .resolves.toBeUndefined();
  });

  it('returns void (does not throw) on network error (covers timeout AbortError catch path)', async () => {
    fetchMock.get(WEBHOOK_ORIGIN)
      .intercept({ path: WEBHOOK_PATH, method: 'POST' })
      .replyWithError('connection refused');
    await expect(dispatchSecurityAlert(WEBHOOK_URL, SAMPLE_PAYLOAD))
      .resolves.toBeUndefined();
  });
});

// ─── buildCustomerSlackBody ────────────────────────────────────────────────────
// Tests for the NEW additive export — original buildSlackBody and dispatchSecurityAlert
// are UNCHANGED (REVIEWS Gemini+Cursor MEDIUM 4 additive approach).

describe('buildCustomerSlackBody', () => {
  let buildCustomerSlackBody: (opts: { title: string; fields: Record<string, string>; footer?: string }) => string;

  beforeAll(async () => {
    // Dynamic import to pick up the new export alongside the unchanged alert exports
    const mod = await import('../../src/lib/alert');
    buildCustomerSlackBody = (mod as typeof mod & { buildCustomerSlackBody: typeof buildCustomerSlackBody }).buildCustomerSlackBody;
  });

  it('renders title as bold first line with empty fields', () => {
    const result = buildCustomerSlackBody({ title: 'Block rate spike', fields: {} });
    const parsed = JSON.parse(result) as { text: string };
    expect(typeof parsed.text).toBe('string');
    expect(parsed.text).toBe('*Block rate spike*');
  });

  it('renders each field as *key:* value on its own line', () => {
    const result = buildCustomerSlackBody({
      title: 'First block of the day',
      fields: { Key: 'sph_key_abc', Threshold: '5' },
    });
    const parsed = JSON.parse(result) as { text: string };
    const lines = parsed.text.split('\n');
    expect(lines[0]).toBe('*First block of the day*');
    expect(lines[1]).toBe('*Key:* sph_key_abc');
    expect(lines[2]).toBe('*Threshold:* 5');
    expect(lines).toHaveLength(3);
  });

  it('preserves field insertion order', () => {
    // JavaScript objects maintain insertion order for string keys since ES2015
    const result = buildCustomerSlackBody({
      title: 'Test',
      fields: { Alpha: 'first', Beta: 'second', Gamma: 'third' },
    });
    const parsed = JSON.parse(result) as { text: string };
    const lines = parsed.text.split('\n');
    expect(lines[1]).toBe('*Alpha:* first');
    expect(lines[2]).toBe('*Beta:* second');
    expect(lines[3]).toBe('*Gamma:* third');
  });

  it('appends footer on its own line when provided', () => {
    const result = buildCustomerSlackBody({
      title: 'Block',
      fields: { Key: 'k1' },
      footer: 'View in Trace: https://console.sphyr.io/trace?period=24h&key=k1',
    });
    const parsed = JSON.parse(result) as { text: string };
    const lines = parsed.text.split('\n');
    expect(lines[0]).toBe('*Block*');
    expect(lines[1]).toBe('*Key:* k1');
    expect(lines[2]).toBe('View in Trace: https://console.sphyr.io/trace?period=24h&key=k1');
    expect(lines).toHaveLength(3);
  });

  it('omits footer when not provided', () => {
    const result = buildCustomerSlackBody({ title: 'Block', fields: { Key: 'k1' } });
    const parsed = JSON.parse(result) as { text: string };
    expect(parsed.text.split('\n')).toHaveLength(2);
  });

  it('admin path regression check — dispatchSecurityAlert output still contains event name and key_id_prefix', async () => {
    // This test asserts the admin path is zero-affected by the additive change.
    // We mock a fetch that captures the request body and verify the text content.
    fetchMock.activate();
    fetchMock.disableNetConnect();
    fetchMock.get(WEBHOOK_ORIGIN)
      .intercept({ path: WEBHOOK_PATH, method: 'POST' })
      .reply(200, '');

    await dispatchSecurityAlert(WEBHOOK_URL, SAMPLE_PAYLOAD);

    const init = fetchMock.getLastReceivedInit();
    const body = JSON.parse(init?.body as string) as { text: string };
    // Admin path text must still contain event name and key prefix — behavioral regression check
    expect(body.text).toContain('HONEYTOKEN');
    expect(body.text).toContain('key_abc12345');

    fetchMock.assertNoPendingInterceptors();
    fetchMock.deactivate();
  });
});
