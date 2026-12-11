// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Kill-switch route tests.
 * Covers: ATEST-08 (POST /kill-switch/pause is idempotent — calling pause while already
 * paused returns success, not an error).
 *
 * Round-trip: first pause -> pause-while-paused (idempotency) -> resume.
 * Each test obtains a fresh bearer token via login() because resetTestState() runs before each.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import adminApiRouter from '../../src/routes/admin-api';
import { applySchema, resetTestState } from '../helpers/db';
import { TEST_IP } from '../helpers/fixtures';

const ADMIN_KEY_ID = 'key_test_admin_32bytes_padding!!';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
});

// H-09: login now returns an HttpOnly cookie (Set-Cookie) instead of { token } in body.
async function login(): Promise<string> {
  const res = await adminApiRouter.fetch(
    new Request('http://localhost/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': TEST_IP },
      body: JSON.stringify({ key: ADMIN_KEY_ID }),
    }),
    env,
  );
  expect(res.status).toBe(200);
  const setCookie = res.headers.get('Set-Cookie') ?? '';
  const match = setCookie.match(/agent_guard_admin=([^;]+)/);
  expect(match).toBeTruthy();
  return match![1]!;
}

async function pause(token: string): Promise<Response> {
  return adminApiRouter.fetch(
    new Request('http://localhost/kill-switch/pause', {
      method: 'POST',
      headers: { Cookie: `agent_guard_admin=${token}`, 'CF-Connecting-IP': TEST_IP },
    }),
    env,
  );
}

async function resume(token: string): Promise<Response> {
  return adminApiRouter.fetch(
    new Request('http://localhost/kill-switch/resume', {
      method: 'POST',
      headers: { Cookie: `agent_guard_admin=${token}`, 'CF-Connecting-IP': TEST_IP },
    }),
    env,
  );
}

describe('kill-switch pause/resume round-trip', () => {
  it('POST /kill-switch/pause (first call) returns 200 with { paused: true }', async () => {
    const token = await login();
    const res = await pause(token);
    expect(res.status).toBe(200);
    const data = (await res.json()) as { paused: boolean };
    expect(data.paused).toBe(true);
  });

  it('POST /kill-switch/pause is idempotent — second call while paused returns 200', async () => {
    const token = await login();
    // First pause
    const first = await pause(token);
    expect(first.status).toBe(200);
    // Second pause — must still return 200, not 4xx/5xx
    const second = await pause(token);
    expect(second.status).toBe(200);
    const data = (await second.json()) as { paused: boolean };
    expect(data.paused).toBe(true);
  });

  it('POST /kill-switch/resume returns 200 with { paused: false }', async () => {
    const token = await login();
    // Pause first so resume has something to undo
    const paused = await pause(token);
    expect(paused.status).toBe(200);
    // Now resume
    const res = await resume(token);
    expect(res.status).toBe(200);
    const data = (await res.json()) as { paused: boolean };
    expect(data.paused).toBe(false);
  });

  it('POST /kill-switch/resume is idempotent — second call while already resumed returns 200', async () => {
    const token = await login();
    // Precondition: already in resumed state (resetTestState() sets global_pause = 'false')
    const first = await resume(token);
    expect(first.status).toBe(200);
    expect((await first.json() as { paused: boolean }).paused).toBe(false);
    // Second resume — must return 200, not 4xx/5xx
    const second = await resume(token);
    expect(second.status).toBe(200);
    expect((await second.json() as { paused: boolean }).paused).toBe(false);
  });
});
