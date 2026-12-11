import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { autoPauseOnRepeatedViolation } from '../../src/lib/auto-pause';
import { isKeyPaused } from '../../src/lib/db/keys';
import { currentCancellationId, getCancellation, verifyCancellation } from '../../src/lib/cancellation';
import { applySchema, cleanData, seedUser } from '../helpers/db';
import { clearKvForKey, TEST_KEY_ID, TEST_USER_ID } from '../helpers/fixtures';
import { freezeClock, unfreezeClock } from '../helpers/frozen-clock';

const PREFIX = 'test_ap';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await clearKvForKey(TEST_KEY_ID);
  // Reset DO rate-limit shards used by these tests
  const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`${PREFIX}:${TEST_KEY_ID}`));
  await stub._resetForTest();
  vi.restoreAllMocks();
});

beforeEach(() => {
  freezeClock();
});
afterEach(() => {
  unfreezeClock();
});

describe('autoPauseOnRepeatedViolation', () => {
  it('returns paused=false when below threshold', async () => {
    // threshold=2: first call allowed (count=1 < 2), no pause
    const result = await autoPauseOnRepeatedViolation(
      env.SESSION_GUARD,
      env.SESSIONS,
      env.DB,
      TEST_KEY_ID,
      TEST_USER_ID,
      PREFIX,
      'test violation',
      2,
    );
    expect(result.paused).toBe(false);
    expect(await isKeyPaused(env.DB, TEST_KEY_ID)).toBe(false);
  });

  it('pauses key when threshold is exceeded', async () => {
    // threshold=2: exhaust the limit then trigger pause
    const threshold = 2;
    // Fill up to threshold
    for (let i = 0; i < threshold; i++) {
      await autoPauseOnRepeatedViolation(
        env.SESSION_GUARD,
        env.SESSIONS,
        env.DB,
        TEST_KEY_ID,
        TEST_USER_ID,
        PREFIX,
        'test violation',
        threshold,
      );
    }
    // This call should trigger a block (count > threshold), causing pause
    const result = await autoPauseOnRepeatedViolation(
      env.SESSION_GUARD,
      env.SESSIONS,
      env.DB,
      TEST_KEY_ID,
      TEST_USER_ID,
      PREFIX,
      'test violation',
      threshold,
    );
    expect(result.paused).toBe(true);
    expect(await isKeyPaused(env.DB, TEST_KEY_ID)).toBe(true);
  });

  it('with the signing key, the automatic pause gets a signed cancellation the pause points at', async () => {
    const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const b64 = (buf: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buf)));
    const signing = {
      DENIAL_SIGNING_KEY: b64((await crypto.subtle.exportKey('pkcs8', kp.privateKey)) as ArrayBuffer),
      DENIAL_PUBLIC_KEY_SPKI: b64((await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer),
    };
    const call = () =>
      autoPauseOnRepeatedViolation(
        env.SESSION_GUARD,
        env.SESSIONS,
        env.DB,
        TEST_KEY_ID,
        TEST_USER_ID,
        PREFIX,
        'test violation',
        1,
        signing,
      );
    expect((await call()).paused).toBe(false);
    expect((await call()).paused).toBe(true);

    const id = await currentCancellationId(env.DB, TEST_KEY_ID);
    expect(id).toMatch(/^sha256:[0-9a-f]{64}$/);
    const c = await getCancellation({ DB: env.DB, ...signing }, id!);
    expect(c!.payload).toMatchObject({ action: 'pause', key_id: TEST_KEY_ID, by: `${PREFIX}_auto_pause` });
    expect(await verifyCancellation(signing.DENIAL_PUBLIC_KEY_SPKI, c!.sig, c!.payload)).toBe(true);
  });

  it('returns paused=false and logs warning when pauseKey throws', async () => {
    // log.warn calls console.log(JSON.stringify(entry)) internally
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    // Mock isKeyPaused to simulate DB failure on pauseKey
    vi.spyOn(env.DB, 'prepare').mockImplementation(() => {
      throw new Error('D1_WRITE_FAILURE');
    });

    const threshold = 1;
    // Exhaust the shard so we trigger the pause path
    const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`${PREFIX}:${TEST_KEY_ID}`));
    await stub.checkWindow(60, threshold); // fill to threshold (60s window)

    const result = await autoPauseOnRepeatedViolation(
      env.SESSION_GUARD,
      env.SESSIONS,
      env.DB,
      TEST_KEY_ID,
      TEST_USER_ID,
      PREFIX,
      'test violation',
      threshold,
    );
    expect(result.paused).toBe(false);
    expect(logSpy).toHaveBeenCalled();
    logSpy.mockRestore();
  });
});
