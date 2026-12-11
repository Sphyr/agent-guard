import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { insertAdminGrantPurchase } from '../../src/lib/db/credit-purchases';
import { generateId } from '../../src/lib/crypto';
import { fixtureNowMs } from '../helpers/clock';

const TEST_USER_ID = 'user_credit_purchases_test_01';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  await seedUser(TEST_USER_ID, 0);
});

describe('insertAdminGrantPurchase()', () => {
  it('throws when purchasedAt is more than 1 year in the past', async () => {
    const pastAt = fixtureNowMs() - 366 * 24 * 60 * 60 * 1000;
    await expect(
      insertAdminGrantPurchase(env.DB, {
        id: generateId(),
        userId: TEST_USER_ID,
        amountMicrocents: 100_000,
        balanceRemainingMicrocents: 100_000,
        purchasedAt: pastAt,
        createdAt: fixtureNowMs(),
      }),
    ).rejects.toThrow('insertAdminGrantPurchase: computed expires_at is already in the past');
  });

  it('inserts successfully when purchasedAt is now', async () => {
    const now = fixtureNowMs();
    await expect(
      insertAdminGrantPurchase(env.DB, {
        id: generateId(),
        userId: TEST_USER_ID,
        amountMicrocents: 100_000,
        balanceRemainingMicrocents: 100_000,
        purchasedAt: now,
        createdAt: now,
      }),
    ).resolves.toBeUndefined();
  });
});
