// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

const MS_PER_YEAR = 365 * 24 * 60 * 60 * 1000;

export async function insertSignupBonusPurchase(
  db: D1Database,
  params: {
    id: string;
    userId: string;
    amountMicrocents: number;
    balanceRemainingMicrocents: number;
    purchasedAt: number;
    expiresAt: number;
    createdAt: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO credit_purchases
         (id, user_id, source, amount_microcents, balance_remaining_microcents,
          purchased_at, expires_at, created_at)
       VALUES (?, ?, 'signup_bonus', ?, ?, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.userId,
      params.amountMicrocents,
      params.balanceRemainingMicrocents,
      params.purchasedAt,
      params.expiresAt,
      params.createdAt,
    )
    .run();
}

export async function insertAdminGrantPurchase(
  db: D1Database,
  params: {
    id: string;
    userId: string;
    amountMicrocents: number;
    balanceRemainingMicrocents: number;
    purchasedAt: number;
    createdAt: number;
  },
): Promise<void> {
  const computedExpiresAt = params.purchasedAt + MS_PER_YEAR;
  if (computedExpiresAt <= Date.now()) {
    throw new Error('insertAdminGrantPurchase: computed expires_at is already in the past');
  }
  await db
    .prepare(
      `INSERT INTO credit_purchases
         (id, user_id, source, amount_microcents, balance_remaining_microcents,
          purchased_at, expires_at, created_at)
       VALUES (?, ?, 'admin_grant', ?, ?, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.userId,
      params.amountMicrocents,
      params.balanceRemainingMicrocents,
      params.purchasedAt,
      computedExpiresAt,
      params.createdAt,
    )
    .run();
}
