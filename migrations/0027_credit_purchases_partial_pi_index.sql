-- Fix SQLite NULL uniqueness gap: two NULL stripe_payment_intent_id values were silently
-- permitted by the original full index (SQLite treats NULL != NULL in UNIQUE constraints).
-- Async Stripe payment methods leave payment_intent null, so the old index provided no
-- duplicate protection for those rows.
--
-- Replace with a partial index that enforces uniqueness only for non-NULL values.
-- All existing non-NULL rows keep their protection; NULL rows are correctly left
-- unguarded at the DB level (app-layer guard in webhook.ts covers the concurrent case).

DROP INDEX IF EXISTS idx_purchases_pi;
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_pi
  ON credit_purchases(stripe_payment_intent_id)
 WHERE stripe_payment_intent_id IS NOT NULL;
