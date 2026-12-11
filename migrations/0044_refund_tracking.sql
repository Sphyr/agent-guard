-- Migration 0044: per-charge cumulative-refund tracking [SEC-2026-06-20]
-- Stripe's charge.amount_refunded is CUMULATIVE and a distinct charge.refunded event
-- fires per refund. The handler decremented the full cumulative each time, so multiple
-- partial refunds of one charge over-deducted the user's balance. This table records the
-- cumulative already applied per charge so the handler decrements only the delta.
-- Apply-at-deploy.

CREATE TABLE IF NOT EXISTS refund_tracking (
  charge_id                      TEXT    PRIMARY KEY,
  cumulative_refunded_microcents INTEGER NOT NULL,
  updated_at                     INTEGER NOT NULL
);
