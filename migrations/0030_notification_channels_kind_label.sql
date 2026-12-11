-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0030: Extend console_webhooks with kind + label columns.
--
-- Polymorphism: add kind (webhook|slack) and label (human-readable
-- display name) to support notification channels. Both columns are
-- backward-compatible — existing rows receive the DEFAULT values automatically.
--
-- kind  : 'webhook' default — existing rows are treated as plain webhook channels.
-- label : TEXT NULL — optional 60-char-max display name (enforced at app layer;
--         D1 has no VARCHAR(N)).
--
-- D1 DDL restrictions: no transactions; each ALTER TABLE is auto-committed.
-- CHECK constraint is applied as part of the ALTER TABLE ... ADD COLUMN DDL.

ALTER TABLE console_webhooks ADD COLUMN kind TEXT NOT NULL DEFAULT 'webhook' CHECK (kind IN ('webhook', 'slack'));
ALTER TABLE console_webhooks ADD COLUMN label TEXT;
