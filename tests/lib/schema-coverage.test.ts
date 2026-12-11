// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import {
  USER_STATUSES,
  USER_TIERS,
  STRIPE_EVENT_STATUSES,
  SUGGESTED_BAN_STATUSES,
  SUGGESTED_ALLOW_STATUSES,
  COMPROMISED_KEY_STATUSES,
  PAUSED_KEY_STATUSES,
  CREDIT_PURCHASE_SOURCES,
  ADMIN_ACTION_TYPES,
  INBOUND_SAFETY_MODES,
  CONSOLE_WEBHOOK_STATUSES,
} from '../../src/lib/db/statuses';
import { applySchema, resetTestState } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';

beforeAll(applySchema);

// ─── Helper: extract IN-list values from sqlite_master for a column ───────────

async function getSchemaCheckValues(tableName: string, columnName: string): Promise<Set<string>> {
  const row = await env.DB.prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`)
    .bind(tableName)
    .first<{ sql: string }>();

  if (!row?.sql) throw new Error(`Table '${tableName}' not found in sqlite_master`);

  // Match CHECK clause for the specific column — handles multi-line CHECK (e.g. action_type).
  // [^)] does not stop at newlines in JS without /s flag, so this works across lines.
  const pattern = new RegExp(`\\b${columnName}\\b[^)]*?IN\\s*\\(([^)]+)\\)`, 'i');
  const match = row.sql.match(pattern);
  if (!match) throw new Error(`No IN-list CHECK for column '${columnName}' on table '${tableName}'`);

  const raw = match[1]!;
  return new Set(raw.split(',').map((s) => s.trim().replace(/^'|'$/g, '')));
}

function assertSetsMatch(constant: readonly string[], schemaValues: Set<string>, name: string): void {
  const constSet = new Set(constant);
  const inConstNotSchema = [...constSet].filter((v) => !schemaValues.has(v));
  const inSchemaNotConst = [...schemaValues].filter((v) => !constSet.has(v));
  if (inConstNotSchema.length > 0 || inSchemaNotConst.length > 0) {
    throw new Error(
      `${name} mismatch with schema:\n` +
        `  In constant but not schema: { ${inConstNotSchema.join(', ')} }\n` +
        `  In schema but not constant: { ${inSchemaNotConst.join(', ')} }`,
    );
  }
}

// ─── Strategy A: constant matches sqlite_master CHECK (all 11 columns) ────────

describe('Schema coverage — Strategy A: constant matches sqlite_master CHECK', () => {
  it('USER_STATUSES matches users.status CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('users', 'status');
    assertSetsMatch(USER_STATUSES, schemaValues, 'USER_STATUSES');
  });

  it('USER_TIERS matches users.tier CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('users', 'tier');
    assertSetsMatch(USER_TIERS, schemaValues, 'USER_TIERS');
  });

  it('STRIPE_EVENT_STATUSES matches stripe_events.status CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('stripe_events', 'status');
    assertSetsMatch(STRIPE_EVENT_STATUSES, schemaValues, 'STRIPE_EVENT_STATUSES');
  });

  it('SUGGESTED_BAN_STATUSES matches suggested_bans.status CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('suggested_bans', 'status');
    assertSetsMatch(SUGGESTED_BAN_STATUSES, schemaValues, 'SUGGESTED_BAN_STATUSES');
  });

  it('SUGGESTED_ALLOW_STATUSES matches suggested_allows.status CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('suggested_allows', 'status');
    assertSetsMatch(SUGGESTED_ALLOW_STATUSES, schemaValues, 'SUGGESTED_ALLOW_STATUSES');
  });

  it('COMPROMISED_KEY_STATUSES matches compromised_keys.status CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('compromised_keys', 'status');
    assertSetsMatch(COMPROMISED_KEY_STATUSES, schemaValues, 'COMPROMISED_KEY_STATUSES');
  });

  it('PAUSED_KEY_STATUSES matches paused_keys.status CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('paused_keys', 'status');
    assertSetsMatch(PAUSED_KEY_STATUSES, schemaValues, 'PAUSED_KEY_STATUSES');
  });

  it('CREDIT_PURCHASE_SOURCES matches credit_purchases.source CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('credit_purchases', 'source');
    assertSetsMatch(CREDIT_PURCHASE_SOURCES, schemaValues, 'CREDIT_PURCHASE_SOURCES');
  });

  it('ADMIN_ACTION_TYPES matches admin_audit_log.action_type CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('admin_audit_log', 'action_type');
    assertSetsMatch(ADMIN_ACTION_TYPES, schemaValues, 'ADMIN_ACTION_TYPES');
  });

  it('INBOUND_SAFETY_MODES matches key_flags.inbound_safety_mode CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('key_flags', 'inbound_safety_mode');
    assertSetsMatch(INBOUND_SAFETY_MODES, schemaValues, 'INBOUND_SAFETY_MODES');
  });

  it('CONSOLE_WEBHOOK_STATUSES matches console_webhooks.status CHECK', async () => {
    const schemaValues = await getSchemaCheckValues('console_webhooks', 'status');
    assertSetsMatch(CONSOLE_WEBHOOK_STATUSES, schemaValues, 'CONSOLE_WEBHOOK_STATUSES');
  });
});

// ─── Strategy B: CHECK constraints are enforced at runtime ───────────────────

describe('Schema coverage — Strategy B: CHECK constraints are enforced at runtime', () => {
  beforeEach(resetTestState);

  it('suggested_bans rejects invalid status value', async () => {
    const now = fixtureNowMs();
    await expect(
      env.DB.prepare(
        `INSERT INTO suggested_bans (domain, block_count, last_blocked, status, created_at)
         VALUES ('${'0'.repeat(64)}', 1, ?, '__invalid_test_value__', ?)`,
      )
        .bind(now, now)
        .run(),
    ).rejects.toThrow();
  });

  it('suggested_allows rejects invalid status value', async () => {
    const now = fixtureNowMs();
    await expect(
      env.DB.prepare(
        `INSERT INTO suggested_allows (domain_hash, field, param_name, hit_count, distinct_keys, last_seen, status, created_at)
         VALUES ('${'0'.repeat(64)}', 'query', 'test_param', 1, 1, ?, '__invalid_test_value__', ?)`,
      )
        .bind(now, now)
        .run(),
    ).rejects.toThrow();
  });

  it('users rejects invalid status value', async () => {
    const now = fixtureNowMs();
    await expect(
      env.DB.prepare(
        `INSERT INTO users (id, status, tier, created_at, updated_at)
         VALUES ('test_enforcement_user', '__invalid_test_value__', 'free', ?, ?)`,
      )
        .bind(now, now)
        .run(),
    ).rejects.toThrow();
  });
});
