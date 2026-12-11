// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Schema-parity test — REVIEWS Gemini LOW 9 drift detection.
//
// Asserts that the CHECK constraint in migrations/0031_notification_rules.sql
// EXACTLY matches the SUBSCRIBABLE_EVENTS const array in
// src/lib/db/console-webhooks.ts.
//
// Failure message names the specific drifted values for diagnosis.
// This test catches the silent-drift failure mode where one is edited without
// the other —b in threat model.
//
// Does NOT require a database connection — reads the migration file from disk.

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { SUBSCRIBABLE_EVENTS } from '../../src/lib/db/console-webhooks';

describe('schema parity (REVIEWS Gemini LOW 9 drift detection)', () => {
  it('notification_rules CHECK constraint exactly matches SUBSCRIBABLE_EVENTS const', () => {
    // Read migration 0031 from disk and extract the trigger_type CHECK values
    const migrationPath = resolve(__dirname, '../../migrations/0031_notification_rules.sql');
    const sql = readFileSync(migrationPath, 'utf8');

    // Extract the literal list inside CHECK (trigger_type IN (...))
    const checkMatch = sql.match(/CHECK\s*\(\s*trigger_type\s+IN\s*\(([^)]+)\)\s*\)/i);
    if (!checkMatch) {
      throw new Error(
        'Failed to locate `CHECK (trigger_type IN (...))` in migrations/0031_notification_rules.sql — schema migration may have been restructured',
      );
    }

    // Parse the comma-separated quoted strings: 'HONEYTOKEN','ENTROPY_BLOCKED',...
    const checkValues = (checkMatch[1]!.match(/'([^']+)'/g) ?? []).map((s) => s.slice(1, -1));
    const checkSet = new Set(checkValues);
    const constSet = new Set<string>(SUBSCRIBABLE_EVENTS);

    // Set equality — neither side has extra values, neither side is missing any
    const missingFromCheck = [...constSet].filter((v) => !checkSet.has(v));
    const missingFromConst = [...checkSet].filter((v) => !constSet.has(v));

    expect(
      missingFromCheck,
      `Values in SUBSCRIBABLE_EVENTS missing from migration 0031 CHECK constraint: ${missingFromCheck.join(', ')}. Add to the CHECK list in migrations/0031_notification_rules.sql OR remove from SUBSCRIBABLE_EVENTS.`,
    ).toEqual([]);

    expect(
      missingFromConst,
      `Values in migration 0031 CHECK constraint missing from SUBSCRIBABLE_EVENTS: ${missingFromConst.join(', ')}. Add to the const array in src/lib/db/console-webhooks.ts OR remove from the CHECK list.`,
    ).toEqual([]);

    // Sanity-check the absolute count for clarity (catches the easy "added to one, forgot the other" case)
    expect(checkValues.length).toBe(8);
    expect(SUBSCRIBABLE_EVENTS.length).toBe(8);
  });
});
