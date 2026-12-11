#!/usr/bin/env tsx
/**
 * Verifies that schema.sql equals the result of applying
 * migrations/0001_baseline_post_0020.sql + 0021_status_check_constraints.sql
 * (+ any future migrations) to a fresh in-memory SQLite.
 *
 * Run: npm run check:schema
 */

// node:sqlite (built into Node >= 22.5) instead of better-sqlite3: CI installs with
// `npm ci --ignore-scripts`, which skips native-addon builds, so better-sqlite3's
// binding never exists on CI. The built-in needs no compilation at all.
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');
const MIGRATIONS_DIR = join(ROOT, 'migrations');
const SCHEMA_FILE = join(ROOT, 'schema.sql');

function applyFile(db: DatabaseSync, filePath: string): void {
  const sql = readFileSync(filePath, 'utf-8');
  db.exec(sql);
}

function dumpSchema(db: DatabaseSync): string {
  const rows = db
    .prepare(
      `SELECT sql FROM sqlite_master
       WHERE type IN ('table', 'index')
         AND name NOT LIKE 'sqlite_%'
         AND sql IS NOT NULL
       ORDER BY type DESC, name ASC`,
    )
    .all() as Array<{ sql: string }>;

  return rows
    .map((r) =>
      r.sql
        // Strip SQL line comments (-- ...) so schema.sql inline docs don't affect comparison
        .replace(/--[^\n]*/g, '')
        // Strip identifier double-quotes: ALTER TABLE ... RENAME TO rewrites the stored
        // DDL as CREATE TABLE "name" (...), so rebuilt tables would never match schema.sql.
        // (String literals in this schema use single quotes only — data is unaffected.)
        .replace(/"/g, '')
        .trim()
        .replace(/\s+/g, ' ')
        // ALTER TABLE ADD COLUMN appends ", col ..." before the closing paren of the
        // stored DDL, leaving "NOT NULL ," / "TEXT )" spacing artifacts that are pure
        // formatting, not semantics. Normalize so the gate compares meaning only.
        .replace(/\s,/g, ',')
        .replace(/\(\s/g, '(')
        .replace(/\s\)/g, ')'),
    )
    .sort()
    .join('\n');
}

// ── State M: apply baseline + all numbered migrations ──────────────────────

const dbM = new DatabaseSync(':memory:');
const baselineFile = join(MIGRATIONS_DIR, '0001_baseline_post_0020.sql');
applyFile(dbM, baselineFile);

// The baseline (0001_baseline_post_0020.sql) captures the cumulative DDL state
// from migrations 0001–0020. Only apply migrations with numeric prefix > 20 on top.
const migrationFiles = readdirSync(MIGRATIONS_DIR)
  .filter((f) => {
    if (!f.endsWith('.sql')) return false;
    const match = /^(\d{4})_/.exec(f);
    if (!match) return false;
    const num = parseInt(match[1]!, 10);
    return num > 20;
  })
  .sort();

for (const file of migrationFiles) {
  applyFile(dbM, join(MIGRATIONS_DIR, file));
}

const stateM = dumpSchema(dbM);

// ── State S: apply schema.sql directly ────────────────────────────────────

const dbS = new DatabaseSync(':memory:');
applyFile(dbS, SCHEMA_FILE);
const stateS = dumpSchema(dbS);

// ── Compare ────────────────────────────────────────────────────────────────

if (stateM === stateS) {
  console.log('✓ schema.sql matches cumulative migration state');
  process.exit(0);
} else {
  console.error('✗ schema.sql does NOT match cumulative migration state\n');

  const mLines = stateM.split('\n');
  const sLines = stateS.split('\n');

  const inMnotS = mLines.filter((l) => !sLines.includes(l));
  const inSnotM = sLines.filter((l) => !mLines.includes(l));

  if (inMnotS.length > 0) {
    console.error('In migrations but not schema.sql:');
    inMnotS.forEach((l) => console.error('  + ' + l));
  }
  if (inSnotM.length > 0) {
    console.error('In schema.sql but not migrations:');
    inSnotM.forEach((l) => console.error('  - ' + l));
  }

  process.exit(1);
}
