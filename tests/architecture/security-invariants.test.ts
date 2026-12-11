import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync, readdirSync } from 'fs';
import { join } from 'path';

// ─── Contract Tests — Atomic pending/applied migration status ────────────
// Source-inspection tests that lock the behavioral contract.
// These tests read scripts/migrate.ts as a string and assert the SQL patterns required
// by are present. migrate.ts uses spawnSync(wrangler) so live integration tests
// against D1 are infeasible; source inspection is the documented approach for this gap.

const MIGRATE_SRC = readFileSync(join(process.cwd(), 'scripts', 'migrate.ts'), 'utf-8');

describe('contract: schema_migrations DDL includes status column', () => {
  it("createTableSQL string contains status TEXT NOT NULL DEFAULT 'applied'", () => {
    // The DDL must declare a status column so the pending/applied pattern works at all.
    // Without this column, the INSERT and UPDATE below would fail at runtime.
    expect(MIGRATE_SRC).toMatch(/status\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'applied'/);
  });
});

describe("contract: pre-insert pending row before runWranglerApply (atomic pattern)", () => {
  it("pendingSQL variable is declared before the applyOk = runWranglerApply call site", () => {
    // The pending sentinel must be inserted BEFORE the apply call.
    // Contract: `pendingSQL` variable declaration comes before `applyOk = runWranglerApply` call.
    // We search for the call site `applyOk = runWranglerApply` not the function definition.
    const pendingInsertIdx = MIGRATE_SRC.indexOf('pendingSQL');
    const applyCallIdx = MIGRATE_SRC.indexOf('applyOk = runWranglerApply(');
    expect(pendingInsertIdx).toBeGreaterThan(-1);
    expect(applyCallIdx).toBeGreaterThan(-1);
    // pendingSQL variable must be set up before the apply call executes
    expect(pendingInsertIdx).toBeLessThan(applyCallIdx);
  });

  it("INSERT uses OR IGNORE so a pre-existing pending row from a crashed run is silently skipped", () => {
    // OR IGNORE prevents a duplicate-key error when retrying after a crash.
    expect(MIGRATE_SRC).toMatch(/INSERT\s+OR\s+IGNORE\s+INTO\s+schema_migrations[^;]+'pending'/);
  });
});

describe("contract: UPDATE to 'applied' only after successful apply", () => {
  it("appliedSQL UPDATE appears after runWranglerApply in source order", () => {
    // The UPDATE must execute AFTER the apply call — before would defeat the pattern.
    const applyCallIdx = MIGRATE_SRC.indexOf('runWranglerApply(');
    const updateAppliedIdx = MIGRATE_SRC.indexOf("SET status = 'applied'");
    expect(applyCallIdx).toBeGreaterThan(-1);
    expect(updateAppliedIdx).toBeGreaterThan(-1);
    expect(updateAppliedIdx).toBeGreaterThan(applyCallIdx);
  });
});

describe("contract: skip-check SELECT filters WHERE status = 'applied' to allow retry", () => {
  it("SELECT query for applied migrations includes WHERE status = 'applied'", () => {
    // CRITICAL behavioral contract:
    // The SELECT that builds appliedMap MUST filter WHERE status = 'applied'.
    // Without this filter, a pre-inserted pending row (status='pending') appears in
    // appliedMap, causing appliedMap.has(filename) to return true — permanently skipping
    // the migration even though it never successfully applied. This breaks entirely.
    const hasStatusFilter = /SELECT\s+filename[^;]+FROM\s+schema_migrations\s+WHERE\s+status\s*=\s*'applied'/.test(
      MIGRATE_SRC,
    );
    expect(hasStatusFilter).toBe(true);
  });
});

const ROOT = process.cwd();

function walkFiles(dir: string, ext: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory() && entry.name !== 'node_modules' && entry.name !== '.git' && entry.name !== 'dist') {
      results.push(...walkFiles(full, ext));
    } else if (entry.isFile() && full.endsWith(ext) && !full.endsWith('.test.ts') && !full.endsWith('.spec.ts')) {
      results.push(full);
    }
  }
  return results;
}

describe('Security architecture invariants [@architecture]', () => {
  it('no _hmacKeyCache or getOrImportHmacKey in src/ — HMAC cache removed in this plan', () => {
    const violations: string[] = [];
    for (const file of walkFiles(join(ROOT, 'src'), '.ts')) {
      const content = readFileSync(file, 'utf-8');
      if (content.includes('_hmacKeyCache') || content.includes('getOrImportHmacKey')) {
        violations.push(file.replace(ROOT + '/', ''));
      }
    }
    expect(violations).toEqual([]);
  });

  it('no raw decodeURIComponent calls in src/routes/ — use safeDecodeURIComponent', () => {
    const violations: string[] = [];
    for (const file of walkFiles(join(ROOT, 'src', 'routes'), '.ts')) {
      const lines = readFileSync(file, 'utf-8').split('\n');
      lines.forEach((line, i) => {
        const trimmed = line.trim();
        if (
          trimmed.startsWith('//') ||
          trimmed.startsWith('*') ||
          line.includes('safeDecodeURIComponent')
        ) return;
        if (line.includes('decodeURIComponent(')) {
          violations.push(`${file.replace(ROOT + '/', '')}:${i + 1}`);
        }
      });
    }
    expect(violations).toEqual([]);
  });

  // The marketing site is not part of the published source tree, so this check
  // only runs where apps/marketing exists.
  const marketingDir = join(ROOT, 'apps', 'marketing', 'src');
  it.skipIf(!existsSync(marketingDir))('no target="_blank" without noreferrer in marketing pages', () => {
    const violations: string[] = [];
    for (const ext of ['.astro', '.tsx', '.html']) {
      for (const file of walkFiles(marketingDir, ext)) {
        const lines = readFileSync(file, 'utf-8').split('\n');
        lines.forEach((line, i) => {
          if (!line.includes('target="_blank"')) return;
          // Multi-line attribute formatting is common in .astro files — check a
          // window of ±3 lines around the target="_blank" for noreferrer rather
          // than requiring it on the same line.
          const windowStart = Math.max(0, i - 3);
          const windowEnd = Math.min(lines.length - 1, i + 3);
          const window = lines.slice(windowStart, windowEnd + 1).join('\n');
          if (!window.includes('noreferrer')) {
            violations.push(`${file.replace(ROOT + '/', '')}:${i + 1}`);
          }
        });
      }
    }
    expect(violations).toEqual([]);
  });
});
