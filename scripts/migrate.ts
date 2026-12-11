/**
 * D1 Migration Runner
 *
 * Applies pending SQL migrations from the migrations/ directory to a Cloudflare D1 database.
 * Tracks applied migrations in a schema_migrations table. Idempotent — safe to run multiple times.
 *
 * Usage:
 *   npm run migrate              — apply pending migrations to local D1 (agent_guard_db)
 *   npm run migrate:prod         — apply pending migrations to remote production D1 (agent_guard_db_prod)
 *   npm run migrate -- --dry-run — print intended actions without applying
 *   npm run migrate -- --seed-baseline — re-seed baseline (INSERT OR IGNORE) and exit
 */

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';

// ─── Types ────────────────────────────────────────────────────────────────────

interface MigrationTarget {
  dbName: string;
  isRemote: boolean;
  envFlag: string | null;
  dryRun: boolean;
  seedBaseline: boolean;
}

interface MigrationRow {
  filename: string;
  applied_at: number;
  checksum: string;
}

// ─── Constants ────────────────────────────────────────────────────────────────

// Hard-coded and verified from wrangler.toml
const DB_LOCAL = 'agent_guard_db';
const DB_PROD = 'agent_guard_db_prod';
const MIGRATIONS_DIR = 'migrations';

// ─── Argument Parsing ─────────────────────────────────────────────────────────

function parseArgs(argv: string[]): MigrationTarget {
  const isRemote = argv.includes('--remote');
  const envIdx = argv.indexOf('--env');
  const envFlag = envIdx !== -1 && argv[envIdx + 1] ? argv[envIdx + 1] : null;
  const dryRun = argv.includes('--dry-run');
  const seedBaseline = argv.includes('--seed-baseline');

  // Use production DB name when --env production is present
  const dbName = envFlag === 'production' ? DB_PROD : DB_LOCAL;

  return { dbName, isRemote, envFlag, dryRun, seedBaseline };
}

// ─── Checksum ─────────────────────────────────────────────────────────────────

function fileChecksum(filePath: string): string {
  const contents = readFileSync(filePath);
  return createHash('sha256').update(contents).digest('hex');
}

// ─── Wrangler Invocation ──────────────────────────────────────────────────────

function buildWranglerFlags(target: MigrationTarget): string[] {
  const flags: string[] = [];
  if (target.isRemote) {
    flags.push('--remote');
  } else {
    flags.push('--local');
  }
  if (target.envFlag) {
    flags.push('--env', target.envFlag);
  }
  return flags;
}

/**
 * Run a wrangler d1 execute command with stdio: 'inherit'.
 * Returns true on success (exit status 0), false otherwise.
 */
function runWranglerApply(dbName: string, filePath: string, extraFlags: string[]): boolean {
  const args = ['--no', 'wrangler', 'd1', 'execute', dbName, `--file=${filePath}`, ...extraFlags];
  const result = spawnSync('npx', args, { stdio: 'inherit', encoding: 'utf8' });
  return result.status === 0;
}

/**
 * Run an inline SQL command via wrangler d1 execute --command.
 * Returns true on success, false otherwise.
 */
function runWranglerCommand(dbName: string, sql: string, extraFlags: string[]): boolean {
  const args = ['--no', 'wrangler', 'd1', 'execute', dbName, `--command=${sql}`, ...extraFlags];
  const result = spawnSync('npx', args, { stdio: 'inherit', encoding: 'utf8' });
  return result.status === 0;
}

/**
 * Run a SELECT query and return parsed JSON rows.
 * Uses --json and captures stdout. Returns empty array on parse failure.
 */
function runWranglerQuery<T>(dbName: string, sql: string, extraFlags: string[]): T[] {
  const args = [
    '--no',
    'wrangler',
    'd1',
    'execute',
    dbName,
    `--command=${sql}`,
    '--json',
    ...extraFlags,
  ];
  const result = spawnSync('npx', args, {
    stdio: ['inherit', 'pipe', 'inherit'],
    encoding: 'utf8',
  });

  if (result.status !== 0) {
    return [];
  }

  try {
    const parsed = JSON.parse(result.stdout ?? '[]');
    // wrangler --json output is an array of result objects; each has a `results` array
    if (Array.isArray(parsed) && parsed.length > 0 && Array.isArray(parsed[0].results)) {
      return parsed[0].results as T[];
    }
    // Fallback: flat array
    if (Array.isArray(parsed)) {
      return parsed as T[];
    }
    return [];
  } catch {
    // Per plan: if parsing fails, treat as empty result — do not crash
    return [];
  }
}

// ─── Interactive Confirmation ─────────────────────────────────────────────────

async function confirmProduction(dbName: string): Promise<boolean> {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(
      `WARNING: about to apply migrations to PRODUCTION database '${dbName}'. Type 'yes' to continue: `,
      (answer) => {
        rl.close();
        resolve(answer.trim().toLowerCase() === 'yes');
      },
    );
  });
}

// ─── Migration File Discovery ─────────────────────────────────────────────────

// Allowlist pattern — only NNNN_<slug>.sql filenames are permitted.
// Filenames are used in SQL strings; rejecting unexpected names prevents injection.
export const FILENAME_RE = /^[0-9]{4}_[a-z0-9_.-]+\.sql$/i;

function getMigrationFiles(): string[] {
  const files = readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith('.sql'));
  for (const f of files) {
    if (!FILENAME_RE.test(f)) {
      console.error(`[MIGRATE] REJECTED invalid migration filename: ${f}`);
      process.exit(1);
    }
  }
  files.sort(); // lexicographic ascending — NNNN_ prefix ensures correct order
  return files;
}

// ─── Baseline Seeding ─────────────────────────────────────────────────────────

function seedBaseline(
  dbName: string,
  migrationFiles: string[],
  extraFlags: string[],
  isExplicit: boolean,
): void {
  const now = Date.now();
  let seeded = 0;

  for (const filename of migrationFiles) {
    // Validate filename before using it in any SQL string construction
    if (!FILENAME_RE.test(filename)) {
      console.error(`[MIGRATE] REJECTED invalid migration filename: ${filename}`);
      process.exit(1);
    }
    const filePath = join(MIGRATIONS_DIR, filename);
    const checksum = fileChecksum(filePath);
    const sql =
      `INSERT OR IGNORE INTO schema_migrations (filename, applied_at, checksum, status) ` +
      `VALUES ('${filename}', ${now}, '${checksum}', 'applied');`;

    const ok = runWranglerCommand(dbName, sql, extraFlags);
    if (!ok) {
      console.error(`[migrate] [FAIL] Failed to seed baseline entry for ${filename}`);
      process.exit(1);
    }
    console.log(`[SEED] ${filename}`);
    seeded++;
  }

  console.log(`[migrate] baseline seeded: ${seeded} files`);

  if (isExplicit) {
    // --seed-baseline flag: exit after seeding; operator can re-run to apply new migrations
    process.exit(0);
  }
  // Auto-seed (first run): continue to apply phase (return to caller)
}

// ─── Main ─────────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const target = parseArgs(process.argv.slice(2));
  const extraFlags = buildWranglerFlags(target);

  // Step 2: Print banner
  const mode = target.isRemote ? 'remote' : 'local';
  const env = target.envFlag ?? 'default';
  console.log(`[migrate] target=${target.dbName} mode=${mode} env=${env}`);

  // Step 3: Interactive confirmation for remote (production)
  if (target.isRemote) {
    const confirmed = await confirmProduction(target.dbName);
    if (!confirmed) {
      console.log('[migrate] aborted by user');
      process.exit(0);
    }
  }

  // Step 4: Ensure schema_migrations table exists
  // status column tracks pending vs applied to prevent double-apply on transient failure
  const createTableSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
  filename   TEXT    PRIMARY KEY,
  applied_at INTEGER NOT NULL,
  checksum   TEXT    NOT NULL,
  status     TEXT    NOT NULL DEFAULT 'applied'
);`;

  const tableOk = runWranglerCommand(target.dbName, createTableSQL, extraFlags);
  if (!tableOk) {
    console.error('[migrate] [FAIL] Could not create schema_migrations table');
    process.exit(1);
  }

  // Detect first run by counting rows
  type CountRow = { 'COUNT(*)': number };
  const countRows = runWranglerQuery<CountRow>(
    target.dbName,
    'SELECT COUNT(*) FROM schema_migrations',
    extraFlags,
  );
  const rowCount =
    countRows.length > 0 && countRows[0]['COUNT(*)'] !== undefined
      ? Number(countRows[0]['COUNT(*)'])
      : 0;

  const isFirstRun = rowCount === 0;
  const migrationFiles = getMigrationFiles();

  // Step 5: Baseline seeding
  if (target.seedBaseline) {
    // Explicit --seed-baseline: seed and exit
    seedBaseline(target.dbName, migrationFiles, extraFlags, true);
    return; // process.exit(0) called inside seedBaseline for explicit mode
  }

  if (isFirstRun) {
    // Auto-seed on first run, then continue to apply phase
    console.log('[migrate] First run detected — seeding baseline migrations as pre-applied...');
    seedBaseline(target.dbName, migrationFiles, extraFlags, false);
  }

  // Step 6: Apply phase — read current schema_migrations once.
  // WHERE status = 'applied' excludes pending rows (pre-inserted for crash recovery).
  // Without this filter, a crashed-mid-apply migration appears as already-applied and
  // is silently skipped forever — defeating the entire atomicity guarantee.
  const appliedRows = runWranglerQuery<MigrationRow>(
    target.dbName,
    "SELECT filename, checksum, status FROM schema_migrations WHERE status = 'applied'",
    extraFlags,
  );

  const appliedMap = new Map<string, string>();
  for (const row of appliedRows) {
    appliedMap.set(row.filename, row.checksum);
  }

  let applied = 0;
  let skipped = 0;

  for (const filename of migrationFiles) {
    const filePath = join(MIGRATIONS_DIR, filename);
    const checksum = fileChecksum(filePath);

    if (appliedMap.has(filename)) {
      const storedChecksum = appliedMap.get(filename)!;
      if (storedChecksum === checksum) {
        console.log(`[SKIP] ${filename} (already applied)`);
      } else {
        // Checksum mismatch — file was modified after application (Pitfall 5)
        console.warn(`[WARN] ${filename} checksum mismatch — file modified after application. Skipping.`);
      }
      skipped++;
      continue;
    }

    // Migration is pending
    if (target.dryRun) {
      console.log(`[DRY-RUN] would apply ${filename}`);
      continue;
    }

    console.log(`[APPLY] ${filename}`);

    // Pre-insert a pending row BEFORE applying the migration file.
    // If the process crashes after apply but before the UPDATE, the pending row
    // prevents the migration from being re-applied on the next run (OR IGNORE skips it).
    const now = Date.now();
    const pendingSQL =
      `INSERT OR IGNORE INTO schema_migrations (filename, applied_at, checksum, status) ` +
      `VALUES ('${filename}', ${now}, '${checksum}', 'pending');`;

    const pendingOk = runWranglerCommand(target.dbName, pendingSQL, extraFlags);
    if (!pendingOk) {
      console.error(`[MIGRATE] Failed to pre-insert pending row for ${filename}`);
      process.exit(1);
    }

    const applyOk = runWranglerApply(target.dbName, filePath, extraFlags);
    if (!applyOk) {
      console.error(`[FAIL] ${filename}`);
      // The pending row remains — prevents re-application on retry
      process.exit(1);
    }

    // Update status to 'applied' only after successful apply
    const appliedSQL =
      `UPDATE schema_migrations SET status = 'applied', applied_at = ${now} ` +
      `WHERE filename = '${filename}';`;

    const updateOk = runWranglerCommand(target.dbName, appliedSQL, extraFlags);
    if (!updateOk) {
      console.error(`[MIGRATE] Failed to mark ${filename} as applied`);
      process.exit(1);
    }

    applied++;
  }

  // Step 7: Print summary
  console.log(`[migrate] ${applied} migrations applied, ${skipped} skipped.`);
}

const isDirectInvocation =
  process.argv[1]?.endsWith('migrate.ts') || process.argv[1]?.endsWith('migrate.js');
if (isDirectInvocation) {
  main().catch((err: unknown) => {
    console.error('[migrate] Fatal error:', err);
    process.exit(1);
  });
}
