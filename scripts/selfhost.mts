// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Self-hosting helpers for a gateway deployed to your own Cloudflare account.
 * The full walkthrough is docs/DEPLOYMENT.md.
 *
 *   npm run selfhost:deploy
 *     Does a whole first deploy, and is safe to re-run: creates the D1 database, KV
 *     namespace and queues (reusing any that exist) and writes their IDs into
 *     wrangler.api.toml, generates the secrets if there are none, loads schema.sql into a
 *     new database, deploys the Worker, uploads the secrets, points DENIAL_KEY_URL at the
 *     Worker's own key, and checks /ready.
 *
 *   npm run selfhost:secrets
 *     Generates every secret the gateway needs into .selfhost/secrets.json (git-ignored,
 *     readable only by you) and writes the matching public key into wrangler.api.toml.
 *     Upload them with: npx wrangler secret bulk .selfhost/secrets.json -c wrangler.api.toml
 *
 *   npm run selfhost:key -- --name <name> [--allow host1,host2] [--credits <n>]
 *     Creates an API key in your deployed database, raises the balance to at least
 *     <n> credits (default 1,000,000), and writes the credential to
 *     .selfhost/<name>.credential (readable only by you). It is never printed.
 *
 * The key and secrets commands use the gateway's own code for encryption and SQL; nothing here talks to
 * the hosted Sphyr service.
 */

import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { buildKeyring, encryptHmacSecret, generateId, generateSigningSecret } from '../src/lib/crypto';
import { createUser, toMicro } from '../src/lib/db/credits';
import { updateKeyFlags } from '../src/lib/db/keys';
import { parseDestinationAllowlist } from '../src/lib/destination-allowlist';
import type { Env } from '../src/types';

const ROOT = resolve(import.meta.dirname, '..');
const CONFIG = resolve(ROOT, 'wrangler.api.toml');
const DIR = resolve(ROOT, '.selfhost');
const SECRETS = resolve(DIR, 'secrets.json');
const OPERATOR_USER_ID = 'selfhost-operator';
const DEFAULT_CREDITS = 1_000_000;
/** For settings the gateway validates but a gateway-only deployment never uses (console sign-in). */
const UNUSED = 'unused-on-a-gateway-only-deployment';

// ─── secrets ─────────────────────────────────────────────────────────────────

function b64(buf: Buffer): string {
  return buf.toString('base64');
}

function generateSecrets(): void {
  if (existsSync(SECRETS)) {
    console.error(`${SECRETS} already exists. Delete it first to generate new secrets (existing keys stop working).`);
    process.exit(1);
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const x = spki.subarray(spki.length - 32).toString('base64url');
  const hmacKey = b64(randomBytes(32));

  const secrets: Record<string, string> = {
    LOG_SALT: randomBytes(32).toString('hex'),
    ADMIN_KEY_ID: randomBytes(36).toString('base64url'),
    HMAC_KEY_V1: hmacKey,
    HMAC_CURRENT_VERSION: '1',
    // Same value as HMAC_KEY_V1: older code paths still read the legacy name directly.
    HMAC_ENCRYPTION_KEY: hmacKey,
    DENIAL_SIGNING_KEY: b64(pkcs8),
    GITHUB_CLIENT_ID: UNUSED,
    GITHUB_CLIENT_SECRET: UNUSED,
  };
  mkdirSync(DIR, { recursive: true, mode: 0o700 });
  writeFileSync(SECRETS, JSON.stringify(secrets, null, 2) + '\n', { mode: 0o600 });

  const toml = readFileSync(CONFIG, 'utf8')
    .replace(/^DENIAL_PUBLIC_KEY_X\s*=.*$/m, `DENIAL_PUBLIC_KEY_X = "${x}"`)
    .replace(/^DENIAL_PUBLIC_KEY_SPKI\s*=.*$/m, `DENIAL_PUBLIC_KEY_SPKI = "${b64(spki)}"`);
  writeFileSync(CONFIG, toml);

  console.log(`• wrote ${Object.keys(secrets).length} secrets to .selfhost/secrets.json (only you can read it)`);
  console.log('• wrote the matching public signing key into wrangler.api.toml');
}

// ─── deploy ──────────────────────────────────────────────────────────────────

const MIGRATION_FILE = /^[0-9]{4}_[a-z0-9_.-]+\.sql$/i;

/** Runs wrangler. Output is shown live unless captured. */
function wrangler(args: string[], capture = false): { ok: boolean; out: string; stdout: string } {
  const run = spawnSync('npx', ['--no', 'wrangler', ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: ['inherit', capture ? 'pipe' : 'inherit', capture ? 'pipe' : 'inherit'],
  });
  return { ok: run.status === 0, out: `${run.stdout ?? ''}${run.stderr ?? ''}`, stdout: run.stdout ?? '' };
}

function fail(message: string): never {
  console.error(`\n✗ ${message}`);
  process.exit(1);
}

/** Parses the JSON wrangler prints, ignoring any warning lines before it. `kv namespace list` prints JSON without the flag. */
function wranglerJson<T>(args: string[], flag = true): T {
  const { ok, out, stdout } = wrangler(flag ? [...args, '--json'] : args, true);
  const start = stdout.search(/^[[{]/m);
  if (!ok || start === -1) fail(`\`wrangler ${args.join(' ')}\` failed:\n${out}`);
  return JSON.parse(stdout.slice(start)) as T;
}

function tomlValue(toml: string, key: string): string | undefined {
  return new RegExp(`^\\s*${key}\\s*=\\s*"([^"]*)"`, 'm').exec(toml)?.[1];
}

/** Sets the first `key = "..."` at or after `from` (the top-level section comes first in the file). */
function setTomlValue(toml: string, key: string, value: string, from = 0): string {
  const re = new RegExp(`^(\\s*${key}\\s*=\\s*)"[^"]*"`, 'm');
  const head = toml.slice(0, from);
  const tail = toml.slice(from);
  if (!re.test(tail)) fail(`No ${key} in wrangler.api.toml`);
  return head + tail.replace(re, `$1"${value}"`);
}

function ensureDatabase(toml: string): string {
  const name = tomlValue(toml, 'database_name') ?? fail('No database_name in wrangler.api.toml');
  const find = (): string | undefined =>
    wranglerJson<Array<{ uuid: string; name: string }>>(['d1', 'list']).find((d) => d.name === name)?.uuid;
  let id = find();
  if (id) {
    console.log(`• D1 database ${name}: exists`);
  } else {
    if (!wrangler(['d1', 'create', name]).ok) fail(`Could not create the D1 database ${name}`);
    id = find() ?? fail(`Created ${name} but could not find it in \`wrangler d1 list\``);
    console.log(`• D1 database ${name}: created`);
  }
  return setTomlValue(toml, 'database_id', id);
}

function ensureKv(toml: string, worker: string): string {
  const title = `${worker}-sessions`;
  const find = (): string | undefined =>
    wranglerJson<Array<{ id: string; title: string }>>(['kv', 'namespace', 'list'], false).find((n) => n.title === title)?.id;
  let id = find();
  if (id) {
    console.log(`• KV namespace ${title}: exists`);
  } else {
    const created = wrangler(['kv', 'namespace', 'create', title], true);
    if (!created.ok) fail(`Could not create the KV namespace ${title}:\n${created.out}`);
    id = find() ?? /\b([0-9a-f]{32})\b/.exec(created.out)?.[1] ?? fail(`Created ${title} but could not read its ID`);
    console.log(`• KV namespace ${title}: created`);
  }
  const block = toml.indexOf('[[kv_namespaces]]');
  if (block === -1) fail('No [[kv_namespaces]] in wrangler.api.toml');
  return setTomlValue(toml, 'id', id, block);
}

function ensureQueues(toml: string): void {
  const names = new Set([...toml.matchAll(/^\s*(?:queue|dead_letter_queue)\s*=\s*"([^"]+)"/gm)].map((m) => m[1]));
  for (const name of names) {
    const created = wrangler(['queues', 'create', name], true);
    if (created.ok) console.log(`• queue ${name}: created`);
    else if (/already (exists|taken)/i.test(created.out)) console.log(`• queue ${name}: exists`);
    else fail(`Could not create the queue ${name}:\n${created.out}`);
  }
}

/** Loads schema.sql into a database that has no tables yet, and records every migration as applied. */
function ensureSchema(database: string): void {
  const rows = wranglerJson<Array<{ results?: unknown[] }>>([
    'd1',
    'execute',
    database,
    '--remote',
    '-c',
    CONFIG,
    "--command=SELECT name FROM sqlite_master WHERE type='table' AND name='users'",
  ]);
  if ((rows[0]?.results ?? []).length > 0) {
    console.log('• schema: already loaded (apply new migrations with `npm run migrate -- --remote`)');
    return;
  }
  const now = Date.now();
  const migrations = readdirSync(resolve(ROOT, 'migrations'))
    .filter((f) => MIGRATION_FILE.test(f))
    .sort();
  const seed = migrations.map((f) => {
    const sum = createHash('sha256')
      .update(readFileSync(resolve(ROOT, 'migrations', f)))
      .digest('hex');
    return `INSERT OR IGNORE INTO schema_migrations (filename, applied_at, checksum, status) VALUES ('${f}', ${now}, '${sum}', 'applied');`;
  });
  const sql = [
    readFileSync(resolve(ROOT, 'schema.sql'), 'utf8'),
    `CREATE TABLE IF NOT EXISTS schema_migrations (filename TEXT PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'applied');`,
    ...seed,
  ].join('\n');
  mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const file = resolve(DIR, 'schema-init.sql');
  writeFileSync(file, sql + '\n');
  try {
    const run = wrangler(['d1', 'execute', database, '--remote', '-c', CONFIG, `--file=${file}`, '-y'], true);
    if (!run.ok) fail(`Could not load schema.sql:\n${run.out}`);
  } finally {
    rmSync(file, { force: true });
  }
  console.log(`• schema: loaded schema.sql and recorded ${seed.length} migrations as applied`);
}

function deployWorker(): string {
  const run = wrangler(['deploy', '-c', CONFIG], true);
  if (!run.ok) fail(`Deploy failed:\n${run.out}`);
  const url = /https:\/\/[a-z0-9.-]+\.workers\.dev/i.exec(run.out)?.[0];
  if (!url) {
    fail(
      'Deployed, but no workers.dev URL was printed. Turn on a workers.dev subdomain for your account ' +
        '(Cloudflare dashboard → Workers & Pages), then run this again.',
    );
  }
  return url;
}

async function checkReady(url: string): Promise<boolean> {
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const res = await fetch(`${url}/ready`);
      if (res.ok) return true;
    } catch {
      /* not reachable yet */
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  return false;
}

async function deploy(): Promise<void> {
  const who = wrangler(['whoami'], true);
  if (!who.ok || /not authenticated/i.test(who.out))
    fail('Not signed in to Cloudflare. Run `npx wrangler login` first.');

  let toml = readFileSync(CONFIG, 'utf8');
  const worker = tomlValue(toml, 'name') ?? fail('No name in wrangler.api.toml');
  toml = ensureDatabase(toml);
  toml = ensureKv(toml, worker);
  writeFileSync(CONFIG, toml);
  ensureQueues(toml);

  if (existsSync(SECRETS)) console.log('• secrets: using .selfhost/secrets.json');
  else generateSecrets();

  ensureSchema(tomlValue(toml, 'database_name') as string);

  console.log('• deploying the Worker…');
  const url = deployWorker();
  const upload = wrangler(['secret', 'bulk', SECRETS, '-c', CONFIG], true);
  if (!upload.ok) fail(`Could not upload the secrets:\n${upload.out}`);
  console.log('• secrets: uploaded');

  const keyUrl = `${url}/.well-known/sphyr-signing-key.json`;
  toml = readFileSync(CONFIG, 'utf8');
  if (tomlValue(toml, 'DENIAL_KEY_URL') !== keyUrl) {
    writeFileSync(CONFIG, setTomlValue(toml, 'DENIAL_KEY_URL', keyUrl));
    console.log('• DENIAL_KEY_URL: set to this Worker; deploying again…');
    deployWorker();
  }

  const ready = await checkReady(url);
  console.log(
    ready
      ? `\n✓ Gateway running at ${url}`
      : `\n! Deployed to ${url}, but /ready did not answer 200. See \`npm run tail\`.`,
  );
  if (/@sphyr\.io"/.test(toml)) {
    console.log(
      '  Set SUPPORT_EMAIL, SECURITY_EMAIL, LEGAL_EMAIL, WEBSITE_URL and CONSOLE_URL in wrangler.api.toml to your own, then run this again.',
    );
  }
  console.log('\nNext, create a key and try it:');
  console.log('  npm run selfhost:key -- --name my-agent --allow example.com');
  console.log(
    `  SPHYR_GATEWAY=${url} SPHYR_CREDENTIAL_FILE=.selfhost/my-agent.credential node examples/local-quickstart/demo.mjs`,
  );
  if (!ready) process.exit(1);
}

// ─── key ─────────────────────────────────────────────────────────────────────

type Param = string | number | null | undefined;

/** Writes a bound statement as one SQL line, so the gateway's own statements can run through `wrangler d1 execute`. */
function renderSql(sql: string, params: Param[]): string {
  const literal = (v: Param): string =>
    v === null || v === undefined ? 'NULL' : typeof v === 'number' ? String(v) : `'${String(v).replace(/'/g, "''")}'`;
  let next = 0;
  const body = sql.replace(/\?(\d+)?/g, (_m, n: string | undefined) => literal(params[n ? Number(n) - 1 : next++]));
  return body.trim().replace(/;?$/, ';');
}

/** A stand-in D1 binding that records statements instead of running them. */
function recordingDb(out: string[]): D1Database {
  const statement = (sql: string, params: Param[] = []): unknown => ({
    sql,
    params,
    bind: (...p: Param[]) => statement(sql, p),
    run: () => {
      out.push(renderSql(sql, params));
      return Promise.resolve({ meta: {} });
    },
  });
  return {
    prepare: (sql: string) => statement(sql),
    batch: (stmts: Array<{ sql: string; params: Param[] }>) => {
      for (const s of stmts) out.push(renderSql(s.sql, s.params));
      return Promise.resolve(stmts.map(() => ({ meta: {} })));
    },
  } as unknown as D1Database;
}

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

function databaseName(): string {
  const m = /^\s*database_name\s*=\s*"([^"]+)"/m.exec(readFileSync(CONFIG, 'utf8'));
  if (!m) throw new Error('No database_name in wrangler.api.toml');
  return m[1];
}

async function createKey(): Promise<void> {
  const name = arg('name');
  if (!name || !/^[a-z0-9-]{1,40}$/.test(name)) {
    console.error('Usage: npm run selfhost:key -- --name <name> [--allow host1,host2] [--credits <n>]');
    console.error('The name uses lowercase letters, digits and hyphens.');
    process.exit(1);
  }
  if (!existsSync(SECRETS)) {
    console.error('No .selfhost/secrets.json. Run `npm run selfhost:secrets` first.');
    process.exit(1);
  }
  const credits = Number(arg('credits') ?? DEFAULT_CREDITS);
  if (!Number.isSafeInteger(credits) || credits < 0) {
    console.error('--credits must be a whole number, 0 or more.');
    process.exit(1);
  }
  const secrets = JSON.parse(readFileSync(SECRETS, 'utf8')) as Env;

  const out: string[] = [];
  const db = recordingDb(out);
  const now = Date.now();
  await createUser(db, { id: OPERATOR_USER_ID });
  out.push(
    renderSql('UPDATE credit_balances SET balance = MAX(balance, ?), updated_at = ? WHERE user_id = ?', [
      toMicro(credits),
      now,
      OPERATOR_USER_ID,
    ]),
  );
  // The gateway will not start without a decoy domain. The value is random and never resolves.
  out.push(
    renderSql(
      `INSERT OR IGNORE INTO system_config (key, value, updated_by, updated_at) VALUES ('honeytoken_domain', ?, 'selfhost', ?)`,
      [`decoy-${randomBytes(8).toString('hex')}.invalid`, now],
    ),
  );

  const keyId = generateId();
  const signingSecret = generateSigningSecret();
  const encrypted = await encryptHmacSecret(signingSecret, buildKeyring(secrets));
  out.push(
    renderSql('INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?, ?)', [
      keyId,
      OPERATOR_USER_ID,
      name,
      encrypted,
      now,
    ]),
  );

  const allow = arg('allow');
  if (allow) {
    const parsed = parseDestinationAllowlist(
      allow
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean),
    );
    if (!parsed.ok) {
      console.error(parsed.error);
      process.exit(1);
    }
    const flags = await updateKeyFlags(
      db,
      keyId,
      { destination_allowlist: JSON.stringify(parsed.entries), destination_allowlist_mode: 'ENFORCE' },
      'selfhost',
    );
    if (flags === null) throw new Error('Could not build the key-flags statement');
    await flags.run();
  }

  mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const sqlFile = resolve(DIR, `key-${keyId}.sql`);
  writeFileSync(sqlFile, out.join('\n') + '\n', { mode: 0o600 });
  try {
    const run = spawnSync(
      'npx',
      ['--no', 'wrangler', 'd1', 'execute', databaseName(), '--remote', '-c', CONFIG, `--file=${sqlFile}`, '-y'],
      { stdio: ['ignore', 'ignore', 'inherit'], cwd: ROOT },
    );
    if (run.status !== 0) throw new Error('wrangler d1 execute failed; no key was created');
  } finally {
    rmSync(sqlFile, { force: true });
  }

  const credentialFile = resolve(DIR, `${name}.credential`);
  writeFileSync(credentialFile, `SPHYR_CREDENTIAL=sphyr_v1_${keyId}.${signingSecret}\n`, { mode: 0o600 });
  console.log(
    `• created key ${keyId} (${credits.toLocaleString('en-US')} credits${allow ? `; allowlist: ${allow}` : ''})`,
  );
  console.log(`• wrote the credential to .selfhost/${name}.credential (only you can read it; it is not shown again)`);
}

// ─── main ────────────────────────────────────────────────────────────────────

const command = process.argv[2];
if (command === 'deploy') {
  await deploy();
} else if (command === 'secrets') {
  generateSecrets();
  console.log('\nNext: npx wrangler secret bulk .selfhost/secrets.json -c wrangler.api.toml');
} else if (command === 'key') {
  await createKey();
} else {
  console.error('Usage: tsx scripts/selfhost.mts <deploy|secrets|key> [options]   (see docs/DEPLOYMENT.md)');
  process.exit(1);
}
