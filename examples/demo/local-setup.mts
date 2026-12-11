// Local setup for the two-minute demo (run-demo.mjs runs this; you do not need to).
//
//   npx tsx examples/demo/local-setup.mts keys <run-id> <spend-cap-credits>
//   npx tsx examples/demo/local-setup.mts seed-dns <hostname> <public-ip>
//   npx tsx examples/demo/local-setup.mts unseed-dns <hostname>
//
// It writes to the LOCAL database and cache only, with `wrangler d1 execute --local` and
// `wrangler kv key put --local`, the same stores `npm run quickstart` fills (the console route
// that creates keys needs a GitHub login, which a local gateway has not). It deliberately does
// not start a Workers runtime of its own: that would unhook the running gateway from the admin
// endpoint. Everything else the demo does goes through the gateway or the admin endpoint.
//
//   keys      creates a user and three keys (a parent and two children, not yet linked) and
//             puts the destination allowlist and the spend cap on the parent. The children are
//             linked and narrowed afterwards through the admin tool `admin_set_key_lineage`.
//             Prints one JSON line with each key's id and credential. The demo reads it from a
//             pipe and never prints a credential.
//   seed-dns  puts one hostname -> address entry in the gateway's DNS cache. Only used when the
//             machine has no internet, so that a request can get as far as the budget check.
//   unseed-dns removes that entry again (the demo does, so later requests are not affected).

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { buildKeyring, encryptHmacSecret, generateId, generateSigningSecret, saltedHash } from '../../src/lib/crypto';
import { parseDestinationAllowlist } from '../../src/lib/destination-allowlist';
import type { Env } from '../../src/types';

const ROOT = resolve(import.meta.dirname, '../..');
const CONFIG = 'wrangler.api.toml';
const DB_NAME = 'agent_guard_db';
const DEMO_USER_ID = 'local-demo-user';
/** The hosts the parent may reach. Each skill gets one of them, through its child key. */
const PARENT_HOSTS = ['example.com', 'example.org'];
/** What a signup bonus and a request cost, in microcents (src/lib/constants.ts: 1 credit = 200). */
const MICROCENTS_PER_CREDIT = 200;
const SIGNUP_BONUS_CREDITS = 1000;

type MintedKey = { role: string; key_id: string; credential: string; row: string };

/** Reads .dev.vars (KEY="value" lines) into the few settings the key helpers read. */
function readDevVars(): Env {
  const vars: Record<string, string> = {};
  for (const line of readFileSync(resolve(ROOT, '.dev.vars'), 'utf8').split('\n')) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*"?([^"\n]*)"?\s*$/.exec(line);
    if (m) vars[m[1]!] = m[2]!;
  }
  return vars as unknown as Env;
}

const q = (s: string): string => `'${s.replace(/'/g, "''")}'`;

async function mintKey(env: Env, name: string, role: string): Promise<MintedKey> {
  const keyId = generateId();
  const signingSecret = generateSigningSecret();
  const encrypted = await encryptHmacSecret(signingSecret, buildKeyring(env));
  const row =
    `INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) ` +
    `VALUES (${q(keyId)}, ${q(DEMO_USER_ID)}, ${q(name)}, ${q(encrypted)}, ${Date.now()});`;
  return { role, key_id: keyId, credential: `sphyr_v1_${keyId}.${signingSecret}`, row };
}

function runWrangler(args: string[]): void {
  const result = spawnSync('npx', ['--no', 'wrangler', ...args], { cwd: ROOT, encoding: 'utf8' });
  if (result.status !== 0) {
    process.stderr.write(result.stdout + result.stderr);
    throw new Error(`wrangler ${args[0]} ${args[1]} failed`);
  }
}

function executeSql(statements: string[]): void {
  const dir = mkdtempSync(join(tmpdir(), 'sphyr-demo-'));
  try {
    const file = join(dir, 'setup.sql');
    writeFileSync(file, statements.join('\n') + '\n', { mode: 0o600 });
    runWrangler(['d1', 'execute', DB_NAME, '--local', '-c', CONFIG, `--file=${file}`]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function makeKeys(env: Env, runId: string, capCredits: number): Promise<void> {
  if (!Number.isFinite(capCredits) || capCredits < 0)
    throw new Error('spend cap must be a number of credits, 0 or more');
  const parent = await mintKey(env, `demo-${runId}-parent`, 'parent');
  const skillA = await mintKey(env, `demo-${runId}-skill-a`, 'skill_a');
  const skillB = await mintKey(env, `demo-${runId}-skill-b`, 'skill_b');
  const allowlist = parseDestinationAllowlist(PARENT_HOSTS);
  if (!allowlist.ok) throw new Error(`Invalid demo allowlist: ${allowlist.error}`);

  const now = Date.now();
  const bonus = SIGNUP_BONUS_CREDITS * MICROCENTS_PER_CREDIT;
  executeSql([
    // The user and its wallet, as createUser() makes them (signup bonus included). A second run
    // finds them there and leaves them as they are.
    `INSERT OR IGNORE INTO users (id, stripe_id, status, tier, created_at, updated_at) VALUES (${q(DEMO_USER_ID)}, NULL, 'active', 'free', ${now}, ${now});`,
    `INSERT OR IGNORE INTO credit_balances (user_id, balance, updated_at) VALUES (${q(DEMO_USER_ID)}, ${bonus}, ${now});`,
    `INSERT INTO credit_purchases (id, user_id, source, amount_microcents, balance_remaining_microcents, purchased_at, expires_at, created_at)
       SELECT ${q(generateId())}, ${q(DEMO_USER_ID)}, 'signup_bonus', ${bonus}, ${bonus}, ${now}, ${now + 365 * 86_400_000}, ${now}
       WHERE NOT EXISTS (SELECT 1 FROM credit_purchases WHERE user_id = ${q(DEMO_USER_ID)});`,
    parent.row,
    skillA.row,
    skillB.row,
    `INSERT INTO key_flags (key_id, spend_limit_credits, destination_allowlist, destination_allowlist_mode, updated_at, updated_by)
       VALUES (${q(parent.key_id)}, ${Math.round(capCredits * MICROCENTS_PER_CREDIT)}, ${q(JSON.stringify(allowlist.entries))}, 'ENFORCE', ${now}, 'local-demo');`,
  ]);

  const strip = ({ role, key_id, credential }: MintedKey) => ({ role, key_id, credential });
  process.stdout.write(JSON.stringify({ user_id: DEMO_USER_ID, keys: [parent, skillA, skillB].map(strip) }) + '\n');
}

async function seedDns(env: Env, hostname: string, ip: string): Promise<void> {
  if (!env.LOG_SALT) throw new Error('LOG_SALT is not set; run `npm run quickstart` first.');
  const cacheKey = `dns:${await saltedHash(hostname, env.LOG_SALT, 'dns')}`;
  runWrangler(['kv', 'key', 'put', '--local', '--binding', 'SESSIONS', '-c', CONFIG, '--ttl', '300', cacheKey, ip]);
  process.stdout.write(JSON.stringify({ seeded: hostname }) + '\n');
}

async function unseedDns(env: Env, hostname: string): Promise<void> {
  if (!env.LOG_SALT) throw new Error('LOG_SALT is not set; run `npm run quickstart` first.');
  const cacheKey = `dns:${await saltedHash(hostname, env.LOG_SALT, 'dns')}`;
  runWrangler(['kv', 'key', 'delete', '--local', '--binding', 'SESSIONS', '-c', CONFIG, cacheKey]);
  process.stdout.write(JSON.stringify({ unseeded: hostname }) + '\n');
}

async function main(): Promise<void> {
  const [command, a, b] = process.argv.slice(2);
  const env = readDevVars();
  if (command === 'keys' && a && b !== undefined) await makeKeys(env, a, Number(b));
  else if (command === 'seed-dns' && a && b) await seedDns(env, a, b);
  else if (command === 'unseed-dns' && a) await unseedDns(env, a);
  else
    throw new Error(
      'usage: local-setup.mts keys <run-id> <cap-credits> | seed-dns <hostname> <ip> | unseed-dns <hostname>',
    );
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
