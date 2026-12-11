/**
 * Local quickstart: one command from a fresh clone to a gateway you can call.
 *
 *   npm run quickstart
 *
 * What it does, all on this machine and nothing else:
 *   1. Writes `.dev.vars` with freshly generated development secrets (never overwrites one).
 *   2. Applies `schema.sql` to the local D1 database that `npm run dev` uses.
 *   3. Creates a local user and an API key with a destination allowlist in ENFORCE mode.
 *   4. Writes the credential to `.quickstart.env` for `examples/local-quickstart/demo.mjs`.
 *
 * Nothing here talks to the hosted Sphyr service, GitHub or Cloudflare. The secrets are
 * random values for local development; do not reuse them for a deployment.
 */

import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { getPlatformProxy } from 'wrangler';
import { REQUIRED_CONFIG } from '../src/lib/validate-config';
import { buildKeyring, encryptHmacSecret, generateId, generateSigningSecret } from '../src/lib/crypto';
import { createUser } from '../src/lib/db/credits';
import { updateKeyFlags } from '../src/lib/db/keys';
import { parseDestinationAllowlist } from '../src/lib/destination-allowlist';
import type { Env } from '../src/types';

const ROOT = resolve(import.meta.dirname, '..');
const CONFIG = 'wrangler.api.toml';
const DEV_VARS = resolve(ROOT, '.dev.vars');
const CREDENTIAL_FILE = resolve(ROOT, '.quickstart.env');
const LOCAL_STATE = resolve(ROOT, '.wrangler/state');
const DB_NAME = 'agent_guard_db';

const LOCAL_USER_ID = 'local-quickstart-user';
const LOCAL_KEY_NAME = 'local-quickstart';
/** The demo's allowed destination. Everything else is blocked by the allowlist. */
const ALLOWED_HOSTS = ['example.com'];
/** A dev value for settings the local gateway validates but never uses (GitHub OAuth, analytics API). */
const UNUSED = 'local-dev-unused-0000000000000000000000000000';

function randomBase64(bytes: number): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString('base64');
}

function randomHex(bytes: number): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString('hex');
}

/** Generates the Ed25519 keypair the gateway signs denial receipts with. */
async function generateDenialKeypair(): Promise<Record<string, string>> {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
  const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
  const jwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  return {
    DENIAL_SIGNING_KEY: Buffer.from(pkcs8).toString('base64'),
    DENIAL_PUBLIC_KEY_SPKI: Buffer.from(spki).toString('base64'),
    DENIAL_PUBLIC_KEY_X: jwk.x ?? '',
  };
}

/**
 * Builds the local secrets. Every key the gateway requires at startup (REQUIRED_CONFIG)
 * gets a value, so a new required setting cannot silently break the quickstart.
 */
async function buildDevVars(): Promise<Record<string, string>> {
  const generated: Record<string, string> = {
    ...(await generateDenialKeypair()),
    LOG_SALT: randomHex(32),
    ADMIN_KEY_ID: randomHex(32),
    HMAC_KEY_V1: randomBase64(32),
    HMAC_CURRENT_VERSION: '1',
    // Receipts carry a URL where the signing key is archived. A key generated on this
    // machine is archived nowhere, so say so rather than point at a published key.
    DENIAL_KEY_URL: 'https://local-development.invalid/signing-key-not-archived',
    // Forwarded requests get a signed record too, so the demo can show one for each request.
    RECEIPTS_FOR_ALLOWED: 'true',
  };
  // The legacy name must carry the same key as version 1 of the keyring.
  generated.HMAC_ENCRYPTION_KEY = generated.HMAC_KEY_V1!;
  for (const { key } of REQUIRED_CONFIG) {
    if (key in generated) continue;
    // Identifier-shaped settings are format-checked at startup; give them a well-formed dummy.
    generated[key] = key.endsWith('_PRICE_ID') ? 'price_localdevunused' : UNUSED;
  }
  return generated;
}

async function ensureDevVars(): Promise<void> {
  if (existsSync(DEV_VARS)) {
    // Not a secret: add the setting to a .dev.vars written before it existed, keep the rest.
    const current = readFileSync(DEV_VARS, 'utf8');
    if (!/^RECEIPTS_FOR_ALLOWED=/m.test(current)) {
      appendFileSync(DEV_VARS, `${current.endsWith('\n') ? '' : '\n'}RECEIPTS_FOR_ALLOWED="true"\n`);
      console.log('• .dev.vars already exists; added RECEIPTS_FOR_ALLOWED="true" and left the rest as it is');
      return;
    }
    console.log('• .dev.vars already exists; leaving it as it is');
    return;
  }
  // New secrets cannot read state written under old ones (the gateway refuses to start
  // when its log salt changes, and stored key secrets would not decrypt). Move any
  // earlier local state aside rather than delete it.
  if (existsSync(LOCAL_STATE)) {
    const aside = `${LOCAL_STATE}.before-${Date.now()}`;
    renameSync(LOCAL_STATE, aside);
    console.log(`• moved earlier local state to ${aside.slice(ROOT.length + 1)} (it was written under other secrets)`);
  }
  const vars = await buildDevVars();
  const body =
    '# Generated by `npm run quickstart`. Local development secrets only; never deploy these.\n' +
    Object.entries(vars)
      .map(([k, v]) => `${k}="${v}"`)
      .join('\n') +
    '\n';
  writeFileSync(DEV_VARS, body, { mode: 0o600 });
  console.log('• wrote .dev.vars with generated development secrets');
}

function applySchema(): void {
  const result = spawnSync(
    'npx',
    ['--no', 'wrangler', 'd1', 'execute', DB_NAME, '--local', '-c', CONFIG, '--file=schema.sql'],
    { cwd: ROOT, encoding: 'utf8' },
  );
  if (result.status !== 0) {
    console.error(result.stdout, result.stderr);
    throw new Error('Could not apply schema.sql to the local database');
  }
  console.log('• applied schema.sql to the local database');
}

/**
 * Seeds the one row the gateway refuses to start without: the decoy ("honeytoken")
 * domain. A request to that host marks the calling key as compromised, so the value
 * is random and uses a top-level domain that never resolves.
 */
async function seedDecoyDomain(env: Env): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT OR IGNORE INTO system_config (key, value, updated_by, updated_at) VALUES ('honeytoken_domain', ?, 'local-quickstart', ?)`,
  )
    .bind(`decoy-${randomHex(8)}.invalid`, now)
    .run();
  // The gateway caches a missing value for a minute; clear it so a restart is not needed.
  await env.SESSIONS.delete('config:honeytoken_domain');
  console.log('• seeded the decoy domain setting');
}

/** Creates the local user and key, replacing any key from an earlier run. */
async function mintLocalKey(env: Env): Promise<string> {
  await createUser(env.DB, { id: LOCAL_USER_ID });
  await env.DB.prepare('DELETE FROM console_keys WHERE user_id = ? AND name = ?')
    .bind(LOCAL_USER_ID, LOCAL_KEY_NAME)
    .run();

  const keyId = generateId();
  const signingSecret = generateSigningSecret();
  const encrypted = await encryptHmacSecret(signingSecret, buildKeyring(env));
  await env.DB.prepare(
    'INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?, ?)',
  )
    .bind(keyId, LOCAL_USER_ID, LOCAL_KEY_NAME, encrypted, Date.now())
    .run();

  const allowlist = parseDestinationAllowlist(ALLOWED_HOSTS);
  if (!allowlist.ok) throw new Error(`Invalid quickstart allowlist: ${allowlist.error}`);
  const flags = await updateKeyFlags(
    env.DB,
    keyId,
    { destination_allowlist: JSON.stringify(allowlist.entries), destination_allowlist_mode: 'ENFORCE' },
    'local-quickstart',
  );
  if (flags === null) throw new Error('Could not build the key-flags statement');
  await flags.run();

  console.log(`• created key ${keyId} (allowlist: ${ALLOWED_HOSTS.join(', ')}; mode: ENFORCE)`);
  return `sphyr_v1_${keyId}.${signingSecret}`;
}

async function main(): Promise<void> {
  await ensureDevVars();
  applySchema();

  const proxy = await getPlatformProxy<Env>({ configPath: resolve(ROOT, CONFIG) });
  try {
    await seedDecoyDomain(proxy.env);
    const credential = await mintLocalKey(proxy.env);
    writeFileSync(CREDENTIAL_FILE, `SPHYR_CREDENTIAL=${credential}\n`, { mode: 0o600 });
  } finally {
    await proxy.dispose();
  }

  console.log('• wrote the credential to .quickstart.env (local only, git-ignored)\n');
  console.log('Next:');
  console.log('  1. npm run dev                                  # start the gateway on http://127.0.0.1:8787');
  console.log('  2. node examples/local-quickstart/demo.mjs      # in a second terminal');
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  if (existsSync(DEV_VARS) && !readFileSync(DEV_VARS, 'utf8').includes('HMAC_KEY_V1')) {
    console.error('Your existing .dev.vars has no HMAC_KEY_V1. Remove it and run `npm run quickstart` again.');
  }
  process.exit(1);
});
