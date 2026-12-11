// Local quickstart demo. Run after `npm run quickstart` and `npm run dev`:
//
//   node examples/local-quickstart/demo.mjs
//
// It sends two requests through the gateway on this machine, using the key that
// `npm run quickstart` created (allowlist: example.com, mode: ENFORCE):
//   1. to example.com          -> on the allowlist, forwarded
//   2. to not-on-the-list.test -> blocked, with a signed denial receipt
// It checks the receipt's signature against the gateway's published key, checks the
// signed record each request got (forwarded or refused), appends the records to
// .quickstart-records.jsonl, and lists everything the key did from those records alone.
// Last, it writes this run's records as one bundle (.quickstart-run.json) and verifies it
// offline with examples/run-bundle/verify-run-bundle.mjs.

import { spawnSync } from 'node:child_process';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  SphyrClient,
  SphyrError,
  buildRunBundle,
  listKeyActivity,
  verifyDenialProofLocally,
  verifyRecordLocally,
} from '../../sdk/ts/dist/index.js';

const ROOT = resolve(import.meta.dirname, '../..');
const GATEWAY = process.env.SPHYR_GATEWAY ?? 'http://127.0.0.1:8787';
const RECORDS_FILE = resolve(ROOT, '.quickstart-records.jsonl');
const BUNDLE_FILE = resolve(ROOT, '.quickstart-run.json');
// The local gateway's key is not in public-keys/ (that holds the hosted service's keys), so
// the demo files it here, in the same layout, for the offline check.
const KEYS_DIR = resolve(ROOT, '.quickstart-keys');

function readCredential() {
  try {
    // SPHYR_CREDENTIAL_FILE points at a credential from `npm run selfhost:key`.
    const file = process.env.SPHYR_CREDENTIAL_FILE ?? '.quickstart.env';
    const line = readFileSync(resolve(ROOT, file), 'utf8')
      .split('\n')
      .find((l) => l.startsWith('SPHYR_CREDENTIAL='));
    if (line) return line.slice('SPHYR_CREDENTIAL='.length).trim();
  } catch {
    /* fall through to the error below */
  }
  console.error(
    process.env.SPHYR_CREDENTIAL_FILE
      ? `No credential in ${process.env.SPHYR_CREDENTIAL_FILE}. Create one with \`npm run selfhost:key\`.`
      : 'No .quickstart.env found. Run `npm run quickstart` first.',
  );
  process.exit(1);
}

// Codes that mean "the gateway could not reach the internet", not "policy said no".
const NETWORK_CODES = new Set(['DNS_FAILED', 'UPSTREAM_ERROR']);
const STRICT = process.env.QUICKSTART_STRICT === '1';

async function attempt(client, label, url) {
  process.stdout.write(`\n${label}\n  GET ${url}\n`);
  try {
    const result = await client.call({ url, mthd: 'GET' });
    const status = typeof result?.status === 'number' ? ` (upstream status ${result.status})` : '';
    console.log(`  -> forwarded${status}`);
    return { error: null, record: result?.record };
  } catch (err) {
    if (!(err instanceof SphyrError)) throw err;
    console.log(`  -> ${NETWORK_CODES.has(err.code) ? 'not forwarded' : 'blocked'}: ${err.code}`);
    return { error: err, record: err.record };
  }
}

/** An Ed25519 SPKI ends with the 32 raw key bytes, which the gateway publishes as the JWK `x` value. */
function isPublishedKey(spki, published) {
  return typeof spki === 'string' && Buffer.from(spki, 'base64').subarray(-32).toString('base64url') === published.x;
}

/** Checks one request's signed record against the gateway's published key and keeps it. */
async function checkRecord(record, published) {
  if (!record) {
    console.log('  record:     none (set RECEIPTS_FOR_ALLOWED="true" in .dev.vars for forwarded requests)');
    return false;
  }
  const check = isPublishedKey(record.public_key, published)
    ? await verifyRecordLocally(record, { trustedPublicKey: record.public_key })
    : { valid: false, reason: 'KEY_MISMATCH' };
  const p = record.payload;
  const detail = p.rule === null ? `upstream status ${p.upstream_status}` : `rule ${p.rule}`;
  console.log(`  record:     ${p.outcome}, ${detail}, key ${p.key_id}`);
  console.log(`  signature:  ${check.valid ? 'valid against the gateway key' : `INVALID (${check.reason})`}`);
  if (check.valid) appendFileSync(RECORDS_FILE, JSON.stringify(record) + '\n', { mode: 0o600 });
  return check.valid;
}

const client = new SphyrClient({ credential: readCredential(), mcpUrl: `${GATEWAY}/mcp` });

try {
  const published = await (await fetch(`${GATEWAY}/.well-known/sphyr-signing-key.json`)).json();

  const first = await attempt(client, '1. A destination on the allowlist', 'https://example.com/');
  const allowed = first.error;
  if (allowed && NETWORK_CODES.has(allowed.code)) {
    console.log('     (the allowlist let it through; the gateway then could not reach the internet from this machine)');
  }
  if (allowed && (STRICT || !NETWORK_CODES.has(allowed.code))) process.exitCode = 1;
  if (!(await checkRecord(first.record, published))) process.exitCode = 1;

  const second = await attempt(
    client,
    '2. A destination that is not on the allowlist',
    'https://not-on-the-list.test/',
  );
  const denial = second.error;

  if (!denial?.denialProof) {
    console.error('\nExpected request 2 to be blocked with a signed receipt, and it was not.');
    process.exitCode = 1;
  } else {
    if (!(await checkRecord(second.record, published))) process.exitCode = 1;
    const receiptKey = Buffer.from(denial.denialProof.publicKey, 'base64').subarray(-32).toString('base64url');
    const check =
      receiptKey === published.x
        ? await verifyDenialProofLocally(denial.denialProof)
        : { valid: false, reason: 'KEY_MISMATCH' };
    console.log('\n3. The denial receipt');
    console.log(`  reason:     ${denial.denialProof.payload.block_reason}`);
    console.log(`  request id: ${denial.denialProof.payload.request_id}`);
    console.log(`  signature:  ${check.valid ? 'valid against the gateway key' : `INVALID (${check.reason})`}`);
    if (!check.valid) process.exitCode = 1;
  }

  // 4. Everything this key did, from the records alone (no gateway, no log database).
  const keyId = (second.record ?? first.record)?.payload?.key_id;
  if (keyId) {
    const lines = readFileSync(RECORDS_FILE, 'utf8').split('\n').filter(Boolean);
    const trusted = (second.record ?? first.record).public_key;
    const activity = await listKeyActivity(
      lines.map((l) => JSON.parse(l)),
      keyId,
      { trustedPublicKey: trusted },
    );
    console.log(`\n4. Everything key ${keyId} did, from its records (${RECORDS_FILE.slice(ROOT.length + 1)})`);
    for (const r of activity.records) {
      const p = r.payload;
      const what = p.rule === null ? `upstream status ${p.upstream_status}` : `rule ${p.rule}`;
      console.log(`  ${new Date(p.ts * 1000).toISOString()}  ${p.outcome.padEnd(8)} ${p.method} ${what}`);
    }
    console.log('  (also: node examples/local-quickstart/list-key-activity.mjs .quickstart-records.jsonl)');
  }

  // 5. This run as one file, verified offline against the key directory alone.
  const runRecords = [first.record, second.record].filter((r) => r?.payload?.session_ref);
  if (runRecords.length > 0) {
    const bundle = buildRunBundle(runRecords);
    writeFileSync(BUNDLE_FILE, JSON.stringify(bundle, null, 2) + '\n', { mode: 0o600 });
    mkdirSync(KEYS_DIR, { recursive: true });
    writeFileSync(resolve(KEYS_DIR, 'k1.pub'), `${runRecords[0].public_key}\n`);
    console.log(`\n5. This run as one file (${BUNDLE_FILE.slice(ROOT.length + 1)}), verified offline`);
    const verifier = resolve(ROOT, 'examples/run-bundle/verify-run-bundle.mjs');
    const out = spawnSync(process.execPath, [verifier, BUNDLE_FILE, '--keys', KEYS_DIR], { encoding: 'utf8' });
    process.stdout.write(out.stdout.replace(/^/gm, '  '));
    if (out.status !== 0) process.exitCode = 1;
    console.log('  (node examples/run-bundle/verify-run-bundle.mjs .quickstart-run.json --keys .quickstart-keys)');
  }
} finally {
  await client.close?.();
}
