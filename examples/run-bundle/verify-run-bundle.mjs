// Verifies a run bundle offline: one file holding every signed record of one gateway
// session, in order. Also verifies a single cancellation record (the signed proof made
// when a key is paused or revoked): give it that file instead of a bundle.
//
//   node examples/run-bundle/verify-run-bundle.mjs <bundle.json | cancellation.json> [--keys <dir>]
//
// --keys  directory holding the public keys you trust, one `<kid>.pub` file (SPKI base64)
//         per key id. Default: this repository's public-keys/ directory.
//
// Nothing is fetched. A bundle is valid only when every record verifies against the key
// for its kid, every record names the bundle's key, session, owner, card fingerprint and
// scope, and the records carry the numbers 1, 2, ..., n in that order. So an edited,
// removed or moved record makes it fail. A valid bundle does not show that nothing
// happened after its last record (see docs/RUN-BUNDLE.md).
//
// Exit code: 0 valid, 1 not valid, 2 bad input.

import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { verifyCancellationLocally, verifyRunBundle } from '../../sdk/ts/dist/index.js';

const KID = /^k[0-9]+$/;

function parseArgs(argv) {
  const args = { file: undefined, keys: resolve(import.meta.dirname, '../../public-keys') };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--keys') args.keys = argv[++i];
    else if (args.file === undefined) args.file = argv[i];
  }
  return args;
}

function fail(message) {
  console.error(message);
  process.exit(2);
}

/** Reads `<dir>/<kid>.pub` for every kid the records name. A kid must look like k1, k2, ... */
function loadKeys(dir, bundle) {
  const keys = {};
  const signed = [
    ...(Array.isArray(bundle?.records) ? bundle.records : []),
    ...(Array.isArray(bundle?.cancellations) ? bundle.cancellations : []),
    ...(bundle?.payload ? [bundle] : []),
  ];
  const kids = new Set(signed.map((r) => r?.payload?.kid));
  for (const kid of kids) {
    if (typeof kid !== 'string' || !KID.test(kid)) continue; // reported as UNKNOWN_KID
    const file = join(dir, `${kid}.pub`);
    if (existsSync(file)) keys[kid] = readFileSync(file, 'utf8').trim();
  }
  return keys;
}

function describe(problem) {
  switch (problem.reason) {
    case 'RECORD_INVALID':
      return `record ${problem.index + 1}: does not verify (${problem.detail})`;
    case 'NO_SEQUENCE':
      return `record ${problem.index + 1}: carries no sequence number (made before record v3, or not numbered)`;
    case 'HEADER_MISMATCH':
      return `record ${problem.index + 1}: its signed ${problem.field} differs from the bundle's`;
    case 'DUPLICATE_SEQ':
      return `sequence number ${problem.seq} appears more than once`;
    case 'SEQUENCE_GAP':
      return `records missing: number${problem.missing.length > 1 ? 's' : ''} ${problem.missing.join(', ')}`;
    case 'OUT_OF_ORDER':
      return `record ${problem.index + 1}: out of order`;
    case 'CANCELLATION_INVALID':
      return `cancellation ${problem.index + 1}: does not verify (${problem.detail})`;
    case 'CANCELLATION_MISMATCH':
      return `record ${problem.index + 1}: points at a cancellation of another key`;
    default:
      return problem.reason;
  }
}

const args = parseArgs(process.argv.slice(2));
if (!args.file) fail('usage: verify-run-bundle.mjs <bundle.json> [--keys <dir>]');
let bundle;
try {
  bundle = JSON.parse(readFileSync(args.file, 'utf8'));
} catch (err) {
  fail(`Cannot read ${args.file}: ${err.message}`);
}
if (!existsSync(args.keys)) fail(`No key directory at ${args.keys}`);

// A single cancellation record rather than a bundle.
if (bundle?.payload?.type === 'cancellation') {
  const keys = loadKeys(args.keys, bundle);
  const kid = bundle.payload.kid;
  const trusted = typeof kid === 'string' && Object.hasOwn(keys, kid) ? keys[kid] : undefined;
  const check =
    trusted === undefined
      ? { valid: false, reason: 'UNKNOWN_KID' }
      : bundle.public_key !== undefined && bundle.public_key !== trusted
        ? { valid: false, reason: 'KEY_MISMATCH' }
        : await verifyCancellationLocally({ ...bundle, public_key: trusted }, { trustedPublicKey: trusted });
  if (check.valid) {
    const p = bundle.payload;
    console.log(`VALID: cancellation ${bundle.cancellation_id ?? '(no id given)'}`);
    console.log(`  ${p.action} of key ${p.key_id} at ${new Date(p.ts * 1000).toISOString()} by ${p.by}`);
    if (typeof p.skill === 'string') console.log(`  skill of that key: ${p.skill}`);
    console.log(
      `  keys issued under it then (${check.descendants.length}): ${check.descendants.join(', ') || '(none)'}`,
    );
    console.log('  keys issued under it later are refused too, through their parent chain');
    process.exitCode = 0;
  } else {
    console.log(`NOT VALID: ${check.reason}`);
    process.exitCode = 1;
  }
  process.exit();
}

const result = await verifyRunBundle(bundle, loadKeys(args.keys, bundle));
if (result.valid) {
  const s = result.summary;
  console.log(`VALID: ${s.count} records, numbered 1 to ${s.count}, none edited, removed or moved`);
  console.log(`  key:              ${s.keyId}`);
  console.log(`  owner:            ${s.owner ?? '(none)'}`);
  if (s.skill !== undefined) console.log(`  skill:            ${s.skill}`);
  console.log(`  card fingerprint: ${s.cardFingerprint ?? '(none)'}`);
  console.log(`  session:          ${s.sessionRef}`);
  console.log(`  from ${new Date(s.firstTs * 1000).toISOString()} to ${new Date(s.lastTs * 1000).toISOString()}`);
  console.log(`  forwarded ${s.allowed}, refused ${s.refused}`);
  if (s.cancellations > 0) console.log(`  cancellations carried and verified: ${s.cancellations}`);
  if (s.unresolvedCancellations.length > 0) {
    console.log(`  refusals point at cancellations not in the file: ${s.unresolvedCancellations.join(', ')}`);
  }
  console.log(
    s.scope === 'all'
      ? '  covers: every request of the session that passed the request-signature check'
      : '  covers: refusals only (the gateway did not record forwarded requests)',
  );
  console.log('  not shown: whether the session made requests after the last record');
  process.exitCode = 0;
} else {
  console.log(`NOT VALID: ${result.problems.length} problem${result.problems.length > 1 ? 's' : ''}`);
  for (const p of result.problems) console.log(`  - ${describe(p)}`);
  process.exitCode = 1;
}
