// Lists everything one key did, from its signed records alone.
//
//   node examples/local-quickstart/list-key-activity.mjs <records.jsonl> [--key <key_id>] [--trusted-key <spki>]
//
// <records.jsonl> holds one signed record per line: the `record` field of each gateway
// result (the quickstart demo writes .quickstart-records.jsonl). Every record is checked
// with its Ed25519 signature; nothing is fetched and no gateway is needed. A record that
// names the key but does not verify is listed as rejected and is never counted.
//
// --key          which key to list (optional when the file holds records for one key only)
// --trusted-key  SPKI base64 of the gateway key you trust; records signed with any other
//                key are rejected. Without it, each record is checked against the key it
//                carries, which proves it is intact but not who signed it.
//
// Exit code: 0 when every record for the key verified, 1 when any was rejected, 2 on bad input.

import { readFileSync } from 'node:fs';
import { listKeyActivity } from '../../sdk/ts/dist/index.js';

function parseArgs(argv) {
  const args = { file: undefined, key: undefined, trustedKey: undefined };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--key') args.key = argv[++i];
    else if (a === '--trusted-key') args.trustedKey = argv[++i];
    else if (args.file === undefined) args.file = a;
  }
  return args;
}

function readRecords(file) {
  const records = [];
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (line.trim() === '') continue;
    try {
      records.push(JSON.parse(line));
    } catch {
      records.push(null); // unreadable line: cannot name a key, so it is skipped
    }
  }
  return records;
}

function describe(p) {
  const when = new Date(p.ts * 1000).toISOString();
  const what = p.rule === null ? `status ${p.upstream_status ?? '-'}` : `rule ${p.rule}`;
  return `  ${when}  ${p.outcome.padEnd(19)} ${p.method.padEnd(6)} ${what.padEnd(32)} url_hash ${p.url_hash.slice(0, 12)}  request ${p.request_id || '-'}${typeof p.skill === 'string' ? `  skill ${p.skill}` : ''}`;
}

const args = parseArgs(process.argv.slice(2));
if (!args.file) {
  console.error('usage: list-key-activity.mjs <records.jsonl> [--key <key_id>] [--trusted-key <spki>]');
  process.exit(2);
}

const records = readRecords(args.file);
let keyId = args.key;
if (keyId === undefined) {
  const keys = [...new Set(records.map((r) => r?.payload?.key_id).filter((k) => typeof k === 'string'))];
  if (keys.length !== 1) {
    console.error(`The file names ${keys.length} keys; choose one with --key: ${keys.join(', ')}`);
    process.exit(2);
  }
  keyId = keys[0];
}

const activity = await listKeyActivity(records, keyId, { trustedPublicKey: args.trustedKey });
console.log(`Key ${keyId}: ${activity.records.length} verified, ${activity.rejected.length} rejected`);
if (args.trustedKey === undefined) {
  console.log('  (checked against the key in each record; pass --trusted-key to require the gateway key)');
}
for (const record of activity.records) console.log(describe(record.payload));
for (const { record, reason } of activity.rejected) {
  console.log(`  REJECTED (${reason})  request ${record?.payload?.request_id || '-'}`);
}
process.exitCode = activity.rejected.length > 0 ? 1 : 0;
