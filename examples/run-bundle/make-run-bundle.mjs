// Builds a run bundle from records a client collected: one JSON file holding every signed
// record of one gateway session, in order.
//
//   node examples/run-bundle/make-run-bundle.mjs <records.jsonl> [--session <session_ref>] [--out <bundle.json>]
//
// <records.jsonl> holds one record per line: the `record` field of each gateway result (the
// quickstart demo writes .quickstart-records.jsonl). --session picks the session when the
// file holds more than one. A line holding a signed cancellation (what the admin pause or
// revoke returned, or admin_get_cancellations) is added to the bundle when one of the
// session's records points at it. Without --out the bundle is printed. The bundle is not signed:
// its records are. Check it with verify-run-bundle.mjs.
//
// Exit code: 0 written, 2 bad input.

import { readFileSync, writeFileSync } from 'node:fs';
import { buildRunBundle } from '../../sdk/ts/dist/index.js';

function parseArgs(argv) {
  const args = { file: undefined, session: undefined, out: undefined };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--session') args.session = argv[++i];
    else if (a === '--out') args.out = argv[++i];
    else if (args.file === undefined) args.file = a;
  }
  return args;
}

const args = parseArgs(process.argv.slice(2));
if (!args.file) {
  console.error('usage: make-run-bundle.mjs <records.jsonl> [--session <session_ref>] [--out <bundle.json>]');
  process.exit(2);
}

const records = [];
const cancellations = [];
for (const line of readFileSync(args.file, 'utf8').split('\n')) {
  if (line.trim() === '') continue;
  try {
    const parsed = JSON.parse(line);
    if (parsed?.payload?.type === 'cancellation') cancellations.push(parsed);
    else records.push(parsed);
  } catch {
    // an unreadable line cannot name a session; skipped
  }
}

let bundle;
try {
  bundle = buildRunBundle(records, { sessionRef: args.session, cancellations });
} catch (err) {
  console.error(`Cannot build a bundle: ${err.message}`);
  process.exit(2);
}
const text = JSON.stringify(bundle, null, 2) + '\n';
if (args.out) {
  writeFileSync(args.out, text, { mode: 0o600 });
  console.log(`Wrote ${bundle.records.length} records of session ${bundle.session_ref.slice(0, 12)}... to ${args.out}`);
} else {
  process.stdout.write(text);
}
