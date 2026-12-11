// The two-minute demo. Run after `npm run quickstart` and `npm run dev`:
//
//   node examples/demo/run-demo.mjs          (or: npm run demo)
//
// It tells the product's story on this machine in seven steps, one plain line each, with the
// evidence under it: a parent key with limits, two child keys for two skills, a refusal for the
// wrong host, a refusal for a registered secret, a budget the children share, a pause that stops
// both, and one file per skill that a third party checks offline (and that fails after one byte
// is changed). Nothing here is faked: every refusal comes from the gateway with a signed record
// this script verifies against the gateway's published key.
//
// What it needs besides the gateway:
//   - the admin endpoint (the admin Worker). If nothing answers at SPHYR_ADMIN_URL (default
//     http://127.0.0.1:8790) the demo starts one for the length of the run, with a throwaway
//     config built from wrangler.api.toml, and stops it at the end. It uses ADMIN_KEY_ID from
//     .dev.vars; the key is never printed.
//   - local-setup.mts, which writes keys into the local database (the console route that makes
//     keys needs a GitHub login).
//
// No internet is needed. Without it a request that the gateway lets through ends in DNS_FAILED
// (the gateway cannot look the host up), and the gateway refunds failed requests, so the budget
// step cannot be spent down by real traffic. The demo says so when it happens and, for that step
// only, uses a cap of zero and seeds the gateway's DNS cache so a request can reach the budget
// check. With internet, step 3 shows a forwarded request and step 5 spends a real cap.

import { spawn, spawnSync } from 'node:child_process';
import { closeSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import {
  SphyrClient,
  SphyrError,
  buildRunBundle,
  verifyCancellationLocally,
  verifyDenialProofLocally,
  verifyRecordLocally,
} from '../../sdk/ts/dist/index.js';

const ROOT = resolve(import.meta.dirname, '../..');
const GATEWAY = process.env.SPHYR_GATEWAY ?? 'http://127.0.0.1:8787';
const ADMIN_URL = process.env.SPHYR_ADMIN_URL ?? 'http://127.0.0.1:8790';
const KEYS_DIR = resolve(ROOT, '.demo-keys');
const ADMIN_CONFIG = resolve(ROOT, '.demo-admin.wrangler.toml');
const ADMIN_LOG = resolve(ROOT, '.demo-admin.log');
const BUNDLES = { skill_a: resolve(ROOT, '.demo-run-skill-a.json'), skill_b: resolve(ROOT, '.demo-run-skill-b.json') };
const TAMPERED = resolve(ROOT, '.demo-run-skill-a.edited.json');
const VERIFIER = resolve(ROOT, 'examples/run-bundle/verify-run-bundle.mjs');

const HOST_A = 'example.com';
const HOST_B = 'example.org';
/** With internet: the parent's cap, in requests. Without: zero (see the header). */
const ONLINE_CAP = 6;
/** A public address for the offline stand-in only. Nothing is ever sent to it. */
const STAND_IN_IP = '93.184.216.34';
// Codes that mean the gateway let the request through and then could not reach the host.
const NETWORK_CODES = new Set(['DNS_FAILED', 'UPSTREAM_ERROR', 'FETCH_ERROR']);

let failures = 0;
const short = (id) => `${String(id).slice(0, 8)}...`;
const say = (n, text) => console.log(`\nStep ${n} of 7. ${text}`);
const line = (text) => console.log(`  ${text}`);
function check(ok, text) {
  if (!ok) {
    failures += 1;
    line(`UNEXPECTED: ${text}`);
  }
  return ok;
}
function stop(message) {
  console.error(`\n${message}`);
  process.exit(1);
}

// ---------------------------------------------------------------- admin endpoint

function readDevVar(name) {
  try {
    const m = new RegExp(`^\\s*${name}\\s*=\\s*"?([^"\\n]*)"?\\s*$`, 'm').exec(
      readFileSync(resolve(ROOT, '.dev.vars'), 'utf8'),
    );
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

async function admin(adminKey, name, args) {
  let res;
  try {
    res = await fetch(`${ADMIN_URL}/admin/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'x-admin-key': adminKey,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    return { ok: false, data: { code: 'ADMIN_UNREACHABLE' } };
  }
  let body = null;
  try {
    body = await res.json();
  } catch {
    /* handled below */
  }
  const text = body?.result?.content?.[0]?.text ?? (body ? JSON.stringify(body) : '');
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { code: 'UNPARSEABLE', message: String(text).slice(0, 200) };
  }
  return { ok: res.ok && !body?.result?.isError && !data?.code, data };
}

/** Builds a throwaway config for the admin Worker from the API Worker's: same database, same cache. */
function writeAdminConfig() {
  const api = readFileSync(resolve(ROOT, 'wrangler.api.toml'), 'utf8').split(/^\[env\./m)[0];
  const pick = (re, what) => {
    const m = re.exec(api);
    if (!m) stop(`Could not read ${what} from wrangler.api.toml.`);
    return m[1];
  };
  const apiName = pick(/^name\s*=\s*"([^"]+)"/m, 'the Worker name');
  const date = pick(/^compatibility_date\s*=\s*"([^"]+)"/m, 'the compatibility date');
  const dbName = pick(/^database_name\s*=\s*"([^"]+)"/m, 'the database name');
  const dbId = pick(/^database_id\s*=\s*"([^"]+)"/m, 'the database id');
  const kvId = pick(/^\[\[kv_namespaces\]\]\s*\nbinding\s*=\s*"SESSIONS"\s*\nid\s*=\s*"([^"]+)"/m, 'the cache id');
  writeFileSync(
    ADMIN_CONFIG,
    `# Written by examples/demo/run-demo.mjs. A local admin Worker over the API Worker's local database.
name = "agent-guard-admin"
main = "src/admin-entry.ts"
compatibility_date = "${date}"

[[d1_databases]]
binding = "DB"
database_name = "${dbName}"
database_id = "${dbId}"

[[kv_namespaces]]
binding = "SESSIONS"
id = "${kvId}"

[[analytics_engine_datasets]]
binding = "PIPELINE_LATENCY"
dataset = "pipeline_latency"

[[durable_objects.bindings]]
name = "ADMIN_GUARD"
class_name = "AdminGuardDO"

[[durable_objects.bindings]]
name = "SESSION_GUARD"
class_name = "SessionGuardDO"
script_name = "${apiName}"

[[durable_objects.bindings]]
name = "AUDIT_LOG"
class_name = "AuditLogDO"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["AdminGuardDO"]

[[migrations]]
tag = "v-audit-log-do"
new_sqlite_classes = ["AuditLogDO"]

[vars]
AGENT_GUARD_VERSION = "1.0.0-beta.1"
NODE_ENV = "production"
APP_NAME = "Sphyr Agent Guard"
`,
  );
}

/** Returns a function that stops the admin Worker if this script started it. */
async function ensureAdmin(adminKey) {
  if ((await admin(adminKey, 'admin_list_paused', {})).ok) {
    line(`admin endpoint: already running at ${ADMIN_URL}`);
    return () => {};
  }
  const url = new URL(ADMIN_URL);
  writeAdminConfig();
  const log = openSync(ADMIN_LOG, 'w', 0o600);
  const child = spawn(
    'npx',
    ['--no', 'wrangler', 'dev', '-c', ADMIN_CONFIG, '--port', url.port || '8790', '--inspector-port', '9231'],
    { cwd: ROOT, detached: true, stdio: ['ignore', log, log] },
  );
  closeSync(log);
  const stopAdmin = () => {
    try {
      process.kill(-child.pid, 'SIGTERM');
    } catch {
      /* already gone */
    }
  };
  process.on('exit', stopAdmin);
  for (let i = 0; i < 60; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    if ((await admin(adminKey, 'admin_list_paused', {})).ok) {
      line(`admin endpoint: started for this run at ${ADMIN_URL} (log: ${ADMIN_LOG.slice(ROOT.length + 1)})`);
      return stopAdmin;
    }
  }
  stopAdmin();
  stop(`The admin endpoint did not come up at ${ADMIN_URL}. See ${ADMIN_LOG.slice(ROOT.length + 1)}.`);
}

// ---------------------------------------------------------------- gateway calls and records

/** An Ed25519 SPKI ends with the 32 raw key bytes, which the gateway publishes as the JWK `x` value. */
const isPublishedKey = (spki, published) =>
  typeof spki === 'string' && Buffer.from(spki, 'base64').subarray(-32).toString('base64url') === published.x;

async function verifyAgainstGateway(thing, published, verify) {
  if (!thing || !isPublishedKey(thing.public_key, published)) return { valid: false, reason: 'KEY_MISMATCH' };
  return verify(thing, { trustedPublicKey: thing.public_key });
}

function describe(record) {
  const p = record.payload;
  const parts = [p.outcome, p.rule ? `rule ${p.rule}` : `upstream status ${p.upstream_status}`];
  parts.push(`key ${short(p.key_id)}`);
  if (p.skill) parts.push(`skill ${p.skill}`);
  if (p.ancestor_key_id) parts.push(`ancestor ${short(p.ancestor_key_id)}`);
  if (p.cancellation_id) parts.push(`cancellation ${p.cancellation_id.slice(0, 15)}...`);
  return parts.join(', ');
}

/**
 * Sends one request as one skill. Returns what the gateway said and files the signed record under
 * the skill, so the run file can be built from exactly what came back.
 */
async function send(skill, request, published, store) {
  let error = null;
  let result = null;
  try {
    result = await skill.client.call(request);
  } catch (err) {
    if (!(err instanceof SphyrError)) throw err;
    error = err;
  }
  const record = error ? error.record : result?.record;
  const verdict = record
    ? await verifyAgainstGateway(record, published, verifyRecordLocally)
    : { valid: false, reason: 'NO_RECORD' };
  if (record) store[skill.role].push(record);
  return { error, result, record, verdict };
}

function showRecord(r) {
  if (!r.record) {
    line('record: none (is RECEIPTS_FOR_ALLOWED="true" in .dev.vars? `npm run quickstart` sets it)');
    return;
  }
  line(`record: ${describe(r.record)}`);
  line(`        signature ${r.verdict.valid ? 'valid against the gateway key' : `INVALID (${r.verdict.reason})`}`);
  check(r.verdict.valid, 'a record did not verify');
}

// ---------------------------------------------------------------- the demo

async function main() {
  console.log('Sphyr, two-minute demo: bounded authority for an agent and its skills, with proof.');
  console.log(
    `Gateway ${GATEWAY}. Nothing leaves this machine except the requests the demo sends through the gateway.`,
  );

  // Preflight.
  const adminKey = readDevVar('ADMIN_KEY_ID');
  if (!adminKey) stop('No .dev.vars with ADMIN_KEY_ID. Run `npm run quickstart` first.');
  try {
    if (!(await fetch(`${GATEWAY}/ready`)).ok) throw new Error('not ready');
  } catch {
    stop(`No gateway answering at ${GATEWAY}. Start it with \`npm run dev\` in another terminal.`);
  }
  const published = await (await fetch(`${GATEWAY}/.well-known/sphyr-signing-key.json`)).json();

  console.log('\nPreflight');
  const stopAdmin = await ensureAdmin(adminKey);
  // Can the gateway reach the internet? Ask it, with the quickstart key (allowlist: example.com).
  let online = false;
  try {
    const cred = /^SPHYR_CREDENTIAL=(.+)$/m.exec(readFileSync(resolve(ROOT, '.quickstart.env'), 'utf8'))?.[1]?.trim();
    if (!cred) throw new Error('no credential');
    const probe = new SphyrClient({ credential: cred, mcpUrl: `${GATEWAY}/mcp` });
    try {
      await probe.call({ url: `https://${HOST_A}/`, mthd: 'GET' });
      online = true;
    } catch (err) {
      if (!(err instanceof SphyrError) || !NETWORK_CODES.has(err.code)) throw err;
    } finally {
      await probe.close?.();
    }
  } catch {
    stop('Could not run the gateway reachability check. Run `npm run quickstart` first, then `npm run dev`.');
  }
  line(
    online
      ? 'internet: the gateway can reach the internet, so allowed requests are really forwarded.'
      : 'internet: the gateway cannot reach the internet from this machine. Requests it lets through end in DNS_FAILED;\n            the demo says so where it matters and does not pretend otherwise.',
  );

  const runId = randomBytes(3).toString('hex');
  const cap = online ? ONLINE_CAP : 0;
  const setup = spawnSync('npx', ['--no', 'tsx', 'examples/demo/local-setup.mts', 'keys', runId, String(cap)], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  const minted =
    setup.status === 0
      ? setup.stdout
          .split('\n')
          .filter((l) => l.startsWith('{'))
          .pop()
      : null;
  if (!minted) stop(`local-setup.mts failed:\n${setup.stderr.slice(-600)}`);
  const { keys } = JSON.parse(minted);
  const byRole = Object.fromEntries(keys.map((k) => [k.role, k]));
  const store = { parent: [], skill_a: [], skill_b: [] };
  const skills = {};
  for (const role of ['skill_a', 'skill_b']) {
    skills[role] = {
      role,
      key_id: byRole[role].key_id,
      client: new SphyrClient({ credential: byRole[role].credential, mcpUrl: `${GATEWAY}/mcp` }),
    };
  }
  const parentId = byRole.parent.key_id;
  const seededHosts = [];

  try {
    // ---- Step 1
    say(1, 'A parent key gets limits: where it may go, how much it may spend, and a secret it must never send.');
    const owner = await admin(adminKey, 'admin_set_key_lineage', {
      target_key_id: parentId,
      parent_key_id: null,
      owner: 'demo-operator',
    });
    check(owner.ok, `could not set the owner: ${owner.data?.code}`);
    const secretValue = `sk_demo_${randomBytes(18).toString('hex')}`;
    const registered = await admin(adminKey, 'admin_register_secret', {
      target_key_id: parentId,
      label: 'demo payments API key',
      value: secretValue,
    });
    check(registered.ok, `could not register the secret: ${registered.data?.code}`);
    line(`parent key:       ${short(parentId)}  (owner: demo-operator)`);
    line(`may reach:        ${HOST_A}, ${HOST_B}; everything else is refused (destination allowlist, enforced)`);
    line(
      online
        ? `may spend:        ${ONLINE_CAP} requests in total, shared by every key issued under it`
        : 'may spend:        0 requests (offline stand-in for step 5; see the note there)',
    );
    line(
      `registered secret: "demo payments API key", ${registered.data?.length ?? '?'} characters, stored as keyed fingerprints (id ${registered.data?.id ?? '?'}).`,
    );
    line('                  The value is never stored or printed; the gateway can still recognise it, raw or encoded.');

    // ---- Step 2
    say(
      2,
      'Two child keys, labelled as skills A and B. Each can reach one host only, so each is narrower than the parent.',
    );
    const wider = await admin(adminKey, 'admin_set_key_lineage', {
      target_key_id: skills.skill_b.key_id,
      parent_key_id: parentId,
      destination_allowlist: [HOST_B, 'example.net'],
      skill: 'skill-b',
    });
    line(
      `a child asking for a host the parent lacks (example.net): ${wider.data?.code ?? 'accepted'}  (refused, nothing written)`,
    );
    check(
      wider.data?.code === 'CHILD_WIDER_THAN_PARENT',
      `expected CHILD_WIDER_THAN_PARENT, got ${wider.data?.code ?? wider.data?.status}`,
    );
    const linkA = await admin(adminKey, 'admin_set_key_lineage', {
      target_key_id: skills.skill_a.key_id,
      parent_key_id: parentId,
      destination_allowlist: [HOST_A],
      skill: 'skill-a',
    });
    const linkB = await admin(adminKey, 'admin_set_key_lineage', {
      target_key_id: skills.skill_b.key_id,
      parent_key_id: parentId,
      destination_allowlist: [HOST_B],
      skill: 'skill-b',
    });
    check(linkA.ok && linkB.ok, `could not link the children: ${linkA.data?.code ?? ''} ${linkB.data?.code ?? ''}`);
    for (const [label, link] of [
      ['skill A', linkA],
      ['skill B', linkB],
    ]) {
      line(
        `${label}: key ${short(link.data?.key_id)}, parent ${short(link.data?.parent_key_id)}, may reach ${(link.data?.destination_allowlist ?? []).join(', ')}, owner ${link.data?.owner ?? link.data?.inherited_owner ?? 'inherited'}`,
      );
    }

    // ---- Step 3
    say(3, `Skill A reaches its own host. It is refused skill B's host, and the refusal is signed.`);
    const aOwn = await send(skills.skill_a, { url: `https://${HOST_A}/`, mthd: 'GET' }, published, store);
    if (!aOwn.error) {
      line(`skill A -> ${HOST_A}: forwarded (upstream status ${aOwn.result?.status ?? '?'})`);
    } else if (NETWORK_CODES.has(aOwn.error.code)) {
      line(`skill A -> ${HOST_A}: not delivered, ${aOwn.error.code}`);
      line(
        '  The gateway let it through every check that runs before the network (URL rules, secret checks, destination',
      );
      line(
        '  allowlist, pause). The next step is the host lookup, and it failed because this machine has no internet.',
      );
      line('  The record below names that rule (DNS_FAILED), not a policy rule. Nothing was sent to the host.');
    } else {
      line(`skill A -> ${HOST_A}: refused, ${aOwn.error.code}`);
      check(false, `skill A should have reached its own host, got ${aOwn.error.code}`);
    }
    check(!aOwn.error || NETWORK_CODES.has(aOwn.error.code), 'skill A was refused by a policy rule');
    showRecord(aOwn);
    const bOwn = await send(skills.skill_b, { url: `https://${HOST_B}/`, mthd: 'GET' }, published, store);
    line(
      `skill B -> ${HOST_B}: ${bOwn.error ? `not delivered, ${bOwn.error.code}` : `forwarded (upstream status ${bOwn.result?.status ?? '?'})`}  (its own host; same checks passed)`,
    );
    check(!bOwn.error || NETWORK_CODES.has(bOwn.error.code), 'skill B was refused by a policy rule');
    const aWrong = await send(skills.skill_a, { url: `https://${HOST_B}/`, mthd: 'GET' }, published, store);
    line(
      `skill A -> ${HOST_B}: refused, ${aWrong.error?.code ?? 'NOT REFUSED'}  (skill B's host; the parent allows it, skill A's key does not)`,
    );
    check(aWrong.error?.code === 'DESTINATION_NOT_ALLOWED', 'expected DESTINATION_NOT_ALLOWED');
    showRecord(aWrong);
    if (aWrong.error?.denialProof) {
      const receipt = await verifyDenialProofLocally(aWrong.error.denialProof);
      const keyOk = isPublishedKey(aWrong.error.denialProof.publicKey, published);
      line(
        `denial receipt: ${aWrong.error.denialProof.payload.block_reason}, signature ${receipt.valid && keyOk ? 'valid against the gateway key' : 'INVALID'}`,
      );
      check(receipt.valid && keyOk, 'the denial receipt did not verify');
    }

    // ---- Step 4
    say(4, 'Skill A tries to send the registered secret out. The gateway refuses it, and the refusal is signed.');
    const leak = await send(
      skills.skill_a,
      {
        url: `https://${HOST_A}/notes`,
        mthd: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ note: `key is ${secretValue}` }),
      },
      published,
      store,
    );
    line(`skill A -> ${HOST_A} with the secret in the body: refused, ${leak.error?.code ?? 'NOT REFUSED'}`);
    check(leak.error?.code === 'REGISTERED_SECRET_BLOCKED', 'expected REGISTERED_SECRET_BLOCKED');
    showRecord(leak);
    line(
      "  The host is skill A's own, so the destination was fine: the secret alone is what stopped it. It is inherited from the parent.",
    );
    const clean = await send(
      skills.skill_a,
      {
        url: `https://${HOST_A}/notes`,
        mthd: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ note: 'no secret in this one' }),
      },
      published,
      store,
    );
    line(
      `same request without the secret: ${clean.error ? `not refused by a rule (${clean.error.code})` : 'forwarded'}`,
    );
    check(
      !clean.error || NETWORK_CODES.has(clean.error.code),
      'the request without the secret was refused by a policy rule',
    );

    // ---- Step 5
    say(
      5,
      "The children share the parent's budget. When it is spent, the next request is refused and the record names the parent.",
    );
    let budget = null;
    if (online) {
      let spent = 0;
      for (let i = 0; i < ONLINE_CAP + 2 && !budget; i++) {
        const who = i % 2 === 0 ? skills.skill_a : skills.skill_b;
        const host = who === skills.skill_a ? HOST_A : HOST_B;
        const r = await send(who, { url: `https://${host}/?n=${i}`, mthd: 'GET' }, published, store);
        if (r.error?.code === 'KEY_BUDGET_EXCEEDED') budget = { r, who };
        else if (!r.error) spent += 1;
        else check(false, `unexpected ${r.error.code} while spending the budget`);
      }
      line(
        `The parent's cap is ${ONLINE_CAP} requests. Steps 3 and 4 spent 3 of them (skill A, skill B and the clean POST); the two skills spent ${spent} more.`,
      );
    } else {
      line('No internet here, so no request can complete and be charged: the gateway refunds a request that fails to');
      line(
        "reach its host. To show the refusal anyway, this step uses a parent cap of zero and fills the gateway's DNS cache",
      );
      line(
        `for ${HOST_A} and ${HOST_B} (local-setup.mts, never sent anywhere) so a request gets as far as the budget check.`,
      );
      line('This is a stand-in for spending a real cap; run the demo with internet to see the cap spent down.');
      for (const host of [HOST_A, HOST_B]) {
        const seeded = spawnSync(
          'npx',
          ['--no', 'tsx', 'examples/demo/local-setup.mts', 'seed-dns', host, STAND_IN_IP],
          { cwd: ROOT, encoding: 'utf8' },
        );
        check(seeded.status === 0, `could not seed DNS for ${host}: ${seeded.stderr.slice(-200)}`);
        seededHosts.push(host);
      }
      const r = await send(skills.skill_a, { url: `https://${HOST_A}/budget`, mthd: 'GET' }, published, store);
      if (r.error?.code === 'KEY_BUDGET_EXCEEDED') budget = { r, who: skills.skill_a };
      else check(false, `expected KEY_BUDGET_EXCEEDED, got ${r.error?.code ?? 'forwarded'}`);
    }
    if (budget) {
      line(`${budget.who === skills.skill_a ? 'skill A' : 'skill B'}: refused, KEY_BUDGET_EXCEEDED`);
      showRecord(budget.r);
      const named = budget.r.record?.payload?.ancestor_key_id;
      line(
        `the refusal names the cap that ran out: ${named ? `parent key ${short(named)}` : 'none'}  (the child's own key has no cap)`,
      );
      check(named === parentId, 'the budget refusal did not name the parent');
      const other = budget.who === skills.skill_a ? skills.skill_b : skills.skill_a;
      const otherHost = other === skills.skill_a ? HOST_A : HOST_B;
      const r2 = await send(other, { url: `https://${otherHost}/budget`, mthd: 'GET' }, published, store);
      line(
        `${other === skills.skill_a ? 'skill A' : 'skill B'} then asks too: ${r2.error?.code ?? 'forwarded'}, names ${r2.record?.payload?.ancestor_key_id ? `parent ${short(r2.record.payload.ancestor_key_id)}` : 'no parent'}`,
      );
      check(
        r2.error?.code === 'KEY_BUDGET_EXCEEDED' && r2.record?.payload?.ancestor_key_id === parentId,
        'the second child was not refused by the parent budget',
      );
    } else {
      check(false, 'no budget refusal was seen');
    }

    // ---- Step 6
    say(6, 'The parent is paused. That stops both children, and the gateway signs one cancellation that lists them.');
    const paused = await admin(adminKey, 'emergency_stop', {
      target: 'key',
      target_key_id: parentId,
      reason: 'demo: stop this agent and its skills',
      action: 'pause',
    });
    const cancellation = paused.data?.cancellation;
    check(
      paused.ok && !!cancellation,
      `the pause returned no cancellation: ${paused.data?.code ?? paused.data?.status}`,
    );
    let listed = [];
    if (cancellation) {
      const cv = await verifyAgainstGateway(cancellation, published, verifyCancellationLocally);
      listed = JSON.parse(cancellation.payload.descendants);
      line(
        `cancellation ${cancellation.cancellation_id.slice(0, 22)}... for key ${short(cancellation.payload.key_id)}, action ${cancellation.payload.action}`,
      );
      line(`covers ${cancellation.payload.descendant_count} keys: ${listed.map(short).join(', ')}`);
      line(`signature ${cv.valid ? 'valid against the gateway key' : `INVALID (${cv.reason})`}`);
      check(cv.valid, 'the cancellation did not verify');
      check(
        listed.includes(skills.skill_a.key_id) && listed.includes(skills.skill_b.key_id),
        'the cancellation did not list both children',
      );
    }
    for (const [label, who, host] of [
      ['skill A', skills.skill_a, HOST_A],
      ['skill B', skills.skill_b, HOST_B],
    ]) {
      const r = await send(who, { url: `https://${host}/after-pause`, mthd: 'GET' }, published, store);
      line(`${label} asks again: ${r.error?.code ?? 'forwarded'}`);
      showRecord(r);
      const points = r.record?.payload?.cancellation_id === cancellation?.cancellation_id;
      line(
        `  the record points at the cancellation above: ${points ? 'yes' : 'NO'}; it names the paused parent: ${r.record?.payload?.ancestor_key_id === parentId ? 'yes' : 'NO'}`,
      );
      check(
        !!r.error && points && r.record?.payload?.ancestor_key_id === parentId,
        `${label} was not refused with a record pointing at the cancellation`,
      );
    }

    // ---- Step 7
    say(
      7,
      'Everything is written to one run file per skill, and a third party checks it offline. Then one byte changes.',
    );
    mkdirSync(KEYS_DIR, { recursive: true });
    const anyRecord = store.skill_a[0] ?? store.skill_b[0];
    writeFileSync(resolve(KEYS_DIR, `${anyRecord.payload.kid}.pub`), `${anyRecord.public_key}\n`);
    line("(the format holds one session per file, so the two skills each get a file; skill A's has steps 3 to 6)");
    for (const role of ['skill_a', 'skill_b']) {
      const bundle = buildRunBundle(store[role], { cancellations: cancellation ? [cancellation] : [] });
      writeFileSync(BUNDLES[role], JSON.stringify(bundle, null, 2) + '\n', { mode: 0o600 });
    }
    const verify = (file) => spawnSync(process.execPath, [VERIFIER, file, '--keys', KEYS_DIR], { encoding: 'utf8' });
    const indent = (text) => text.replace(/\n$/, '').replace(/^/gm, '    ');
    for (const role of ['skill_a', 'skill_b']) {
      const out = verify(BUNDLES[role]);
      line(
        `${BUNDLES[role].slice(ROOT.length + 1)}: ${store[role].length} records, checked with examples/run-bundle/verify-run-bundle.mjs (no network, key from ${KEYS_DIR.slice(ROOT.length + 1)}/)`,
      );
      console.log(indent(out.stdout || out.stderr));
      check(out.status === 0, `${role} run file did not verify`);
    }
    // Change one byte: the last digit of the first record's timestamp.
    const text = readFileSync(BUNDLES.skill_a, 'utf8');
    const at = text.indexOf('"ts": ') + '"ts": '.length;
    const end = text.indexOf(',', at) - 1;
    const flipped = text.slice(0, end) + (text[end] === '7' ? '8' : '7') + text.slice(end + 1);
    writeFileSync(TAMPERED, flipped, { mode: 0o600 });
    const bad = verify(TAMPERED);
    line(
      `one byte changed in a copy (${TAMPERED.slice(ROOT.length + 1)}: character ${end + 1}, '${text[end]}' -> '${flipped[end]}'):`,
    );
    console.log(indent(bad.stdout || bad.stderr));
    check(bad.status === 1, 'the edited file was not rejected');
    line(`exit code ${bad.status} (0 valid, 1 not valid): the edit is caught.`);
  } finally {
    for (const s of Object.values(skills)) await s.client.close?.();
    // Take the stand-in DNS entries out again, so nothing after this run sees them.
    for (const host of seededHosts) {
      spawnSync('npx', ['--no', 'tsx', 'examples/demo/local-setup.mts', 'unseed-dns', host], {
        cwd: ROOT,
        encoding: 'utf8',
      });
    }
    stopAdmin();
    rmSync(ADMIN_CONFIG, { force: true });
  }

  console.log(
    failures === 0
      ? '\nDone: all seven steps behaved as described.'
      : `\nDone, but ${failures} check(s) did not behave as described (see UNEXPECTED above).`,
  );
  process.exitCode = failures === 0 ? 0 : 1;
}

main().catch((err) => {
  console.error(`\nThe demo stopped: ${err instanceof Error ? err.message : err}`);
  process.exit(1);
});
