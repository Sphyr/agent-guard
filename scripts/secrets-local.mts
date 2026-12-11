#!/usr/bin/env node
// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Registers a secret for a key in a LOCAL gateway database, without the admin MCP
// endpoint. It prints the SQL row; it never prints, stores or sends the value.
//
// The value is read from standard input (never from the command line, so it stays out
// of shell history and the process list). A single trailing newline is dropped.
// LOG_SALT must be the one the gateway runs with: the fingerprints are keyed with it.
//
//   printf '%s' "$VALUE" | LOG_SALT=... node scripts/secrets-local.mts --key <key_id> --label <text> > row.sql
//   node scripts/secrets-local.mts --key <key_id> --label <text> --dev-vars .dev.vars < value.txt > row.sql
//   npx wrangler d1 execute <database> --local -c wrangler.api.toml --file row.sql
//
// The row takes effect at the key's next session (audit_sess), for the key and every
// key issued under it. Live sessions are not dropped from here: the admin tool
// admin_register_secret does that. Run with Node 22.18 or later (type stripping).

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { fingerprintSecret, newRegisteredSecretId, registrationProblem } from '../src/lib/registered-secrets.ts';

function readLogSalt(devVars: string | undefined): string | null {
  if (devVars) {
    for (const line of readFileSync(devVars, 'utf8').split('\n')) {
      const m = /^\s*LOG_SALT\s*=\s*"?([^"\n]*)"?\s*$/.exec(line);
      if (m) return m[1]!;
    }
    return null;
  }
  return process.env.LOG_SALT ?? null;
}

function sqlString(s: string): string {
  return `'${s.replace(/'/g, "''")}'`;
}

async function main(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: {
      key: { type: 'string' },
      label: { type: 'string' },
      'dev-vars': { type: 'string' },
    },
  });
  if (!values.key || !values.label) {
    process.stderr.write(
      'usage: node scripts/secrets-local.mts --key <key_id> --label <text> [--dev-vars <file>] < value\n',
    );
    return 2;
  }
  const salt = readLogSalt(values['dev-vars']);
  if (!salt || salt.length < 32) {
    process.stderr.write('LOG_SALT not found or shorter than 32 characters (set LOG_SALT or pass --dev-vars).\n');
    return 2;
  }
  const value = readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  const problem = registrationProblem(value, values.label);
  if (problem) {
    process.stderr.write(`refused: ${problem}\n`);
    return 1;
  }
  const matchData = await fingerprintSecret(value, salt);
  const id = newRegisteredSecretId();
  const row = [id, values.key, values.label.trim(), JSON.stringify(matchData)].map(sqlString).join(', ');
  process.stdout.write(
    `INSERT INTO registered_secrets (id, key_id, label, match_data, created_at) VALUES (${row}, ${Date.now()});\n`,
  );
  process.stderr.write(
    `registered ${id} for ${values.key}: ${matchData.n} characters, encodings ${[...new Set(matchData.f.map((f) => f.e))].join(', ')}\n`,
  );
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) process.exitCode = await main(process.argv.slice(2));
