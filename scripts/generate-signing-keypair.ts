// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * scripts/generate-signing-keypair.ts
 *
 * One-time keypair generation for the denial-proof signing system. Outputs:
 *   1. PKCS8 base64 private key — set via `wrangler secret put DENIAL_SIGNING_KEY`
 *   2. JWK x field (public key) — paste into wrangler.api.toml [vars] DENIAL_PUBLIC_KEY_X
 *   3. SPKI base64 public key — for callers to supply to POST /v1/verify-denial
 *
 * Run with: npx tsx scripts/generate-signing-keypair.ts
 *
 * Re-running this script generates a NEW keypair. Old denial proofs become unverifiable
 * unless the old public key is preserved (key rotation is deferred —.
 */

async function main(): Promise<void> {
  // AR-134-09 mitigation: refuse to run if stdout is redirected. The private key
  // is printed to stdout; an accidental redirect (e.g. `> setup.txt`) would
  // capture it in a file that could be committed or logged.
  if (!process.stdout.isTTY) {
    process.stderr.write(
      'ERROR: stdout is not a terminal. Run this script directly in an interactive terminal\n' +
        'to prevent accidental private key capture via shell redirection or CI logging.\n' +
        'Example: npx tsx scripts/generate-signing-keypair.ts\n',
    );
    process.exit(1);
  }

  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);

  const pkcs8Der = await crypto.subtle.exportKey('pkcs8', (kp as CryptoKeyPair).privateKey);
  const pkcs8B64 = Buffer.from(pkcs8Der).toString('base64');

  const pubJwk = (await crypto.subtle.exportKey('jwk', (kp as CryptoKeyPair).publicKey)) as JsonWebKey;

  const spkiDer = await crypto.subtle.exportKey('spki', (kp as CryptoKeyPair).publicKey);
  const spkiB64 = Buffer.from(spkiDer).toString('base64');

  process.stdout.write('=== STEP 1: Worker secret (api-worker) ===\n');
  process.stdout.write('wrangler secret put DENIAL_SIGNING_KEY\n');
  process.stdout.write(`Value (paste when prompted): ${pkcs8B64}\n\n`);

  process.stdout.write('For production, also run:\n');
  process.stdout.write('wrangler secret put DENIAL_SIGNING_KEY --env production\n\n');

  process.stdout.write('=== STEP 2: wrangler.api.toml [vars] ===\n');
  process.stdout.write(`DENIAL_PUBLIC_KEY_X = "${pubJwk.x ?? ''}"\n\n`);

  process.stdout.write('=== STEP 3: Well-known JSON document (preview) ===\n');
  const wellKnown = {
    kid: 'k1',
    alg: 'Ed25519',
    kty: pubJwk.kty,
    crv: pubJwk.crv,
    x: pubJwk.x ?? '',
  };
  process.stdout.write(`${JSON.stringify(wellKnown, null, 2)}\n\n`);

  process.stdout.write('=== STEP 4: wrangler.*.toml [vars] — SPKI public key ===\n');
  process.stdout.write('Paste into the same [vars] block as DENIAL_PUBLIC_KEY_X:\n');
  process.stdout.write(`DENIAL_PUBLIC_KEY_SPKI = "${spkiB64}"\n\n`);

  process.stdout.write('=== STEP 5: wrangler.*.toml [vars] — public archive URL ===\n');
  process.stdout.write('Set the URL where this key will be archived publicly:\n');
  process.stdout.write('DENIAL_KEY_URL = "https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub"\n\n');

  process.stdout.write('=== STEP 6: Public archive file — k1.pub ===\n');
  process.stdout.write('Commit this EXACT content (single line, trailing newline) to public-keys/k1.pub in github.com/Sphyr/agent-guard:\n');
  process.stdout.write(`${spkiB64}\n`);

  process.stdout.write('=== STEP 7: Public archive JWK — k1.jwk.json ===\n');
  process.stdout.write('Commit this EXACT content to public-keys/k1.jwk.json:\n');
  const jwkFile = {
    kid: 'k1',
    alg: 'Ed25519',
    kty: pubJwk.kty,
    crv: pubJwk.crv,
    x: pubJwk.x ?? '',
  };
  process.stdout.write(`${JSON.stringify(jwkFile, null, 2)}\n`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    process.stderr.write(`Keypair generation failed: ${String(err)}\n`);
    process.exit(1);
  });
}
