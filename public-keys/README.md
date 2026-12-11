# Sphyr Agent Guard — Signing Key Archive

This directory contains the Ed25519 public keys used by Sphyr Agent Guard to
sign denial receipts. It exists so that anyone — auditor, customer, security
researcher — can verify any denial receipt issued by Sphyr **without depending
on Sphyr's running infrastructure**.

## Files

Each signing key is published in two formats:

| File            | Format      | Use                                                                                         |
| :-------------- | :---------- | :------------------------------------------------------------------------------------------ |
| `k<N>.pub`      | SPKI base64 | Direct comparison with the `public_key` field embedded in a denial receipt.                 |
| `k<N>.jwk.json` | JWK         | Matches the document served from `https://api.sphyr.io/.well-known/sphyr-signing-key.json`. |

`<N>` is the key ID (`kid`) recorded in each receipt's `payload.kid` field. The
current key is `k1`. Future key rotations append `k2`, `k3`, … without ever
deleting prior keys.

## How to verify a denial receipt manually

A denial receipt looks like this:

```json
{
  "denial_proof": {
    "payload": {
      "block_reason": "SSRF_BLOCKED",
      "kid": "k1",
      "request_id": "...",
      "session_id": "<salted session reference, 64 hex chars>",
      "timestamp": 1747958400
    },
    "sig": "<base64url, 86 chars>",
    "public_key": "<SPKI base64>",
    "key_url": "https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub"
  }
}
```

To verify:

1. Note `payload.kid` — that tells you which key file to consult.
2. Open the matching `k<N>.pub` in this directory.
3. Compare its contents byte-for-byte with `denial_proof.public_key`. They MUST match.
4. Use any standard Ed25519 verifier with:
   - **Signed bytes:** `JSON.stringify(payload, ["block_reason", "kid", "request_id", "session_id", "timestamp"])` — the 5 payload fields serialized in this exact key order with no whitespace.
   - **Signature:** the `sig` field, base64url-decoded (no padding).
   - **Public key:** the contents of `k<N>.pub`, base64-decoded to SPKI DER bytes.

If verification passes, the receipt is authentic. If the byte comparison in step 3
fails, the receipt's embedded `public_key` does not match what Sphyr archived
publicly — treat the receipt as untrusted.

## Availability

The keys are plain files in a public Git repository, so every clone and fork
holds a copy and receipts stay verifiable without the Sphyr service.

## Verifying the integrity of this archive

The `keys-v1` tag marks the commit that published `k1`. It is an annotated tag,
not a PGP-signed one, so it does not by itself prove who made it. Check a key
against two independent sources instead:

1. This archive: `public-keys/k1.jwk.json` (`x`) and `k1.pub` (SPKI base64).
2. The live gateway: `https://api.sphyr.io/.well-known/sphyr-signing-key.json`,
   which serves the current key as `{ kid, alg, kty, crv, x }`.

The `x` values must match byte for byte, and `k1.pub` must be the SPKI form of
the same key (the 12-byte Ed25519 SPKI prefix followed by the 32 bytes of `x`).
If they disagree, treat the archive as untrusted and report it to
security@sphyr.io.

Pin the key you verified and pass it to the SDK verify helpers
(`trustedPublicKey` / `trusted_public_key`). Do not take the key from a
receipt's own `public_key` or `key_url` fields: those are part of the receipt.
