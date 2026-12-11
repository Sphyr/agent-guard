# Run bundles: one session's records, verified offline

A run bundle is one JSON file holding every signed record of one gateway session (from the
`audit_sess` handshake to the end of the session), in order: the key, its owner, the card
fingerprint, and each request that was forwarded or refused. One command checks it with
nothing but the bundle and the public keys in [`public-keys/`](../public-keys/). No network.

## Make one

The gateway does not store records. Your client keeps the `record` field of each result
(allowed and refused) and builds the bundle from them:

```bash
node examples/run-bundle/make-run-bundle.mjs records.jsonl --out run.json   # --session <ref> if the file holds several sessions
```

or, in TypeScript, `buildRunBundle(records)` from `@sphyr/sdk`. `records.jsonl` holds one
record per line. The local quickstart writes one for you: `.quickstart-run.json`.

## Check one

```bash
node examples/run-bundle/verify-run-bundle.mjs run.json                    # keys from public-keys/
node examples/run-bundle/verify-run-bundle.mjs run.json --keys <dir>       # your own gateway's keys
```

Exit code 0: valid. 1: not valid, with each problem listed. 2: bad input. In TypeScript:
`verifyRunBundle(bundle, { k1: '<contents of public-keys/k1.pub>' })`.

The quickstart's local gateway has its own key, not the one in `public-keys/`; the demo files
it in `.quickstart-keys/` and checks with `--keys .quickstart-keys`.

## How it works

The bundle has no signature of its own. Each record in it is signed by the gateway, and
since record version 3 each carries three more signed fields:

| Field         | Meaning                                                                                                           |
| :------------ | :---------------------------------------------------------------------------------------------------------------- |
| `session_ref` | Salted reference to the session (the same value as `denial_proof.payload.session_id`). Never the session token.   |
| `seq`         | The record's place in its session: 1 for the session's first record, then 2, 3, ...                               |
| `scope`       | `all` when forwarded requests get records too (`RECEIPTS_FOR_ALLOWED = "true"`), `refused` when only refusals do. |

The verifier requires every record to verify against the key for its `kid`, to carry the
bundle's key, session, owner, card fingerprint and scope, and the records to carry exactly
1, 2, ..., n in that order. A bundle of a child key labelled with a skill also carries
`skill` in its header; every record must carry the same `skill`, and a bundle without
`skill` must hold records without it (`HEADER_MISMATCH`, field `skill`). So:

| Change to the file                              | Result                                     |
| :---------------------------------------------- | :----------------------------------------- |
| A record edited                                 | `RECORD_INVALID` (signature)               |
| A record removed, including the first           | `SEQUENCE_GAP`, naming the missing numbers |
| Records moved                                   | `OUT_OF_ORDER`                             |
| A record from another session or key slotted in | `HEADER_MISMATCH`                          |
| A record repeated                               | `DUPLICATE_SEQ`                            |
| A record made before version 3, or not numbered | `NO_SEQUENCE`                              |

## What a valid bundle proves, and what it does not

It proves: every record was signed by the key you trusted; all belong to one session of one
key, with the stated owner and card fingerprint; none was edited, moved, or removed from
between the first and the last; and the first record is the first the session produced, so
nothing was held back before it.

It does not prove:

- **That nothing happened after the last record.** Dropping records from the end is not
  detectable. A signed "session closed" record would close this; it is not built.
- **That forwarded requests were recorded** when `scope` is `refused`. The verifier says which.
- **Anything about requests refused before a session existed** or that failed the request
  signature check (bad HMAC, replay, stale timestamp). They are not part of a session and get
  no record.
- **Other sessions of the same key.** An agent that handshakes again starts a new bundle.
- **What the URL was.** Records carry only a salted hash of it.
- **That a card file matches the fingerprint.** The fingerprint is opaque to the verifier.

If the gateway cannot number a record (its counter is unreachable), the record is issued with
`seq: null`: it still verifies on its own, and any bundle holding it fails with `NO_SEQUENCE`.
Records of versions 1 and 2 keep verifying one by one (`verifyRecordLocally`,
`list-key-activity.mjs`); they cannot be bundled.

## Cancellations

When a key is paused or revoked, the gateway signs a cancellation record: the key, the keys
issued under it at that moment, the time (see [API.md](./API.md#cancellation-records)). Every
later refusal of the key, or of a key issued under it, carries its id as `cancellation_id`.

Check one on its own, with the same command and keys:

```bash
node examples/run-bundle/verify-run-bundle.mjs cancellation.json --keys <dir>
```

It prints the key, the action, the time and the keys it covered, or `NOT VALID` with the
reason (an edited field fails the signature; an id that is not the hash of the payload is
`ID_MISMATCH`). In TypeScript: `verifyCancellationLocally(cancellation)`.

A bundle may carry the cancellations its refusals point at (`cancellations`). Put the
cancellation (as returned by `emergency_stop`, the console revoke or
`admin_get_cancellations`) on its own line of the records file; `make-run-bundle.mjs` keeps it
when a record of the session points at it. The verifier then also checks:

| Change to the file                                                                                                 | Result                  |
| :----------------------------------------------------------------------------------------------------------------- | :---------------------- |
| A cancellation edited                                                                                              | `CANCELLATION_INVALID`  |
| A record points at a cancellation of a key that is neither its own nor the ancestor named in its `ancestor_key_id` | `CANCELLATION_MISMATCH` |

A refusal that points at a cancellation the bundle does not carry is not a failure; the
summary lists such ids so you can fetch and check them.
