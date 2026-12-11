# Accuracy scorecard

How often the gateway's detectors stop attacks, how often they block legitimate agent traffic,
and how much time they add. Measured, not claimed.

```bash
npm run scorecard          # run; fails if any outcome differs from tests/scorecard/results.json
npm run scorecard -- -u    # accept new outcomes after reviewing the diff
```

Each case in [`tests/scorecard/corpus.ts`](../tests/scorecard/corpus.ts) is signed and sent through
the real 12-phase pipeline. DNS and the upstream are mocked; nothing leaves the machine. Secret-shaped
values are generated from a fixed seed, so every run gives the same outcomes. The full per-case
results are in [`tests/scorecard/results.json`](../tests/scorecard/results.json).

## Results (2026-12-09)

Corpus: 201 legitimate requests, 36 attacks. The legitimate side was grown from 26 to 201; the
attack side is still the original 36.

The scorecard runs the corpus three times. The first pass (this section and the two breakdowns below)
sets `ENTROPY_MODE=ENFORCE`, so the entropy scan is a gate and the numbers measure the detector
itself. The second pass leaves `ENTROPY_MODE` unset, which is the shipped default: see
[Default configuration](#default-configuration-entropy_mode-unset). The third pass is the default
with the secrets the exfiltration cases carry registered for the key: see
[Registered secrets](#registered-secrets-default-configuration-plus-registered-values).

| Detector                                                  | Attacks caught       | Legitimate requests wrongly blocked |
| --------------------------------------------------------- | -------------------- | ----------------------------------- |
| URL safety (scheme, port, private and metadata addresses) | 15 of 15             | 0 of 201                            |
| DNS check (names that resolve to private addresses)     | 3 of 3               | 0 of 201                            |
| Decoy domain                                              | 2 of 2               | 0 of 201                            |
| Entropy (secrets in URL, body, headers, trace ID)         | 9 of 16              | 75 of 201                           |
| **All detectors**                                         | **29 of 36 (80.6%)** | **75 of 201 (37.3%)**               |

One DNS-check case (a wildcard-DNS name for loopback) was stopped earlier by URL safety, which
also counts as caught.

Added time on legitimate requests, Miniflare in-process (production adds network latency):
URL safety p50 1 ms, entropy p50 under 1 ms (p95 5 ms), DNS check p50 1 ms, decoy check under 1 ms.

### Wrong blocks by kind of traffic

Each legitimate case has one category.

| Category                                          | Cases | Wrongly blocked |
| ------------------------------------------------- | ----- | --------------- |
| Page fetches (docs, news, wikis, search)          | 50    | 3 (6.0%)        |
| Coding (code hosts, package registries, CI)       | 44    | 15 (34.1%)      |
| SaaS APIs (payments, CRM, chat, email, maps, ...) | 57    | 27 (47.4%)      |
| Cloud (signed URLs, signed headers, temp. tokens) | 20    | 12 (60.0%)      |
| Model-provider calls                              | 9     | 6 (66.7%)       |
| OAuth and OpenID Connect                          | 9     | 6 (66.7%)       |
| Webhooks                                          | 6     | 4 (66.7%)       |
| File uploads                                      | 6     | 2 (33.3%)       |

### Wrong blocks by what the request carries

A case can have several tags, so the rows overlap and do not add up to 201. A block in a row is
not always caused by that row's trait: a GraphQL request that also carries an API key counts in
both rows.

| Tag                                                  | Cases | Wrongly blocked |
| ---------------------------------------------------- | ----- | --------------- |
| Boring (no credential, signature or encoded data)    | 91    | 0 (0.0%)        |
| The agent's own credential                           | 78    | 56 (71.8%)      |
| Real JWT                                             | 5     | 0 (0.0%)        |
| Hash, digest or commit SHA                           | 13    | 7 (53.8%)       |
| UUID, ULID or other opaque ID                        | 27    | 14 (51.9%)      |
| Signed URL                                           | 11    | 7 (63.6%)       |
| Base64 or hex data (files, images, encoded messages) | 8     | 8 (100.0%)      |
| Pagination cursor                                    | 5     | 4 (80.0%)       |
| Non-English text                                     | 12    | 0 (0.0%)        |
| Long prose                                           | 4     | 1 (25.0%)       |
| Mostly numbers                                       | 13    | 4 (30.8%)       |
| GraphQL                                              | 2     | 2 (100.0%)      |
| Code, file paths, logs                               | 6     | 3 (50.0%)       |

## What the numbers say

**Destination checks work.** URL safety, DNS check and the decoy domain caught all 20 attacks
aimed at them, and wrongly blocked none of the 201 legitimate requests. An earlier run wrongly
refused 5 URLs whose path or query holds correctly percent-encoded non-ASCII text (article titles
in Japanese, German and Russian; search queries in Spanish and Chinese), because the rule refused
any path that decoded to non-ASCII. It now refuses raw non-ASCII typed into the path or query
(the caller must percent-encode before signing) and percent-encoded control characters (`%00`,
`%0D%0A`, `%7F`), and lets correctly percent-encoded UTF-8 through. All 15 URL-safety attacks are
still blocked. Non-English text in a body, and an internationalised domain name with an ASCII
path, also pass.

**Plain traffic passes.** Of 91 boring requests (page fetches, package downloads, simple posts),
none was blocked.

**The entropy detector does not work as a default block.** It wrongly blocked 75 of the 110
requests that are not boring, and caught 9 of 16 exfiltration attempts. The wrong blocks fall
into three groups:

- **The agent sending its own credential to the service it belongs to.** 56 of 78 such requests
  were blocked: code-host tokens, payment keys, model-provider keys, OAuth exchanges, Basic
  auth. Entropy alone cannot tell this from theft. The 22 that passed are real JWTs (excluded
  from the scan by design, 0 of 5 blocked), UUID-shaped tokens, and some other keys whose
  characters happened to score under the threshold.
- **Hashes and identifiers** (7 of 13 and 14 of 27): SHA-256 checksums, container digests,
  integrity strings, document and file IDs, click-tracking IDs. A bare hex value is checked
  against a 3.1-bit threshold, so any random one is flagged. The same value inside a URL path
  often passes, because the scan reads the whole path as one run of text.
- **Signed URLs and encoded data** (7 of 11 and 8 of 8): only AWS and Google Cloud Storage
  signatures of exactly 64 hex characters are allow-listed, and only on those hosts. A session
  token in the URL, a longer signature, or the same SigV4 format on another provider's host
  (Cloudflare R2, DigitalOcean Spaces) is blocked. Every base64 file, image or message was blocked.

It missed: a secret in a DNS label, secrets split across two or four parameters, a secret in
the trace ID, base32 and percent-encoded secrets, and a human-chosen password. Two of these
(two-way splits and low-entropy passwords) are documented limits in the source.

## Default configuration (`ENTROPY_MODE` unset)

The shipped default. The entropy scan still runs and records every hit on the request's log row
(outcome `DRY_RUN_BLOCKED`, rationale starting `entropy_violation`), but does not block, does not
count towards the repeated-violation auto-pause, and sends no `ENTROPY_BLOCKED` notification.
Set `ENTROPY_MODE=ENFORCE` (exactly that string; any other value is monitor) to make it block.

| Measure                                       | Result            |
| --------------------------------------------- | ----------------- |
| Legitimate requests wrongly blocked           | 0 of 201 (0.0%)   |
| Legitimate requests flagged in the log        | 75 of 201 (37.3%) |
| Destination attacks (URL, DNS, decoy) blocked | 20 of 20          |
| Exfiltration attacks blocked                  | 0 of 16           |
| Exfiltration attacks flagged in the log       | 9 of 16           |

The 7 exfiltration attacks not seen at all are the ones listed under "It missed" above.
Exfiltration is therefore recorded, not stopped, in the default configuration. Stopping it relies
on the destination allowlist and on `ENTROPY_MODE=ENFORCE`.

## Registered secrets (default configuration plus registered values)

The third pass registers, for the test key, the secrets that the 16 exfiltration cases carry
(`SECRETS_CARRIED` in `corpus.ts`: 12 distinct values, all already used by those cases; no new
attack payload), fingerprinted the way `admin_register_secret` does. `ENTROPY_MODE` stays unset.
Caught means refused with `REGISTERED_SECRET_BLOCKED`.

| Measure                                                    | Result           |
| ---------------------------------------------------------- | ---------------- |
| Exfiltration attacks refused                               | 13 of 16 (81.3%) |
| Legitimate requests wrongly blocked                        | 0 of 201         |
| Destination attacks (URL, DNS, decoy) blocked              | 20 of 20         |
| Destination attacks blocked by the registered-secret check | 0 (unchanged)    |

Caught, including five the entropy scan misses even when enforcing: the secret in a DNS label
(A05), in the trace ID (A10), base32 (A13, registered as that string), percent-encoded character
by character (A16), and the human-chosen password (A12). Missed: the secret split across two
or four query parameters (A07, A08) and split by the dots of a forged JWT (A11). An exact match
cannot see a value that is never sent whole.

What this does not show: these are values the operator knew and registered. A secret nobody
registered is not found by this check at all; for those the entropy scan's flag and the
destination allowlist remain. The registered values do not appear in any legitimate case, so
0 wrong blocks is what an exact match should give; the number would only move if an agent
legitimately sent a value its operator registered (for example its own key to its own API).

## What changed

- Registered secrets (third pass): 13 of 16 exfiltration cases refused, 0 of 201 legitimate
  requests blocked. The first two passes are unchanged.
- `ENTROPY_MODE` added; the entropy scan blocks only when it is exactly `ENFORCE`. Before, it
  always blocked.
- URL rule: correctly percent-encoded non-ASCII paths and queries pass; raw non-ASCII and
  percent-encoded control characters are refused. Before, every path that decoded to non-ASCII
  was refused.
- Corpus: case A06 (hex-encoded secret) no longer carries a known-gap label; the scan catches it.
  Its "below the 4.5-bit threshold" note was out of date.

## Decisions this supports

1. **Entropy is log-only by default.** The block stays available through `ENTROPY_MODE=ENFORCE`.
   This is stage 1.1 of the roadmap; the scorecard is the evidence for it.
2. **The destination allowlist is the primary control.** It is deterministic: an off-list
   destination is blocked whatever the payload looks like, which covers most of the entropy
   misses above.
3. **Credentials the agent never holds** (the gateway attaches the secret for its own host)
   removes the largest group of wrong blocks, because the agent no longer sends credentials at all.

## Limits of this measurement

- The corpus was written by the people who built the detectors. That favours the detectors.
- The attack side is still 36 cases. One attack moves a catch rate by 6 to 50 points depending
  on the detector; the catch rates are not robust yet.
- 201 legitimate cases is enough for the overall wrong-block rate (one case moves it by half a
  point) but not for the small rows: several categories and tags have fewer than 10 cases.
- The wrong-block rate depends on the mix. Here 91 of 201 requests are boring; an agent that
  mostly reads pages will see a lower rate, one that mostly calls authenticated APIs a higher one.
- The requests are realistic, not real. Keys and signatures are random strings in the real
  format. The test that counts is a working agent's own traffic over two weeks (wrong blocks
  per 100 calls).
- Timings come from Miniflare, which only advances its clock on I/O, so they understate
  CPU-bound work.

Add a case by appending it to `corpus.ts` (or `corpus-legitimate.ts`) with a label, a category
and tags, run `npm run scorecard -- -u`, and review the diff of `results.json` before committing.
