# Demo merchant: orders only from a trusted agent gateway

A small Cloudflare Worker that plays the merchant in an agent-commerce flow. Anyone can browse; an order is accepted only when the request carries a valid [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) signature from an agent gateway the merchant has chosen to trust.

| Request         | Result                                                                   |
| :-------------- | :----------------------------------------------------------------------- |
| `GET /products` | Open catalogue                                                           |
| `POST /orders`  | `201` with a receipt naming the verified agent, or `401` with the reason |

## What the merchant checks

1. The request has `Signature-Agent`, `Signature-Input` and `Signature` headers.
2. The agent named in `Signature-Agent` is on the merchant's trust list (`TRUSTED_SIGNATURE_AGENTS`).
3. The signature is for agent traffic (`tag="web-bot-auth"`), is fresh, and lives no longer than five minutes.
4. The signature covers the method, host, path, query and body. A signature over the host alone is refused.
5. The body matches its signed `Content-Digest`.
6. The signature verifies against the key the agent publishes at `/.well-known/http-message-signatures-directory`. The directory response must itself be signed for the agent's host.
7. The nonce has not been used before.

The verifier (`src/verify.ts`) uses only WebCrypto and has no dependency on the gateway's code. The gateway's test suite verifies gateway-signed requests with it, so the two implementations are checked against each other on every commit.

## What a verified order proves

The request left the gateway after passing that key's policy checks (destination allowlist, spend cap, rate limits, secret-leak scan), within the last minute, and nobody changed the method, URL or body on the way. It does not say which customer placed the order: all requests from a gateway share one identity.

## Run the checks

From the repository root:

```sh
npx vitest run tests/routes/signature-directory.test.ts   # directory route and this Worker
npx vitest run tests/lib/http-signature.test.ts           # signer and verifier, incl. published test vector
npx vitest run tests/mcp/sphyr_net.test.ts -t "Phase 11"  # gateway to merchant, end to end
```

## Deploy

```sh
cd examples/merchant-verifier
npx wrangler deploy
```

Set `TRUSTED_SIGNATURE_AGENTS` in `wrangler.toml` to the origin of the gateway you trust (default `https://api.sphyr.io`). The gateway must have signing enabled: see `AGENT_SIGNING_KEY` and `SIGNATURE_AGENT_URL` in `docs/CONFIGURATION.md`.

## Limits of the demo

- The nonce store and key-directory cache are per isolate. A production merchant would keep nonces in shared storage so every instance sees them.
- One signature per request is supported. A `Signature-Input` header carrying several signatures is refused.
- Orders are not stored and nothing is charged.
