# Sphyr SDKs

Typed SDKs for [Sphyr Agent Guard](https://sphyr.io) — verifiable, auditable security checks for every outbound agent request.

## Available Languages

| Language | Package | Quick-Start |
| --- | --- | --- |
| TypeScript / JavaScript | `@sphyr/sdk` | [`sdk/ts/README.md`](./ts/README.md) |
| Python | `sphyr-sdk` | [`sdk/python/README.md`](./python/README.md) |

Both SDKs are available in source form at `sdk/ts/` and `sdk/python/` and published to npm and PyPI.

## Shared Contract

Both SDKs implement the same wire contract defined in [`sdk/contract/`](./contract/):

- `schema.ts` — Zod schema (TypeScript runtime validation)
- `schema.json` — JSON Schema (external tooling, language-agnostic validation)

Cross-language parity is enforced by `sdk/ts/tests/schema-parity.test.ts` and the Python parity tests under `sdk/python/tests/`.

## MCP Server

Both SDKs ship with an MCP Server entry point for transparent sphyr_net routing — Claude Desktop, Cursor, and other MCP clients connect via a single config block. See [sphyr.io/docs/mcp](https://sphyr.io/docs/mcp).

## Documentation

Full reference (error catalog, retry policy, custom transport, timeout config): [sphyr.io/docs](https://sphyr.io/docs).
