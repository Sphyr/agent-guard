# Contributing to Sphyr Agent Guard

Thank you for contributing. This file is for human contributors. If you are an AI coding agent, see [AGENTS.md](./AGENTS.md) instead — it covers architecture invariants, canonical helpers, and agent-specific guidance that is not repeated here.

---

## Developer Certificate of Origin

All contributions require a DCO sign-off. Add a `Signed-off-by` line to every commit:

```
Signed-off-by: Your Name <your.email@example.com>
```

With the Git CLI, use the `-s` flag:

```bash
git commit -s -m "feat: your change"
```

See [DCO.md](./DCO.md) for the full DCO text and what you are certifying.

Maintainers check for the sign-off before merging. To add a missing one to your last commit:

```bash
git commit --amend --no-edit --signoff
git push --force-with-lease
```

For multiple commits:

```bash
git rebase --signoff HEAD~<N>
git push --force-with-lease
```

---

## Local Development Setup

Follow these steps to set up your local environment:

**Prerequisites:** Node.js 22 or newer (`engines` in `package.json` enforces `>=22.0.0`; `.nvmrc` pins the baseline to Node 24, the current Active LTS). Use nvm:

```bash
nvm use
```

**Install and generate types:**

```bash
npm ci
npm run setup   # generates Cloudflare binding types (worker-configuration.d.ts) AND builds the admin SPA bundle
```

**Start the API worker in dev mode:**

```bash
npm run dev:api   # wrangler dev -c wrangler.api.toml
```

For a fuller orientation to the codebase — key files, architecture invariants, security conventions, and canonical helpers — read [AGENTS.md](./AGENTS.md).

---

## Coding Standards

- **Linting:** ESLint via `eslint.config.mjs`. Run: `npm run lint` (covers `src/`).
- **Formatting:** Prettier. Run: `npm run format` to write, `npm run format:check` to verify.
- **Type checking:** `npm run typecheck` (runs `wrangler types --config wrangler.api.toml` then `tsc --noEmit`).
- This repository does not run CI on pull requests yet. Maintainers run lint, format, typecheck and the tests before merging; please run them locally first.

---

## Branch Conventions

- Branch from `main`.
- Name branches descriptively: `feat/`, `fix/`, `docs/`, `refactor/`, `test/` prefixes are conventional.
- Keep branches short-lived and scoped to a single concern.

---

## Pull Request Guidelines

- Each PR should address a single logical change — one feature, one fix, or one refactor.
- All commits in the PR must carry a `Signed-off-by` line (DCO requirement).
- Tests must pass. Run the specific test file(s) related to your change before submitting:
  ```bash
  nvm use && npx vitest run tests/<specific-file>.test.ts
  ```
  Run the full suite before pushing:
  ```bash
  nvm use && npm test
  ```
  See [docs/TESTING.md](./docs/TESTING.md) for testing strategy and patterns.
- Do not break existing test coverage thresholds (80% statements/lines/functions, 78% branches).
- Security-critical files (`src/mcp/gateway/phases/`, `src/lib/crypto.ts`, `src/lib/dns.ts`) require extra care. Note the relevant security audit finding in your PR description if the change touches a phase or cryptographic helper.
- Do not register new tools in `createPublicMcpServer` that expose admin functionality — the public and admin MCP servers are kept separate by design.

### Security Conventions

**Rate limiting:** Every new authenticated route — login, logout, OAuth callbacks, device-flow approval, CSV exports, any state-mutating admin action — must include per-IP rate limiting using `checkWindowRateLimit` from `src/lib/rate-limit.ts` with `failClosed: true` (OWASP ASVS V4.1.5 + V11.1.4). PRs adding a new route without rate limiting will be rejected.

**OAuth state binding:** OAuth-style flows that accept a callback parameter (`state`, `code`, etc.) must bind the parameter to a same-origin HttpOnly cookie validated with `constantTimeEqual` (RFC 6749 §10.12 + OAuth 2.0 BCP §4.7). The double-submit cookie pattern at `src/routes/console.ts /auth/github` is the canonical example.

**SSRF filtering:** Any new outbound HTTP request from gateway code must pass through `SSRF_HOSTNAME_RE` or the webhooks hostname check — both import from `CLOUD_METADATA_HOSTNAMES` in `src/lib/constants.ts`. Do not introduce new outbound-fetch paths without this filter (OWASP API7:2023).

---

## Issue Reporting

Report bugs and request features via [GitHub Issues](https://github.com/Sphyr/agent-guard/issues).

For a bug report, include:

- Steps to reproduce
- Expected behavior and actual behavior
- Node.js version (`node --version`) and OS
- Any relevant error messages or log output

For a security vulnerability, do **not** open a public issue. Email security@sphyr.io instead. See [SECURITY.md](./SECURITY.md) for the responsible disclosure policy.

---

## Source Posture

Sphyr Agent Guard is currently a **maintainer-only source repository**. The `main` branch accepts commits from the core team only. External contributions are welcomed as:

- **Issues** — bug reports, feature requests, and questions via [GitHub Issues](https://github.com/Sphyr/agent-guard/issues).
- **Pull Requests** — patches proposed by the community are reviewed and may be merged at maintainer discretion, but the project is not actively seeking broad external development contributions at this stage.

This posture reflects the early-stage nature of the project and the security-critical nature of the codebase. It may evolve as the project matures.
