# Sphyr Agent Guard — Deployment

How to run the gateway on your own Cloudflare account. You pay Cloudflare directly; nothing talks to the hosted Sphyr service. To try it on your own machine first, use the local quickstart in [docs/GETTING-STARTED.md](./GETTING-STARTED.md#local-quickstart-a-blocked-request-in-three-commands): no account, no secrets to create, three commands.

About 20 minutes. Verified end to end from the public tree on 2026-12-09.

---

## What you deploy

| Surface     | Config                  | Platform           | Notes                                                           |
| ----------- | ----------------------- | ------------------ | --------------------------------------------------------------- |
| API Worker  | `wrangler.api.toml`     | Cloudflare Workers | The gateway, the console API and the `/.well-known/` endpoints. |
| Console SPA | `apps/console/` (Pages) | Cloudflare Pages   | Optional. Sign-in needs a GitHub OAuth App that you register.   |

`wrangler.api.toml` is a template: it has the default section only, with placeholder resource IDs. There is no staging or production section. Create your own sections if you want them.

The admin Worker (`src/admin-entry.ts`) is not needed. Without it, admin sign-in on the API Worker is refused, and keys are created from the command line (step 4).

---

## First deploy

Every command is run from the repository root. Nothing below is run for you; it all changes your Cloudflare account.

**1. Install and sign in.**

```bash
nvm use && npm ci && npm run setup
npx wrangler login
```

**2. Deploy.**

```bash
npm run selfhost:deploy
```

This one command does the whole first deploy, and is safe to run again:

- creates the D1 database, KV namespace and queues named in `wrangler.api.toml` (reusing any that exist) and writes their IDs into the file;
- generates every secret into `.selfhost/secrets.json` (git-ignored, readable only by you) and writes the matching public signing key into `wrangler.api.toml`;
- loads `schema.sql` into a new database and records every migration as applied;
- deploys the Worker, uploads the secrets, points `DENIAL_KEY_URL` at the Worker's own published key, and checks `/ready`.

It prints your gateway's URL, for example `https://agent-guard-api.<your-subdomain>.workers.dev`. Your account needs a workers.dev subdomain (Cloudflare dashboard → Workers & Pages).

Then set `SUPPORT_EMAIL`, `SECURITY_EMAIL`, `LEGAL_EMAIL`, `WEBSITE_URL` and `CONSOLE_URL` in `[vars]` to your own and run `npm run selfhost:deploy` again.

- **Keep `.selfhost/secrets.json` safe.** It holds the keys that encrypt API keys at rest and sign receipts.
- **`LOG_SALT` is permanent.** On cold start the gateway fingerprints it against a seed in D1; a mismatch halts the Worker. Never rotate it after launch.
- The GitHub sign-in settings get placeholder values: the gateway checks they exist but does not use them. Replace them if you deploy the console. The status-endpoint analytics settings (`CF_ACCOUNT_ID`, `CF_AE_READ_TOKEN`) are optional; add them later if you want latency and uptime figures.
- `schema.sql` is the full current schema. Do not run the files in `migrations/` against a new database: they upgrade an existing one. After an update, `npm run migrate -- --remote` applies only new files, in order.

**3. Check it.**

```bash
curl -sS -w '\n%{http_code}\n' https://<your-worker-url>/ready    # expect {"d1":"ok","kv":"ok"} and 200
curl -sS -w '\n%{http_code}\n' https://<your-worker-url>/health   # expect {"status":"ok"} and 200
```

If `/ready` returns 503, the dependency named `"down"` is the problem: `kv` means a wrong KV namespace ID, `d1` means a wrong `database_id` or an unapplied schema. To read the Worker's logs: `npm run tail`. Without the analytics settings, the status endpoint reports `operational` with `source: "not-configured"`; that is expected.

**4. Create a key and try it.** `--allow` is the only set of hosts the key can reach. The credential goes to `.selfhost/my-agent.credential` and is never printed.

```bash
npm run selfhost:key -- --name my-agent --allow example.com
SPHYR_GATEWAY=https://<your-worker-url> SPHYR_CREDENTIAL_FILE=.selfhost/my-agent.credential node examples/local-quickstart/demo.mjs
```

The demo sends one request to an allowed host and one to a host that is not on the list. The second is refused with a signed receipt, which the demo checks against your gateway's published key.

Every forwarded request uses one credit. `selfhost:key` raises the balance to at least 1,000,000 credits; pass `--credits <n>` for another amount. There is no billing in this repository.

**5. Optional: the console SPA.** It needs a GitHub OAuth App (set the real `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`).

```bash
npm run build:console
npm run deploy:console   # wrangler pages deploy, project name sphyr-console
```

Then set the Pages URL as the `CONSOLE_PAGES_URL` secret and set `CONSOLE_URL` in `[vars]` to your console origin.

**Behind a corporate proxy?** The TypeScript SDK opens its own connection to the gateway and ignores `HTTPS_PROXY`. Pass `pinConnection: false` to `SphyrClient` to use the system fetch instead.

---

## Update

1. `npm run migrate -- --remote --dry-run`, then `npm run migrate -- --remote` if anything is pending.
2. `npm run deploy`.

## Roll back

- **Worker:** Cloudflare dashboard, Workers & Pages, your Worker, Deployments tab, select the previous version, Rollback. Or `npx wrangler rollback -c wrangler.api.toml`.
- **Database:** migrations have no automatic down step. Reverse one by hand with `npx wrangler d1 execute agent_guard_db --remote --command="..."`, latest migration first, then delete its row from `schema_migrations`. Restore from an export you took before updating (`npx wrangler d1 export agent_guard_db --remote --output backup.sql`) if a migration stopped half way.
- **Never roll back by changing `LOG_SALT`.** The Worker halts on a fingerprint mismatch. Keep the original value.

## Scheduled jobs

The jobs (shadow-token scan, privacy scrub, idempotency prune, ledger reconciler, weekly hardening) run when something calls the admin Worker's `POST /admin/run-job` with the `X-Admin-Key` header. Cloudflare cron triggers are not used, and this repository does not include a scheduler. If you run the admin Worker, call that endpoint from your own scheduler.

## Monitoring

The API Worker writes two Analytics Engine datasets: `gateway_outcomes` (per-request outcome counters) and `pipeline_latency` (per-phase and total durations). They are optional; the emit calls do nothing when the binding is absent. There is no dependency on an external error-tracking service.
