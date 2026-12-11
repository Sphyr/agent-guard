<!-- generated-by: gsd-doc-writer -->

# sphyr-console

Operator dashboard SPA for Sphyr Agent Guard — key management, session monitoring, and credit ledger.

Part of the [Sphyr Agent Guard monorepo](../../README.md).

## What it does

The console is a React 19 single-page application served at `console.sphyr.io`. Operators use it to:

- Create, revoke, and rotate API keys
- Monitor agent sessions and inspect blocked requests (Sphyr Trace)
- Review overview metrics and credit balance/usage
- Configure notifications and webhook destinations

The SPA communicates with the Agent Guard Worker API via relative paths (`/v1/console`). In development, Vite proxies those requests to the local Wrangler Worker running on port 8787.

## Routes

Routes are defined in `App.tsx` with `react-router` v7. Page components are lazy-loaded via `React.lazy`/`Suspense`. The authenticated routes (`/overview`, `/keys`, `/keys/new`, `/trace`, `/settings`, `/settings/activity`, `/settings/privacy`, `/settings/billing`) are nested under the `AppShell` layout route, which guards them behind a session. The public routes (`/login`, `/cli-auth`, `/device`) render outside the shell.

| Path                 | Component          | Description                                          |
| -------------------- | ------------------ | ---------------------------------------------------- |
| `/login`             | `LoginPage`        | Session-based login                                  |
| `/cli-auth`          | `CliAuthPage`      | Deprecated loopback CLI auth — points users to device flow |
| `/device`            | `DeviceVerifyPage` | Device flow (RFC 8628) user-code verification screen |
| `/overview`          | `OverviewPage`     | Metric strip, blocks-by-category, recent blocks, key summary |
| `/keys`              | `KeysPage`         | API key listing with create/revoke/rotate and key drawer |
| `/keys/new`          | `KeysNewPage`      | Create a new API key                                 |
| `/trace`             | `TracePage`        | Agent session monitoring (Sphyr Trace) and request detail |
| `/settings`          | `SettingsPage`     | Operator settings, notifications, and webhook destinations |
| `/settings/activity` | `SettingsPage`     | Settings page scoped to the activity view            |
| `/settings/privacy`  | `SettingsPage`     | Settings page scoped to the privacy view             |
| `/settings/billing`  | `SettingsPage`     | Settings page scoped to the billing view             |
| `/dashboard`         | —                  | Legacy redirect → `/overview`                        |

The index route (`/`) and any unmatched path (`*`) also redirect to `/overview`.

## Source structure

```
apps/console/src/
  App.tsx                    # Route definitions (react-router v7, lazy-loaded pages)
  main.tsx                   # React entry point (BrowserRouter + ErrorBoundary)
  pages/
    LoginPage.tsx            # Login form
    OverviewPage.tsx         # Metrics, blocks-by-category, recent blocks, key summary
    KeysPage.tsx             # API key listing with create/revoke/rotate + drawer
    KeysNewPage.tsx          # Key creation form
    TracePage.tsx            # Sphyr Trace — agent session/request monitoring
    SettingsPage.tsx         # Settings, notifications, webhook destinations + activity & privacy views
    CliAuthPage.tsx          # Deprecated loopback CLI auth notice
    DeviceVerifyPage.tsx     # Device flow user-code verification
  components/
    AppShell.tsx             # Layout shell with authenticated route guard
    Header.tsx               # Top navigation bar
    MetricStrip.tsx          # Overview metric tiles
    BlocksByCategoryPanel.tsx, RecentBlocksPanel.tsx
                             # Overview analytics panels
    CreditsPanel.tsx         # Credit balance / ledger panel
    KeysTable.tsx, KeyRow.tsx, OverviewKeysTable.tsx
                             # Key listing tables/rows
    KeyDrawer.tsx            # Per-key detail drawer
    CreateKeyModal.tsx, CopyKeyModal.tsx, RevokeKeyModal.tsx, RotateConfirmDialog.tsx
                             # Key lifecycle dialogs
    TraceSessionsTable.tsx, TraceKeySidebar.tsx
                             # Trace session listing + key filter sidebar
    FilterBar.tsx, FilterChip.tsx, ActivityFilterBar.tsx
                             # URL-driven filter controls
    AddDestinationDialog.tsx, AddRuleDialog.tsx, WebhookSecretModal.tsx, DeleteConfirmDialog.tsx
                             # Settings/notification dialogs
    CopyButton.tsx, ErrorBoundary.tsx
                             # Shared UI primitives
    ui/                      # shadcn/ui primitive components (Radix UI)
  hooks/
    useAuth.ts               # Authentication state and session management
    useBalance.ts            # Credit balance fetching
    useKeys.ts               # API key CRUD operations
    useAnalytics.ts          # Overview/analytics data fetching
    useHandleBuy.ts          # Credit purchase flow handler
  lib/
    api.ts                   # consoleApi fetch wrapper (named methods, session-expiry redirect)
    utils.ts                 # Shared utilities
```

## Development

Prerequisites: Node 22, `nvm use` from the monorepo root.

```bash
# From the monorepo root
nvm use
npm ci

# Start the Vite dev server (port 5174)
npm run dev --workspace=apps/console
```

The dev server proxies `/v1/console` requests to `http://localhost:8787`. Start the local Wrangler Worker first so API calls resolve:

```bash
# In a separate terminal from the monorepo root
npm run dev:api  # starts the API Worker (wrangler dev) on port 8787
```

## Build commands

| Command              | Description                                          |
| -------------------- | ---------------------------------------------------- |
| `npm run dev`        | Start Vite dev server on port 5174 with API proxy    |
| `npm run build`      | Type-check then produce production bundle in `dist/` |
| `npm run preview`    | Serve the production build locally                   |
| `npm run typecheck`  | Run TypeScript type-checking without emitting        |
| `npm run test`       | Run Vitest test suite once                           |
| `npm run test:watch` | Run Vitest in watch mode                             |

All commands can be scoped from the monorepo root with `--workspace=apps/console`.

## Tests

Tests use Vitest with `@testing-library/react` and jsdom.

```bash
# Run from the monorepo root:
npm run test:console
# or from the workspace:
npm test --prefix apps/console
```

Test files live in `src/__tests__/` (~30 spec files plus a shared `setup.ts`). They cover the pages, components, hooks, and the API client. A representative subset:

- Pages: `OverviewPage.test.tsx`, `OverviewPage.smoke.test.tsx`, `KeysPage.test.tsx`, `TracePage.test.tsx`, `SettingsPage.test.tsx`, `SettingsPage.activity.test.tsx`, `LoginPage.test.tsx`, `DeviceVerifyPage.test.tsx`
- Components: `KeysTable.test.tsx`, `KeyDrawer.test.tsx`, `CreateKeyModal.test.tsx`, `CopyKeyModal.test.tsx`, `RevokeKeyModal.test.tsx`, `Header.test.tsx`, `AppShell.test.tsx`, `MetricStrip.test.tsx`, `FilterBar.test.tsx`, `RecentBlocksPanel.test.tsx`, `TraceSessionsTable.test.tsx`, `TraceKeySidebar.test.tsx`, `WebhookSecretModal.test.tsx`, `CopyButton.test.tsx`, `KeyRow.trace-link.test.tsx`, `dialog.test.tsx`
- Hooks & lib: `useKeys.test.ts`, `useAnalytics.test.ts`, `api.test.ts`, `utils.test.ts`
- Docs: `docs-structure.test.ts` (asserts structure of repo-level `docs/QUICKSTART.md` and `docs/AGENT_INTEGRATION.md`)

## Tech stack

- React 19, react-router v7
- Vite 8, TypeScript 5, Tailwind CSS v4
- shadcn/ui component primitives (Radix UI)
- Recharts for usage charts
- Vitest + Testing Library for tests

## Coverage

Run the test suite with coverage reporting:

```bash
# From the monorepo root:
npm run test:coverage --workspace=apps/console
# or from the workspace:
npm run test:coverage --prefix apps/console
```

Coverage is collected via v8 and reported as text, JSON, and HTML (output to `coverage/`). The configured thresholds (`vitest.config.ts`) enforce a minimum of **55%** across all four dimensions:

| Dimension  | Threshold |
| ---------- | --------- |
| Statements | 55%       |
| Branches   | 55%       |
| Functions  | 55%       |
| Lines      | 55%       |

## Code style

Source formatting uses Prettier. Config is inherited from the monorepo root.

```bash
# Check formatting:
npm run format:check --workspace=apps/console

# Apply formatting:
npm run format --workspace=apps/console
```

Both commands operate on `src/` only. CI enforces `format:check` — run it locally before opening a PR.
