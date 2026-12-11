import { defineConfig } from 'tsup';
import type { Plugin } from 'esbuild';
import * as path from 'path';

// Build-time-only alias: maps TypeScript source import specifiers to the compiled
// dist/errors.js at bundle time. This makes retry-policy.ts ('./errors') and
// index.ts ('./errors.js') resolve to the same physical file as agent_guard_utils.js's
// './ts/dist/errors.js' import — esbuild deduplicates to a single inlined copy,
// eliminating the SphyrError2 rename.
//
// Source-level tests are unaffected: vitest loads TypeScript files directly and
// never applies this plugin, so retry-policy.ts still imports errors.ts (TypeScript
// source) in test context, preserving instanceof compatibility.
const aliasErrorsToDist: Plugin = {
  name: 'alias-errors-to-dist',
  setup(build) {
    build.onResolve({ filter: /^\.\/errors(\.js)?$/ }, (args) => ({
      path: path.resolve(path.dirname(args.importer), 'dist/errors.js'),
    }));
  },
};

// errors.ts is built first via the "build" script in package.json
// (`tsup errors.ts --format esm,cjs --dts --out-dir dist --clean`) so
// dist/errors.js exists before these parallel entries run. (tsup
// runs all defineConfig([]) entries via Promise.all — build order cannot be
// enforced within a single config array.)
// undici is a runtime dependency imported lazily (dynamic import) by
// agent_guard_utils.js only on Node — keep it out of every bundle so dist stays lean
// and the package.json browser-field stub (undici:false) is honored. Set on ALL
// entries, not just index: guard.cjs can pull the core in via its relative import of
// client.js, so any entry could otherwise inline it.
const UNDICI_EXTERNAL = ['undici'];

export default defineConfig([
  {
    // Entry 1: client.ts — plugin remaps './errors' (retry-policy.ts) to dist/errors.js,
    // matching agent_guard_utils.js's './ts/dist/errors.js' (same physical file).
    // esbuild deduplicates to one inlined copy in dist/client.{js,cjs}.
    entry: ['client.ts'],
    format: ['esm', 'cjs'],
    outDir: 'dist',
    clean: false,
    external: UNDICI_EXTERNAL,
    esbuildPlugins: [aliasErrorsToDist],
    // No DTS for client.ts — AgentGuardClient from agent_guard_utils.js is untyped JS;
    // tsup's DTS build fails on the zod-inferred SphyrRequest spread in strict mode.
  },
  {
    // Entry 2: index.ts — plugin remaps './errors.js' (barrel re-export) to dist/errors.js.
    // All three import chains now resolve to the same physical file → esbuild inlines
    // once → no SphyrError2 in dist/index.{js,cjs}.
    entry: ['index.ts'],
    format: ['esm', 'cjs'],
    outDir: 'dist',
    clean: false,
    external: UNDICI_EXTERNAL,
    esbuildPlugins: [aliasErrorsToDist],
    // No dts: same reason as client.ts.
  },
  {
    // Entry 3: guard.ts — the unified Node.js MCP stdio binary (sphyr-mcp).
    // (The former sphyr-proxy entry was removed when the proxy merged into guard.)
    // clean: false is CRITICAL. defineConfig([]) runs every entry via Promise.all; if any
    // entry sets clean: true, it wipes dist/ in parallel with sibling builds, deleting
    // their already-emitted outputs. Cleaning is handled once up-front by tsup.config.errors.ts.
    entry: ['guard.ts'],
    format: ['cjs'], // CJS-only — guard is a binary, not a library module
    outDir: 'dist',
    clean: false,
    external: UNDICI_EXTERNAL,
    banner: { js: '#!/usr/bin/env node' },
  },
  {
    // Entry 4: guard-verify.ts — verify subcommand module dynamically imported by guard.ts.
    // CJS-only (guard.ts is CJS) so `import('./guard-verify.js')` resolves to dist/guard-verify.cjs.
    // No banner — this is an imported module, not a standalone executable (RESEARCH Pitfall 6).
    entry: ['guard-verify.ts'],
    format: ['cjs'],
    outDir: 'dist',
    clean: false,
    external: UNDICI_EXTERNAL,
    // No banner — not a binary entry point; guard.ts uses dynamic import() to load it.
  },
  {
    // Entry 5: guard-config.ts — pure config-parser exposed as the @sphyr/sdk/guard-config
    // subpath export. Downstream phases (124–126) and external consumers import
    // parseDownstreamConfig + DownstreamServerConfig from here. ESM+CJS+DTS keeps the
    // public surface consistent with the './errors' subpath (see Cursor HIGH).
    entry: ['guard-config.ts'],
    format: ['esm', 'cjs'],
    outDir: 'dist',
    clean: false,
    external: UNDICI_EXTERNAL,
    dts: true,
    // No banner — this is a library entry, not a binary.
  },
  {
    // Entry 6: guard-crypto.ts — pure crypto helpers exposed as the @sphyr/sdk/guard-crypto
    // subpath export. Both proxy.ts and guard.ts import from it. ESM+CJS+DTS keeps the
    // public surface consistent with the './guard-config' subpath.
    entry: ['guard-crypto.ts'],
    format: ['esm', 'cjs'],
    outDir: 'dist',
    clean: false,
    external: UNDICI_EXTERNAL,
    dts: true,
    // No banner — this is a library entry, not a binary.
  },
  {
    // Entry 7: guard-audit-log.ts — pure audit-logging helpers exposed as the
    // @sphyr/sdk/guard-audit-log subpath export. Imported by guard.ts (and tests).
    // ESM+CJS+DTS keeps the public surface consistent with './guard-crypto'.
    entry: ['guard-audit-log.ts'],
    format: ['esm', 'cjs'],
    outDir: 'dist',
    clean: false,
    external: UNDICI_EXTERNAL,
    dts: true,
    // No banner — this is a library entry, not a binary.
  },
]);
