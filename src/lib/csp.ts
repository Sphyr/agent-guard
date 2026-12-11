// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Shared Content-Security-Policy header value used by both the admin router
// middleware (src/routes/admin.ts) and the SPA catch-all handler (src/index.ts).
// Single source of truth — update here when adding new directives.
//
// ADMIN_CSP is adequate for the admin session auth flow.
// All API calls target /api/admin (same-origin via Hono client — admin-spa/src/lib/api.ts).
// No external CDN, fonts, or auth endpoints. connect-src 'self' is correct.
// No changes required.
export const ADMIN_CSP =
  "default-src 'self'; " +
  "script-src 'self'; " +
  "style-src 'self'; " +
  "font-src 'self' data:; " +
  "img-src 'self' data:; " +
  "connect-src 'self'; " +
  "frame-ancestors 'none'";
