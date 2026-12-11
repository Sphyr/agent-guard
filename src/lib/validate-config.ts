// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env } from '../types';
import log from './log';
import { parseKeyringVersion } from './crypto';

export const REQUIRED_CONFIG = [
  // CF_ACCOUNT_ID and CF_AE_READ_TOKEN (Analytics Engine reads) are optional: without
  // them /v1/status reports source "not-configured" and admin latency metrics are empty.
  // Ed25519 PKCS8 base64 private key for denial proof signing.
  // Pipeline runs without it (fail-open),
  // but startup validation surfaces a missing-secret diagnostic to the operator.
  { key: 'DENIAL_SIGNING_KEY', minLength: 1 },
  // Ed25519 public key JWK x field — served from /.well-known/sphyr-signing-key.json.
  // Wrangler does NOT inherit top-level [vars] into named environments; each [env.X.vars]
  // block is a complete replacement. Validate at startup so a missing value fails loudly
  // instead of silently serving null from the well-known endpoint.
  { key: 'DENIAL_PUBLIC_KEY_X', minLength: 1 },
  // production-required. The attachDenialProof empty-string
  // check in src/mcp/gateway/pipeline.ts is defense-in-depth, not a fail-open path.
  { key: 'DENIAL_PUBLIC_KEY_SPKI', minLength: 1 },
  { key: 'DENIAL_KEY_URL', minLength: 1 },
  // Secrets active on every request path — missing values cause silent runtime failures.
  { key: 'LOG_SALT', minLength: 32 },
  { key: 'GITHUB_CLIENT_SECRET', minLength: 1 },
  // Hot-path secrets: missing values cause silent runtime failures on every request.
  { key: 'GITHUB_CLIENT_ID', minLength: 1 },
  { key: 'ADMIN_KEY_ID', minLength: 32 }, // also in ADMIN_REQUIRED_CONFIG — intentional dual validation
  // H-03: AES-256-GCM key for encrypting hmac_secret column values in D1.
  // minLength 44 = length of base64-encoded 32-byte key (ceil(32/3)*4 = 44).
  // Legacy key — keep during migration window; remove after all rows re-keyed.
  { key: 'HMAC_ENCRYPTION_KEY', minLength: 44 },
  // versioned keyring.
  // HMAC_KEY_V1 is required (minLength 44 = base64-encoded 32-byte key).
  // Partial-keyring loop below checks every version 1..HMAC_CURRENT_VERSION is present.
  { key: 'HMAC_KEY_V1', minLength: 44 },
  { key: 'HMAC_CURRENT_VERSION', minLength: 1 },
] as const;

// Admin-worker subset — Stripe and AE secrets belong to api-worker only.
// Admin-worker needs: ADMIN_KEY_ID (admin auth) + the full HMAC keyring
// (Pitfall 1 — the admin worker decrypts webhook secrets in cron jobs;
// ).
const ADMIN_REQUIRED_CONFIG = [
  { key: 'ADMIN_KEY_ID', minLength: 32 },
  // keyring — admin cron decrypts webhook secrets, must validate the
  // keyring at startup to fail-closed before the cron fires (Pitfall 1).
  { key: 'HMAC_KEY_V1', minLength: 44 },
  { key: 'HMAC_CURRENT_VERSION', minLength: 1 },
] as const;


/**
 * Partial-keyring hardening.
 *
 * Validates that EVERY version in 1..HMAC_CURRENT_VERSION is present with minLength 44.
 * Fails-closed at startup if an operator deletes a still-in-use historical version key
 * (e.g. removes V1 while CURRENT_VERSION=2) — surfaces as a startup validation failure
 * rather than a runtime decrypt error on the hot path.
 *
 * Migration-window shim: a present HMAC_ENCRYPTION_KEY satisfies v===1 when HMAC_KEY_V1
 * is absent (same fallback as buildKeyring) — remove after migration complete.
 *
 * Logs only key NAMES, never values.
 */
function validatePartialKeyring(env: Env, missing: string[]): void {
  const currentVersion = parseKeyringVersion(env.HMAC_CURRENT_VERSION ?? '1') || 1;
  for (let v = 1; v <= currentVersion; v++) {
    const vKey = `HMAC_KEY_V${v}` as keyof Env;
    const keyMaterial = (env[vKey] as string | undefined) ?? '';
    const isPresent = typeof keyMaterial === 'string' && keyMaterial.length >= 44;
    // Migration shim: HMAC_ENCRYPTION_KEY satisfies v===1 when HMAC_KEY_V1 absent
    const isV1LegacyFallback =
      v === 1 && !isPresent && typeof env.HMAC_ENCRYPTION_KEY === 'string' && env.HMAC_ENCRYPTION_KEY.length >= 44;
    if (!isPresent && !isV1LegacyFallback) {
      missing.push(vKey as string);
      log.error('startup.missing_secret', { key: vKey as string });
    }
  }

  // flag a divergent, un-retired legacy key during the migration-cleanup window.
  // If both HMAC_KEY_V1 and the legacy HMAC_ENCRYPTION_KEY are present but differ, the
  // legacy variable should have been removed — surface it so operators notice (names only,
  // never values).
  const v1Key = (env['HMAC_KEY_V1' as keyof Env] as string | undefined) ?? '';
  if (v1Key && env.HMAC_ENCRYPTION_KEY && v1Key !== env.HMAC_ENCRYPTION_KEY) {
    log.warn('startup.hmac_legacy_key_divergent', {});
  }
}

/**
 * @returns valid=false when any secret is missing OR when an entropy-gated
 *   secret is present but shorter than 32 bytes. `missing` and `weak` are
 *   populated independently so callers can emit distinct diagnostics.
 */
export function validateRequiredConfig(env: Env): { valid: boolean; missing: string[]; weak: string[] } {
  const missing: string[] = [];
  const weak: string[] = [];

  for (const { key, minLength } of REQUIRED_CONFIG) {
    const value = env[key as keyof Env];
    if (typeof value !== 'string' || value.length < minLength) {
      missing.push(key);
      log.error('startup.missing_secret', { key });
    }
  }

  // DENIAL_KEY_URL must be a valid URL (e.g. https://github.com/...).
  // must also use https: — `new URL()` and Zod `.url()` accept
  // `javascript:`, `file:`, etc. The SDK helpers do not fetch this URL today, but the
  // receipt embeds it for consumer-side verification and we must not allow scheme injection.
  const keyUrlValue = env['DENIAL_KEY_URL' as keyof Env];
  if (typeof keyUrlValue === 'string' && keyUrlValue.length >= 1) {
    try {
      const parsed = new URL(keyUrlValue);
      if (parsed.protocol !== 'https:') {
        missing.push('DENIAL_KEY_URL');
        log.error('startup.invalid_url_protocol', {
          key: 'DENIAL_KEY_URL',
          protocol: parsed.protocol,
        });
      }
    } catch {
      missing.push('DENIAL_KEY_URL');
      log.error('startup.invalid_url', { key: 'DENIAL_KEY_URL', value: keyUrlValue });
    }
  }

  // Reject the `REPLACE_WITH_PRODUCTION_SPKI_AT_DEPLOY_TIME` sentinel. A worker booted with
  // the unreplaced placeholder embeds a non-parseable string in every denial receipt, so
  // every verifier would see MALFORMED_KEY.
  const spkiValue = env['DENIAL_PUBLIC_KEY_SPKI' as keyof Env];
  if (typeof spkiValue === 'string' && /^REPLACE_WITH_/i.test(spkiValue)) {
    missing.push('DENIAL_PUBLIC_KEY_SPKI');
    log.error('startup.denial_spki_sentinel', { key: 'DENIAL_PUBLIC_KEY_SPKI' });
  } else if (typeof spkiValue === 'string' && spkiValue.length > 0) {
    // The SPKI embedded in receipts and the JWK x served at /.well-known must be the same
    // Ed25519 key, or receipts that verify against one fail against the other. Logged, not
    // fatal: a mismatch breaks verification, not the gateway itself.
    const xValue = env['DENIAL_PUBLIC_KEY_X' as keyof Env];
    if (typeof xValue === 'string' && !denialKeyPairMatches(spkiValue, xValue)) {
      log.error('startup.denial_key_mismatch', {
        key: 'DENIAL_PUBLIC_KEY_SPKI',
        detail: 'DENIAL_PUBLIC_KEY_SPKI is not a 44-byte Ed25519 SPKI of the same key as DENIAL_PUBLIC_KEY_X',
      });
    }
  }


  // Partial-keyring hardening: check every version 1..HMAC_CURRENT_VERSION is present.
  // This detects operators who delete a still-in-use historical key version at startup,
  // not as a silent runtime decrypt failure on the hot path.
  validatePartialKeyring(env, missing);

  return {
    valid: missing.length === 0 && weak.length === 0,
    missing,
    weak,
  };
}

/**
 * Admin-worker startup validation — checks only the secrets that admin-worker
 * actually needs. Analytics Engine secrets (CF_ACCOUNT_ID, CF_AE_READ_TOKEN)
 * are api-worker concerns and must NOT be checked here.
 *
 * @returns valid=false when any admin secret is missing OR when an entropy-gated
 *   secret is present but shorter than 32 bytes.
 */
export function validateAdminConfig(env: Env): { valid: boolean; missing: string[]; weak: string[] } {
  const missing: string[] = [];
  const weak: string[] = [];

  for (const { key, minLength } of ADMIN_REQUIRED_CONFIG) {
    const value = env[key as keyof Env];
    if (typeof value !== 'string' || value.length < minLength) {
      missing.push(key);
      log.error('startup.missing_secret', { key });
    }
  }

  // Partial-keyring hardening for admin worker (Pitfall 1).
  // Admin cron jobs decrypt webhook secrets — same keyring validation required.
  // Detects partial-keyring states (e.g. CURRENT_VERSION=2 but HMAC_KEY_V2 absent).
  validatePartialKeyring(env, missing);

  return {
    valid: missing.length === 0 && weak.length === 0,
    missing,
    weak,
  };
}

const ED25519_SPKI_PREFIX = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

function decodeBase64(value: string): Uint8Array | null {
  try {
    const std = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
    return Uint8Array.from(atob(padded), (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

/** True when `spkiB64` is a well-formed Ed25519 SPKI whose raw key equals JWK `xB64url`. */
export function denialKeyPairMatches(spkiB64: string, xB64url: string): boolean {
  const spki = decodeBase64(spkiB64);
  const x = decodeBase64(xB64url);
  if (!spki || !x || spki.length !== 44 || x.length !== 32) return false;
  if (!ED25519_SPKI_PREFIX.every((b, i) => spki[i] === b)) return false;
  return x.every((b, i) => spki[12 + i] === b);
}
