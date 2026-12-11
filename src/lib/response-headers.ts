// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Canonical response header names for the agent-native response contract.
 *
 * Centralized here to prevent casing drift across response sites.
 * so typos in header names cannot produce silent middleware failures — any reference uses
 * the exported constant. The middleware in src/index.ts and the tests in tests/mcp/ both
 * import from this module.
 *
 * Intentional dual casing: HDR_REQUEST_ID ("X-Request-Id") is the existing pre-Phase-61
 * header (emitted by requestIdMiddleware for backward compatibility). HDR_REQUEST_ID_UPPER
 * ("X-Request-ID") is the canonical casing. Both carry the same UUID value.
 */
export const HDR_CREDITS_REMAINING = 'X-Credits-Remaining';
export const HDR_QUOTA_REMAINING = 'X-Quota-Remaining';
export const HDR_KEY_CAP_REMAINING = 'X-Key-Cap-Remaining';
export const HDR_REQUEST_ID = 'X-Request-Id'; // pre-existing casing — kept for backward-compat
export const HDR_REQUEST_ID_UPPER = 'X-Request-ID'; // canonical casing
