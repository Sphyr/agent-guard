// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { ActionCode } from '../mcp/utils/errors';
import { PER_AGENT_MAX_RPS, PER_KEY_MAX_RPS, IP_BACKSTOP_RPS, GN_IP_MAX_RPS, MCP_ENTRY_IP_RPS } from './constants';

/**
 * Public JSON document for `GET /.well-known/sphyr-config`.
 * Field names and semantics follow the TRUST-01 discovery contract (phase-63).
 */
export interface SphyrPublicConfigDoc {
  schema_version: '1.0';
  gateway_version: string;
  supported_sdk_versions: string[];
  rate_limit_defaults: {
    per_agent_max_rps: number;
    per_key_max_rps: number;
    ip_backstop_rps: number;
  };
  // Supplementary: all active limit layers for operator discovery. Primary operator-facing tiers are in rate_limit_defaults above.
  rate_limit_layers: {
    gn_ip_rps: number; // post-auth per-IP ceiling in sphyr_net phase 04
    mcp_ip_rps: number; // pre-auth MCP route entry gate
  };
  supported_remediation_actions: readonly ActionCode[];
  status_endpoint_url: string;
}

const DEFAULT_SUPPORTED_SDK_VERSIONS = ['@sphyr/sdk:^1.0.0-beta.1', 'sphyr-sdk:^1.0.0-beta.1'] as const;

/**
 * Full set of {@link ActionCode} values agents may see in remediation payloads.
 * Invariant: this list is the canonical TRUST-01 export for remediation capabilities.
 */
export const SUPPORTED_REMEDIATION_ACTIONS: readonly ActionCode[] = [
  'REAUTHENTICATE',
  'RESIGN',
  'CLEAN_BODY',
  'BACKOFF',
  'TOPUP',
  'RETRY_WITH_URL',
  'FIX_URL',
  'FIX_HEADERS',
  'ABORT',
  'ABORT_TASK',
] as const;

/**
 * Parse release-injected SDK support metadata into the strict contract wire format.
 *
 * @param supportedSdkVersionsEnv JSON array string injected by release workflow.
 * @returns Canonical SDK version identifiers for agent discovery.
 *
 * Invariant: only non-empty string entries are accepted; malformed metadata falls back to
 * known-safe defaults so endpoint shape remains deterministic and versioned.
 * Provenance: value is expected to come from release artifacts, not manual edits.
 */
export function parseSupportedSdkVersions(supportedSdkVersionsEnv: string): string[] {
  try {
    const parsed = JSON.parse(supportedSdkVersionsEnv) as unknown;
    if (!Array.isArray(parsed)) {
      return [...DEFAULT_SUPPORTED_SDK_VERSIONS];
    }
    const values = parsed.filter((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0);
    return values.length > 0 ? values : [...DEFAULT_SUPPORTED_SDK_VERSIONS];
  } catch {
    return [...DEFAULT_SUPPORTED_SDK_VERSIONS];
  }
}

/**
 * Build the public machine contract for `/.well-known/sphyr-config`.
 *
 * @param gatewayVersion Build-injected gateway release version.
 * @param supportedSdkVersionsEnv Release-injected JSON array string of supported SDK versions.
 * @returns Strict TRUST-01 contract object with stable schema and deterministic required fields.
 *
 * Invariants:
 * - `schema_version` is always present and fixed for this contract generation.
 * - fallback behavior never omits required fields on malformed env input.
 * - output contains only canonical shape (no compatibility aliases).
 */
export function buildSphyrConfigDoc(gatewayVersion: string, supportedSdkVersionsEnv: string): SphyrPublicConfigDoc {
  return {
    schema_version: '1.0',
    gateway_version: gatewayVersion,
    supported_sdk_versions: parseSupportedSdkVersions(supportedSdkVersionsEnv),
    rate_limit_defaults: {
      per_agent_max_rps: PER_AGENT_MAX_RPS,
      per_key_max_rps: PER_KEY_MAX_RPS,
      ip_backstop_rps: IP_BACKSTOP_RPS,
    },
    // Supplementary: all active limit layers for operator discovery. Primary operator-facing tiers are in rate_limit_defaults above.
    rate_limit_layers: { gn_ip_rps: GN_IP_MAX_RPS, mcp_ip_rps: MCP_ENTRY_IP_RPS },
    supported_remediation_actions: SUPPORTED_REMEDIATION_ACTIONS,
    status_endpoint_url: 'https://status.sphyr.io',
  };
}
