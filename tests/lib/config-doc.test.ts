// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, expect, it } from 'vitest';
import { buildSphyrConfigDoc } from '../../src/lib/config-doc';
import { PER_AGENT_MAX_RPS, PER_KEY_MAX_RPS, IP_BACKSTOP_RPS, GN_IP_MAX_RPS, MCP_ENTRY_IP_RPS } from '../../src/lib/constants';

type BuildConfigDocFn = (gatewayVersion: string, supportedSdkVersions: string) => unknown;

describe('buildSphyrConfigDoc', () => {
  const buildWithInjectedSdk = buildSphyrConfigDoc as unknown as BuildConfigDocFn;

  it('emits strict TRUST-01 contract fields including schema_version and rate_limit_layers', () => {
    const doc = buildWithInjectedSdk('1.2.3', '["@sphyr/sdk:^0.2.0","sphyr-sdk:^0.2.0"]') as Record<
      string,
      unknown
    >;

    expect(Object.keys(doc).sort()).toEqual([
      'gateway_version',
      'rate_limit_defaults',
      'rate_limit_layers',
      'schema_version',
      'status_endpoint_url',
      'supported_remediation_actions',
      'supported_sdk_versions',
    ]);
    expect(doc.schema_version).toBe('1.0');
    expect(doc.gateway_version).toBe('1.2.3');
    expect(doc.status_endpoint_url).toBe('https://status.sphyr.io');
    expect(doc.rate_limit_defaults).toEqual({
      per_agent_max_rps: PER_AGENT_MAX_RPS,
      per_key_max_rps: PER_KEY_MAX_RPS,
      ip_backstop_rps: IP_BACKSTOP_RPS,
    });
    expect(doc.rate_limit_layers).toEqual({
      gn_ip_rps: GN_IP_MAX_RPS,
      mcp_ip_rps: MCP_ENTRY_IP_RPS,
    });
  });

  it('parses supported_sdk_versions from injected release metadata', () => {
    const doc = buildWithInjectedSdk('1.2.3', '["@sphyr/sdk:^0.9.0","sphyr-sdk:^0.9.0"]') as {
      supported_sdk_versions: string[];
    };

    expect(doc.supported_sdk_versions).toEqual(['@sphyr/sdk:^0.9.0', 'sphyr-sdk:^0.9.0']);
    expect(doc.supported_sdk_versions).not.toEqual(['@sphyr/sdk:^0.1.0', 'sphyr-sdk:^0.1.0']);
    expect(doc.supported_sdk_versions.every((version) => version.length > 0)).toBe(true);
  });

  it('falls back to safe defaults for malformed sdk metadata', () => {
    const doc = buildWithInjectedSdk('1.2.3', 'not-json') as {
      rate_limit_defaults: { per_agent_max_rps: number; per_key_max_rps: number; ip_backstop_rps: number };
      rate_limit_layers: { gn_ip_rps: number; mcp_ip_rps: number };
      supported_sdk_versions: string[];
    };

    expect(doc.rate_limit_defaults).toEqual({
      per_agent_max_rps: PER_AGENT_MAX_RPS,
      per_key_max_rps: PER_KEY_MAX_RPS,
      ip_backstop_rps: IP_BACKSTOP_RPS,
    });
    expect(doc.rate_limit_layers).toEqual({
      gn_ip_rps: GN_IP_MAX_RPS,
      mcp_ip_rps: MCP_ENTRY_IP_RPS,
    });
    expect(doc.supported_sdk_versions).toEqual(['@sphyr/sdk:^1.0.0-beta.1', 'sphyr-sdk:^1.0.0-beta.1']);
  });
});
