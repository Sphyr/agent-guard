// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { SSRF_HOSTNAME_RE } from '../../../../src/mcp/gateway/constants';
import { CLOUD_METADATA_HOSTNAMES } from '../../../../src/lib/constants';

// ─── SSRF_HOSTNAME_RE cloud metadata coverage ────────────────────────────────
// Asserts that each hostname in CLOUD_METADATA_HOSTNAMES is matched by at least
// one entry in SSRF_HOSTNAME_RE. Keeps the two artefacts in sync automatically:
// adding a hostname to the constant without a regex will fail here.

describe('SSRF_HOSTNAME_RE — cloud IMDS hostname coverage', () => {
  it.each([...CLOUD_METADATA_HOSTNAMES])(
    'blocks cloud metadata hostname: %s',
    (hostname) => {
      const matched = SSRF_HOSTNAME_RE.some((re) => re.test(hostname));
      expect(matched).toBe(true);
    },
  );

  // Explicit spot-checks for the five cloud providers
  const cloudMetadataHosts = [
    'metadata.google.internal', // GCP
    'metadata.aws.com', // AWS (DNS variant)
    'metadata.aws.amazon.com', // AWS (DNS variant)
    'metadata.oracle.com', // OCI
    'metadata.packet.net', // Equinix Metal
  ];

  it.each(cloudMetadataHosts)('explicit block check: %s', (hostname) => {
    const matched = SSRF_HOSTNAME_RE.some((re) => re.test(hostname));
    expect(matched).toBe(true);
  });

  // Verify these hostnames are case-insensitive (regex has /i flag)
  it.each(cloudMetadataHosts.map((h) => h.toUpperCase()))(
    'case-insensitive block: %s',
    (hostname) => {
      const matched = SSRF_HOSTNAME_RE.some((re) => re.test(hostname));
      expect(matched).toBe(true);
    },
  );
});

// ─── CLOUD_METADATA_HOSTNAMES constant structure ─────────────────────────────

describe('CLOUD_METADATA_HOSTNAMES', () => {
  it('is a non-empty readonly array of strings', () => {
    expect(Array.isArray(CLOUD_METADATA_HOSTNAMES)).toBe(true);
    expect(CLOUD_METADATA_HOSTNAMES.length).toBeGreaterThan(0);
    for (const h of CLOUD_METADATA_HOSTNAMES) {
      expect(typeof h).toBe('string');
    }
  });

  it('contains all five expected cloud IMDS hostnames', () => {
    expect(CLOUD_METADATA_HOSTNAMES).toContain('metadata.google.internal');
    expect(CLOUD_METADATA_HOSTNAMES).toContain('metadata.aws.com');
    expect(CLOUD_METADATA_HOSTNAMES).toContain('metadata.aws.amazon.com');
    expect(CLOUD_METADATA_HOSTNAMES).toContain('metadata.oracle.com');
    expect(CLOUD_METADATA_HOSTNAMES).toContain('metadata.packet.net');
  });

  it('does not contain metadata.azure.internal (Azure uses IP-based IMDS)', () => {
    expect(CLOUD_METADATA_HOSTNAMES).not.toContain('metadata.azure.internal');
  });
});
