// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * sdk/ts/tests/schema-parity.test.ts
 *
 * **Pure SDK contract test.** This file intentionally does NOT import from `src/`.
 *
 * It validates the wire contract published in `sdk/contract/schema.ts` (which has TWO
 * representations: a Zod schema for runtime validation and a JSON Schema literal for SDK
 * publishers / external tooling). The contract is the public surface; coupling this test
 * to `src/` would re-introduce the Workers runtime / Miniflare overhead the prior work
 * eliminated and would make schema drift detectable only via integration tests.
 *
 * If you find yourself wanting to import `ERR`, `RETRYABLE_CODES`, or anything from
 * `src/mcp/utils/errors.ts` here — STOP. That coupling belongs in a different test file.
 * SDK-04 only requires Zod ↔ JSON Schema parity, and the pure-contract scope is what
 * keeps this assertion in the "instant CI feedback" tier.
 */

import { describe, it, expect } from 'vitest';
import { actionEnum, auditSessResponseSchema, remediationSchema, requestSchema, responseSchema, sdkContractJsonSchema } from '../../contract/schema';

/**
 * Schema parity guard.
 *
 * The Zod `actionEnum` is consumed by the gateway runtime; the
 * `sdkContractJsonSchema` literal is consumed by SDK publishers, downstream
 * tooling, and external integrators. If a new ActionCode is added to one and
 * not the other, agents see a contract divergence at runtime. This test
 * catches the divergence at CI time.
 *
 * Bonus: also asserts that the envelope-extension fields (`retryable`,
 * `docs_url`) are present in both representations.
 */
describe('SDK contract schema parity [@security]', () => {
  it('actionEnum.options deep-equals sdkContractJsonSchema action.enum', () => {
    const zodOptions = [...actionEnum.options].sort();
    const jsonSchemaEnum = [
      ...sdkContractJsonSchema.properties.response.properties.remediation.properties.action.enum,
    ].sort();
    expect(zodOptions).toEqual(jsonSchemaEnum);
  });

  it('responseSchema accepts retryable (boolean) and docs_url (URL) under .strict()', () => {
    const parsed = responseSchema.parse({
      ok: false,
      status: 429,
      retryable: true,
      docs_url: 'https://sphyr.io/docs/errors/RATE_LIMITED',
    });
    expect(parsed.retryable).toBe(true);
    expect(parsed.docs_url).toBe('https://sphyr.io/docs/errors/RATE_LIMITED');
  });

  it('sdkContractJsonSchema response.properties.retryable is { type: "boolean" }', () => {
    expect(sdkContractJsonSchema.properties.response.properties.retryable).toEqual({
      type: 'boolean',
    });
  });

  it('sdkContractJsonSchema response.properties.docs_url is { type: "string", format: "uri" }', () => {
    expect(sdkContractJsonSchema.properties.response.properties.docs_url).toEqual({
      type: 'string',
      format: 'uri',
    });
  });

  it('remediationSchema accepts redirect_location parameter', () => {
    const result = remediationSchema.parse({
      action: 'RETRY_WITH_URL',
      description: 'redirect blocked',
      parameters: { redirect_location: 'https://example.com' },
    });
    expect(result.parameters?.redirect_location).toBe('https://example.com');
  });

  it('remediationSchema accepts degraded_mode and whitelist parameters', () => {
    const result = remediationSchema.parse({
      action: 'BACKOFF',
      description: 'System is globally paused.',
      parameters: { degraded_mode: true, whitelist: ['api.openai.com', 'api.anthropic.com'] },
    });
    expect(result.parameters?.degraded_mode).toBe(true);
    expect(result.parameters?.whitelist).toEqual(['api.openai.com', 'api.anthropic.com']);
  });

  it('remediationSchema rejects unknown parameters under .strict()', () => {
    expect(() =>
      remediationSchema.parse({
        description: 'test',
        parameters: { unknown_key: 'value' },
      }),
    ).toThrow();
  });

  it('requestSchema.parse({url, mthd}) succeeds and defaults cat to "api-call" [@security]', () => {
    const parsed = requestSchema.parse({
      url: 'https://api.example.com/data',
      mthd: 'GET',
    });
    expect(parsed.cat).toBe('api-call');
  });

  it('sdkContractJsonSchema request.required does not include "cat" [@security]', () => {
    const required = sdkContractJsonSchema.properties.request.required as readonly string[];
    expect(required).not.toContain('cat');
    expect(required).toContain('url');
    expect(required).toContain('mthd');
    expect(required.length).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// GAP-3 [DOCS-04] — sdk/contract/schema.json raw file contains "default": "api-call"
//
// The Zod requestSchema default is already tested above. This block asserts that the
// raw JSON file on disk — consumed by external SDK publishers and tooling — also carries
// the default. A divergence between the JSON file and the Zod schema is a contract bug
// that would be invisible to all existing tests.
// ---------------------------------------------------------------------------

import schemaJson from '../../contract/schema.json';

// ---------------------------------------------------------------------------
// denial_proof field in responseSchema and sdkContractJsonSchema
// ---------------------------------------------------------------------------

describe('denial_proof in SDK contract schema [@security]', () => {
  it('responseSchema accepts an envelope with denial_proof', () => {
    const envelope = {
      ok: false,
      status: 403,
      request_id: 'req_abc',
      code: 'SSRF_BLOCKED',
      error: 'SSRF target is blocked.',
      retryable: false,
      denial_proof: {
        payload: {
          block_reason: 'SSRF_BLOCKED',
          kid: 'k1',
          request_id: 'req_abc',
          session_id: 'sess_xyz',
          timestamp: 1714215600,
        },
        sig: 'fake-base64url-sig',
      },
    };
    expect(() => responseSchema.parse(envelope)).not.toThrow();
  });

  it('responseSchema still accepts an envelope WITHOUT denial_proof (field is optional)', () => {
    const envelope = { ok: true, status: 200 };
    expect(() => responseSchema.parse(envelope)).not.toThrow();
  });

  it('responseSchema rejects denial_proof missing required payload fields (strict)', () => {
    const envelope = {
      ok: false,
      status: 403,
      denial_proof: {
        payload: { block_reason: 'X' },  // missing kid, request_id, session_id, timestamp
        sig: 'abc',
      },
    };
    expect(() => responseSchema.parse(envelope)).toThrow();
  });

  it('sdkContractJsonSchema literal contains denial_proof under response.properties', () => {
    const denialProofProp = (sdkContractJsonSchema as { properties: { response: { properties: Record<string, unknown> } } })
      .properties.response.properties.denial_proof;
    expect(denialProofProp).toBeDefined();
    expect(denialProofProp).toMatchObject({
      type: 'object',
      required: ['payload', 'sig'],
    });
  });

  it('sdk/contract/schema.json raw file contains denial_proof matching the TS literal', () => {
    const jsonDenialProof = (schemaJson as any)?.properties?.response?.properties?.denial_proof;
    const tsDenialProof = (sdkContractJsonSchema as { properties: { response: { properties: Record<string, unknown> } } })
      .properties.response.properties.denial_proof;
    expect(jsonDenialProof).toBeDefined();
    expect(jsonDenialProof).toEqual(tsDenialProof);
  });

  it('responseSchema accepts an envelope with denial_proof including public_key and key_url [@security]', () => {
    const result = responseSchema.safeParse({
      ok: false,
      status: 403,
      denial_proof: {
        payload: {
          block_reason: 'SSRF_BLOCKED',
          kid: 'k1',
          request_id: 'req_abc',
          session_id: 'sess_xyz',
          timestamp: 1747958400,
        },
        sig: 'a'.repeat(86),
        public_key: 'SPKI_BASE64_FAKE',
        key_url: 'https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub',
      },
    });
    expect(result.success).toBe(true);
  });

  it('responseSchema STILL accepts a Phase-81-style envelope without public_key/key_url (backward compat) [@security]', () => {
    const result = responseSchema.safeParse({
      ok: false,
      status: 403,
      denial_proof: {
        payload: {
          block_reason: 'SSRF_BLOCKED',
          kid: 'k1',
          request_id: 'req_abc',
          session_id: 'sess_xyz',
          timestamp: 1747958400,
        },
        sig: 'a'.repeat(86),
      },
    });
    expect(result.success).toBe(true);
  });

  it('responseSchema REJECTS unknown fields inside denial_proof (only public_key/key_url are whitelisted) [@security]', () => {
    const result = responseSchema.safeParse({
      ok: false,
      status: 403,
      denial_proof: {
        payload: {
          block_reason: 'SSRF_BLOCKED',
          kid: 'k1',
          request_id: 'req_abc',
          session_id: 'sess_xyz',
          timestamp: 1747958400,
        },
        sig: 'a'.repeat(86),
        rogue_field: 'should be rejected',
      },
    });
    expect(result.success).toBe(false);
  });

  it('sdkContractJsonSchema literal denial_proof.properties contains public_key and key_url [@security]', () => {
    const props = (sdkContractJsonSchema as any).properties.response.properties.denial_proof.properties;
    expect(props.public_key).toEqual({ type: 'string' });
    // key_url now carries an https-only pattern in addition to format:uri.
    expect(props.key_url).toEqual({ type: 'string', format: 'uri', pattern: '^https://' });
  });

  it('responseSchema REJECTS a non-URL key_url value [@security]', () => {
    const result = responseSchema.safeParse({
      ok: false,
      status: 403,
      denial_proof: {
        payload: {
          block_reason: 'SSRF_BLOCKED',
          kid: 'k1',
          request_id: 'req_abc',
          session_id: 'sess_xyz',
          timestamp: 1747958400,
        },
        sig: 'a'.repeat(86),
        key_url: 'not-a-url',
      },
    });
    expect(result.success).toBe(false);
  });

  it('responseSchema REJECTS a non-https key_url scheme (javascript:) [@security]', () => {
    const result = responseSchema.safeParse({
      ok: false,
      status: 403,
      denial_proof: {
        payload: {
          block_reason: 'SSRF_BLOCKED',
          kid: 'k1',
          request_id: 'req_abc',
          session_id: 'sess_xyz',
          timestamp: 1747958400,
        },
        sig: 'a'.repeat(86),
        key_url: 'javascript:alert(1)',
      },
    });
    expect(result.success).toBe(false);
  });

  it('responseSchema REJECTS a non-https key_url scheme (http://) [@security]', () => {
    const result = responseSchema.safeParse({
      ok: false,
      status: 403,
      denial_proof: {
        payload: {
          block_reason: 'SSRF_BLOCKED',
          kid: 'k1',
          request_id: 'req_abc',
          session_id: 'sess_xyz',
          timestamp: 1747958400,
        },
        sig: 'a'.repeat(86),
        key_url: 'http://github.com/Sphyr/agent-guard',
      },
    });
    expect(result.success).toBe(false);
  });

  it('raw schema.json denial_proof.properties matches the TS literal for the new fields [@security]', () => {
    const jsonProps = (schemaJson as any).properties.response.properties.denial_proof.properties;
    const tsProps = (sdkContractJsonSchema as any).properties.response.properties.denial_proof.properties;
    expect(jsonProps.public_key).toEqual(tsProps.public_key);
    expect(jsonProps.key_url).toEqual(tsProps.key_url);
    // both representations must carry "format": "uri" AND https-only pattern.
    expect(jsonProps.key_url).toEqual({ type: 'string', format: 'uri', pattern: '^https://' });
  });
});

describe('sdk/contract/schema.json raw file has cat default [@security]', () => {
  it('sdk/contract/schema.json parses as a non-null object', () => {
    expect(schemaJson).toBeDefined();
    expect(typeof schemaJson).toBe('object');
    expect(schemaJson).not.toBeNull();
  });

  it('sdk/contract/schema.json cat property has "default": "api-call"', () => {
    const catProp = (schemaJson as any)?.properties?.request?.properties?.cat;
    expect(catProp, 'schema.json must have a properties.request.properties.cat block').toBeDefined();
    expect(catProp.default).toBe('api-call');
  });

  it('sdk/contract/schema.json cat property has type "string"', () => {
    const catProp = (schemaJson as any)?.properties?.request?.properties?.cat;
    expect(catProp.type).toBe('string');
  });

  it('sdk/contract/schema.json cat property has minLength: 1', () => {
    const catProp = (schemaJson as any)?.properties?.request?.properties?.cat;
    expect(catProp.minLength).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// auditSessResponseSchema parity tests
//
// Validates that the canonical handshake response contract accepts real server
// shapes (non-UUID agent_id/key_id, nullable balance) and rejects malformed input.
// Review B1: agent_id uses server input regex, NOT .uuid() — 'test-agent-01' is valid.
// Review W1: balance is nullable — server degrades to null on transient D1 error.
// Review W3: key_id is not a UUID in production (e.g. 'test-key').
// ---------------------------------------------------------------------------

describe('auditSessResponseSchema [@security]', () => {
  const validBase = {
    sess_token: 'tok_abc123',
    nonce: 'nonce_xyz456',
    expires_in_sec: 1800,
    expires_at: '2026-05-31T06:54:00.000Z',
    key_id: 'test-key',         // NON-UUID — proves W3 fix: key_id.min(1) not .uuid()
    issued_at: '2026-05-31T04:54:00.000Z',
    balance: 47.0,
    agent_id: 'test-agent-01',  // NON-UUID — proves B1 fix: regex not .uuid()
  };

  it('accepts a valid full response with non-UUID key_id and agent_id', () => {
    expect(() => auditSessResponseSchema.parse(validBase)).not.toThrow();
  });

  it('accepts balance: null (server may degrade balance on a transient D1 error)', () => {
    expect(() => auditSessResponseSchema.parse({ ...validBase, balance: null })).not.toThrow();
  });

  it('accepts tool_drift_mode BLOCK (optional field)', () => {
    expect(() => auditSessResponseSchema.parse({ ...validBase, tool_drift_mode: 'BLOCK' })).not.toThrow();
  });

  it('rejects an extra field under .strict()', () => {
    expect(() => auditSessResponseSchema.parse({ ...validBase, unknown_field: 'x' })).toThrow();
  });

  it('rejects negative balance', () => {
    expect(() => auditSessResponseSchema.parse({ ...validBase, balance: -1 })).toThrow();
  });

  it('rejects an out-of-range agent_id (disallowed character)', () => {
    // 'bad agent!' contains a space and '!' — both outside /^[A-Za-z0-9_-]{1,64}$/
    expect(() => auditSessResponseSchema.parse({ ...validBase, agent_id: 'bad agent!' })).toThrow();
  });
});
