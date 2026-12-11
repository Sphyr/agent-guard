import { z } from 'zod';

export const actionEnum = z.enum([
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
]);

export const remediationSchema = z
  .object({
    action: actionEnum.optional(),
    description: z.string().min(1),
    parameters: z
      .object({
        retry_after_ms: z.number().int().nonnegative().optional(),
        redirect_location: z.string().nullable().optional(),
        degraded_mode: z.boolean().optional(),
        whitelist: z.array(z.string()).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export const requestSchema = z
  .object({
    url: z
      .string()
      .url()
      .refine((v) => v.startsWith('https://'), { message: 'url must use HTTPS' }),
    mthd: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']),
    cat: z.string().min(1).default('api-call'),
    body: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    trace_id: z.string().optional(),
    dry_run: z.boolean().optional(),
  })
  .strict();

// denial_proof shape attached to post-session block envelopes.
// Field key order in JSON.stringify is determined by the SORTED_KEYS replacer in src/lib/crypto.ts;
// these schemas validate the shape regardless of key order.
// session_id is a salted session reference (not the session token) on receipts issued
// from 2026-12-09; older receipts carry the raw token. Both are plain strings here.
export const denialPayloadSchema = z
  .object({
    block_reason: z.string(),
    kid: z.string(),
    request_id: z.string(),
    session_id: z.string(),
    timestamp: z.number().int(),
  })
  .strict();

export const denialProofSchema = z
  .object({
    payload: denialPayloadSchema,
    sig: z.string(),
    // Phase 134 D-01: SPKI base64 of the Ed25519 public key, embedded so receipts
    // verify offline. Optional in the schema (D-06) for two reasons:
    //   1. Backward compat with Phase 81-era receipts.
    //   2. Defense-in-depth: emission-layer omit branch in attachDenialProof if
    //      DENIAL_PUBLIC_KEY_SPKI loads as empty-string (partial-deploy state).
    // In normal operation production cold-start ALWAYS sets this — revised D-07.
    public_key: z.string().optional(),
    // Phase 134 D-02: Durable public archive URL for the same key.
    // Same optional rationale as public_key.
    // Phase 134 T-134-08: restrict to https: — Zod `.url()` accepts `javascript:`, `file:`.
    key_url: z
      .string()
      .url()
      .refine((v) => v.startsWith('https://'), { message: 'key_url must use https://' })
      .optional(),
  })
  .strict();

export const responseSchema = z
  .object({
    ok: z.boolean(),
    status: z.number().int().nonnegative(),
    request_id: z.string().optional(),
    outcome: z.string().optional(),
    body: z.string().optional(),
    error: z.string().optional(),
    code: z.string().optional(),
    retryable: z.boolean().optional(),
    docs_url: z.string().url().optional(),
    remediation: remediationSchema.optional(),
    denial_proof: denialProofSchema.optional(),
  })
  .strict();

/**
 * Canonical Zod schema for the `audit_sess` handshake response (SESS-04).
 *
 * Field constraints are aligned to the server's ACTUAL wire shapes:
 *   - agent_id: the server ECHOES the client's input agent_id, which is
 *     constrained to /^[A-Za-z0-9_-]{1,64}$/ (audit_sess input schema).
 *     A UUID is a strict SUBSET — do NOT assume UUID here.
 *   - key_id: not a UUID in production (e.g. TEST_KEY_ID). Use z.string().min(1).
 *   - balance: nullable — the server may degrade to null on a transient D1 read failure
 *     (plan 02 W1 graceful-degradation path).
 *
 * Used by the TS SDK (plan 03) and mirrored in the Python Pydantic model (plan 04).
 */
export const auditSessResponseSchema = z
  .object({
    sess_token: z.string(),
    nonce: z.string(),
    expires_in_sec: z.number().int().nonnegative(),
    expires_at: z.string().datetime(),
    key_id: z.string().min(1),
    issued_at: z.string().datetime(),
    // balance is nullable — server may degrade to null on transient D1 error (plan 02 W1)
    balance: z.number().nonnegative().nullable(),
    // agent_id mirrors the audit_sess server input constraint exactly — a UUID is a valid
    // subset but plain ids like 'test-agent-01' are also valid; do NOT use .uuid()
    agent_id: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
    tool_drift_mode: z.enum(['LOG', 'BLOCK']).optional(),
  })
  .strict();

export const sdkContractJsonSchema = {
  $schema: 'http://json-schema.org/draft-07/schema#',
  $id: 'https://sphyr.io/schemas/sdk-contract.schema.json',
  type: 'object',
  additionalProperties: false,
  properties: {
    request: {
      type: 'object',
      additionalProperties: false,
      required: ['url', 'mthd'],
      properties: {
        url: { type: 'string', format: 'uri' },
        mthd: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'] },
        cat: { type: 'string', minLength: 1 },
        body: { type: 'string' },
        headers: {
          type: 'object',
          additionalProperties: { type: 'string' },
        },
        trace_id: { type: 'string' },
        dry_run: { type: 'boolean' },
      },
    },
    response: {
      type: 'object',
      additionalProperties: false,
      required: ['ok', 'status'],
      properties: {
        ok: { type: 'boolean' },
        status: { type: 'integer', minimum: 0 },
        request_id: { type: 'string' },
        outcome: { type: 'string' },
        body: { type: 'string' },
        error: { type: 'string' },
        code: { type: 'string' },
        retryable: { type: 'boolean' },
        docs_url: { type: 'string', format: 'uri' },
        remediation: {
          type: 'object',
          additionalProperties: false,
          required: ['description'],
          properties: {
            action: {
              type: 'string',
              enum: [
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
              ],
            },
            description: { type: 'string', minLength: 1 },
            parameters: {
              type: 'object',
              additionalProperties: false,
              properties: {
                retry_after_ms: { type: 'integer', minimum: 0 },
                redirect_location: { type: ['string', 'null'] },
                degraded_mode: { type: 'boolean' },
                whitelist: { type: 'array', items: { type: 'string' } },
              },
            },
          },
        },
        denial_proof: {
          type: 'object',
          additionalProperties: false,
          required: ['payload', 'sig'],
          properties: {
            payload: {
              type: 'object',
              additionalProperties: false,
              required: ['block_reason', 'kid', 'request_id', 'session_id', 'timestamp'],
              properties: {
                block_reason: { type: 'string' },
                kid: { type: 'string' },
                request_id: { type: 'string' },
                session_id: { type: 'string' },
                timestamp: { type: 'integer' },
              },
            },
            sig: { type: 'string' },
            public_key: { type: 'string' },
            // Phase 134 T-134-08: pattern enforces https: at JSON Schema layer.
            key_url: { type: 'string', format: 'uri', pattern: '^https://' },
          },
        },
      },
    },
  },
  required: ['request', 'response'],
} as const;
