// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Leaf module: zero non-type imports. Used by api-entry.ts for /mcp.json manifest
// (loaded eagerly) and re-exported by each tool file for locality.

// SECURITY — input hygiene + defense-in-depth. These two fields are committed to the
// v2 length-prefixed HMAC payload (src/mcp/gateway/phases/02-hmac.ts):
//   "sphyr-net-v2:" + LP(nonce) + ... + LP(cat) + LP(trace_id),  LP(f) = byteLen(f):f
// Length-prefixing makes the cat/trace_id boundary unambiguous BY CONSTRUCTION — the
// old collision (cat="a:b",trace="c" == cat="a",trace="b:c") is structurally impossible
// (3:a:b1:c != 1:a3:b:c). CAT_PATTERN (no colon) is therefore DEFENSE-IN-DEPTH, not
// load-bearing: it keeps `cat` clean for logging/analytics and is a second line of
// defense, but the v2 encoding — not this regex — prevents signature reuse. (Under the
// former v1 raw colon-join the regex WAS the sole guard; see spike
//  Single-sourced here and consumed by
// the runtime zod in src/mcp/tools/sphyr_net.ts so the manifest and the enforcer cannot drift.
export const CAT_PATTERN = '^[a-zA-Z0-9\\-_. ]+$';
export const TRACE_ID_PATTERN = '^[a-zA-Z0-9\\-_:.]+$';

export const AUDIT_SESS_INPUT_SCHEMA = {
  type: 'object',
  description:
    'AUTH-08 HMAC handshake. Supply your sphyr_v1_<key_id>.<signing_secret> credential split: key_id + HMAC signature over key_id:agent_id:ts:client_nonce. The signing_secret never leaves the client.',
  properties: {
    key_id: {
      type: 'string',
      minLength: 1,
      maxLength: 64,
      description: 'The key_id component of your SPHYR_CREDENTIAL (before the dot). Max 64 characters.',
    },
    agent_id: {
      type: 'string',
      pattern: '^[A-Za-z0-9_-]{1,64}$',
      description:
        'Random UUID identifying this agent process. Non-persistent; reset on restart. Max 64 alphanumeric/underscore/hyphen characters.',
    },
    ts: {
      type: 'string',
      minLength: 1,
      maxLength: 20,
      description: 'Unix timestamp in seconds (as string) at the moment of signing. Rejected outside ±300 s.',
    },
    client_nonce: {
      type: 'string',
      minLength: 1,
      maxLength: 64,
      description: 'UUIDv4 generated fresh per handshake. Used for replay protection. Max 64 characters.',
    },
    sig: {
      type: 'string',
      minLength: 1,
      maxLength: 128,
      description: 'HMAC-SHA256(key_id:agent_id:ts:client_nonce, signing_secret). Lowercase hex. Max 128 characters.',
    },
  },
  required: ['key_id', 'agent_id', 'ts', 'client_nonce', 'sig'],
} as const;

export const SPHYR_NET_INPUT_SCHEMA = {
  type: 'object',
  properties: {
    url: {
      type: 'string',
      format: 'uri',
      maxLength: 2048,
      description: 'Target HTTPS URL. Must use https://. Max 2048 characters.',
    },
    mthd: {
      type: 'string',
      enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'] as const,
      description: 'HTTP method',
    },
    cat: {
      type: 'string',
      minLength: 1,
      maxLength: 64,
      pattern: CAT_PATTERN, // SECURITY: no ':' — see CAT_PATTERN note above
      description: 'Request category for telemetry (e.g. "api-call", "webhook").',
    },
    sig: {
      type: 'string',
      minLength: 1,
      maxLength: 128,
      description:
        'HMAC-SHA256 request integrity signature. See the Agent Guard SDK signing helper for the exact payload format.',
    },
    ts: {
      type: 'integer',
      description:
        'Unix timestamp in seconds at the moment of signing. Rejected if more than ±300 seconds from server time.',
    },
    sess_token: { type: 'string', format: 'uuid', description: 'Active session token from audit_sess.' },
    body: { type: 'string', maxLength: 262144, description: 'Request body (POST/PUT/PATCH only). Max 256 KB.' },
    headers: {
      type: 'object',
      additionalProperties: { type: 'string', maxLength: 4096 },
      description: 'Additional headers to forward. Max 50 key-value pairs.',
    },
    trace_id: {
      type: 'string',
      maxLength: 128,
      pattern: TRACE_ID_PATTERN,
      description: 'Optional operator trace/span ID for correlating with upstream agent logs.',
    },
  },
  required: ['url', 'mthd', 'cat', 'sig', 'ts', 'sess_token'],
} as const;

export const USAGE_SUMMARY_INPUT_SCHEMA = {
  type: 'object',
  properties: {
    sess_token: { type: 'string', format: 'uuid', description: 'Active session token obtained from audit_sess.' },
    sig: {
      type: 'string',
      minLength: 1,
      maxLength: 128,
      description: 'HMAC-SHA256 of "usage_summary:<sess_token>:<ts>" signed with your HMAC signing secret.',
    },
    ts: {
      type: 'integer',
      description:
        'Unix timestamp in seconds at the moment of signing. Rejected if more than ±300 seconds from server time.',
    },
  },
  required: ['sess_token', 'sig', 'ts'],
} as const;
