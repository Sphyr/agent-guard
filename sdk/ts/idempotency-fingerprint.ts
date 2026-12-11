const VOLATILE_FIELD_NAMES = new Set([
  'timestamp',
  'nonce',
  'request_id',
  'requestId',
  // Strip prototype-pollution key names from fingerprint so bodies
  // containing literal "__proto__" / "constructor" / "prototype" string keys
  // do not produce different fingerprints than bodies where the server strips
  // those keys (avoiding idempotency misses caused by server-side sanitisation).
  '__proto__',
  'constructor',
  'prototype',
]);

type JsonPrimitive = string | number | boolean | null;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

function normalizeJsonValue(input: JsonValue): JsonValue {
  if (Array.isArray(input)) {
    return input.map((item) => normalizeJsonValue(item));
  }

  if (typeof input !== 'object' || input === null) {
    return input;
  }

  const normalizedEntries = Object.entries(input)
    .filter(([key]) => !VOLATILE_FIELD_NAMES.has(key))
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => [key, normalizeJsonValue(value)] as const);

  return Object.fromEntries(normalizedEntries);
}

export interface IdempotencyFingerprintInput {
  method: string;
  path: string;
  body?: JsonValue;
}

export function createIdempotencyFingerprint(input: IdempotencyFingerprintInput): string {
  const normalizedMethod = input.method.toUpperCase();
  const normalizedPath = input.path.trim();
  const normalizedBody = input.body === undefined ? null : normalizeJsonValue(input.body);
  // Keys sorted alphabetically to match Python's json.dumps(sort_keys=True).
  // Both SDKs must use identical serialization or cross-language idempotency keys diverge.
  return JSON.stringify({
    body: normalizedBody,
    method: normalizedMethod,
    path: normalizedPath,
  });
}
