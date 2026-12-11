import { createIdempotencyFingerprint, type IdempotencyFingerprintInput } from './idempotency-fingerprint';

const WRITE_PATH_KEYWORDS = ['write path', 'grant', 'revoke', 'topup', 'create'];
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function sha256Hex(value: string): Promise<string> {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest))
    .map((part) => part.toString(16).padStart(2, '0'))
    .join('');
}

export interface IdempotencyHeaderInput extends IdempotencyFingerprintInput {
  category: string;
  customKey?: string;
  customOverride?: string;
}

export function isDocumentedWritePath(input: { method: string; path: string; category: string }): boolean {
  const method = input.method.toUpperCase();
  if (!WRITE_METHODS.has(method)) {
    return false;
  }

  const loweredCategory = input.category.toLowerCase();
  const loweredPath = input.path.toLowerCase();
  return WRITE_PATH_KEYWORDS.some((keyword) => loweredCategory.includes(keyword) || loweredPath.includes(keyword));
}

export async function createIdempotencyKey(input: IdempotencyFingerprintInput): Promise<string> {
  const fingerprint = createIdempotencyFingerprint(input);
  return sha256Hex(fingerprint);
}

export async function resolveIdempotencyKey(input: IdempotencyHeaderInput): Promise<string | null> {
  const override = input.customOverride ?? input.customKey;
  if (override) {
    return override;
  }

  if (!isDocumentedWritePath({ method: input.method, path: input.path, category: input.category })) {
    return null;
  }

  return createIdempotencyKey({
    method: input.method,
    path: input.path,
    ...(input.body !== undefined ? { body: input.body } : {}),
  });
}
