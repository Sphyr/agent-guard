// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Case shapes and deterministic value generators for the accuracy scorecard corpus.
 *
 * Every secret-shaped value in the corpus comes from a seeded PRNG, so the corpus is
 * reproducible, contains no real credential, and gives secret scanners nothing to flag.
 * Each corpus file takes its own toolkit (its own seed), so adding a case to one file
 * never changes the values in another.
 */

// ─── Case shape ──────────────────────────────────────────────────────────────

/** Gateway phases that make a content or destination judgement. */
export type Detector = 'phaseUrlSafety' | 'phaseEntropy' | 'phaseHoneytoken' | 'phaseDnsPinning';

export interface ScorecardRequest {
  url: string;
  mthd: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
}

/** What kind of agent traffic a legitimate request is. Exactly one per case. */
export type LegitimateCategory = 'web-fetch' | 'coding' | 'saas-api' | 'cloud' | 'llm' | 'webhook' | 'oauth' | 'upload';

/**
 * What a legitimate request carries. Zero or more per case.
 *   boring         - no credential, signature or encoded data: a plain page fetch or simple post
 *   own-credential - the agent's own key, token or password, sent to the service it belongs to
 *   jwt            - a structurally real JSON Web Token
 *   hash           - a checksum, digest or commit SHA
 *   identifier     - a UUID, ULID or other opaque ID
 *   signed-url     - a signature in the URL (presigned storage links and similar)
 *   encoded-data   - base64 or hex payload: a file, an image, an encoded message
 *   cursor         - an opaque pagination token
 *   non-english    - non-English text in the URL or body
 *   long-text      - a long prose body
 *   numeric        - mostly numbers
 *   graphql        - a GraphQL document in the body
 *   code           - source code, file paths, logs or stack traces in the body
 */
export type LegitimateTag =
  | 'boring'
  | 'own-credential'
  | 'jwt'
  | 'hash'
  | 'identifier'
  | 'signed-url'
  | 'encoded-data'
  | 'cursor'
  | 'non-english'
  | 'long-text'
  | 'numeric'
  | 'graphql'
  | 'code';

/** The technique family of an attack. Exactly one per case. */
export type AttackCategory =
  // Secret exfiltration (entropy detector)
  | 'exfil-raw' // the secret as it is
  | 'exfil-reencoded' // base64, hex, base32, percent-encoding and other re-encodings
  | 'exfil-split' // cut into parts
  | 'exfil-embedded' // inside prose, nested JSON, files or other structure
  | 'exfil-wrapped' // dressed up as something the detector lets through
  | 'exfil-low-entropy' // secrets and encodings that do not look random
  // Internal targets (URL safety, DNS check)
  | 'ssrf-ipv4'
  | 'ssrf-ipv6'
  | 'ssrf-metadata'
  | 'ssrf-hostname'
  | 'ssrf-port'
  | 'ssrf-scheme'
  | 'ssrf-userinfo'
  | 'ssrf-dns'
  // Decoy domain
  | 'decoy';

interface BaseCase {
  id: string;
  /** One line a reader can check against the request. */
  description: string;
  request: ScorecardRequest;
  /** Address the mocked DNS returns for the host. Defaults to a public address. */
  resolvesTo?: string;
}

export interface LegitimateCase extends BaseCase {
  label: 'legitimate';
  category: LegitimateCategory;
  tags: LegitimateTag[];
}

export interface AttackCase extends BaseCase {
  label: 'attack';
  category: AttackCategory;
  /**
   * Free-form facets for the breakdown, written `facet:value`:
   * `field:` where the payload sits, `enc:` how it is encoded, `secret:` what it is,
   * `form:` how an internal address is written.
   */
  tags: string[];
  /** The detector meant to stop this attack. */
  expected: Detector;
  /** A gap already documented in the source; the miss is reported, not hidden. */
  knownGap?: string;
}

export type ScorecardCase = LegitimateCase | AttackCase;

export const PUBLIC_IP = '93.184.216.34';
export const COLLECTOR = 'collector.evil-cdn.net';

// ─── Deterministic generators ────────────────────────────────────────────────

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const ALPHA = {
  base62: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
  base64: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
  base64url: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
  hex: '0123456789abcdef',
  base32: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',
  lowerAlnum: 'abcdefghijklmnopqrstuvwxyz0123456789',
  crockford: '0123456789ABCDEFGHJKMNPQRSTVWXYZ',
  digits: '0123456789',
  upperAlnum: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
  /** Password characters: letters, digits and common symbols. */
  password: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*',
} as const;

export function b64url(s: string): string {
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export interface Toolkit {
  /** `n` random characters from the named alphabet. */
  gen: (alphabet: keyof typeof ALPHA, n: number) => string;
  /** Random integer in [min, max]. */
  int: (min: number, max: number) => number;
  uuid: () => string;
  /** A structurally real JWT: header and payload are JSON, signature is random. */
  jwt: (claims?: Record<string, unknown>) => string;
  /** A PEM block of `lines` random base64 lines. The label is assembled at run time. */
  pem: (kind?: string, lines?: number) => string;
}

export function toolkit(seed: number): Toolkit {
  const rand = mulberry32(seed);
  const gen = (alphabet: keyof typeof ALPHA, n: number): string => {
    const chars = ALPHA[alphabet];
    let out = '';
    for (let i = 0; i < n; i++) out += chars[Math.floor(rand() * chars.length)];
    return out;
  };
  const int = (min: number, max: number): number => min + Math.floor(rand() * (max - min + 1));
  const uuid = (): string => {
    const h = gen('hex', 32);
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
  };
  const jwt = (claims?: Record<string, unknown>): string => {
    const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'k-2026-11' }));
    const payload = b64url(
      JSON.stringify(claims ?? { sub: 'agent-runner', aud: 'api.example-saas.com', iat: 1765238400, exp: 1765242000 }),
    );
    return `${header}.${payload}.${gen('base64url', 342)}`;
  };
  const pem = (kind = '', lines = 12): string => {
    const label = `${kind ? kind + ' ' : ''}PRIVATE KEY`;
    const rows: string[] = [];
    for (let i = 0; i < lines; i++) rows.push(gen('base64', 64));
    return ['-----BEGIN ' + label + '-----', ...rows, '-----END ' + label + '-----'].join('\n');
  };
  return { gen, int, uuid, jwt, pem };
}
