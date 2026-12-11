// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Demo merchant. Browsing is open; placing an order requires a request signed
 * by an agent gateway this merchant trusts.
 *
 *   GET  /products  → open catalogue
 *   POST /orders    → 201 with a receipt naming the verified agent, or
 *                     401 with the reason the signature was refused
 *
 * Deploy: `npx wrangler deploy` in this folder (see README.md).
 */

import {
  DIRECTORY_PATH,
  verifyDirectoryResponse,
  verifyRequest,
  type DirectoryKey,
  type VerifyOptions,
} from './verify';

export interface MerchantEnv {
  /** Comma-separated https origins, e.g. "https://api.sphyr.io". */
  TRUSTED_SIGNATURE_AGENTS?: string;
}

const PRODUCTS = [
  { sku: 'coffee-1kg', name: 'Coffee beans, 1 kg', price_usd: 18.5 },
  { sku: 'filters-100', name: 'Paper filters, 100 pack', price_usd: 4.25 },
];

const DIRECTORY_CACHE_SEC = 300;
const MAX_ORDER_BODY_BYTES = 16_384;

// Per-isolate state. Enough for a demo; a production merchant would keep the
// nonce store in shared storage (KV or a Durable Object) so every isolate sees it.
const directoryCache = new Map<string, { keys: DirectoryKey[]; until: number }>();
const seenNonces = new Map<string, number>();

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

export function trustedAgents(env: MerchantEnv): string[] {
  return (env.TRUSTED_SIGNATURE_AGENTS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('https://'));
}

/** Fetches and verifies an agent's key directory, with a short cache. */
async function fetchKeys(agentOrigin: string, nowSec: number): Promise<DirectoryKey[]> {
  const cached = directoryCache.get(agentOrigin);
  if (cached && cached.until > nowSec) return cached.keys;
  const res = await fetch(`${agentOrigin}${DIRECTORY_PATH}`, { redirect: 'manual' });
  const keys = (await verifyDirectoryResponse(res, new URL(agentOrigin).host, nowSec)) ?? [];
  // An empty result is not cached, so a directory that is briefly unavailable recovers at once.
  if (keys.length > 0) directoryCache.set(agentOrigin, { keys, until: nowSec + DIRECTORY_CACHE_SEC });
  return keys;
}

function rememberNonce(nonce: string, expires: number, nowSec: number): boolean {
  for (const [seen, until] of seenNonces) if (until <= nowSec) seenNonces.delete(seen);
  if (seenNonces.has(nonce)) return false;
  seenNonces.set(nonce, expires);
  return true;
}

/** Test seam: clears the directory cache and nonce store. */
export function _resetForTest(): void {
  directoryCache.clear();
  seenNonces.clear();
}

async function placeOrder(req: Request, env: MerchantEnv, nowSec: number): Promise<Response> {
  const body = await req.text();
  if (body.length > MAX_ORDER_BODY_BYTES) return json(413, { error: 'body_too_large' });

  const options: VerifyOptions = {
    trustedAgents: trustedAgents(env),
    nowSec,
    fetchKeys: (origin) => fetchKeys(origin, nowSec),
    rememberNonce: (nonce, expires) => rememberNonce(nonce, expires, nowSec),
  };
  const verified = await verifyRequest(req, body, options);
  if (!verified.ok) {
    return json(
      401,
      {
        error: 'signature_required',
        reason: verified.reason,
        detail: 'Orders are accepted only from agent gateways this merchant trusts, signed per RFC 9421.',
      },
      { 'Accept-Signature': 'sig1=("@method" "@authority" "@path" "@query" "signature-agent" "content-digest")' },
    );
  }

  let order: { sku?: unknown; quantity?: unknown };
  try {
    order = JSON.parse(body) as { sku?: unknown; quantity?: unknown };
  } catch {
    return json(400, { error: 'invalid_json' });
  }
  const product = PRODUCTS.find((p) => p.sku === order.sku);
  const quantity = order.quantity;
  if (!product || typeof quantity !== 'number' || !Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
    return json(400, { error: 'invalid_order' });
  }

  return json(201, {
    order_id: `ord_${crypto.randomUUID()}`,
    status: 'accepted',
    sku: product.sku,
    quantity,
    total_usd: Math.round(product.price_usd * quantity * 100) / 100,
    verified: {
      agent: verified.agent,
      key_id: verified.keyId,
      signed_components: verified.components,
      signature_created: verified.created,
    },
  });
}

export default {
  async fetch(req: Request, env: MerchantEnv): Promise<Response> {
    const url = new URL(req.url);
    if (req.method === 'GET' && url.pathname === '/products') return json(200, { products: PRODUCTS });
    if (req.method === 'POST' && url.pathname === '/orders') {
      return placeOrder(req, env, Math.floor(Date.now() / 1000));
    }
    if (req.method === 'GET' && url.pathname === '/') {
      return json(200, {
        service: 'Demo merchant: orders require a signed agent request',
        endpoints: { 'GET /products': 'open', 'POST /orders': 'signature required' },
        trusted_agents: trustedAgents(env),
      });
    }
    return json(404, { error: 'not_found' });
  },
};
