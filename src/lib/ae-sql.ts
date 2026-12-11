// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Cloudflare Analytics Engine SQL API client.
 *
 * The Worker queries its own AE datasets via the
 * REST SQL API (not via the binding, which is write-only). This module isolates
 * that outbound fetch and — critically — guarantees that AE API error bodies,
 * the SQL query text, `CF_AE_READ_TOKEN`, and `CF_ACCOUNT_ID` NEVER surface in
 * any thrown error or log line.
 */

import type { Env } from '../types';

export class AeSqlError extends Error {
  public readonly status: number;

  constructor(status: number) {
    super('AE SQL query failed');
    this.name = 'AeSqlError';
    this.status = status;
  }
}

export interface AeSqlResult {
  data: unknown[];
  rows?: number;
  meta?: unknown[];
}

// Throws AeSqlError on any failure. Error message is always 'AE SQL query failed' —
// response body, query text, and credentials are never surfaced.
export async function queryAESQL(
  env: Pick<Env, 'CF_ACCOUNT_ID' | 'CF_AE_READ_TOKEN'>,
  query: string,
): Promise<AeSqlResult> {
  // Not configured: fail the same way as an unreachable API, without making a request.
  if (!env.CF_ACCOUNT_ID || !env.CF_AE_READ_TOKEN) throw new AeSqlError(0);
  const url = `https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/analytics_engine/sql`;

  let response: Response;
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${env.CF_AE_READ_TOKEN}` },
      body: query,
    });
  } catch {
    throw new AeSqlError(0);
  }

  if (!response.ok) {
    try {
      await response.text();
    } catch {
      /* ignore */
    }
    throw new AeSqlError(response.status);
  }

  let parsed: unknown;
  try {
    parsed = await response.json();
  } catch {
    throw new AeSqlError(response.status);
  }

  if (!parsed || typeof parsed !== 'object' || !Array.isArray((parsed as AeSqlResult).data)) {
    throw new AeSqlError(response.status);
  }

  return parsed as AeSqlResult;
}
