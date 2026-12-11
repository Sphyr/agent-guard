// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { DurableObject } from 'cloudflare:workers';
import { generateId } from '../lib/crypto';
import type { Env } from '../types';
import type { AdminActionType } from '../lib/db/statuses';

// Serializes audit log hash-chain inserts via the DO input gate.
// The input gate ensures only one request runs at a time, making
// SELECT (last row) + INSERT atomic — closes the TOCTOU race from.
export class AuditLogDO extends DurableObject<Env> {
  async insert(params: {
    action_type: AdminActionType;
    target_id: string;
    actor: string;
    ip: string | null;
    payload: string | null;
    created_at: number;
  }): Promise<void> {
    const id = generateId();

    const prev = await this.env.DB.prepare(
      'SELECT id, action_type, target_id, actor, ip, payload, created_at FROM admin_audit_log ORDER BY created_at DESC, rowid DESC LIMIT 1',
    ).first<{
      id: string;
      action_type: string;
      target_id: string;
      actor: string;
      ip: string | null;
      payload: string | null;
      created_at: number;
    }>();

    let prev_hash: string | null = null;
    if (prev) {
      // canonical JSON key order is fixed — never reorder these keys.
      const canonical = JSON.stringify({
        id: prev.id,
        action_type: prev.action_type,
        target_id: prev.target_id,
        actor: prev.actor,
        ip: prev.ip,
        payload: prev.payload,
        created_at: prev.created_at,
      });
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
      prev_hash = Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }

    await this.env.DB.prepare(
      'INSERT INTO admin_audit_log (id, action_type, target_id, actor, ip, payload, prev_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    )
      .bind(
        id,
        params.action_type,
        params.target_id,
        params.actor,
        params.ip,
        params.payload,
        prev_hash,
        params.created_at,
      )
      .run();
  }
}
