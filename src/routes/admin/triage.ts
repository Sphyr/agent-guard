// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { getClientIp } from '../../lib/client-ip';
import { buildAuditInsert, setCompromisedKeyStatus, setPausedKeyStatus } from '../../lib/db/keys';
import { orchestrateKeyResume, verifyKeyNotCompromised } from '../../lib/admin';
import { setSuggestedBanStatus } from '../../lib/db/suggested-bans';
import { errorResponse } from '../../lib/errors';
import { sha256 } from '../../lib/crypto';

// ─── Triage ID validation helper ─────────────────────────────────────────────

function validateTriageId(id: string): string | null {
  if (!id || typeof id !== 'string' || id.length > 256) return null;
  return id;
}

const triageRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string } }>();

// ─── POST /triage/:id/ban ─────────────────────────────────────────────────────
triageRouter.post('/:id/ban', async (c) => {
  const id = validateTriageId(c.req.param('id'));
  if (!id) return c.json(errorResponse('INVALID_INPUT', 'triage id is required and must be ≤256 characters'), 400);
  const body: { type?: string } = await c.req.json<{ type?: string }>().catch(() => ({ type: undefined }));
  if (body.type !== 'suggested_ban')
    return c.json(errorResponse('INVALID_REQUEST', 'ban only applies to suggested_ban'), 400);
  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'ban_domain',
    target_id: id,
    actor,
    ip,
    payload: JSON.stringify({ type: body.type }),
  });
  const result = await setSuggestedBanStatus(c.env.DB, id, 'banned', actor);
  if (!result.success) {
    return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
  }
  await auditStmt.run();
  return c.json({ ok: true });
});

// ─── POST /triage/:id/dismiss ─────────────────────────────────────────────────
triageRouter.post('/:id/dismiss', async (c) => {
  const id = validateTriageId(c.req.param('id'));
  if (!id) return c.json(errorResponse('INVALID_INPUT', 'triage id is required and must be ≤256 characters'), 400);
  const body: { type?: string } = await c.req.json<{ type?: string }>().catch(() => ({ type: undefined }));
  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);

  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'dismiss_ban',
    target_id: id,
    actor,
    ip,
    payload: JSON.stringify({ type: body.type }),
  });

  switch (body.type) {
    case 'suggested_ban': {
      const result = await setSuggestedBanStatus(c.env.DB, id, 'dismissed', actor);
      if (!result.success)
        return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
      break;
    }
    case 'compromised_key':
    case 'honeytoken': {
      const result = await setCompromisedKeyStatus(c.env.DB, id, 'dismissed', actor);
      if (!result.success)
        return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
      break;
    }
    case 'paused_key': {
      const result = await setPausedKeyStatus(c.env.DB, id, 'cleared', actor);
      if (!result.success)
        return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
      break;
    }
    default:
      return c.json(
        errorResponse('INVALID_REQUEST', 'type must be suggested_ban, compromised_key, honeytoken, or paused_key'),
        400,
      );
  }

  await auditStmt.run();
  return c.json({ ok: true });
});

// ─── POST /triage/:id/revoke ──────────────────────────────────────────────────
triageRouter.post('/:id/revoke', async (c) => {
  const id = validateTriageId(c.req.param('id'));
  if (!id) return c.json(errorResponse('INVALID_INPUT', 'triage id is required and must be ≤256 characters'), 400);
  const body: { type?: string } = await c.req.json<{ type?: string }>().catch(() => ({ type: undefined }));
  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);

  if (body.type !== 'compromised_key' && body.type !== 'honeytoken' && body.type !== 'paused_key') {
    return c.json(
      errorResponse('INVALID_REQUEST', 'revoke only applies to compromised_key, honeytoken, or paused_key'),
      400,
    );
  }

  // Build audit statement before any mutations so it can be included in db.batch()
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'triage_revoke',
    target_id: id,
    actor,
    ip,
    payload: JSON.stringify({ type: body.type }),
  });

  if (body.type === 'compromised_key' || body.type === 'honeytoken') {
    const result = await setCompromisedKeyStatus(c.env.DB, id, 'revoked', actor);
    if (!result.success) {
      return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
    }
    await auditStmt.run();
  } else {
    // paused_key
    const result = await setPausedKeyStatus(c.env.DB, id, 'revoked', actor);
    if (!result.success) {
      return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
    }
    await auditStmt.run();
  }

  return c.json({ ok: true });
});

// ─── POST /triage/:id/clear ───────────────────────────────────────────────────
triageRouter.post('/:id/clear', async (c) => {
  const id = validateTriageId(c.req.param('id'));
  if (!id) return c.json(errorResponse('INVALID_INPUT', 'triage id is required and must be ≤256 characters'), 400);
  const body: { type?: string } = await c.req.json<{ type?: string }>().catch(() => ({ type: undefined }));

  if (body.type !== 'compromised_key' && body.type !== 'honeytoken') {
    return c.json(errorResponse('INVALID_REQUEST', 'clear only applies to compromised_key or honeytoken'), 400);
  }

  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'triage_clear',
    target_id: id,
    actor,
    ip,
    payload: JSON.stringify({ type: body.type }),
  });
  const result = await setCompromisedKeyStatus(c.env.DB, id, 'cleared', actor);
  if (!result.success) {
    return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
  }
  await auditStmt.run();
  return c.json({ ok: true });
});

// ─── POST /triage/:id/resume ──────────────────────────────────────────────────
triageRouter.post('/:id/resume', async (c) => {
  const id = validateTriageId(c.req.param('id'));
  if (!id) return c.json(errorResponse('INVALID_INPUT', 'triage id is required and must be ≤256 characters'), 400);
  const body: { type?: string } = await c.req.json<{ type?: string }>().catch(() => ({ type: undefined }));

  if (body.type !== 'paused_key')
    return c.json(errorResponse('INVALID_REQUEST', 'resume only applies to paused_key'), 400);

  // Parity with the other resume paths (MCP tool + admin HTTP routes): a key flagged
  // COMPROMISED (honeytoken pauses AND flags) must not be silently re-enabled here. The
  // triage id is the key_id for a paused_key. A human must clear the flag first. [SEC-2026-06-20]
  try {
    await verifyKeyNotCompromised(c.env.DB, id);
  } catch {
    return c.json(
      errorResponse(
        'COMPROMISED_KEY_BLOCKED',
        'This key is flagged as COMPROMISED (honeytoken detection). Clear the compromised flag before resuming.',
      ),
      409,
    );
  }

  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'triage_resume',
    target_id: id,
    actor,
    ip,
    payload: JSON.stringify({ type: body.type }),
  });
  await orchestrateKeyResume(c.env, id);
  await auditStmt.run();
  return c.json({ ok: true });
});

export default triageRouter;
