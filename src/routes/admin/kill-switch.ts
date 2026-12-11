// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { getClientIp } from '../../lib/client-ip';
import { buildAuditInsert } from '../../lib/db/keys';
import { setGlobalPause } from '../../lib/db/config';
import { sha256 } from '../../lib/crypto';

const killSwitchRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string } }>();

// ─── POST /kill-switch/pause ──────────────────────────────────────────────────
killSwitchRouter.post('/pause', async (c) => {
  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'kill_switch_pause',
    target_id: 'global',
    actor,
    ip,
    payload: JSON.stringify({ paused: true }),
  });
  // setGlobalPause writes D1 + KV atomically (Promise.all) so gateway sees change immediately
  await Promise.all([setGlobalPause(c.env.DB, c.env.SESSIONS, true, actor), auditStmt.run()]);
  return c.json({ paused: true });
});

// ─── POST /kill-switch/resume ─────────────────────────────────────────────────
killSwitchRouter.post('/resume', async (c) => {
  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'kill_switch_resume',
    target_id: 'global',
    actor,
    ip,
    payload: JSON.stringify({ paused: false }),
  });
  // setGlobalPause writes D1 + KV atomically (Promise.all) so gateway sees change immediately
  await Promise.all([setGlobalPause(c.env.DB, c.env.SESSIONS, false, actor), auditStmt.run()]);
  return c.json({ paused: false });
});

export default killSwitchRouter;
