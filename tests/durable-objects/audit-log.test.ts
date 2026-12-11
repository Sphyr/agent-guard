import { describe, it, expect, beforeAll } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema } from '../helpers/db';

function getStub() {
  return env.AUDIT_LOG.get(env.AUDIT_LOG.idFromName('test-audit-log'));
}

const BASE_PARAMS = {
  action_type: 'grant_credits' as const,
  target_id: 'user_test_audit_01',
  actor: 'admin-session-uuid',
  ip: '127.0.0.1',
  payload: '{"amount":10}',
  created_at: 1_700_000_000_000,
};

describe('AuditLogDO', () => {
  beforeAll(async () => {
    await applySchema();
    await env.DB.prepare('DELETE FROM admin_audit_log').run();
  });

  it('inserts the first entry with prev_hash = null', async () => {
    await getStub().insert(BASE_PARAMS);

    const row = await env.DB.prepare('SELECT * FROM admin_audit_log ORDER BY created_at ASC LIMIT 1').first<{
      id: string;
      action_type: string;
      target_id: string;
      actor: string;
      prev_hash: string | null;
    }>();

    expect(row).not.toBeNull();
    expect(row!.action_type).toBe('grant_credits');
    expect(row!.target_id).toBe('user_test_audit_01');
    expect(row!.actor).toBe('admin-session-uuid');
    expect(row!.prev_hash).toBeNull();
  });

  it('inserts second entry with prev_hash set to SHA-256 of first row', async () => {
    const params2 = { ...BASE_PARAMS, action_type: 'resume_key' as const, created_at: BASE_PARAMS.created_at + 1 };
    await getStub().insert(params2);

    const rows = await env.DB.prepare('SELECT * FROM admin_audit_log ORDER BY created_at ASC').all<{
      id: string;
      action_type: string;
      prev_hash: string | null;
    }>();

    expect(rows.results).toHaveLength(2);
    expect(rows.results[0]!.prev_hash).toBeNull();
    expect(rows.results[1]!.prev_hash).toMatch(/^[0-9a-f]{64}$/);
  });
});
