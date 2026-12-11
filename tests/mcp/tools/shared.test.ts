// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { checkIpBinding, validateSession } from '../../../src/mcp/tools/shared';
import { fixtureNowMs } from '../../helpers/clock';
import type { SessionData } from '../../../src/types';

// Minimal SessionData fixture — only the fields required by checkIpBinding.
// Full SessionData interface is in src/types.ts.
function makeSession(overrides: Partial<SessionData> = {}): SessionData {
  return {
    key_id: 'key_test_01',
    user_id: 'user_test_01',
    risk_score: 0,
    created_at: fixtureNowMs(),
    nonce: 'test-nonce-uuid',
    ...overrides,
  };
}

describe('checkIpBinding()', () => {
  it('returns null when bound_ip is null (no binding configured)', () => {
    const session = makeSession({ bound_ip: undefined });
    expect(checkIpBinding(session, '1.2.3.4')).toBeNull();
  });

  it('returns null when bound_ip is empty string (falsy bound_ip)', () => {
    const session = makeSession({ bound_ip: '' });
    expect(checkIpBinding(session, '1.2.3.4')).toBeNull();
  });

  it('returns null when IP matches the bound_ip (valid binding)', () => {
    const session = makeSession({ bound_ip: '1.2.3.4' });
    expect(checkIpBinding(session, '1.2.3.4')).toBeNull();
  });

  it('returns a non-null McpToolResult with isError=true on IP mismatch', () => {
    const session = makeSession({ bound_ip: '1.2.3.4' });
    const result = checkIpBinding(session, '5.6.7.8');
    expect(result).not.toBeNull();
    expect(result!.isError).toBe(true);
  });

  it('includes SESS_IP_MISMATCH code in content[0].text on IP mismatch', () => {
    const session = makeSession({ bound_ip: '1.2.3.4' });
    const result = checkIpBinding(session, '5.6.7.8');
    expect(result).not.toBeNull();
    const parsed = JSON.parse(result!.content[0]!.text);
    expect(parsed.code).toBe('SESS_IP_MISMATCH');
  });
});

describe('validateSession export', () => {
  it('is exported as a function (integration tested in audit_sess.test.ts via KV)', () => {
    // validateSession requires KV bindings (env.SESSIONS.get()) and is covered by
    // the audit_sess.test.ts integration suite. This test asserts it is importable
    // and callable as a function.
    expect(typeof validateSession).toBe('function');
  });
});
