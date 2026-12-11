// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// shared SessionGuardDO stub for the vitest admin pool and the
// vitest cold-start configs. Previously duplicated five times (vitest.admin.config.mts
// + four vitest.cold-start-*.config.mts). Extracted here so the admin pool and the
// cold-start configs always use byte-for-byte identical stub code.
//
// ─── SessionGuardDO stub surface contract (re-asserted) ────
// The .session-guard-stub-hash CI gate detects when src/durable-objects/session-guard.ts
// changes WITHOUT a hash refresh, but it does NOT verify behavioral parity. When
// session-guard.ts changes, audit this stub for any of the following methods that
// need to be added or updated:
//
//   • clearRateLimits()  — required by orchestrateKeyResume() (rl_keys_cleared === 3)
//   • checkWindow()      — required by checkWindowRateLimit() (arbitrary-window RL)
//   • nextRecordSeq()    — record v3 `seq` (WP8): 1 for a session's first record, then +1
//   • _resetForTest()    — required by tests/helpers/fixtures.ts clearKvForKey();
//                          MUST call deleteAlarm() before deleteAll()
//
// Workflow when src/durable-objects/session-guard.ts gains a new method:
//   1. Update this file (add the new method)
//   2. Run `npm run refresh:stubs` (refreshes .session-guard-stub-hash)
//   3. Commit BOTH changes together
//
// The cold-start tests don't call _resetForTest() but its presence is harmless —
// keeping all five (now four after) configs on the same stub eliminates
// drift risk.
export const SESSION_GUARD_STUB_SCRIPT = `
import { DurableObject } from 'cloudflare:workers';
export class SessionGuardDO extends DurableObject {
  async clearRateLimits() {
    const [rps, win] = await Promise.all([
      this.ctx.storage.list({ prefix: 'rps:' }),
      this.ctx.storage.list({ prefix: 'w:' }),
    ]);
    const keys = [...rps.keys(), ...win.keys()];
    if (keys.length > 0) {
      await this.ctx.storage.delete(keys);
    }
  }
  async checkWindow(windowSec, max) {
    const nowSec = Math.floor(Date.now() / 1000);
    const windowBucket = Math.floor(nowSec / windowSec);
    const key = 'w:' + windowSec + ':' + windowBucket;
    const resetInMs = (windowSec - (nowSec % windowSec)) * 1000;
    const current = (await this.ctx.storage.get(key)) ?? 0;
    if (current >= max) {
      return { allowed: false, remaining: 0, current, resetInMs };
    }
    await this.ctx.storage.put(key, current + 1);
    return { allowed: true, remaining: max - current - 1, current: current + 1, resetInMs };
  }
  async nextRecordSeq(sessionRef) {
    const key = 'rseq:' + sessionRef;
    const seq = ((await this.ctx.storage.get(key)) ?? 0) + 1;
    await this.ctx.storage.put(key, seq);
    return seq;
  }
  async _resetForTest() {
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }
}
export default { fetch() { return new Response('agent-guard-api stub'); } };
`;
