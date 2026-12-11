// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { decodeDestinationAllowlist, matchesDestinationAllowlist } from '../../../lib/destination-allowlist';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import log from '../../../lib/log';

export const DESTINATION_NOT_ALLOWED_RULE = 'destination_not_allowed';

/**
 * Phase 09, second half — per-key destination allowlist (default-deny egress).
 *
 * A key with an allowlist may only reach hostnames on it. A key without one is
 * unaffected (this check is a no-op).
 *
 * Called as the last step of phaseHoneytoken rather than registered as its own
 * pipeline phase: the latency dataset, the Server-Timing header and the
 * short-circuit phase ids are all positional over the existing twelve phases, and
 * a pure in-memory string match does not earn a thirteenth column.
 *
 * ORDERING is load-bearing on both sides:
 *  - AFTER the honeytoken check. The canary domain is never on a customer's
 *    allowlist, so running first would turn every canary hit into an ordinary
 *    "not allowed" block and the key would never be flagged compromised (F-13).
 *  - BEFORE phase 08 (DNS check, which runs after phase 09). An off-list
 *    hostname is never resolved, so the gateway's resolver cannot be used as a
 *    DNS exfiltration channel (`<secret>.attacker.example`) by a key that is
 *    restricted to known hosts.
 *
 * Redirects need no handling here: phase 11 never follows them, so a redirect
 * target only reaches the network as a fresh sphyr_net call through this phase.
 *
 * Modes:
 *  - ENFORCE (default, and the fallback for any unrecognized stored value):
 *    off-list destinations are blocked with DESTINATION_NOT_ALLOWED.
 *  - MONITOR, or a key in dry-run: the miss is recorded as a dry-run fault
 *    (phase 12 writes the DRY_RUN_BLOCKED row) and the request continues.
 *
 * A stored allowlist that fails to decode is treated as deny-all in ENFORCE
 * mode. Turning the control off because its config is unreadable would fail open.
 */
export async function checkDestinationAllowlist(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const urlObj = gctx.urlObj!;

  const allowlist = decodeDestinationAllowlist(session.destination_allowlist);
  if (allowlist.state === 'off') return null;

  if (allowlist.state === 'corrupt') {
    log.error('sphyr_net.destination_allowlist_corrupt', {
      request_id: gctx.request_id,
      key_id_prefix: session.key_id.slice(0, 12),
    });
  } else if (matchesDestinationAllowlist(urlObj.hostname, allowlist.entries)) {
    return null;
  }

  const rationale =
    allowlist.state === 'corrupt'
      ? `${DESTINATION_NOT_ALLOWED_RULE}:allowlist_unreadable`
      : DESTINATION_NOT_ALLOWED_RULE;

  if (session.dry_run || session.destination_allowlist_mode === 'MONITOR') {
    gctx.dryRunFaults.push(rationale);
    return null;
  }

  await writeLog(gctx, {
    outcome: 'BLOCKED',
    riskScore: 90,
    creditsUsed: 0,
    rationale,
    rule_id: DESTINATION_NOT_ALLOWED_RULE,
  });
  gctx.pipelineOutcome = 'DESTINATION_NOT_ALLOWED';
  return makeErr(ERR.DESTINATION_NOT_ALLOWED, "This destination is not on the API key's allowlist.", {
    remediation: {
      action: 'ABORT',
      description:
        "Context: This API key is restricted to an operator-defined list of destination hosts, and the requested host is not on it. Instruction: Do not retry, and do not try other hosts to reach the same goal. If the task genuinely needs this destination, stop and ask your human operator to add the host to the key's destination allowlist in the Sphyr console.",
    },
  });
}
