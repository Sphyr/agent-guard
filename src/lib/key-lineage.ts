// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Key lineage: child keys that can only be narrower than their parent.
 *
 * A key may name a parent (key_flags.parent_key_id, migration 0051). The chain is
 * walked up, at most KEY_LINEAGE_MAX_DEPTH ancestors, in three places:
 *
 *  - when the link is made (admin_set_key_lineage): a child whose destination
 *    allowlist reaches any host an ancestor cannot reach is refused;
 *  - when a session starts (audit_sess): a paused, revoked or unknown ancestor
 *    refuses the session, and the child's allowlist is cut down to the entries
 *    every ancestor still covers. Narrowing a parent therefore narrows every
 *    descendant on its next session;
 *  - on every request (phase 05): a paused ancestor refuses the request.
 *
 * Every key in a chain belongs to one user (console_keys.user_id). The admin
 * route refuses a cross-user link (LINEAGE_CROSS_USER), and both walks here
 * treat one as broken: the ancestor walk fails with `cross_user` before reading
 * anything else about that key, and the descendant walk neither lists nor
 * descends through it. A cross-user row can only come from data written before
 * that check existed, or written outside the admin route; it must never let one
 * user's pause, budget, allowlist or revoke reach another user's key.
 *
 * Only the destination allowlist is compared here. That is the one card
 * dimension the gateway enforces per key. A card's other limits (budgets, tool
 * mode, denials) are checked by the card core when the child card is made, in
 * the private card tooling, not again at session start.
 *
 * Rules that keep a child from ever being wider (fail closed):
 *  - an ancestor with no allowlist may reach every host, so it imposes no host
 *    limit of its own; the walk continues through it to its own ancestors;
 *  - a child with no allowlist under any ancestor that has one gets an empty
 *    allowlist (every destination refused), never the ancestor's list;
 *  - an allowlist that cannot be read, on the child or on any ancestor, gives
 *    the child an empty allowlist;
 *  - MONITOR mode and dry run relax the allowlist only when the child and every
 *    ancestor that has an allowlist (for dry run: every ancestor) relax it too.
 *    Otherwise a child could switch itself to monitor and reach what its parent
 *    cannot.
 */

import {
  decodeDestinationAllowlist,
  matchesDestinationAllowlist,
  type DestinationAllowlistMode,
} from './destination-allowlist';

/** Ancestors walked at most. A deeper chain is refused, never truncated. */
export const KEY_LINEAGE_MAX_DEPTH = 8;

const WILDCARD_PREFIX = '*.';

/**
 * True when every host `entry` can match is also matched by `parentEntries`.
 * Exact host: covered by an equal entry or a wildcard above it. Wildcard
 * "*.s": covered only by a wildcard "*.t" where s is t or ends with ".t".
 * Both sides must be canonical entries (parseDestinationAllowlist output).
 */
export function allowlistEntryCovered(entry: string, parentEntries: readonly string[]): boolean {
  if (!entry.startsWith(WILDCARD_PREFIX)) return matchesDestinationAllowlist(entry, parentEntries);
  const suffix = entry.slice(WILDCARD_PREFIX.length);
  return parentEntries.some((p) => {
    if (!p.startsWith(WILDCARD_PREFIX)) return false;
    const parentSuffix = p.slice(WILDCARD_PREFIX.length);
    return suffix === parentSuffix || suffix.endsWith(`.${parentSuffix}`);
  });
}

/** Child entries that the parent entries do not cover. Empty = the child is no wider. */
export function uncoveredEntries(childEntries: readonly string[], parentEntries: readonly string[]): string[] {
  return childEntries.filter((e) => !allowlistEntryCovered(e, parentEntries));
}

/** One ancestor as the lineage walk reads it. */
export interface AncestorRow {
  key_id: string;
  parent_key_id: string | null;
  destination_allowlist: string | null;
  destination_allowlist_mode: DestinationAllowlistMode;
  dry_run: boolean;
  owner: string | null;
  /** True when the ancestor has a lifetime spend cap (shared budget, WP6). Optional: absent = none. */
  has_spend_limit?: boolean;
}

export type LineageFailure =
  | { ok: false; reason: 'depth_exceeded'; key_id: string }
  | { ok: false; reason: 'cycle'; key_id: string }
  | { ok: false; reason: 'ancestor_unknown'; key_id: string }
  | { ok: false; reason: 'cross_user'; key_id: string }
  | { ok: false; reason: 'ancestor_revoked'; key_id: string };

export type LineageResult = { ok: true; ancestors: AncestorRow[] } | LineageFailure;

type AncestorDbRow = {
  key_id: string;
  user_id: string;
  revoked_at: string | null;
  parent_key_id: string | null;
  destination_allowlist: string | null;
  destination_allowlist_mode: string | null;
  dry_run: number | null;
  owner: string | null;
  spend_limit_credits: number | null;
};

/**
 * Reads the ancestors of a key whose parent is `parentKeyId`, nearest first.
 * `selfKeyId` is the key the chain starts from (used to detect a cycle).
 * An ancestor must be a console key of the same user as `selfKeyId` that is not
 * revoked; a key_flags row is optional (no row = no allowlist, no parent, no
 * owner). The user check comes before the revoked check, so a cross-user
 * ancestor never leaks its state (or its cancellation) to the child. A self key
 * with no console row has no user, so any ancestor fails as cross_user.
 */
export async function loadAncestors(
  db: D1Database,
  selfKeyId: string,
  parentKeyId: string | null,
): Promise<LineageResult> {
  const ancestors: AncestorRow[] = [];
  const seen = new Set<string>([selfKeyId]);
  let next = parentKeyId;
  if (next === null) return { ok: true, ancestors };
  const self = await db
    .prepare('SELECT user_id FROM console_keys WHERE key_id = ? LIMIT 1')
    .bind(selfKeyId)
    .first<{ user_id: string }>();
  const selfUserId = self?.user_id ?? null;
  while (next !== null) {
    if (seen.has(next)) return { ok: false, reason: 'cycle', key_id: next };
    if (ancestors.length >= KEY_LINEAGE_MAX_DEPTH) return { ok: false, reason: 'depth_exceeded', key_id: next };
    seen.add(next);
    const row: AncestorDbRow | null = await db
      .prepare(
        `SELECT ck.key_id AS key_id, ck.user_id AS user_id, ck.revoked_at AS revoked_at,
                kf.parent_key_id AS parent_key_id,
                kf.destination_allowlist AS destination_allowlist,
                kf.destination_allowlist_mode AS destination_allowlist_mode,
                kf.dry_run AS dry_run, kf.owner AS owner, kf.spend_limit_credits AS spend_limit_credits
           FROM console_keys ck LEFT JOIN key_flags kf ON kf.key_id = ck.key_id
          WHERE ck.key_id = ? LIMIT 1`,
      )
      .bind(next)
      .first<AncestorDbRow>();
    if (!row) return { ok: false, reason: 'ancestor_unknown', key_id: next };
    if (selfUserId === null || row.user_id !== selfUserId) return { ok: false, reason: 'cross_user', key_id: next };
    if (row.revoked_at !== null) return { ok: false, reason: 'ancestor_revoked', key_id: next };
    ancestors.push({
      key_id: row.key_id,
      parent_key_id: row.parent_key_id ?? null,
      destination_allowlist: row.destination_allowlist ?? null,
      destination_allowlist_mode: row.destination_allowlist_mode === 'MONITOR' ? 'MONITOR' : 'ENFORCE',
      dry_run: (row.dry_run ?? 0) === 1,
      owner: row.owner ?? null,
      has_spend_limit: row.spend_limit_credits !== null && row.spend_limit_credits !== undefined,
    });
    next = row.parent_key_id ?? null;
  }
  return { ok: true, ancestors };
}

/** What a key may do once its ancestors are applied. */
export interface ResolvedLineage {
  /** JSON allowlist to snapshot into the session (null = no allowlist). */
  destination_allowlist: string | null;
  destination_allowlist_mode: DestinationAllowlistMode;
  dry_run: boolean;
  owner: string | null;
  /** Entries of the key's own allowlist that an ancestor no longer covers (dropped). */
  dropped: string[];
}

/**
 * Applies the ancestors (nearest first) to a key's own settings. Pure. With no
 * ancestors the key's own settings come back unchanged.
 */
export function resolveLineage(
  self: {
    destination_allowlist: string | null;
    destination_allowlist_mode: DestinationAllowlistMode;
    dry_run: boolean;
    owner: string | null;
  },
  ancestors: readonly AncestorRow[],
): ResolvedLineage {
  const owner = self.owner ?? ancestors.find((a) => a.owner !== null)?.owner ?? null;
  if (ancestors.length === 0) return { ...self, owner, dropped: [] };

  const own = decodeDestinationAllowlist(self.destination_allowlist);
  let entries: string[] | null = own.state === 'on' ? [...own.entries] : null;
  let unreadable = own.state === 'corrupt';
  let limited = false;
  let everyLimitMonitors = self.destination_allowlist_mode === 'MONITOR';
  const dropped: string[] = [];

  for (const a of ancestors) {
    const theirs = decodeDestinationAllowlist(a.destination_allowlist);
    if (theirs.state === 'off') continue;
    limited = true;
    if (a.destination_allowlist_mode !== 'MONITOR') everyLimitMonitors = false;
    if (theirs.state === 'corrupt') {
      unreadable = true;
      continue;
    }
    if (entries === null) continue; // the child has no list of its own: handled below
    const lost = uncoveredEntries(entries, theirs.entries);
    if (lost.length > 0) {
      dropped.push(...lost);
      entries = entries.filter((e) => !lost.includes(e));
    }
  }

  let destination_allowlist: string | null;
  if (unreadable || (limited && entries === null)) destination_allowlist = '[]';
  else destination_allowlist = entries === null ? null : JSON.stringify(entries);

  return {
    destination_allowlist,
    destination_allowlist_mode: everyLimitMonitors && destination_allowlist !== null ? 'MONITOR' : 'ENFORCE',
    dry_run: self.dry_run && ancestors.every((a) => a.dry_run),
    owner,
    dropped,
  };
}

/**
 * Creation-time check: why a child with this allowlist would be wider than one
 * of its ancestors, or null when it is no wider. Stricter than resolveLineage:
 * it refuses instead of cutting the list down.
 */
export function childWiderThanAncestors(
  childAllowlist: string | null,
  ancestors: readonly AncestorRow[],
): { ancestor_key_id: string; hosts: string[]; detail: string } | null {
  const own = decodeDestinationAllowlist(childAllowlist);
  for (const a of ancestors) {
    const theirs = decodeDestinationAllowlist(a.destination_allowlist);
    if (theirs.state === 'off') continue;
    if (theirs.state === 'corrupt' || own.state === 'corrupt') {
      return { ancestor_key_id: a.key_id, hosts: [], detail: 'an allowlist in the chain cannot be read' };
    }
    if (own.state === 'off') {
      return { ancestor_key_id: a.key_id, hosts: [], detail: 'the child has no allowlist but this ancestor has one' };
    }
    const lost = uncoveredEntries(own.entries, theirs.entries);
    if (lost.length > 0) {
      return { ancestor_key_id: a.key_id, hosts: lost, detail: 'the child reaches hosts this ancestor cannot' };
    }
  }
  return null;
}

/**
 * Every key issued under `keyId`, at any depth up to KEY_LINEAGE_MAX_DEPTH, read
 * through key_flags.parent_key_id. Used to drop descendants' sessions when a
 * setting they inherit changes, and to list them in a signed cancellation. A
 * cycle is walked once.
 *
 * A key whose console row belongs to a different user than `keyId` is a broken
 * link: it is not returned and the walk does not go below it, so one user's
 * revoke never lists or touches another user's keys. A key_flags row with no
 * console row is kept (it is no user's key). When `keyId` itself has no console
 * row, only such rows are kept.
 */
export async function loadDescendants(db: D1Database, keyId: string): Promise<string[]> {
  const found: string[] = [];
  const seen = new Set<string>([keyId]);
  const root = await db
    .prepare('SELECT user_id FROM console_keys WHERE key_id = ? LIMIT 1')
    .bind(keyId)
    .first<{ user_id: string }>();
  const rootUserId = root?.user_id ?? null;
  let level = [keyId];
  for (let depth = 0; depth < KEY_LINEAGE_MAX_DEPTH && level.length > 0; depth++) {
    const placeholders = level.map(() => '?').join(', ');
    const { results } = await db
      .prepare(
        `SELECT kf.key_id AS key_id FROM key_flags kf LEFT JOIN console_keys ck ON ck.key_id = kf.key_id
          WHERE kf.parent_key_id IN (${placeholders}) AND (ck.user_id IS NULL OR ck.user_id = ?)`,
      )
      .bind(...level, rootUserId)
      .all<{ key_id: string }>();
    level = [];
    for (const r of results ?? []) {
      if (seen.has(r.key_id)) continue;
      seen.add(r.key_id);
      found.push(r.key_id);
      level.push(r.key_id);
    }
  }
  return found;
}
