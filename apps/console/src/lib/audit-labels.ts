// Shared humanize helpers for console audit events.
// Single source of truth — imported by SettingsPage, KeyDrawer, and OverviewPage.
// All 11 action_type values covered, including channel.secret_rotated HIGH.

import type { AuditEvent } from '@/lib/api';

/**
 * humanizeAction — full sentence form, includes target label.
 * Used in Settings → Activity table and Overview "Recent activity" panel.
 * e.g. "Patched flags on key prod-key-3"
 */
export function humanizeAction(e: AuditEvent): string {
  const label = e.target_label ?? e.target_current_label ?? e.target_id ?? '';
  switch (e.action_type) {
    case 'key.created': return `Created key ${label}`;
    case 'key.revoked': return `Revoked key ${label}`;
    case 'key.flags_patched': return `Patched flags on key ${label}`;
    case 'channel.created': return `Added destination ${label}`;
    case 'channel.deleted': return `Deleted destination ${label}`;
    case 'channel.secret_rotated': return `Rotated the secret on channel ${label}`; // REVIEWS HIGH
    case 'rule.created': return `Created notification rule ${label}`;
    case 'rule.patched': return `Updated notification rule ${label}`;
    case 'rule.deleted': return `Deleted notification rule ${label}`;
    case 'trace.sessions_listed': return 'Viewed sessions list';
    case 'trace.session_viewed': return `Viewed session ${(e.target_id ?? '').slice(0, 8)}`;
    default: return e.action_type;
  }
}

/**
 * humanizeShortAction — compact form, no target label (space-constrained).
 * Used in KeyDrawer "Recent activity" Section 6c compact rows.
 * e.g. "Patched flags"
 */
export function humanizeShortAction(e: AuditEvent): string {
  switch (e.action_type) {
    case 'key.created': return 'Key created';
    case 'key.revoked': return 'Key revoked';
    case 'key.flags_patched': return 'Patched flags';
    case 'channel.created': return 'Destination added';
    case 'channel.deleted': return 'Destination removed';
    case 'channel.secret_rotated': return 'Rotated secret'; // REVIEWS HIGH
    case 'rule.created': return 'Rule created';
    case 'rule.patched': return 'Rule updated';
    case 'rule.deleted': return 'Rule deleted';
    case 'trace.sessions_listed': return 'Listed traces';
    case 'trace.session_viewed': return 'Viewed trace';
    default: return e.action_type;
  }
}
