// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Skill label on a key (migration 0055, key_flags.skill).
 *
 * A skill runs under its own child key, with its own grants (destination allowlist,
 * share of the parent's budget, registered secrets, tool list). The label only names
 * which skill the key is for, so every record the key produces can say so. It grants
 * nothing and limits nothing: the key's own fields do that.
 *
 * Only a child key (one with a parent) may carry a label. A root key holds the whole
 * grant; a label on it would claim a skill boundary that nothing enforces, since every
 * skill run under that key shares one grant. admin_set_key_lineage refuses it
 * (SKILL_ON_ROOT_KEY), and audit_sess ignores a label found on a root key.
 *
 * No imports: the private card tool (scripts/keys-local.mts) reads this file directly.
 */

/** Longest label accepted. */
export const SKILL_LABEL_MAX = 64;

/**
 * Letters, digits and `.`, `_`, `:`, `-`, starting with a letter or digit. Covers names
 * such as `pdf`, `frontend-design` or `plugin:skill`. No spaces, slashes or quotes.
 */
export const SKILL_LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

/** True when `value` is a label the gateway stores and signs. */
export function isValidSkillLabel(value: unknown): value is string {
  return typeof value === 'string' && value.length <= SKILL_LABEL_MAX && SKILL_LABEL_RE.test(value);
}
