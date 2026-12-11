-- Migration 0037: per-key entropy allow rules + built-in toggle on key_flags
--
-- Adds operator-authored signed-URL allow rules and a per-key switch for the
-- built-in rules to key_flags — the per-key egress-policy table (alongside
-- dry_run, spend caps, inbound_safety_mode, tool_drift_mode). Allow rules are an
-- egress exception, so they follow the same per-key, least-privilege scoping as
-- every other policy knob: an exception granted to one key never weakens another.
--
-- entropy_allow_rules: JSON array of {hostSuffix, name, requiredSiblings?} objects.
--   NULL = no operator rules. Parsed by lib/allow-rules.ts:parseOperatorAllowRules.
-- entropy_builtin_rules_enabled: 1 (default) keeps the shipped AWS/GCS signature
--   rules active for this key; 0 disables them for maximum strictness.
--
-- Both are snapshotted into the KV session at audit_sess (like dry_run /
-- inbound_safety_mode) so the gateway reads them with zero added per-request I/O.

ALTER TABLE key_flags ADD COLUMN entropy_allow_rules TEXT;
ALTER TABLE key_flags ADD COLUMN entropy_builtin_rules_enabled INTEGER NOT NULL DEFAULT 1;
