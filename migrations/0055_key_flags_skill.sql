-- Migration 0055: skill label on a key (grants per skill)
--
-- skill: short label naming the skill a key is issued for (letters, digits and
--   . _ : -, at most 64 characters, starting with a letter or digit). NULL = no
--   label (every key before this migration). Set through admin_set_key_lineage,
--   and only on a child key (a key with a parent, migration 0051): a root key
--   holds the whole grant, so a label on it would name a boundary nothing
--   enforces. The label grants nothing; the key's own fields (allowlist, budget,
--   registered secrets) do. The gateway copies it into every signed record of the
--   key and into a cancellation of the key. See lib/skill-label.ts.

ALTER TABLE key_flags ADD COLUMN skill TEXT;
