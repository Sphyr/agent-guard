// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// shared trigger-type humanized labels for console SPA.
// Cannot import from src/lib (worker/SPA boundary), so the SPA maintains its own copy.
// Mapping matches "Trigger humanized labels" table exactly.

const TRIGGER_LABELS: Record<string, string> = {
  BLOCK_RATE_SPIKE: 'Block rate spike',
  FIRST_BLOCK_OF_DAY: 'First block of the day',
  CREDIT_EXPIRY_WARNING: 'Credit expiry warning',
  LOW_BALANCE: 'Low balance',
  KEY_BUDGET_EXCEEDED: 'Key budget exceeded',
  HONEYTOKEN: 'Honeytoken detected',
  KEY_PAUSED: 'Key paused',
  ENTROPY_BLOCKED: 'Entropy block',
};

/** Returns a human-readable label for a trigger_type enum value. */
export function humanizeTrigger(triggerType: string): string {
  return TRIGGER_LABELS[triggerType] ?? triggerType;
}

/** All known trigger types for select option rendering. */
export const TRIGGER_TYPES = [
  'BLOCK_RATE_SPIKE',
  'FIRST_BLOCK_OF_DAY',
  'CREDIT_EXPIRY_WARNING',
  'LOW_BALANCE',
  'KEY_BUDGET_EXCEEDED',
  'HONEYTOKEN',
  'KEY_PAUSED',
  'ENTROPY_BLOCKED',
] as const;

export type TriggerType = (typeof TRIGGER_TYPES)[number];

/** Trigger types that require a threshold_value field. */
export const THRESHOLD_TRIGGERS = new Set<string>([
  'BLOCK_RATE_SPIKE',
  'CREDIT_EXPIRY_WARNING',
  'LOW_BALANCE',
  'KEY_BUDGET_EXCEEDED',
]);

/** Trigger types that require a window_seconds field. */
export const WINDOW_TRIGGERS = new Set<string>(['BLOCK_RATE_SPIKE']);
