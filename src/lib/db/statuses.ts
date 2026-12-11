// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { z } from 'zod';

export const USER_STATUSES = ['active', 'paused', 'banned', 'scrubbed'] as const;
export type UserStatus = (typeof USER_STATUSES)[number];
export const UserStatusSchema = z.enum(USER_STATUSES);

// setUserStatus() cannot set 'scrubbed' — scrubUser() owns that transition
// because it also nulls stripe_id, blanks rationale, and deletes from paused_keys.
export type UserStatusSettable = Exclude<UserStatus, 'scrubbed'>;

export const USER_TIERS = ['free', 'pro'] as const;
export type UserTier = (typeof USER_TIERS)[number];
export const UserTierSchema = z.enum(USER_TIERS);

export const STRIPE_EVENT_STATUSES = ['pending', 'credited', 'failed', 'processed'] as const;
export type StripeEventStatus = (typeof STRIPE_EVENT_STATUSES)[number];
export const StripeEventStatusSchema = z.enum(STRIPE_EVENT_STATUSES);

export const SUGGESTED_BAN_STATUSES = ['pending', 'banned', 'dismissed'] as const;
export type SuggestedBanStatus = (typeof SUGGESTED_BAN_STATUSES)[number];
export const SuggestedBanStatusSchema = z.enum(SUGGESTED_BAN_STATUSES);

export const SUGGESTED_ALLOW_STATUSES = ['pending', 'approved', 'dismissed'] as const;
export type SuggestedAllowStatus = (typeof SUGGESTED_ALLOW_STATUSES)[number];
export const SuggestedAllowStatusSchema = z.enum(SUGGESTED_ALLOW_STATUSES);

export const COMPROMISED_KEY_STATUSES = ['flagged', 'revoked', 'cleared', 'dismissed'] as const;
export type CompromisedKeyStatus = (typeof COMPROMISED_KEY_STATUSES)[number];
export const CompromisedKeyStatusSchema = z.enum(COMPROMISED_KEY_STATUSES);

export const PAUSED_KEY_STATUSES = ['active', 'cleared', 'revoked'] as const;
export type PausedKeyStatus = (typeof PAUSED_KEY_STATUSES)[number];
export const PausedKeyStatusSchema = z.enum(PAUSED_KEY_STATUSES);

export const CREDIT_PURCHASE_SOURCES = ['stripe_topup', 'signup_bonus', 'admin_grant'] as const;
export type CreditPurchaseSource = (typeof CREDIT_PURCHASE_SOURCES)[number];
export const CreditPurchaseSourceSchema = z.enum(CREDIT_PURCHASE_SOURCES);

export const ADMIN_ACTION_TYPES = [
  'ban_domain',
  'dismiss_ban',
  'kill_switch_pause',
  'kill_switch_resume',
  'grant_credits',
  'mark_compromised',
  'update_system_config',
  'update_flags',
  'triage_resume',
  'triage_revoke',
  'triage_clear',
  'resume_key',
  'revoke_key',
  'clear_compromised',
  'product_toggle',
  'rekey_hmac',
  'retire_hmac',
  'read_error_issues', // audit-on-read for MCP list/get error-issue tools
] as const;
export type AdminActionType = (typeof ADMIN_ACTION_TYPES)[number];
export const AdminActionTypeSchema = z.enum(ADMIN_ACTION_TYPES);

export const INBOUND_SAFETY_MODES = ['REPORT', 'BLOCK', 'QUARANTINE'] as const;
export type InboundSafetyMode = (typeof INBOUND_SAFETY_MODES)[number];
export const InboundSafetyModeSchema = z.enum(INBOUND_SAFETY_MODES);

export const TOOL_DRIFT_MODES = ['LOG', 'BLOCK'] as const;
export type ToolDriftMode = (typeof TOOL_DRIFT_MODES)[number];
export const ToolDriftModeSchema = z.enum(TOOL_DRIFT_MODES);

export const CONSOLE_WEBHOOK_STATUSES = ['active', 'failing', 'disabled'] as const;
export type ConsoleWebhookStatus = (typeof CONSOLE_WEBHOOK_STATUSES)[number];
export const ConsoleWebhookStatusSchema = z.enum(CONSOLE_WEBHOOK_STATUSES);
