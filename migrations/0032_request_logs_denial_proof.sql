-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0032: Add denial_proof columns to request_logs.
--
-- store the denial proof payload and signature on request_logs rows
-- for BLOCKED outcomes so consumers can reconstruct cryptographic evidence of
-- the block event without re-querying the session layer.
--
-- Both columns are nullable — historical rows remain NULL Out of Scope
-- ("Backfill of denial_proof_* on historical rows"). The gateway pipeline populates
-- them at write time for new BLOCKED rows only.
--
-- denial_proof_payload : Base64url-encoded denial proof JSON body (Ed25519 payload)
-- denial_proof_sig     : Base64url-encoded Ed25519 signature over the payload
--
-- D1 DDL restrictions: no transactions; each ALTER TABLE is auto-committed.

ALTER TABLE request_logs ADD COLUMN denial_proof_payload TEXT;
ALTER TABLE request_logs ADD COLUMN denial_proof_sig TEXT;
