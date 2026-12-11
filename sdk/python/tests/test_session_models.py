# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Validation tests for AuditSessResponse Pydantic model.

Covers the Python runtime contract mirror of auditSessResponseSchema:
- Full 9-field handshake response validates
- balance nullable (server may degrade to null on transient D1 error, review W1)
- balance ge=0 enforced (negative balance rejected)
- agent_id regex-constrained to ^[A-Za-z0-9_-]{1,64}$ (review B1 — non-UUID is valid)
- extra="forbid" rejects unknown fields (T-137-08 mitigation)
- tool_drift_mode is optional, defaults to None
- tool_drift_mode='BLOCK' validates
"""

import pytest
from pydantic import ValidationError

# Extra cases added for IN-02 parity (mirrors Zod z.string().datetime()):

from sphyr_sdk._session_models import AuditSessResponse

# Module-level fixture dict.
# agent_id is 'test-agent-01' — a NON-UUID that matches the server regex (review B1 alignment).
# key_id is 'test-key' — NON-UUID (production key_id is not a UUID, review W3 alignment).
VALID = {
    "sess_token": "eyJhbGciOiJIUzI1NiJ9.test",
    "nonce": "abc123def456",
    "expires_in_sec": 1800,
    "expires_at": "2026-05-30T12:30:00.000Z",
    "key_id": "test-key",
    "issued_at": "2026-05-30T10:30:00.000Z",
    "balance": 47.0,
    "agent_id": "test-agent-01",
    "tool_drift_mode": "LOG",
}


def test_validates_full_response():
    """Valid 9-field response validates; exposes balance as float and agent_id as str."""
    m = AuditSessResponse.model_validate(VALID)
    assert m.balance == 47.0
    assert m.agent_id == "test-agent-01"
    assert m.sess_token == VALID["sess_token"]
    assert m.expires_in_sec == 1800


def test_balance_nullable():
    """balance=None validates (server may degrade to null on transient D1 error, review W1)."""
    m = AuditSessResponse.model_validate({**VALID, "balance": None})
    assert m.balance is None


def test_rejects_negative_balance():
    """balance=-1 raises ValidationError (ge=0 mirrors Zod nonnegative())."""
    with pytest.raises(ValidationError):
        AuditSessResponse.model_validate({**VALID, "balance": -1})


def test_rejects_out_of_range_agent_id():
    """agent_id='bad agent!' raises ValidationError (space + '!' violates server regex, review B1)."""
    with pytest.raises(ValidationError):
        AuditSessResponse.model_validate({**VALID, "agent_id": "bad agent!"})


def test_rejects_extra_field():
    """Dict with unknown extra key raises ValidationError (extra='forbid', T-137-08)."""
    with pytest.raises(ValidationError):
        AuditSessResponse.model_validate({**VALID, "unknown": "x"})


def test_tool_drift_mode_optional():
    """Dict without tool_drift_mode validates and tool_drift_mode is None."""
    data = {k: v for k, v in VALID.items() if k != "tool_drift_mode"}
    m = AuditSessResponse.model_validate(data)
    assert m.tool_drift_mode is None


def test_accepts_block_drift_mode():
    """tool_drift_mode='BLOCK' validates."""
    m = AuditSessResponse.model_validate({**VALID, "tool_drift_mode": "BLOCK"})
    assert m.tool_drift_mode == "BLOCK"


@pytest.mark.parametrize("field", ["expires_at", "issued_at"])
def test_rejects_non_iso8601_datetime(field):
    """Non-ISO-8601 string for expires_at/issued_at raises ValidationError (IN-02 parity with Zod z.string().datetime())."""
    with pytest.raises(ValidationError):
        AuditSessResponse.model_validate({**VALID, field: "not-a-date"})


@pytest.mark.parametrize("field", ["expires_at", "issued_at"])
def test_rejects_invalid_date_components(field):
    """Out-of-range date components raise ValidationError (e.g. month 99 is not ISO-8601)."""
    with pytest.raises(ValidationError):
        AuditSessResponse.model_validate({**VALID, field: "2026-99-01T00:00:00Z"})
