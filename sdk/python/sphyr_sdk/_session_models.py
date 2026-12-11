# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Python mirror of auditSessResponseSchema (sdk/contract/schema.ts).

This model validates the enriched audit_sess handshake response at runtime.
extra="forbid" ensures injected fields are rejected immediately.
"""

from __future__ import annotations

from datetime import datetime as _dt
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AuditSessResponse(BaseModel):
    """Runtime contract mirror of auditSessResponseSchema.

    All fields match the wire names exactly. extra="forbid" rejects injected
    or undocumented fields on parse (T-137-08 mitigation).
    """

    sess_token: str
    nonce: str
    expires_in_sec: int
    expires_at: str  # ISO-8601; validated by _validate_iso8601
    key_id: str  # NOT a UUID in production — plain string, no UUID constraint
    issued_at: str  # ISO-8601; validated by _validate_iso8601
    # balance is nullable: server may degrade to null on transient D1 error (review W1).
    # ge=0 mirrors Zod nonnegative() when a value is present.
    balance: Optional[float] = Field(default=None, ge=0)
    # agent_id pattern mirrors the audit_sess server input constraint at audit_sess.ts:61.
    # Allows alphanumeric, underscore, and hyphen (1–64 chars). NOT restricted to UUID.
    agent_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    tool_drift_mode: Optional[Literal["LOG", "BLOCK"]] = None

    model_config = ConfigDict(extra="forbid")

    @field_validator("expires_at", "issued_at", mode="after")
    @classmethod
    def _validate_iso8601(cls, v: str) -> str:
        # Mirrors Zod z.string().datetime() — raises ValueError → ValidationError on bad input
        _dt.fromisoformat(v.replace("Z", "+00:00"))
        return v
