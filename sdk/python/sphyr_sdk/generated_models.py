from __future__ import annotations

from typing import Dict, Literal, Optional

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator


class StrictBaseModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class ContractRequest(StrictBaseModel):
    url: AnyHttpUrl

    @field_validator("url")
    @classmethod
    def https_required(cls, v: AnyHttpUrl) -> AnyHttpUrl:
        if v.scheme != "https":
            raise ValueError("url must use HTTPS")
        return v
    mthd: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
    cat: str = Field(min_length=1, default='api-call')
    body: Optional[str] = None
    headers: Optional[Dict[str, str]] = None
    trace_id: Optional[str] = None
    dry_run: Optional[bool] = None


class RemediationParameters(StrictBaseModel):
    retry_after_ms: Optional[int] = Field(default=None, ge=0)
    redirect_location: Optional[str] = None
    degraded_mode: Optional[bool] = None
    whitelist: Optional[list[str]] = None


class Remediation(StrictBaseModel):
    action: Optional[
        Literal[
            "REAUTHENTICATE",
            "RESIGN",
            "CLEAN_BODY",
            "BACKOFF",
            "TOPUP",
            "RETRY_WITH_URL",
            "FIX_URL",
            "FIX_HEADERS",
            "ABORT",
            "ABORT_TASK",
        ]
    ] = None
    description: str = Field(min_length=1)
    parameters: Optional[RemediationParameters] = None


class ContractResponse(BaseModel):
    model_config = ConfigDict(strict=True, extra="allow")
    ok: bool
    status: int = Field(ge=0)
    request_id: Optional[str] = None
    outcome: Optional[str] = None
    body: Optional[str] = None
    error: Optional[str] = None
    code: Optional[str] = None
    retryable: Optional[bool] = None
    docs_url: Optional[AnyHttpUrl] = None
    remediation: Optional[Remediation] = None


class ContractEnvelope(StrictBaseModel):
    request: ContractRequest
    response: ContractResponse
