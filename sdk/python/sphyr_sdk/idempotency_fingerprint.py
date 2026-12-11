from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Optional

VOLATILE_FIELD_NAMES = {
    "timestamp",
    "nonce",
    "request_id",
    "requestId",
    # Strip prototype-pollution key names from fingerprint so bodies
    # containing literal "__proto__" / "constructor" / "prototype" string keys
    # do not produce different fingerprints than bodies where the server strips
    # those keys (avoiding idempotency misses caused by server-side sanitisation).
    "__proto__",
    "constructor",
    "prototype",
}
WRITE_PATH_KEYWORDS = ("write path", "grant", "revoke", "topup", "create")
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _normalize_json(value: Any) -> Any:
    if isinstance(value, list):
        return [_normalize_json(item) for item in value]
    if isinstance(value, dict):
        normalized: Dict[str, Any] = {}
        for key in sorted(value.keys()):
            if key in VOLATILE_FIELD_NAMES:
                continue
            normalized[key] = _normalize_json(value[key])
        return normalized
    return value


def create_idempotency_fingerprint(*, method: str, path: str, body: Optional[Any] = None) -> str:
    normalized_body = None if body is None else _normalize_json(body)
    return json.dumps(
        {
            "method": method.upper(),
            "path": path.strip(),
            "body": normalized_body,
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def create_idempotency_key(*, method: str, path: str, body: Optional[Any] = None) -> str:
    fingerprint = create_idempotency_fingerprint(method=method, path=path, body=body)
    return hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()


def is_documented_write_path(*, method: str, path: str, category: str) -> bool:
    if method.upper() not in WRITE_METHODS:
        return False
    lowered_path = path.lower()
    lowered_category = category.lower()
    return any(keyword in lowered_path or keyword in lowered_category for keyword in WRITE_PATH_KEYWORDS)


def resolve_idempotency_key(
    *,
    method: str,
    path: str,
    category: str,
    body: Optional[Any] = None,
    custom_override: Optional[str] = None,
) -> Optional[str]:
    if custom_override:
        return custom_override
    if not is_documented_write_path(method=method, path=path, category=category):
        return None
    return create_idempotency_key(method=method, path=path, body=body)
