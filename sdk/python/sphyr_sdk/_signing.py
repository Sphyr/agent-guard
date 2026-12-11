# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""HMAC-SHA256 signing primitives for the Sphyr MCP proxy.

Extracted from sphyr_sdk/agent_guard_utils.py AgentGuardClient.sign() (lines 165-201)
into a flat, testable module. Both proxy.py and (post-cleanup) the legacy
client may import from here. The proxy NEVER accepts ts, trace_id, or sig
sourced from the MCP-client agent — it always generates fresh values via
fresh_ts() and fresh_trace_id() and computes its own sig via sign_request().

Payload formula (canonical, v2 — length-prefixed, unambiguous by construction):

    "sphyr-net-v2:" + LP(nonce) + LP(ts) + LP(url) + LP(METHOD)
                    + LP(sha256(body)) + LP(sha256(canonicalized_headers))
                    + LP(cat) + LP(trace_id)

    where LP(f) = str(len(f.encode("utf-8"))) + ":" + f   (segments abut, no separator)

The leading "sphyr-net-v2:" literal versions the format and domain-separates this
payload from the handshake (key_id:agent_id:ts:client_nonce) and tool-call-log
(JSON) payloads. Length-prefixing makes every field boundary explicit, so no field
validator (e.g. the cat no-colon regex) is load-bearing for unambiguity.

- body: sha256 of UTF-8 bytes (empty string -> sha256(b"")). Explicitly:
        sha256(body.encode("utf-8")).hexdigest()
        UTF-8 is the
        unambiguous encoding before SHA-256.
- headers: canonicalized "{byteLen(k)}:{lower(k)}:{byteLen(v)}:{v}" per entry,
  lowercase-sorted by key, concatenated, then UTF-8-encoded and sha256-hashed
- ts: str(int(time.time())) — the int wrapped in str() for the payload string
- HMAC key: hmac_secret.encode("utf-8") (from env var SPHYR_HMAC_SECRET) —
  NOT the session nonce; nonce is a payload field, not the HMAC key

Cross-implementation parity:
    For matching inputs, sign_request() produces the SAME hex digest as
    AgentGuardClient.sign() in sphyr_sdk/agent_guard_utils.py. The TypeScript
    The proxy uses the same canonical algorithm, so Python<->TS
    sigs are interoperable. This is verified inline at install time AND
    by Plan 03's test_signing_parity_with_legacy_agent_guard_utils.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import time
import uuid


def fresh_ts() -> int:
    """Return current Unix timestamp as an integer (seconds, no fractional)."""
    return int(time.time())


def fresh_trace_id() -> str:
    """Return a UUID4 string for use as MCP `trace_id`."""
    return str(uuid.uuid4())


def sign_request(
    hmac_secret: str,
    *,
    nonce: str,
    ts: str,
    url: str,
    method: str,
    body: str | None,
    headers: dict[str, str] | None,
    cat: str,
    trace_id: str,
) -> str:
    """Compute HMAC-SHA256 signature for a sphyr_net call.

    All payload fields are keyword-only. The payload format MUST match
    sphyr_sdk/agent_guard_utils.py:196 byte-for-byte so the gateway accepts the sig.

    Body and canonicalized headers are explicitly UTF-8 encoded before SHA-256
    hashing.
    """
    # Body: explicit UTF-8 encoding before SHA-256 (Gemini review clarification)
    body_hash = hashlib.sha256((body or "").encode("utf-8")).hexdigest()

    # Headers: canonicalized + UTF-8 encoded + SHA-256
    headers_hash = hashlib.sha256(b"").hexdigest()
    if headers:
        sorted_keys = sorted(headers.keys(), key=lambda k: k.lower())
        canonical_parts = []
        for k in sorted_keys:
            v = headers[k]
            canonical_parts.append(
                f"{len(k.encode('utf-8'))}:{k.lower()}:{len(v.encode('utf-8'))}:{v}"
            )
        canonical = "".join(canonical_parts)
        headers_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    # v2 canonical encoding: length-prefix every top-level field so the payload
    # is unambiguous BY CONSTRUCTION — no field validator (e.g. the cat no-colon
    # regex) is load-bearing. Mirrors the per-header sub-encoding above. Each
    # field becomes "<utf-8 byte length>:<value>"; segments abut (the length
    # prefix is self-delimiting). The leading "sphyr-net-v2:" literal versions
    # the format AND domain-separates it from the handshake / tool-call-log
    # payloads that share the same per-key HMAC secret. MUST match
    # sdk/ts/guard-crypto.ts, sdk/agent_guard_utils.js, and
    # src/mcp/gateway/phases/02-hmac.ts byte-for-byte.
    def _lp(field: str) -> str:
        return f"{len(field.encode('utf-8'))}:{field}"

    payload = "sphyr-net-v2:" + "".join(
        (
            _lp(nonce),
            _lp(str(ts)),
            _lp(url),
            _lp(method.upper()),
            _lp(body_hash),
            _lp(headers_hash),
            _lp(cat),
            _lp(trace_id),
        )
    )

    return _hmac.new(
        hmac_secret.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
