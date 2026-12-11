# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Gateway connectivity verify for `python -m sphyr_sdk verify`.

This module implements the `verify` subcommand — a port of sdk/ts/guard-verify.ts.
It performs a real AUTH-08 audit_sess handshake followed by an agent_guard_up
round-trip and reports per-library instrumentation status.

DISTINCT from verify.py (sphyr_sdk.verify), which is the offline Ed25519
denial-receipt verifier and has no network dependency.

Security:
  - Calls agent_guard_up by literal tool name via JSON-RPC — never the
               legacy tool name, and never via AgentGuardClient.agent_guard_up()
               (which calls an unregistered tool name internally)
  - Credential never printed — only pass/fail status is emitted
  - --json output schema is byte-for-byte compatible with TS verify schema
               (only instrumentation keys differ: requests/httpx vs fetch/axios)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
import uuid
from typing import Any, Dict

import httpx

from sphyr_sdk import auto_instrument
from sphyr_sdk.client import _resolve_credentials, _parse_credential
from sphyr_sdk._instrument import _unpatch_requests, _unpatch_httpx

_DEFAULT_MCP_URL = "https://api.sphyr.io/mcp"


def _call_tool_once(mcp_url: str, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """POST a JSON-RPC tools/call envelope and return the parsed result dict.

    Raises on HTTP error, envelope-level error, or malformed response.
    """
    envelope = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
        "id": "1",
    }
    response = httpx.post(
        mcp_url,
        json=envelope,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        timeout=10.0,
    )
    response.raise_for_status()
    body: Dict[str, Any] = response.json()
    if "error" in body:
        raise RuntimeError(f"MCP error: {body['error']}")
    result_text: str = body["result"]["content"][0]["text"]
    return json.loads(result_text)


def _build_audit_sess_args(key_id: str, signing_secret: str) -> Dict[str, str]:
    """Build the AUTH-08 audit_sess argument dict.

    Payload: key_id:agent_id:ts:client_nonce  (colon-joined, HMAC-SHA256 hex).
    agent_id is a fresh UUID per verification run (non-persistent).
    """
    agent_id = str(uuid.uuid4())
    ts = str(int(time.time()))
    client_nonce = str(uuid.uuid4())
    payload = f"{key_id}:{agent_id}:{ts}:{client_nonce}"
    sig = hmac.new(
        signing_secret.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        "key_id": key_id,
        "agent_id": agent_id,
        "ts": ts,
        "client_nonce": client_nonce,
        "sig": sig,
    }


def run_verify_command(json_mode: bool = False) -> int:  # noqa: PLR0912 -- verify sequence: credential → probe → teardown → handshake → agent_guard_up → render; ordering invariant breaks if split (teardown must precede network calls)
    """Run the connectivity verify command.

    Steps mirror guard-verify.ts:
      1. Resolve credential (env > config file)
      2. Probe instrumentation, then tear it down BEFORE any MCP network call
      3. AUTH-08 audit_sess handshake
      4. agent_guard_up round-trip (direct JSON-RPC by name —)
      5. Render output (--json or human-readable)
      6. Return 0 on full pass, 1 on any failure

    Returns:
        0 if gateway reachable + handshake ok + agent_guard_up ok
        1 otherwise
    """
    # ── Step 1: Resolve credential ──────────────────────────────────────────────
    credential, mcp_url = _resolve_credentials(None, None)
    if not credential:
        print(
            "No credential found. Run 'python -m sphyr_sdk login' or set SPHYR_CREDENTIAL.",
            file=sys.stderr,
        )
        return 1

    key_id, signing_secret = _parse_credential(credential)

    # ── Step 2: Probe instrumentation, then uninstrument BEFORE any network call ─
    # Mirror guard-verify.ts ordering: probe so we can report
    # status, then tear down immediately so MCP traffic doesn't route through Sphyr.
    try:
        report = auto_instrument(credential=credential, mcp_url=mcp_url)
    finally:
        _unpatch_requests()
        _unpatch_httpx()

    # ── Step 3 + 4: handshake + agent_guard_up ─────────────────────────────────
    gateway_reachable = False
    handshake_ok = False
    agent_guard_up_ok = False
    sess_balance: float | None = None

    try:
        audit_sess_args = _build_audit_sess_args(key_id, signing_secret)
        audit_sess_data = _call_tool_once(mcp_url, "audit_sess", audit_sess_args)

        gateway_reachable = True  # audit_sess responded (even with an error body)

        sess_token = audit_sess_data.get("sess_token")
        sess_balance = audit_sess_data.get("balance")
        if sess_token:
            handshake_ok = True

            try:
                # MUST call "agent_guard_up" by name via JSON-RPC.
                # Direct JSON-RPC only — no legacy client wrappers.
                guard_up_data = _call_tool_once(
                    mcp_url, "agent_guard_up", {"sess_token": sess_token}
                )
                status = guard_up_data.get("status")
                if status in ("ACTIVE", "DEGRADED"):
                    agent_guard_up_ok = True
            except Exception:
                agent_guard_up_ok = False

    except Exception:
        # fetch error, HTTP error, or JSON parse failure — gateway unreachable / handshake failed
        pass

    # ── Step 5: Compute overall pass/fail ───────────────────────────────────────
    ok = gateway_reachable and handshake_ok and agent_guard_up_ok

    # ── Step 6: Render output ───────────────────────────────────────────────────
    if json_mode:
        # schema must match TS verify --json exactly (instrumentation keys differ)
        output = {
            "ok": ok,
            "gateway": {"reachable": gateway_reachable, "url": mcp_url},
            "handshake": {"ok": handshake_ok, "balance": sess_balance},
            "agent_guard_up": {"ok": agent_guard_up_ok},
            "instrumentation": {
                "requests": {"status": report.requests.status},
                "httpx": {"status": report.httpx.status},
            },
        }
        print(json.dumps(output))
    else:
        # Human-readable summary (credential never printed)
        print("✓ Credential loaded")
        if gateway_reachable:
            try:
                from urllib.parse import urlparse as _urlparse  # noqa: PLC0415
                host = _urlparse(mcp_url).hostname or mcp_url
            except Exception:
                host = mcp_url
            print(f"✓ Gateway reachable ({host})")
        else:
            print("✗ Gateway unreachable")

        print("✓ Handshake succeeded" if handshake_ok else "✗ Handshake failed")
        print(
            "✓ agent_guard_up responded"
            if agent_guard_up_ok
            else "✗ agent_guard_up did not respond"
        )

        for lib_name, lib_status in [("requests", report.requests), ("httpx", report.httpx)]:
            if lib_status.status == "patched":
                print(f"✓ {lib_name}: patched")
            else:
                print(f"- {lib_name}: not installed")

        print()
        print("sphyr-mcp: OK" if ok else "sphyr-mcp: FAILED")

    return 0 if ok else 1
