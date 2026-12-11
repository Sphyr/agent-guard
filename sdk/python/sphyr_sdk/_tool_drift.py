# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/sphyr_sdk/_tool_drift.py

MCP tool schema drift detection.

Implements SHA-256 baseline capture + per-tool comparison. Hooked from
_instrument.py's transport wrappers after each successful response.

Memory note: `_tool_baselines` grows unbounded with distinct origins per SDK
instance lifetime; no LRU cap (acceptable for typical agent runtimes; a
bounded cap is planned for a future release).

Duplicate-tool-name behavior: dict-overwrite (last wins); a stricter policy
(reject duplicates / hash by index+name) is deferred.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

# ─── Constants ────────────────────────────────────────────────────────────────

CAT_TOOL_DRIFT = "tool-drift"

# ─── URL helpers ──────────────────────────────────────────────────────────────


def extract_origin(url: str) -> str:
    """Return scheme://netloc from a URL. Returns '' for unparseable/empty netloc."""
    try:
        parsed = urlparse(url)
        if not parsed.netloc:
            return ""
        return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return ""


# ─── Normalization ────────────────────────────────────────────────────────────


def _normalize_tool(t: Dict[str, Any]) -> Dict[str, Any]:
    """Return a normalized (alphabetically keyed) dict for a single tool.

    Explicit construction mirrors the TypeScript parity contract in Plan 03.
    Keys are: description, inputSchema, name (alphabetical order).
    """
    return {
        "description": t.get("description", ""),
        "inputSchema": t.get("inputSchema", {}),
        "name": t.get("name", ""),
    }


def normalize_tools(tools: List[Dict[str, Any]]) -> str:
    """Return canonical JSON string for a list of tools.

    Sorts tools by name ascending before serializing. Uses sort_keys=True
    and compact separators to match the idempotency_fingerprint.py pattern.
    """
    sorted_tools = sorted(tools, key=lambda t: t.get("name", ""))
    normalized = [_normalize_tool(t) for t in sorted_tools]
    return json.dumps(normalized, separators=(",", ":"), sort_keys=True)


# ─── Hashing ─────────────────────────────────────────────────────────────────


def compute_hash(normalized: str) -> str:
    """Return SHA-256 hex digest of a normalized string."""
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def compute_per_tool_hashes(tools: List[Dict[str, Any]]) -> Dict[str, str]:
    """Return {tool_name: sha256_hex} mapping for a list of tools.

    Skips tools with missing/empty names. If duplicate tool names are present,
    the last occurrence is authoritative (dict-overwrite semantics). This
    behavior is documented in the module docstring above.
    """
    result: Dict[str, str] = {}
    for t in tools:
        name = t.get("name", "")
        if not name:
            continue
        normalized = json.dumps(_normalize_tool(t), separators=(",", ":"), sort_keys=True)
        result[name] = compute_hash(normalized)
    return result


# ─── Change classification ────────────────────────────────────────────────────


def _classify_change(
    name: str,
    old_hash: Optional[str],
    new_hash: Optional[str],
    old_tool: Optional[Dict[str, Any]],
    new_tool: Optional[Dict[str, Any]],
) -> str:
    """Classify a single-tool change into a granular change_type string."""
    if old_hash is None and new_hash is not None:
        return "tool_added"
    if new_hash is None and old_hash is not None:
        return "tool_removed"
    # Both hashes present and differ — inspect fields to classify further
    if old_tool is not None and new_tool is not None:
        old_norm = _normalize_tool(old_tool)
        new_norm = _normalize_tool(new_tool)
        desc_changed = old_norm["description"] != new_norm["description"]
        schema_changed = old_norm["inputSchema"] != new_norm["inputSchema"]
        if schema_changed:
            return "schema_changed"  # more severe; includes both-changed case
        if desc_changed:
            return "description_changed"
    # Fallback: generic schema change (unknown sub-type)
    return "schema_changed"


# ─── Main drift-check entry point ────────────────────────────────────────────


def maybe_check_tool_drift(response_body: Any, server_url: str, client: Any) -> None:
    """Inspect a JSON-RPC response body for tool schema drift.

    Called from _instrument.py transport wrappers after every successful
    response. Silently returns for non-tools/list responses (defensive gates).

    In LOG mode: emits TOOL_SCHEMA_DRIFT events and updates baseline.
    In BLOCK mode: emits events then raises SphyrDriftError; baseline NOT updated.

    Args:
        response_body: Parsed JSON dict (or any value — non-dict silently skipped).
        server_url:    Full URL of the MCP server (origin is extracted internally).
        client:        SphyrClient instance owning the baseline map + drift mode.
    """
    # Gate 1: must be a dict
    if not isinstance(response_body, dict):
        return
    # Gate 2: result must be a dict
    result = response_body.get("result")
    if not isinstance(result, dict):
        return
    # Gate 3: result.tools must be a list
    tools = result.get("tools")
    if not isinstance(tools, list):
        return

    # Extract origin — ignore empty origin
    origin = extract_origin(server_url)
    if not origin:
        return

    # Compute current state
    current_per_tool = compute_per_tool_hashes(tools)
    current_full = compute_hash(normalize_tools(tools))
    current_tool_map: Dict[str, Any] = {
        t["name"]: t for t in tools if t.get("name")
    }

    # First observation — set baseline and return
    if origin not in client._tool_baselines:
        client._tool_baselines[origin] = {
            "per_tool": current_per_tool,
            "full": current_full,
            "tools": current_tool_map,
        }
        return

    # Compare against baseline
    baseline = client._tool_baselines[origin]
    old_per_tool: Dict[str, str] = baseline["per_tool"]
    baseline_full: str = baseline["full"]
    old_tool_map: Dict[str, Any] = baseline["tools"]

    all_names = set(old_per_tool.keys()) | set(current_per_tool.keys())
    drifted_tools: List[str] = []

    for name in sorted(all_names):  # sorted for deterministic first-tool in BLOCK mode
        old_hash = old_per_tool.get(name)
        new_hash = current_per_tool.get(name)
        if old_hash == new_hash:
            continue  # no drift for this tool
        drifted_tools.append(name)
        change_type = _classify_change(
            name,
            old_hash,
            new_hash,
            old_tool_map.get(name),
            current_tool_map.get(name),
        )
        # Emit event — best-effort, never break agent flow
        try:
            client.call({
                "url": server_url,
                "mthd": "POST",
                "cat": CAT_TOOL_DRIFT,
                "dry_run": True,
                "body": json.dumps({
                    "tool_name": name,
                    "change_type": change_type,
                    "baseline_hash": baseline_full,
                    "current_hash": current_full,
                }),
            })
        except Exception:
            # Transient gateway failure — swallow so drift detection never
            # masks the underlying agent error or breaks the agent flow.
            pass

    if not drifted_tools:
        return  # nothing drifted

    # BLOCK mode: raise after emitting all events; do NOT update baseline
    if getattr(client, "_tool_drift_mode", "LOG") == "BLOCK":
        from sphyr_sdk.errors import SphyrDriftError  # noqa: PLC0415

        first_tool = drifted_tools[0]  # already sorted alphabetically
        raise SphyrDriftError(
            f"MCP tool schema drift detected on tool '{first_tool}' from {origin}. "
            f"Operator investigation required. Baseline baseline_hash={baseline_full!r}.",
            code="TOOL_SCHEMA_DRIFT",
            retryable=False,
            docs_url="https://sphyr.io/docs/errors/TOOL_SCHEMA_DRIFT",
        )

    # LOG mode: update baseline so repeated identical calls do not re-emit
    client._tool_baselines[origin] = {
        "per_tool": current_per_tool,
        "full": current_full,
        "tools": current_tool_map,
    }


async def maybe_check_tool_drift_async(response_body: Any, server_url: str, client: Any) -> None:
    """Async variant of maybe_check_tool_drift for use with AsyncSphyrClient.

    Identical to the sync version except event emission awaits client.call() so
    that coroutines returned by AsyncSphyrClient.call() are properly awaited
    instead of silently garbage-collected.
    """
    if not isinstance(response_body, dict):
        return
    result = response_body.get("result")
    if not isinstance(result, dict):
        return
    tools = result.get("tools")
    if not isinstance(tools, list):
        return

    origin = extract_origin(server_url)
    if not origin:
        return

    current_per_tool = compute_per_tool_hashes(tools)
    current_full = compute_hash(normalize_tools(tools))
    current_tool_map: Dict[str, Any] = {t["name"]: t for t in tools if t.get("name")}

    if origin not in client._tool_baselines:
        client._tool_baselines[origin] = {
            "per_tool": current_per_tool,
            "full": current_full,
            "tools": current_tool_map,
        }
        return

    baseline = client._tool_baselines[origin]
    old_per_tool: Dict[str, str] = baseline["per_tool"]
    baseline_full: str = baseline["full"]
    old_tool_map: Dict[str, Any] = baseline["tools"]

    all_names = set(old_per_tool.keys()) | set(current_per_tool.keys())
    drifted_tools: List[str] = []

    for name in sorted(all_names):
        old_hash = old_per_tool.get(name)
        new_hash = current_per_tool.get(name)
        if old_hash == new_hash:
            continue
        drifted_tools.append(name)
        change_type = _classify_change(
            name,
            old_hash,
            new_hash,
            old_tool_map.get(name),
            current_tool_map.get(name),
        )
        try:
            await client.call({
                "url": server_url,
                "mthd": "POST",
                "cat": CAT_TOOL_DRIFT,
                "dry_run": True,
                "body": json.dumps({
                    "tool_name": name,
                    "change_type": change_type,
                    "baseline_hash": baseline_full,
                    "current_hash": current_full,
                }),
            })
        except Exception:
            pass

    if not drifted_tools:
        return

    if getattr(client, "_tool_drift_mode", "LOG") == "BLOCK":
        from sphyr_sdk.errors import SphyrDriftError  # noqa: PLC0415

        first_tool = drifted_tools[0]
        raise SphyrDriftError(
            f"MCP tool schema drift detected on tool '{first_tool}' from {origin}. "
            f"Operator investigation required. Baseline baseline_hash={baseline_full!r}.",
            code="TOOL_SCHEMA_DRIFT",
            retryable=False,
            docs_url="https://sphyr.io/docs/errors/TOOL_SCHEMA_DRIFT",
        )

    client._tool_baselines[origin] = {
        "per_tool": current_per_tool,
        "full": current_full,
        "tools": current_tool_map,
    }
