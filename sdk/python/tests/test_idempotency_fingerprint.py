# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_idempotency_fingerprint.py

Pure unit tests for idempotency_fingerprint.py. No external I/O.
All functions are deterministic pure Python.
"""

from __future__ import annotations

import json

import pytest

from sphyr_sdk.idempotency_fingerprint import (
    _normalize_json,
    create_idempotency_fingerprint,
    create_idempotency_key,
    is_documented_write_path,
    resolve_idempotency_key,
    VOLATILE_FIELD_NAMES,
)


# ─── _normalize_json ────────────────────────────────────────────────────────

@pytest.mark.parametrize("volatile_key", sorted(VOLATILE_FIELD_NAMES))
def test_normalize_json_strips_volatile_fields(volatile_key):
    body = {volatile_key: "should-be-stripped", "stable": "kept"}
    result = _normalize_json(body)
    assert volatile_key not in result
    assert result["stable"] == "kept"


def test_normalize_json_sorts_keys():
    body = {"z_key": "z", "a_key": "a", "m_key": "m"}
    result = _normalize_json(body)
    assert list(result.keys()) == ["a_key", "m_key", "z_key"]


def test_normalize_json_recursive_list():
    body = {"items": [{"nonce": "x", "value": 1}, {"timestamp": "t", "data": 2}]}
    result = _normalize_json(body)
    assert result == {"items": [{"value": 1}, {"data": 2}]}


def test_normalize_json_nested_dict():
    body = {"outer": {"requestId": "abc", "inner_val": 42}}
    result = _normalize_json(body)
    assert result == {"outer": {"inner_val": 42}}


# ─── create_idempotency_fingerprint ─────────────────────────────────────────

def test_create_idempotency_fingerprint_deterministic():
    fp1 = create_idempotency_fingerprint(method="post", path="  /topup/credits  ", body={"amount": 100})
    fp2 = create_idempotency_fingerprint(method="POST", path="/topup/credits", body={"amount": 100})
    # method uppercased, path stripped — both calls produce identical fingerprint
    assert fp1 == fp2
    parsed = json.loads(fp1)
    assert parsed["method"] == "POST"
    assert parsed["path"] == "/topup/credits"
    assert parsed["body"] == {"amount": 100}


def test_create_idempotency_fingerprint_strips_volatile_from_body():
    fp = create_idempotency_fingerprint(
        method="POST", path="/grant", body={"amount": 50, "timestamp": "2026-01-01"}
    )
    parsed = json.loads(fp)
    assert "timestamp" not in parsed["body"]
    assert parsed["body"] == {"amount": 50}


# ─── create_idempotency_key ─────────────────────────────────────────────────

def test_create_idempotency_key_same_input_same_hash():
    k1 = create_idempotency_key(method="POST", path="/topup", body={"amount": 100})
    k2 = create_idempotency_key(method="POST", path="/topup", body={"amount": 100})
    assert k1 == k2
    assert len(k1) == 64  # SHA256 hex


def test_create_idempotency_key_different_input_different_hash():
    k1 = create_idempotency_key(method="POST", path="/topup", body={"amount": 100})
    k2 = create_idempotency_key(method="POST", path="/topup", body={"amount": 200})
    assert k1 != k2


# ─── is_documented_write_path ───────────────────────────────────────────────

@pytest.mark.parametrize("path,category", [
    ("/grant/permission",   "api-call"),
    ("/revoke/key",         "api-call"),
    ("/topup/credits",      "api-call"),
    ("/items/create",       "api-call"),
    ("/items",              "write path operation"),  # keyword matches in category, not path
])
def test_is_documented_write_path_true_for_write_methods(path, category):
    assert is_documented_write_path(method="POST", path=path, category=category) is True


def test_is_documented_write_path_false_for_get():
    assert is_documented_write_path(method="GET", path="/topup/credits", category="api-call") is False


def test_is_documented_write_path_false_for_non_write_post():
    assert is_documented_write_path(method="POST", path="/items/list", category="api-call") is False


# ─── resolve_idempotency_key ────────────────────────────────────────────────

def test_resolve_idempotency_key_custom_override_returned_as_is():
    key = resolve_idempotency_key(
        method="POST", path="/topup", category="api-call", custom_override="my-custom-key"
    )
    assert key == "my-custom-key"


def test_resolve_idempotency_key_get_returns_none():
    key = resolve_idempotency_key(method="GET", path="/topup/credits", category="api-call")
    assert key is None


def test_resolve_idempotency_key_post_write_path_returns_hash():
    key = resolve_idempotency_key(method="POST", path="/topup/credits", category="api-call")
    assert key is not None
    assert len(key) == 64  # SHA256 hex


def test_resolve_idempotency_key_post_non_write_path_returns_none():
    key = resolve_idempotency_key(method="POST", path="/items/list", category="api-call")
    assert key is None
