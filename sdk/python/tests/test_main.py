# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Tests for __main__.py — argparse dispatcher for `python -m sphyr_sdk`.

Verifies:
  - login subcommand dispatches to _login.run_login_command
  - verify --json subcommand dispatches to _connectivity.run_verify_command
  - No subcommand prints help and exits 1 (Pitfall 8)
  - Unknown subcommand exits non-zero

All tests use monkeypatched argv and mocked run_*_command; no real network calls.
"""

from __future__ import annotations

import sys
from unittest.mock import patch

import pytest

from sphyr_sdk.__main__ import main


def test_login_dispatch(monkeypatch):
    """argv ['prog', 'login'] must call run_login_command and exit with its return code."""
    monkeypatch.setattr(sys, "argv", ["prog", "login"])
    with patch("sphyr_sdk._login.run_login_command", return_value=0) as mock_login:
        with pytest.raises(SystemExit) as exc:
            main()
    mock_login.assert_called_once()
    assert exc.value.code == 0


def test_verify_json_dispatch(monkeypatch):
    """argv ['prog', 'verify', '--json'] must call run_verify_command(json_mode=True)."""
    monkeypatch.setattr(sys, "argv", ["prog", "verify", "--json"])
    with patch("sphyr_sdk._connectivity.run_verify_command", return_value=0) as mock_verify:
        with pytest.raises(SystemExit) as exc:
            main()
    mock_verify.assert_called_once_with(json_mode=True)
    assert exc.value.code == 0


def test_no_command_exits_1(monkeypatch):
    """argv with no subcommand must print help and exit 1 (Pitfall 8)."""
    monkeypatch.setattr(sys, "argv", ["prog"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1


def test_unknown_command_exits_nonzero(monkeypatch):
    """argv with an unknown subcommand must exit with a non-zero code."""
    monkeypatch.setattr(sys, "argv", ["prog", "bogus"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code != 0
