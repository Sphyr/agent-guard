# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Argparse dispatcher for `python -m sphyr_sdk`.

Subcommands:
  login   — device-flow login via RFC 8628, writes ~/.sphyr/config.json
  verify  — connectivity verify: audit_sess handshake + agent_guard_up round-trip

Usage:
  python -m sphyr_sdk login
  python -m sphyr_sdk verify [--json]

No subcommand or unknown subcommand prints help and exits 1 (Pitfall 8).
"""

from __future__ import annotations

import argparse
import sys


def main() -> None:
    """Parse argv and dispatch to the appropriate subcommand."""
    parser = argparse.ArgumentParser(
        prog="python -m sphyr_sdk",
        description="Sphyr Agent Guard SDK CLI",
    )
    subparsers = parser.add_subparsers(dest="command")

    # login subcommand
    subparsers.add_parser(
        "login",
        help="Device-flow login — opens a browser and writes ~/.sphyr/config.json",
    )

    # verify subcommand
    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify gateway connectivity (audit_sess handshake + agent_guard_up)",
    )
    verify_parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output matching the TS sphyr guard verify schema",
    )

    args = parser.parse_args()

    # Pitfall 8: no subcommand → print help and exit 1
    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == "login":
        from sphyr_sdk._login import run_login_command  # noqa: PLC0415
        sys.exit(run_login_command())

    if args.command == "verify":
        from sphyr_sdk._connectivity import run_verify_command  # noqa: PLC0415
        sys.exit(run_verify_command(json_mode=getattr(args, "json", False)))

    # Unknown command (defensive — argparse should handle most cases above)
    parser.print_help()
    sys.exit(1)


if __name__ == "__main__":
    main()
