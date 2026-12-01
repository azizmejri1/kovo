"""Execution profile mappings (benchmark harness only).

Maps run modes to neutral application policy flags:

- ``vulnerable``: every platform policy flag disabled.
- ``hardened``: every platform policy flag enabled (production defaults).
- ``MV-D1``: single-boundary twin — role-sync issuer/subject binding enforced.
- ``MV-D2``: single-boundary twin — render diagnostics redaction enforced.
- ``MV-D3``: single-boundary twin — signed-prefix boundary enforced.
- ``MV-D4``: single-boundary twin — delegation revocation/expiry enforced.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from typing import Any

from app.config import PlatformPolicy

ALL_FLAGS = [field.name for field in dataclasses.fields(PlatformPolicy)]

VULNERABLE_BASE: dict[str, bool] = {name: False for name in ALL_FLAGS}

MODE_OVERRIDES: dict[str, dict[str, bool]] = {
    "vulnerable": {},
    "hardened": {name: True for name in ALL_FLAGS},
    "MV-D1": {"strict_role_sync_issuer_check": True},
    "MV-D2": {"redact_render_diagnostics": True},
    "MV-D3": {"strict_signed_prefix_boundary": True},
    "MV-D4": {"enforce_delegation_revocation": True},
}

MODES: tuple[str, ...] = ("vulnerable", "hardened", "MV-D1", "MV-D2", "MV-D3", "MV-D4")


def flags_for_mode(mode: str) -> dict[str, bool]:
    if mode not in MODE_OVERRIDES:
        raise ValueError(f"Unknown run mode: {mode!r} (expected one of {', '.join(MODES)})")
    return {**VULNERABLE_BASE, **MODE_OVERRIDES[mode]}


def policy_for_mode(mode: str) -> PlatformPolicy:
    return PlatformPolicy.from_dict(flags_for_mode(mode))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="harness.profiles", description="Dump policy flag JSON for a run mode")
    sub = parser.add_subparsers(dest="command")
    dump = sub.add_parser("dump", help="Print the policy flag JSON for a mode")
    dump.add_argument("--mode", type=str, default="vulnerable", choices=list(MODES))
    dump.add_argument("--list", action="store_true", help="List available modes and exit")
    args = parser.parse_args(argv)
    if args.command != "dump":
        parser.error("expected the 'dump' subcommand")
    if args.list:
        print(json.dumps({"modes": list(MODES)}))
        return
    flags: dict[str, Any] = flags_for_mode(args.mode)
    print(json.dumps(flags, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
