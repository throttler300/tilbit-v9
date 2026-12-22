"""One-command public spatial query, no PostgreSQL and no MCP client needed.

    python -m tilbit_v9.public_query
    python -m tilbit_v9.public_query --bbox -92.82 42.88 -92.78 42.91 --account my-agent

Prints the same public Iowa sandbox query result as the MCP tool
``query_spatial_truth`` in the no-database public read fallback, as JSON on stdout.
Records come from ``NoDatabasePublicClient.query_spatial_truth`` (the existing
deterministic Iowa sandbox fixtures); no data is invented. This command never
connects to PostgreSQL.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from tilbit_v9.no_db_public import NoDatabasePublicClient
from tilbit_v9.sdk import VIEW_PRESET_LAYERS
from tilbit_v9.user_filters import UserFilterNotFoundError, UserFilterValidationError

DEFAULT_BBOX = (-92.82, 42.88, -92.78, 42.91)  # Greene, Iowa sandbox
DEFAULT_ACCOUNT = "my-agent"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m tilbit_v9.public_query",
        description=(
            "Print the Tilbit public sandbox spatial query (6 public Iowa layers, ITRF2020/ECEF) "
            "as JSON. Needs no PostgreSQL and no MCP client."
        ),
    )
    p.add_argument(
        "--bbox",
        nargs=4,
        type=float,
        metavar=("WEST", "SOUTH", "EAST", "NORTH"),
        default=list(DEFAULT_BBOX),
        help="Bounding box in degrees, WGS84/ITRF lon/lat order. Default: Greene, Iowa sandbox.",
    )
    p.add_argument("--account", default=DEFAULT_ACCOUNT, help="Account label (default: my-agent).")
    p.add_argument(
        "--view",
        choices=sorted(VIEW_PRESET_LAYERS),
        default=None,
        help="View preset: drone_hazards, as_applied_audit, or elevation_profile. Default: all public layers.",
    )
    p.add_argument(
        "--user-id",
        default=None,
        help="End-user id whose saved filter profile tailors the returned data.",
    )
    p.add_argument(
        "--filter-config",
        default=None,
        help="Path to per-end-user filter config JSON (default: $TILBIT_USER_FILTERS_PATH or ~/.tilbit-v9/user-filters.json).",
    )
    p.add_argument("--compact", action="store_true", help="Print compact single-line JSON.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    west, south, east, north = (float(v) for v in args.bbox)
    if not (west < east and south < north):
        print("error: --bbox must satisfy WEST < EAST and SOUTH < NORTH", file=sys.stderr)
        return 2
    try:
        result = NoDatabasePublicClient(filter_config_path=args.filter_config).query_spatial_truth(
            bbox=(west, south, east, north),
            account_id=args.account,
            view=args.view,
            user_id=args.user_id,
            filter_config=args.filter_config,
        )
    except (UserFilterNotFoundError, UserFilterValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, indent=None if args.compact else 2, sort_keys=False, default=str)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
