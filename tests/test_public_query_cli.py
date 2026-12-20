"""One-command public query CLI works without PostgreSQL and returns the 6 public layers."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
SIX_LAYERS = [
    "faa_airspace_obstacles",
    "usda_ssurgo_soils",
    "fema_floodplains",
    "public_parcels",
    "public_roads_utilities",
    "coarse_elevation_ned",
]


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update({"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"})
    env["PYTHONPATH"] = str(SRC)
    return subprocess.run(
        [sys.executable, "-m", "tilbit_v9.public_query", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


def test_cli_default_returns_six_public_layers_without_postgres() -> None:
    proc = _cli()
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["bbox"] == [-92.82, 42.88, -92.78, 42.91]
    assert payload["backend"] == "no_database_public_fallback"
    assert sorted(payload["tier_a_layers"]) == sorted(SIX_LAYERS)
    for lid in SIX_LAYERS:
        assert payload["tier_a_layers"][lid], lid
        for rec in payload["tier_a_layers"][lid]:
            assert rec["crs"] == "ITRF2020"
            assert {"x_ecef_m", "y_ecef_m", "z_ecef_m"} <= set(rec)


def test_cli_explicit_bbox_and_account() -> None:
    proc = _cli("--bbox", "-92.82", "42.88", "-92.78", "42.91", "--account", "my-agent", "--compact")
    assert proc.returncode == 0, proc.stderr
    assert len(proc.stdout.strip().splitlines()) == 1
    payload = json.loads(proc.stdout)
    assert all(lid in payload["tier_a_layers"] for lid in SIX_LAYERS)


def test_cli_rejects_inverted_bbox() -> None:
    proc = _cli("--bbox", "1", "2", "0", "3")
    assert proc.returncode == 2
    assert proc.stdout == ""
