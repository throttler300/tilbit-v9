"""Copied public-domain datasets in the no-PostgreSQL public query."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
PUBLIC = Path(__file__).resolve().parents[1] / "public"
CHICAGO = (-87.92, 41.78, -87.55, 42.00)  # Chicago box that includes Midway and O'Hare


def test_chicago_query_returns_natural_earth_and_ourairports_with_source_and_license() -> None:
    env = dict(os.environ)
    env.update({"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"})
    env["PYTHONPATH"] = str(SRC)
    proc = subprocess.run(
        [
            sys.executable, "-m", "tilbit_v9.public_query",
            "--bbox", str(CHICAGO[0]), str(CHICAGO[1]), str(CHICAGO[2]), str(CHICAGO[3]),
            "--compact",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    opened = payload["open_layers"]
    sources = json.loads((PUBLIC / "ingested-sources.json").read_text())
    by_file = {item["file"]: item for item in sources["datasets"]}

    natural = []
    for key in ("natural_earth_places", "natural_earth_ports", "natural_earth_airports"):
        natural.extend(opened[key]["records"])
    our = opened["ourairports_large_airports"]["records"]
    assert natural, "expected Natural Earth records in the Chicago box"
    assert our, "expected OurAirports records in the Chicago box"

    for rec in natural + our:
        assert rec["crs"] == "ITRF2020"
        assert all(k in rec for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m"))
        assert rec["source_file"]
        assert rec["license"]

    for key, rel in (
        ("natural_earth_places", "public/natural-earth-places.json"),
        ("natural_earth_ports", "public/natural-earth-ports.json"),
        ("natural_earth_airports", "public/natural-earth-airports.json"),
        ("ourairports_large_airports", "public/ourairports-large-airports.json"),
    ):
        assert opened[key]["license"] == by_file[rel]["license"]
