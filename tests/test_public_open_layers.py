"""Copied public-domain datasets in the no-PostgreSQL public query."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
PUBLIC = Path(__file__).resolve().parents[1] / "workers" / "tilbit-v9-query" / "assets"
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


def test_chicago_query_returns_faa_obstacles_with_source_license_ecef_and_advisory() -> None:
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
        timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    layer = payload["open_layers"]["faa_digital_obstacle_file"]
    records = layer["records"]
    assert records, "expected FAA Digital Obstacle File records in the Chicago box"
    assert layer["license"]
    for rec in records:
        assert CHICAGO[0] <= rec["lon_deg"] <= CHICAGO[2]
        assert CHICAGO[1] <= rec["lat_deg"] <= CHICAGO[3]
        assert rec["crs"] == "ITRF2020"
        assert all(k in rec for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m"))
        assert rec["source_file"]
        assert rec["license"]
        assert rec["advisory_only"] is True
        assert rec["state"] != "IA"


def test_chicago_query_returns_census_primary_roads_with_source_and_license() -> None:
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
        timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    layer = payload["open_layers"]["census_tiger_primary_roads"]
    records = layer["records"]
    assert records, "expected Census primary roads in the Chicago box"
    assert layer["license"]
    for rec in records:
        assert rec["source_file"]
        assert rec["license"]
        assert rec["linearid"]
