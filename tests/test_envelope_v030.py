"""Unit & MCP tests for Tilbit v0.3.0 Universal Spatial Envelope, POST /convert, POST /enrich, and MCP Registry gate."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tilbit_v9.envelope import (
    ENVELOPE_SCHEMA,
    EnvelopeError,
    convert_spatial_envelope,
    ecef_to_geodetic,
    enrich_spatial_features,
)
from tilbit_v9.tier1.geodesy import geodetic_to_ecef

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"


@pytest.mark.parametrize(
    ("lon", "lat", "h"),
    [
        (0.0, 0.0, 0.0),
        (-122.34, 47.54, 60.63),
        (179.99, 89.9, 120.5),
        (-179.99, -89.9, -15.25),
        (139.7671, 35.6812, 42.0),
    ],
)
def test_t1_lossless_3d_ecef_round_trip_sub_millimeter(lon: float, lat: float, h: float) -> None:
    x, y, z = geodetic_to_ecef(lon, lat, h)
    lon2, lat2, h2 = ecef_to_geodetic(x, y, z)
    x2, y2, z2 = geodetic_to_ecef(lon2, lat2, h2)
    err_m = math.sqrt((x2 - x) ** 2 + (y2 - y) ** 2 + (z2 - z) ** 2)
    assert err_m < 0.001, f"ECEF round-trip error {err_m} m >= 0.001 m"

    conv = convert_spatial_envelope(
        input={"x_ecef_m": x, "y_ecef_m": y, "z_ecef_m": z},
        target_format="tilbit_envelope",
    )
    res = conv["results"][0]
    assert res["schema"] == ENVELOPE_SCHEMA
    assert res["provenance"]["conversion_mode"] == "lossless"
    assert res["provenance"]["transform_id"] == "GRS80_ECEF_EXACT_V1"
    assert res["anchor"]["morton_114"]


def test_t2_2d_to_3d_synthesized_provenance() -> None:
    conv = convert_spatial_envelope(
        input={"type": "Point", "coordinates": [-122.34, 47.54]},
        target_format="tilbit_envelope",
        z_policy="synthesize_3dep",
        elevation_lookup=lambda lon, lat: 60.63,
    )
    r = conv["results"][0]
    assert r["anchor"]["h_m"] == 60.63
    assert r["provenance"]["conversion_mode"] == "synthesized"
    assert r["provenance"]["vertical_datum"] == "NAVD88_ORTHOMETRIC_3DEP"
    assert r["provenance"]["vertical_accuracy_m"] == 1.5
    assert r["provenance"]["source"] == "USGS 3DEP EPQS"
    assert r["provenance"]["geoid_note"]


def test_t3_outside_us_honesty_never_fakes_zero() -> None:
    conv = convert_spatial_envelope(
        input={"lat": 35.6812, "lon": 139.7671},
        target_format="tilbit_envelope",
        z_policy="synthesize_3dep",
        elevation_lookup=lambda lon, lat: None,
    )
    r = conv["results"][0]
    assert r["anchor"]["h_m"] is None
    assert r["anchor"]["x_ecef_m"] is None
    assert r["provenance"]["conversion_mode"] == "unavailable_outside_coverage"


def test_t4_3d_nd_to_2d_lossy_disclosure() -> None:
    conv = convert_spatial_envelope(
        input={
            "lat": 47.54,
            "lon": -122.34,
            "h_m": 60.63,
            "dimensions": {"soil_moisture_pct": {"value": 24.5, "unit": "percent", "kind": "scalar"}},
        },
        target_format="2d_geojson",
        preserve_dimensions=False,
    )
    feat = conv["results"][0]
    prov = feat["properties"]["_tilbit_provenance"]
    assert len(feat["geometry"]["coordinates"]) == 2
    assert prov["conversion_mode"] == "lossy_projection"
    assert "h_m" in prov["dropped_dimensions"]
    assert "dimensions.soil_moisture_pct" in prov["dropped_dimensions"]


def test_t5_nd_future_dimension_passthrough() -> None:
    fut_dim = {"value": 14.2, "unit": "uGal", "kind": "scalar", "source": "quantum_gravimeter_2030"}
    env_in = {
        "schema": ENVELOPE_SCHEMA,
        "id": "nd-1",
        "anchor": {"datum": "ITRF2020", "lon_deg": -92.801, "lat_deg": 42.895, "h_m": 295.4},
        "dimensions": {"quantum_gravimetry_ugal": fut_dim},
        "temporal": {"observed_at": "2026-12-22T15:00:00Z", "epoch_id": "ep-1"},
    }
    step1 = convert_spatial_envelope(input=env_in, target_format="3d_geojson", preserve_dimensions=True)
    step2 = convert_spatial_envelope(input=step1["results"][0], target_format="tilbit_envelope", preserve_dimensions=True)
    out = step2["results"][0]
    assert out["dimensions"]["quantum_gravimetry_ugal"] == fut_dim
    assert out["temporal"]["observed_at"] == "2026-12-22T15:00:00Z"


def test_t6_and_t7_enrich_dedup_and_caps() -> None:
    calls: list[tuple[float, float]] = []

    def fake_elev(lon: float, lat: float) -> float:
        calls.append((lon, lat))
        return 100.0

    out = enrich_spatial_features(
        input=[
            {"lat": 47.54, "lon": -122.34},
            {"lat": 47.54, "lon": -122.34},
            {"lat": 42.895, "lon": -92.801},
        ],
        layers=["elevation"],
        elevation_lookup=fake_elev,
    )
    assert out["count"] == 3
    assert len(calls) == 2  # identical coordinate deduplicated

    with pytest.raises(EnvelopeError) as exc:
        enrich_spatial_features(
            input=[{"lat": 47.0 + i * 0.001, "lon": -122.0} for i in range(16)],
            layers=["elevation"],
            elevation_lookup=fake_elev,
        )
    assert exc.value.code == "FEATURE_LIMIT_EXCEEDED"


def test_t8_mcp_stdio_convert_and_enrich_no_postgres(tmp_path: Path) -> None:
    env = dict(
        os.environ,
        PYTHONPATH=str(SRC),
        TILBIT_LOCAL_STORE=str(tmp_path / "mcp_v030"),
        PGHOST="/nonexistent-tilbit-pg-socket",
        PGCONNECT_TIMEOUT="3",
    )
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "convert_spatial_envelope",
                "arguments": {
                    "input": {"lat": 47.54, "lon": -122.34, "h_m": 60.63},
                    "target_format": "ecef_itrf2020",
                },
            },
        },
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.mcp_server"],
        input="".join(json.dumps(r) + "\n" for r in reqs),
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    tool_names = [t["name"] for t in replies[0]["result"]["tools"]]
    assert "convert_spatial_envelope" in tool_names
    assert "enrich_spatial_features" in tool_names
    body = replies[1]["result"]["structuredContent"]
    assert body["results"][0]["provenance"]["conversion_mode"] == "lossless"
    assert body["results"][0]["morton_114"]


def test_t9_server_json_mcp_registry_description_limit() -> None:
    doc = json.loads((REPO_ROOT / "server.json").read_text())
    desc = doc["description"]
    assert isinstance(desc, str) and len(desc) > 0
    assert len(desc) <= 100, f"server.json description is {len(desc)} chars (MCP Registry max is 100)"
    assert doc["name"] == "io.github.throttler300/tilbit-v9"
    assert doc["version"] == doc["packages"][0]["version"]
