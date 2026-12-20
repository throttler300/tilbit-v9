"""No-PostgreSQL public read fallback: stdio MCP starts and serves public sandbox layers."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
BBOX = [-92.82, 42.88, -92.78, 42.91]
SIX_LAYERS = [
    "faa_airspace_obstacles",
    "usda_ssurgo_soils",
    "fema_floodplains",
    "public_parcels",
    "public_roads_utilities",
    "coarse_elevation_ned",
]


def _run(requests: list[dict], extra_env: dict[str, str], *args: str) -> tuple[list[dict], str, int]:
    env = dict(os.environ)
    env.update(extra_env)
    env["PYTHONPATH"] = str(SRC)
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.mcp_server", *args],
        input="".join(json.dumps(r) + "\n" for r in requests),
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    return [json.loads(l) for l in proc.stdout.splitlines() if l.strip()], proc.stderr, proc.returncode


NO_PG = {"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"}

INIT = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
]


def _call(i: int, name: str, args: dict) -> dict:
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


def test_no_postgres_initialize_and_query_returns_public_layers() -> None:
    resps, stderr, rc = _run(
        INIT + [_call(2, "query_spatial_truth", {"bbox": BBOX, "account_id": "my-agent"})],
        NO_PG,
        "--sandbox",
    )
    assert rc == 0, stderr
    assert resps[0]["result"]["serverInfo"]["name"] == "tilbit-v9-mcp"
    assert len(resps) == 2  # notification gets no response
    payload = resps[1]["result"]["structuredContent"]
    assert sorted(payload["tier_a_layers"]) == sorted(SIX_LAYERS)
    for lid in SIX_LAYERS:
        assert payload["tier_a_layers"][lid], lid
        for rec in payload["tier_a_layers"][lid]:
            assert rec["crs"] == "ITRF2020"
            assert {"x_ecef_m", "y_ecef_m", "z_ecef_m", "morton_114"} <= set(rec)
    assert payload["backend"] == "no_database_public_fallback"
    assert "no-database public read fallback" in stderr


@pytest.mark.parametrize(
    "tool,args",
    [
        ("ingest_spatial_file", {"dataset_id": "d", "owner_account_id": "o", "job_payload": {}}),
        ("share_3d_slice", {"dataset_id": "d", "grantee_account_id": "g"}),
        ("revoke_access", {"dataset_id": "d", "grant_id": "g"}),
        ("publish_exhaust", {"dataset_id": "d", "owner_account_id": "o", "job_payload": {}}),
        ("get_credit_status", {"account_id": "a"}),
        ("get_coverage_bounties", {}),
        ("query_spatial_truth", {"bbox": BBOX, "lazy_hydrate_lidar": True}),
    ],
)
def test_no_postgres_stateful_tools_fail_closed(tool: str, args: dict) -> None:
    resps, stderr, rc = _run(INIT + [_call(2, tool, args)], NO_PG, "--sandbox")
    assert rc == 0, stderr
    resp = resps[1]
    assert "result" not in resp
    assert "DATABASE_REQUIRED" in resp["error"]["message"]
    assert "PostgreSQL 17 + PostGIS" in resp["error"]["message"]


def _pg_available() -> bool:
    try:
        from tilbit_v9.tier1.db import connect

        connect("postgres", connect_timeout=3).close()
        return True
    except Exception:  # noqa: BLE001
        return False


@pytest.mark.skipif(not _pg_available(), reason="PostgreSQL not reachable")
def test_postgres_available_path_unchanged_and_matches_fallback() -> None:
    pg, stderr, rc = _run(
        INIT + [_call(2, "query_spatial_truth", {"bbox": BBOX, "account_id": "my-agent"})],
        {},
        "--sandbox",
        "--dbname",
        "tilbit_v9_nodb_cmp",
    )
    assert rc == 0, stderr
    pg_payload = pg[1]["result"]["structuredContent"]
    assert "backend" not in pg_payload
    nodb, _, _ = _run(
        INIT + [_call(2, "query_spatial_truth", {"bbox": BBOX, "account_id": "my-agent"})],
        NO_PG,
        "--sandbox",
    )
    nodb_payload = nodb[1]["result"]["structuredContent"]
    assert nodb_payload["tier_a_layers"] == pg_payload["tier_a_layers"]
    assert nodb_payload["credit_status"] == pg_payload["credit_status"]


@pytest.mark.skipif(not _pg_available(), reason="PostgreSQL not reachable")
def test_reachable_postgres_missing_database_does_not_fall_back() -> None:
    _, stderr, rc = _run(INIT, {}, "--dbname", "tilbit_v9_missing_db_xyz")
    assert rc != 0
    assert "does not exist" in stderr
    assert "no-database public read fallback" not in stderr
