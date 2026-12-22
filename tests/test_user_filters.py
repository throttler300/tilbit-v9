"""Tests for per-end-user filter profiles, persistence, execution, and integrations (zero PostgreSQL)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tilbit_v9.local_store import LocalFileStoreMCPAdapter
from tilbit_v9.mcp_server import TilbitMCPServer
from tilbit_v9.no_db_public import NoDatabasePublicClient
from tilbit_v9.own_surface import run_user_filters
from tilbit_v9.sdk import query_public_spatial_truth, user_filter_store
from tilbit_v9.user_filters import (
    UserFilterNotFoundError,
    UserFilterStore,
    UserFilterValidationError,
    apply_user_filter_to_query_result,
    apply_user_filter_to_records,
    validate_user_filter_profile,
)

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
PUBLIC_PLACES = REPO / "workers" / "tilbit-v9-query" / "assets" / "natural-earth-places.json"
DOCS_FILTERS = REPO / "docs" / "filters"
SANDBOX_BBOX = (-92.82, 42.88, -92.78, 42.91)


def _run_module(module: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update({"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"})
    env["PYTHONPATH"] = str(SRC)
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


# ------------------------------------------------------------------
# 1. Schema validation
# ------------------------------------------------------------------
def test_validate_profile_valid_full_and_bbox_formats() -> None:
    p1 = validate_user_filter_profile(
        {
            "user_id": "pilot-01",
            "description": "West coast drone hazards",
            "base_view": "drone_hazards",
            "include_layers": ["faa_airspace_obstacles", "public_roads_utilities"],
            "exclude_layers": ["public_roads_utilities"],
            "include_fields": ["lat_deg", "lon_deg", "h_ellip_m", "properties.name"],
            "exclude_fields": ["morton_114"],
            "bbox": [-125.0, 32.0, -102.0, 49.0],
            "property_equals": {"country": "United States of America"},
            "property_in": {"tier": ["A", "B"]},
            "min_elevation_m": 10.0,
            "max_elevation_m": 500.0,
            "max_records": 5,
        }
    )
    assert p1.user_id == "pilot-01"
    assert p1.bbox == {"west": -125.0, "south": 32.0, "east": -102.0, "north": 49.0}
    assert p1.include_layers == ("faa_airspace_obstacles", "public_roads_utilities")
    assert p1.max_records == 5

    # Dict bbox format produces identical canonical representation
    p2 = validate_user_filter_profile(
        {"bbox": {"west": -125, "south": 32, "east": -102, "north": 49}},
        user_id="pilot-02",
    )
    assert p2.bbox == p1.bbox


@pytest.mark.parametrize(
    "bad_profile, expected_substr",
    [
        ({"user_id": ""}, "invalid user_id"),
        ({"user_id": "../escape"}, "invalid user_id"),
        ({"user_id": "u1", "bogus_key": 1}, "unknown filter profile keys"),
        ({"user_id": "u1", "base_view": "not_a_view"}, "base_view must be one of"),
        ({"user_id": "u1", "include_layers": []}, "must contain at least one entry"),
        ({"user_id": "u1", "include_fields": ["a"], "exclude_fields": ["a"]}, "cannot overlap"),
        ({"user_id": "u1", "bbox": [10, 0, 5, 10]}, "bbox longitude bounds invalid"),
        ({"user_id": "u1", "bbox": [0, 20, 10, 10]}, "bbox latitude bounds invalid"),
        ({"user_id": "u1", "bbox": {"west": 0, "south": 0, "east": 1}}, "exact keys"),
        ({"user_id": "u1", "min_elevation_m": 200, "max_elevation_m": 100}, "must be <="),
        ({"user_id": "u1", "max_records": 0}, "integer >= 1"),
        ({"user_id": "u1", "max_records": True}, "integer >= 1"),
        ({"user_id": "u1", "property_equals": {"k": [1, 2]}}, "scalar value"),
        ({"user_id": "u1", "property_in": {"k": []}}, "non-empty list"),
    ],
)
def test_validate_profile_rejects_invalid_configs(bad_profile: dict, expected_substr: str) -> None:
    with pytest.raises(UserFilterValidationError, match=expected_substr):
        validate_user_filter_profile(bad_profile)


# ------------------------------------------------------------------
# 2. Per-user config CRUD persistence & CLI
# ------------------------------------------------------------------
def test_user_filter_store_crud_persistence(tmp_path: Path) -> None:
    cfg = tmp_path / "filters.json"
    store = UserFilterStore(cfg)
    assert store.list_profiles() == []
    assert store.get_profile("alice") is None
    with pytest.raises(UserFilterNotFoundError):
        store.require_profile("alice")

    saved_a = store.set_profile("alice", {"base_view": "drone_hazards", "max_records": 3})
    saved_b = store.set_profile("bob", {"base_view": "elevation_profile", "exclude_fields": ["morton_114"]})
    assert saved_a["user_id"] == "alice"
    assert saved_b["user_id"] == "bob"

    # Re-open from disk with a fresh store instance
    reloaded = UserFilterStore(cfg)
    assert [p["user_id"] for p in reloaded.list_profiles()] == ["alice", "bob"]
    assert reloaded.require_profile("alice").max_records == 3
    assert reloaded.require_profile("bob").exclude_fields == ("morton_114",)

    assert reloaded.delete_profile("alice") is True
    assert reloaded.delete_profile("alice") is False
    assert [p["user_id"] for p in UserFilterStore(cfg).list_profiles()] == ["bob"]


def test_user_filters_cli_roundtrip(tmp_path: Path) -> None:
    cfg = str(tmp_path / "cli-filters.json")
    p_set = _run_module(
        "tilbit_v9.user_filters",
        "--config", cfg,
        "set", "--user-id", "ops-1",
        "--profile-json", json.dumps({"base_view": "drone_hazards", "max_records": 2}),
    )
    assert p_set.returncode == 0, p_set.stderr
    assert json.loads(p_set.stdout)["status"] == "saved"

    p_get = _run_module("tilbit_v9.user_filters", "--config", cfg, "get", "--user-id", "ops-1")
    assert p_get.returncode == 0, p_get.stderr
    assert json.loads(p_get.stdout)["max_records"] == 2

    p_list = _run_module("tilbit_v9.user_filters", "--config", cfg, "list")
    assert p_list.returncode == 0, p_list.stderr
    assert json.loads(p_list.stdout)["count"] == 1

    p_bad = _run_module("tilbit_v9.user_filters", "--config", cfg, "validate", "--user-id", "ops-1", "--profile-json", json.dumps({"max_records": -5}))
    assert p_bad.returncode == 2

    p_del = _run_module("tilbit_v9.user_filters", "--config", cfg, "delete", "--user-id", "ops-1")
    assert p_del.returncode == 0, p_del.stderr
    assert json.loads(p_del.stdout)["deleted"] is True


# ------------------------------------------------------------------
# 3. Deterministic execution: same input + 2 users -> strictly different outputs
# ------------------------------------------------------------------
def test_same_records_two_users_produce_strictly_different_outputs() -> None:
    records = [
        {"lon_deg": -122.4, "lat_deg": 37.8, "h_ellip_m": 15.0, "secret": "s1", "properties": {"name": "SF", "country": "US", "kind": "port"}},
        {"lon_deg": -105.0, "lat_deg": 39.7, "h_ellip_m": 1609.0, "secret": "s2", "properties": {"name": "Denver", "country": "US", "kind": "hub"}},
        {"lon_deg": -74.0, "lat_deg": 40.7, "h_ellip_m": 10.0, "secret": "s3", "properties": {"name": "NYC", "country": "US", "kind": "port"}},
        {"lon_deg": 2.35, "lat_deg": 48.85, "h_ellip_m": 35.0, "secret": "s4", "properties": {"name": "Paris", "country": "FR", "kind": "capital"}},
        {"lon_deg": 13.4, "lat_deg": 52.5, "h_ellip_m": None, "secret": "s5", "properties": {"name": "Berlin", "country": "DE", "kind": "capital"}},
    ]
    user_high_alt = validate_user_filter_profile(
        {
            "user_id": "high-altitude-us",
            "bbox": [-126.0, 24.0, -66.0, 50.0],
            "property_equals": {"country": "US"},
            "min_elevation_m": 100.0,
            "max_elevation_m": 2000.0,
            "include_fields": ["lat_deg", "lon_deg", "h_ellip_m", "properties.name"],
        }
    )
    user_eu_capitals = validate_user_filter_profile(
        {
            "user_id": "eu-capitals",
            "property_in": {"country": ["FR", "DE"]},
            "exclude_fields": ["secret"],
            "max_records": 1,
        }
    )
    out_a = apply_user_filter_to_records(records, user_high_alt)
    out_b = apply_user_filter_to_records(records, user_eu_capitals)

    assert len(out_a) == 1
    assert out_a[0]["properties"] == {"name": "Denver"}
    assert set(out_a[0].keys()) == {"lat_deg", "lon_deg", "h_ellip_m", "properties"}

    assert len(out_b) == 1
    assert out_b[0]["properties"]["name"] == "Paris"
    assert "secret" not in out_b[0]
    assert out_a != out_b


# ------------------------------------------------------------------
# 4. Integration: no_db_public, public_query CLI, SDK, own_surface, MCP
# ------------------------------------------------------------------
def test_public_query_cli_and_sdk_per_user_filters(tmp_path: Path) -> None:
    cfg = tmp_path / "user-filters.json"
    store = user_filter_store(cfg)
    store.set_profile(
        "drone-user",
        {
            "base_view": "drone_hazards",
            "exclude_fields": ["morton_114"],
            "max_records": 1,
        },
    )
    store.set_profile(
        "soil-user",
        {
            "include_layers": ["usda_ssurgo_soils", "fema_floodplains"],
            "include_fields": ["lon_deg", "lat_deg", "x_ecef_m", "y_ecef_m", "z_ecef_m"],
        },
    )

    # SDK path (zero PostgreSQL)
    res_drone = query_public_spatial_truth(bbox=SANDBOX_BBOX, user_id="drone-user", filter_config=cfg)
    res_soil = query_public_spatial_truth(bbox=SANDBOX_BBOX, user_id="soil-user", filter_config=cfg)

    assert res_drone["user_filter"]["user_id"] == "drone-user"
    assert set(res_drone["tier_a_layers"].keys()) == {"faa_airspace_obstacles", "public_roads_utilities"}
    drone_recs = [r for recs in res_drone["tier_a_layers"].values() for r in recs]
    assert len(drone_recs) == 1
    assert "morton_114" not in drone_recs[0]

    assert res_soil["user_filter"]["user_id"] == "soil-user"
    assert set(res_soil["tier_a_layers"].keys()) == {"usda_ssurgo_soils", "fema_floodplains"}
    soil_recs = [r for recs in res_soil["tier_a_layers"].values() for r in recs]
    assert len(soil_recs) >= 1
    assert set(soil_recs[0].keys()) == {"lon_deg", "lat_deg", "x_ecef_m", "y_ecef_m", "z_ecef_m"}
    assert res_drone != res_soil

    # CLI path (zero PostgreSQL)
    p_drone = _run_module("tilbit_v9.public_query", "--user-id", "drone-user", "--filter-config", str(cfg))
    p_soil = _run_module("tilbit_v9.public_query", "--user-id", "soil-user", "--filter-config", str(cfg))
    assert p_drone.returncode == 0, p_drone.stderr
    assert p_soil.returncode == 0, p_soil.stderr
    cli_drone = json.loads(p_drone.stdout)
    cli_soil = json.loads(p_soil.stdout)
    assert set(cli_drone["tier_a_layers"].keys()) != set(cli_soil["tier_a_layers"].keys())

    # Unknown user_id fails closed
    p_missing = _run_module("tilbit_v9.public_query", "--user-id", "ghost-user", "--filter-config", str(cfg))
    assert p_missing.returncode == 2


def test_own_surface_publishes_distinct_per_user_static_files(tmp_path: Path) -> None:
    cfg = tmp_path / "surface-filters.json"
    out_dir = tmp_path / "out"
    store = UserFilterStore(cfg)
    store.set_profile(
        "west-us",
        {
            "bbox": [-125.0, 32.0, -102.0, 49.0],
            "property_equals": {"country": "United States of America"},
            "include_fields": ["lat_deg", "lon_deg", "properties.name"],
        },
    )
    store.set_profile(
        "europe-short",
        {
            "bbox": [-10.0, 35.0, 25.0, 60.0],
            "property_in": {"country": ["France", "Germany", "United Kingdom"]},
            "exclude_fields": ["submission_id"],
            "max_records": 2,
        },
    )
    summary = run_user_filters(PUBLIC_PLACES, out_dir, cfg)
    assert summary["source_record_count"] == 243
    idx = json.loads((out_dir / "index.json").read_text())
    assert idx["files"] == ["europe-short.json", "west-us.json"]

    west = json.loads((out_dir / "west-us.json").read_text())
    eu = json.loads((out_dir / "europe-short.json").read_text())
    assert west["record_count"] >= 2
    assert eu["record_count"] == 2
    assert set(west["records"][0].keys()) == {"lat_deg", "lon_deg", "properties"}
    assert "submission_id" not in eu["records"][0]
    assert {r["properties"]["name"] for r in west["records"]}.isdisjoint({r["properties"]["name"] for r in eu["records"]})


def test_checked_in_docs_filters_outputs_are_valid_and_distinct() -> None:
    idx = json.loads((DOCS_FILTERS / "index.json").read_text())
    assert len(idx["users"]) >= 2
    payloads = {}
    for entry in idx["users"]:
        doc = json.loads((DOCS_FILTERS / entry["file"]).read_text())
        assert doc["user_id"] == entry["user_id"]
        assert doc["record_count"] == len(doc["records"]) > 0
        payloads[entry["user_id"]] = doc
    west_names = {r["properties"]["name"] for r in payloads["us-west-aviation"]["records"]}
    east_names = {r["properties"]["name"] for r in payloads["us-east-ops"]["records"]}
    eu_names = {r["properties"]["name"] for r in payloads["europe-capitals"]["records"]}
    assert west_names.isdisjoint(east_names)
    assert west_names.isdisjoint(eu_names)
    assert east_names.isdisjoint(eu_names)
    assert set(payloads["us-west-aviation"]["records"][0].keys()) != set(payloads["europe-capitals"]["records"][0].keys())


def test_mcp_server_user_filter_tools_and_query_zero_postgres(tmp_path: Path) -> None:
    cfg = str(tmp_path / "mcp-filters.json")
    adapter = LocalFileStoreMCPAdapter(tmp_path / "local-store")
    server = TilbitMCPServer(adapter)  # type: ignore[arg-type]

    list_resp = server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"set_user_filter", "get_user_filter", "delete_user_filter", "list_user_filters"}.issubset(names)

    r1 = server.handle_jsonrpc({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "set_user_filter", "arguments": {
            "user_id": "mcp-drone",
            "filter_config": cfg,
            "profile": {"base_view": "drone_hazards", "exclude_fields": ["morton_114"]},
        }},
    })
    r2 = server.handle_jsonrpc({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "set_user_filter", "arguments": {
            "user_id": "mcp-elev",
            "filter_config": cfg,
            "profile": {"base_view": "elevation_profile", "include_fields": ["lon_deg", "lat_deg", "h_ellip_m"]},
        }},
    })
    assert r1 and r1["result"]["isError"] is False
    assert r2 and r2["result"]["isError"] is False

    q1 = server.handle_jsonrpc({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "query_spatial_truth", "arguments": {
            "bbox": list(SANDBOX_BBOX), "user_id": "mcp-drone", "filter_config": cfg,
        }},
    })
    q2 = server.handle_jsonrpc({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "query_spatial_truth", "arguments": {
            "bbox": list(SANDBOX_BBOX), "user_id": "mcp-elev", "filter_config": cfg,
        }},
    })
    assert q1 and q1["result"]["isError"] is False
    assert q2 and q2["result"]["isError"] is False
    c1 = q1["result"]["structuredContent"]
    c2 = q2["result"]["structuredContent"]
    assert set(c1["tier_a_layers"].keys()) == {"faa_airspace_obstacles", "public_roads_utilities"}
    assert set(c2["tier_a_layers"].keys()) == {"coarse_elevation_ned"}
    assert c1["user_filter"]["user_id"] == "mcp-drone"
    assert c2["user_filter"]["user_id"] == "mcp-elev"

    g1 = server.handle_jsonrpc({
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "get_user_filter", "arguments": {"user_id": "mcp-drone", "filter_config": cfg}},
    })
    assert g1 and g1["result"]["structuredContent"]["found"] is True

    d1 = server.handle_jsonrpc({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "delete_user_filter", "arguments": {"user_id": "mcp-drone", "filter_config": cfg}},
    })
    assert d1 and d1["result"]["structuredContent"]["deleted"] is True

    l1 = server.handle_jsonrpc({
        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"name": "list_user_filters", "arguments": {"filter_config": cfg}},
    })
    assert l1 and l1["result"]["structuredContent"]["count"] == 1
