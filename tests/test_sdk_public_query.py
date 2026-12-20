import os

from tilbit_v9.no_db_public import NoDatabasePublicClient
from tilbit_v9.sdk import query_public_spatial_truth


def test_sdk_public_query_needs_no_database(monkeypatch):
    monkeypatch.setenv("PGHOST", "/nonexistent-tilbit-pg-socket")
    result = query_public_spatial_truth(account_id="sdk-agent")
    assert result["backend"] == "no_database_public_fallback"
    layers = result["tier_a_layers"]
    assert set(layers) == {
        "faa_airspace_obstacles",
        "usda_ssurgo_soils",
        "fema_floodplains",
        "public_parcels",
        "public_roads_utilities",
        "coarse_elevation_ned",
    }
    assert len(layers["faa_airspace_obstacles"]) == 2
    for name, records in layers.items():
        if name != "faa_airspace_obstacles":
            assert len(records) == 1
        for rec in records:
            assert "x_ecef_m" in rec and "y_ecef_m" in rec and "z_ecef_m" in rec


def test_sdk_public_query_matches_fallback_client():
    bbox = (-92.82, 42.88, -92.78, 42.91)
    sdk = query_public_spatial_truth(bbox=bbox, account_id="same")
    direct = NoDatabasePublicClient().query_spatial_truth(bbox=bbox, account_id="same")
    assert sdk["tier_a_layers"] == direct["tier_a_layers"]
    assert sdk["backend"] == direct["backend"]
