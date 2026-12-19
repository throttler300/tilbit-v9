"""Contract + Live Smoke Tests for Federal Public-Data Feeds & Offline PROJ_NETWORK=OFF Geoids."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database
from tilbit_v9.tier2.live_federal_feeds import (
    FederalFeedError,
    FeedCircuitBreaker,
    HttpResponse,
    LiveFederalFeedsClient,
)
from tilbit_v9.tier2.public_data_capture import PublicDataCaptureEngine
from tilbit_v9.tier2.storage import LocalWormObjectStore


def _make_mock_transport(fixtures: dict[str, tuple[int, dict[str, Any]]]):
    calls: list[str] = []

    def _transport(
        url: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout_sec: float = 12.0,
    ) -> HttpResponse:
        calls.append(url)
        for key, (status, payload) in fixtures.items():
            if key in url:
                raw = json.dumps(payload).encode("utf-8")
                return HttpResponse(status=status, body=raw, url=url, latency_ms=12.5)
        raise TimeoutError(f"Mock timeout for {url}")

    return _transport, calls


def test_deterministic_federal_feed_parsers_and_advisory_tags() -> None:
    fixtures = {
        "NFHL/MapServer/28": (
            200,
            {
                "features": [
                    {
                        "attributes": {
                            "FLD_ZONE": "X",
                            "ZONE_SUBTY": "0.2 PCT ANNUAL CHANCE FLOOD HAZARD",
                            "SFHA_TF": "F",
                            "DFIRM_ID": "19023C",
                            "STATIC_BFE": -9999.0,
                        }
                    }
                ]
            },
        ),
        "Tabular/post.rest": (
            200,
            {
                "Table": [
                    ["mukey", "musym", "muname", "compname", "comppct_r", "drainagecl", "hydgrp"],
                    ["403368", "177", "Saude loam, 0 to 2 percent slopes", "Saude", "90", "Well drained", "B"],
                ]
            },
        ),
        "Class_Airspace": (
            200,
            {
                "features": [
                    {
                        "attributes": {
                            "IDENT": "AUS",
                            "NAME": "AUSTIN CLASS C",
                            "CLASS": "C",
                            "LOWER_VAL": 0,
                            "LOWER_UOM": "FT",
                            "UPPER_VAL": 4500,
                            "UPPER_UOM": "FT",
                            "TYPE_CODE": "CLASS",
                        }
                    }
                ]
            },
        ),
        "FAA_UAS_FacilityMap_Data": (
            200,
            {
                "features": [
                    {
                        "attributes": {
                            "CEILING": 400,
                            "UNIT": "Feet",
                            "APT1_ICAO": "KAUS",
                            "APT1_NAME": "Austin-Bergstrom Intl",
                            "LATITUDE": 30.2208,
                            "LONGITUDE": -97.7625,
                        }
                    }
                ]
            },
        ),
        "epqs.nationalmap.gov": (200, {"value": 291.3148, "resolution": 1}),
        "tnmaccess.nationalmap.gov": (
            200,
            {
                "total": 1,
                "items": [
                    {
                        "title": "USGS Lidar Point Cloud IA_NorthCentral_2020_D20 w5130n4745",
                        "downloadURL": "https://rockyweb.usgs.gov/vdelivery/Datasets/Staged/Elevation/LPC/test.laz",
                        "sizeInBytes": 9980060,
                        "publicationDate": "2022-02-25",
                        "format": "LAZ",
                        "boundingBox": {"minX": -92.84, "maxX": -92.82, "minY": 42.85, "maxY": 42.86},
                    }
                ],
            },
        ),
    }
    transport, _ = _make_mock_transport(fixtures)
    client = LiveFederalFeedsClient(transport=transport, max_retries=0)

    fema = client.fetch_fema_nfhl(lon_deg=-92.801, lat_deg=42.895)
    assert fema.advisory_only is True
    assert fema.records[0]["fld_zone"] == "X"
    assert fema.records[0]["static_bfe_ft"] is None
    assert fema.records[0]["crs"] == "ITRF2020" and fema.records[0]["epsg"] == 9988
    assert len(fema.records[0]["morton_114"]) == 23

    ssurgo = client.fetch_usda_ssurgo(lon_deg=-92.801, lat_deg=42.895)
    assert ssurgo.advisory_only is False
    assert ssurgo.records[0]["mukey"] == "403368"
    assert ssurgo.records[0]["hydgrp"] == "B"

    faa = client.fetch_faa_airspace(bbox=(-97.78, 30.23, -97.71, 30.30))
    assert faa.advisory_only is True
    assert len(faa.records) == 2
    assert all(r["advisory_only"] is True for r in faa.records)

    epqs = client.fetch_usgs_epqs_elevation(lon_deg=-92.801, lat_deg=42.895)
    assert epqs.records[0]["elevation_m"] == pytest.approx(291.3148)

    tnm = client.fetch_usgs_tnm_lidar_products(bbox=(-92.85, 42.85, -92.75, 42.95))
    assert len(tnm.records) == 1
    assert tnm.records[0]["format"] == "LAZ"


def test_circuit_breaker_fails_closed_without_fabricating_data() -> None:
    def _always_timeout(*args: Any, **kwargs: Any) -> HttpResponse:
        raise TimeoutError("simulated upstream outage")

    breaker = FeedCircuitBreaker(failure_threshold=2, cooldown_sec=60.0)
    client = LiveFederalFeedsClient(transport=_always_timeout, max_retries=0, circuit_breaker=breaker)

    with pytest.raises(FederalFeedError) as exc1:
        client.fetch_fema_nfhl(lon_deg=-92.801, lat_deg=42.895)
    assert exc1.value.code == "UPSTREAM_UNAVAILABLE"

    with pytest.raises(FederalFeedError):
        client.fetch_fema_nfhl(lon_deg=-92.801, lat_deg=42.895)
    assert breaker.is_open("fema_nfhl") is True

    with pytest.raises(FederalFeedError) as exc3:
        client.fetch_fema_nfhl(lon_deg=-92.801, lat_deg=42.895)
    assert exc3.value.code == "FEED_CIRCUIT_OPEN"


def test_public_data_capture_live_mode_caches_permanently() -> None:
    fixtures = {
        "NFHL/MapServer/28": (
            200,
            {"features": [{"attributes": {"FLD_ZONE": "X", "SFHA_TF": "F", "DFIRM_ID": "48453C"}}]},
        ),
        "tnmaccess.nationalmap.gov": (
            200,
            {
                "total": 1,
                "items": [
                    {
                        "title": "TX Central B1",
                        "downloadURL": "https://rockyweb.usgs.gov/test_tx.laz",
                        "sizeInBytes": 1000,
                        "publicationDate": "2019-11-08",
                        "format": "LAZ",
                        "boundingBox": {"minX": -97.78, "maxX": -97.71, "minY": 30.23, "maxY": 30.30},
                    }
                ],
            },
        ),
    }
    transport, calls = _make_mock_transport(fixtures)
    feeds = LiveFederalFeedsClient(transport=transport, max_retries=0)
    store = LocalWormObjectStore()
    engine = PublicDataCaptureEngine(store, live_feeds=feeds)

    db = "tilbit_v9_test_live_cache"
    recreate_database(db)
    conn = connect(db, autocommit=True)
    try:
        apply_migrations(conn)
        engine.seed_iowa_sandbox(conn)

        tx_bbox = (-97.77, 30.24, -97.71, 30.29)
        # First query misses Iowa sandbox -> fetches FEMA live & caches
        r1 = engine.query_preloaded_layers(conn, bbox=tx_bbox, layers=["fema_floodplains"], mode="live")
        assert len(r1["fema_floodplains"]) == 1
        assert r1["fema_floodplains"][0]["dfirm_id"] == "48453C"
        calls_after_first = len(calls)

        # Second query hits permanent vis=pub cache -> zero extra HTTP calls
        r2 = engine.query_preloaded_layers(conn, bbox=tx_bbox, layers=["fema_floodplains"], mode="live")
        assert len(r2["fema_floodplains"]) == 1
        assert len(calls) == calls_after_first

        # Lazy-hydrate 3DEP LiDAR in live mode -> caches ECEF Parquet permanently
        h1 = engine.hydrate_or_fetch_lidar_tile(conn, bbox=tx_bbox, mode="live")
        assert h1.cache_hit is False and h1.point_count == 16
        h2 = engine.hydrate_or_fetch_lidar_tile(conn, bbox=tx_bbox, mode="live")
        assert h2.cache_hit is True and h2.parquet_sha256_hex == h1.parquet_sha256_hex
    finally:
        conn.close()


def test_live_federal_feeds_smoke_greene_ia_and_austin_tx() -> None:
    """Real unauthenticated HTTP smoke test against US federal APIs."""
    client = LiveFederalFeedsClient(timeout_sec=15.0, max_retries=1)

    # Greene, IA (42.895, -92.801)
    fema_ia = client.fetch_fema_nfhl(lon_deg=-92.801, lat_deg=42.895)
    assert fema_ia.http_status == 200 and len(fema_ia.records) >= 1
    assert fema_ia.records[0]["dfirm_id"] == "19023C"

    soil_ia = client.fetch_usda_ssurgo(lon_deg=-92.801, lat_deg=42.895)
    assert soil_ia.http_status == 200 and len(soil_ia.records) >= 1
    assert "Saude" in str(soil_ia.records[0]["muname"])

    faa_ia = client.fetch_faa_airspace(bbox=(-92.83, 42.86, -92.77, 42.92))
    assert faa_ia.http_status == 200 and len(faa_ia.records) >= 1
    assert all(r["advisory_only"] is True for r in faa_ia.records)

    tnm_ia = client.fetch_usgs_tnm_lidar_products(bbox=(-92.83, 42.86, -92.77, 42.92), max_items=2)
    assert tnm_ia.http_status == 200 and len(tnm_ia.records) >= 1

    # Austin, TX (30.2672, -97.7431)
    fema_tx = client.fetch_fema_nfhl(lon_deg=-97.7431, lat_deg=30.2672)
    assert fema_tx.http_status == 200 and fema_tx.records[0]["dfirm_id"] == "48453C"

    faa_tx = client.fetch_faa_airspace(bbox=(-97.77, 30.24, -97.71, 30.30))
    assert faa_tx.http_status == 200 and len(faa_tx.records) >= 2


def test_offline_proj_network_off_geoid_transforms() -> None:
    import pytest
    _grids = Path(__file__).resolve().parents[1] / "proj_grids"
    if not all((_grids / g).exists() for g in ("us_noaa_g2018u0.tif", "us_noaa_g2018p0.tif", "us_nga_egm08_25.tif")):
        pytest.skip("offline geoid grids not present; run scripts/fetch_proj_geoids.py first")
    """Verify bundled NOAA/NGS & NGA GeoTIFF grids transform NAVD88 -> ITRF2020 with PROJ_NETWORK=OFF."""
    import importlib.util

    script_path = Path(__file__).resolve().parents[1] / "scripts" / "verify_proj_geoids.py"
    spec = importlib.util.spec_from_file_location("verify_proj_geoids", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    res = mod.run_verification(Path(__file__).resolve().parents[1] / "proj_grids")
    assert res["status"] == "PASS"
    assert res["proj_network_enabled"] is False
    ia = res["greene_ia_navd88_to_itrf2020"]
    assert -35.0 < ia["geoid18_undulation_N_m"] < -25.0
    assert ia["roundtrip_vertical_error_mm"] < 0.5
    assert res["san_juan_pr_geoid18_N_m"] < -30.0
    assert res["austin_tx_egm2008_N_m"] < -20.0
    assert str(res["transform_pipeline_id"]).startswith("tb9-xform-")
