"""Phase 1 Lean Launch End-to-End Verification Gate (Live PostgreSQL 17 + PostGIS).

Verifies all 3 Phase 1 additions at $0 cloud spend and 0 Tier 1 changes:
  1. Two-Tier vis=pub Data Capture (6 pre-loaded Iowa layers + lazy-hydrated USGS 3DEP LiDAR -> ECEF Parquet)
  2. Three Contribution Mechanics (Give-to-Get Credits, One-Toggle Exhaust PII-stripping, Contributor Royalties)
  3. Public MCP Server + Minimal Python SDK 4-Call Quickstart + live DatasetKeyGate fail-closed revocation
  4. Zero-AI 6-metric Health Check + 8-day restore-drill dead-man's switch
"""

from __future__ import annotations

import io
import json
import sys
import time
from pathlib import Path

import pyarrow.parquet as pq
import psycopg
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tilbit_health  # noqa: E402

from tilbit_v9.mcp_server import TilbitMCPServer
from tilbit_v9.sdk import TilbitClient
from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database
from tilbit_v9.tier2.contribution_protocol import PublicQueryCapExceededError
from tilbit_v9.tier2.key_broker import GrantAccessError
from tilbit_v9.tier2.public_data_capture import (
    PublicDataCaptureEngine,
    default_usgs_3dep_source_fetcher,
)
from tilbit_v9.tier2.storage import LocalWormObjectStore

TEST_DB = "tilbit_v9_phase1_lean_test"
NOW_US = 1766160000000000
TODAY_UTC = "2026-12-19"

ACCT_OWNER = "01941234-5678-7000-8000-000000000101"
ACCT_GRANTEE = "01941234-5678-7000-8000-000000000102"
ACCT_BUILDER = "01941234-5678-7000-8000-000000000103"
DS_SPRAY = "01941234-5678-7000-8000-000000000201"
IOWA_BBOX = (-92.82, 42.88, -92.78, 42.91)


@pytest.fixture()
def phase1_env():
    recreate_database(TEST_DB)
    conn = connect(TEST_DB, autocommit=True)
    applied = apply_migrations(conn)
    assert "006_phase1_lean_launch_protocol.sql" in applied

    with conn.transaction():
        for aid in (ACCT_OWNER, ACCT_GRANTEE, ACCT_BUILDER):
            conn.execute(
                """
                INSERT INTO accounts (account_id, tier, daily_upload_bytes_cap, quota_day_utc, created_at_us)
                VALUES (%s, 'pro', 1073741824, %s, %s)
                """,
                (aid, TODAY_UTC, NOW_US),
            )
        conn.execute(
            """
            INSERT INTO datasets (dataset_id, owner_id, data_class, visibility, privacy_tier, created_at_us)
            VALUES (%s, %s, 'A', 'granted', 'COARSE_INDEX', %s)
            """,
            (DS_SPRAY, ACCT_OWNER, NOW_US),
        )

    fetch_counter = {"calls": 0}

    def counting_lidar_fetcher(tile_key: str, bbox: tuple[float, float, float, float]):
        fetch_counter["calls"] += 1
        return default_usgs_3dep_source_fetcher(tile_key, bbox, grid_n=6)

    store = LocalWormObjectStore()
    capture = PublicDataCaptureEngine(store, lidar_fetcher=counting_lidar_fetcher)
    client = TilbitClient(conn, store=store, public_capture=capture)
    client.init_sandbox()
    for aid in (ACCT_OWNER, ACCT_GRANTEE, ACCT_BUILDER):
        client.ensure_account_credits(aid, free_pub_query_cap=5)

    yield conn, client, store, fetch_counter
    conn.close()


def test_two_tier_preloaded_six_layers_and_lazy_3dep_hydration(phase1_env) -> None:
    conn, client, store, fetch_counter = phase1_env

    catalog = client.public_capture.list_catalog(conn)
    tier_a = [c for c in catalog if c["tier"] == "TIER_A_PRELOADED"]
    tier_b = [c for c in catalog if c["tier"] == "TIER_B_LAZY_HYDRATED"]
    assert {c["layer_id"] for c in tier_a} == {
        "faa_airspace_obstacles",
        "usda_ssurgo_soils",
        "fema_floodplains",
        "public_parcels",
        "public_roads_utilities",
        "coarse_elevation_ned",
    }
    assert [c["layer_id"] for c in tier_b] == ["usgs_3dep_lidar"]
    assert tier_b[0]["preloaded_record_count"] == 0
    assert tier_b[0]["storage_bytes"] == 0

    preloaded = client.public_capture.query_preloaded_layers(conn, bbox=IOWA_BBOX)
    for lid in {c["layer_id"] for c in tier_a}:
        assert len(preloaded[lid]) >= 1
        rec = preloaded[lid][0]
        assert rec["crs"] == "ITRF2020"
        assert rec["epsg"] == 9988
        assert len(rec["morton_114"]) > 10
    assert all(r["advisory_only"] is True for r in preloaded["faa_airspace_obstacles"])

    # First query with lazy_hydrate_lidar=True -> cache MISS, fetcher called once, ECEF Parquet cached
    q1 = client.query_spatial_truth(
        bbox=IOWA_BBOX,
        account_id=ACCT_BUILDER,
        view="drone_hazards",
        lazy_hydrate_lidar=True,
    )
    lidar1 = q1["tier_b_lidar"]
    assert lidar1["cache_hit"] is False
    assert lidar1["point_count"] == 36
    assert fetch_counter["calls"] == 1

    raw_pq = store.get(lidar1["parquet_object_key"])
    tbl = pq.read_table(io.BytesIO(raw_pq))
    assert set(tbl.column_names) >= {"x_ecef_m", "y_ecef_m", "z_ecef_m", "morton_114"}
    assert tbl.schema.metadata[b"crs"] == b"ITRF2020"
    assert tbl.schema.metadata[b"source_sha256"].decode() == lidar1["source_sha256_hex"]

    # Second query for same tile -> cache HIT, zero re-hydration (fetcher_calls still 1)
    q2 = client.query_spatial_truth(
        bbox=IOWA_BBOX,
        account_id=ACCT_BUILDER,
        view="elevation_profile",
        lazy_hydrate_lidar=True,
    )
    lidar2 = q2["tier_b_lidar"]
    assert lidar2["cache_hit"] is True
    assert lidar2["hit_count"] == 1
    assert lidar2["parquet_sha256_hex"] == lidar1["parquet_sha256_hex"]
    assert fetch_counter["calls"] == 1


def test_give_to_get_credits_cap_and_verified_upload_reward(phase1_env) -> None:
    conn, client, _, _ = phase1_env

    for _ in range(5):
        client.query_spatial_truth(bbox=IOWA_BBOX, account_id=ACCT_BUILDER, view="drone_hazards")

    with pytest.raises(PublicQueryCapExceededError):
        client.query_spatial_truth(bbox=IOWA_BBOX, account_id=ACCT_BUILDER, view="drone_hazards")

    upgraded = client.credits.record_verified_contribution(
        conn,
        account_id=ACCT_BUILDER,
        verified_bytes=2 * 1024 * 1024,
    )
    assert upgraded.verified_uploads_count == 1
    assert upgraded.earned_enc_storage_bytes >= 100 * 1024 * 1024
    assert upgraded.free_pub_query_cap == 5 + 25_000
    assert upgraded.rate_limit_tier == "CONTRIBUTOR_PLUS"
    assert upgraded.rate_limit_qpm == 240

    res = client.query_spatial_truth(bbox=IOWA_BBOX, account_id=ACCT_BUILDER, view="drone_hazards")
    assert res["credit_status"]["free_pub_queries_used"] == 6


def test_one_toggle_exhaust_strips_all_pii_while_encrypting_vis_enc(phase1_env) -> None:
    conn, client, store, _ = phase1_env

    secret_job = {
        "feature_type": "guy_wire",
        "lon_deg": -92.8007,
        "lat_deg": 42.8935,
        "h_ellip_m": 309.2,
        "height_agl_m": 47.5,
        "sensor_grade": "RTK_CM",
        "horizontal_accuracy_um": 20000,
        "vertical_accuracy_um": 35000,
        "observed_at_us": NOW_US,
        "owner_name": "Example Family Farms LLC",
        "grower_email": "grower.private@example-farm.test",
        "phone": "641-555-0199",
        "chemical_product": "Headline AMP Fungicide",
        "chemical_rate": "10.0 fl oz/acre",
        "price_usd": 4820.50,
        "invoice_id": "INV-2026-9914",
        "operator_name": "Pilot John Doe",
        "equipment_serial": "T50-DRONE-SN88421",
        "job_notes": "North 80 east of creek; cash discount applied",
    }

    out = client.ingest_spatial_file(
        dataset_id=DS_SPRAY,
        owner_account_id=ACCT_OWNER,
        job_payload=secret_job,
        publish_physical_exhaust=True,
        producer_pubkey_id="pk-example-rtk-01",
    )
    owner_secret = out["owner_secret"]
    ing = out["ingest"]
    assert ing["exhaust_published"] is True
    assert ing["advisory_only"] is True
    assert ing["stripped_fields_count"] == 10

    enc_bytes = store.get(ing["encrypted_object_key"])
    assert enc_bytes[:4] == b"TB9S"
    assert b"Example Family Farms" not in enc_bytes
    assert b"Headline AMP" not in enc_bytes

    pub_rec = store.get_json(ing["published_object_key"])
    pub_text = json.dumps(pub_rec)
    assert pub_rec["data_class"] == "A"
    assert pub_rec["visibility"] == "pub"
    assert pub_rec["advisory_only"] is True
    assert pub_rec["provenance_pubkey_id"] == "pk-example-rtk-01"
    assert pub_rec["feature_type"] == "guy_wire"
    assert pub_rec["height_agl_m"] == 47.5
    for forbidden in (
        "Example Family Farms",
        "example-farm.test",
        "641-555-0199",
        "Headline AMP",
        "10.0 fl oz",
        "4820.5",
        "INV-2026-9914",
        "John Doe",
        "SN88421",
        "cash discount",
    ):
        assert forbidden not in pub_text

    audit_row = conn.execute(
        "SELECT data_class, advisory_only, stripped_fields_count, pii_scan_passed FROM exhaust_publication_audit WHERE published_record_id = %s",
        (ing["published_record_id"],),
    ).fetchone()
    assert audit_row == ("A", True, 10, True)

    out_off = client.ingest_spatial_file(
        dataset_id=DS_SPRAY,
        owner_account_id=ACCT_OWNER,
        job_payload=secret_job,
        publish_physical_exhaust=False,
        owner_secret=owner_secret,
    )
    assert out_off["ingest"]["exhaust_published"] is False
    assert out_off["ingest"]["published_record_id"] is None


def test_contributor_royalties_metering_ledger(phase1_env) -> None:
    conn, client, _, _ = phase1_env

    q_paid = client.query_spatial_truth(
        bbox=IOWA_BBOX,
        account_id=ACCT_BUILDER,
        lazy_hydrate_lidar=True,
        paid_query_micro_usd=200_000,
        contributor_account_id=ACCT_OWNER,
        precision_tier="FRESH_LIDAR",
    )
    assert q_paid["royalty_accrual"]["contributor_share_micro_usd"] == 50_000

    acc2 = client.royalties.meter_paid_tile_query(
        conn,
        contributor_account_id=ACCT_OWNER,
        payer_account_id=ACCT_BUILDER,
        tile_id="ia-butler-u01",
        layer_id="public_roads_utilities",
        precision_tier="UNDERGROUND_UTILITY",
        paid_query_micro_usd=500_000,
        royalty_bps=3000,
    )
    assert acc2.contributor_share_micro_usd == 150_000

    summary = client.get_contributor_royalties(contributor_account_id=ACCT_OWNER)
    assert summary["metered_queries"] == 2
    assert summary["gross_paid_micro_usd"] == 700_000
    assert summary["earned_royalty_micro_usd"] == 200_000


def test_mcp_server_and_sdk_four_call_quickstart_with_instant_revocation(phase1_env) -> None:
    _, client, _, _ = phase1_env
    server = TilbitMCPServer(client)

    init_resp = server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["name"] == "tilbit-v9-mcp"

    list_resp = server.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert tool_names == {
        "query_spatial_truth",
        "ingest_spatial_file",
        "share_3d_slice",
        "read_shared_slice",
        "revoke_access",
        "get_credit_status",
        "publish_exhaust",
        "get_coverage_bounties",
    }

    r1 = server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "query_spatial_truth",
                "arguments": {
                    "bbox": list(IOWA_BBOX),
                    "account_id": ACCT_BUILDER,
                    "view": "drone_hazards",
                    "lazy_hydrate_lidar": True,
                },
            },
        }
    )
    assert r1["result"]["isError"] is False
    assert r1["result"]["structuredContent"]["tier_b_lidar"]["point_count"] == 36

    r2 = server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ingest_spatial_file",
                "arguments": {
                    "dataset_id": DS_SPRAY,
                    "owner_account_id": ACCT_OWNER,
                    "job_payload": {
                        "feature_type": "power_line",
                        "lon_deg": -92.801,
                        "lat_deg": 42.893,
                        "h_ellip_m": 302.0,
                        "clearance_m": 10.5,
                        "owner_name": "Confidential Grower",
                    },
                    "publish_physical_exhaust": True,
                },
            },
        }
    )
    owner_secret = r2["result"]["structuredContent"]["owner_secret"]
    ing = r2["result"]["structuredContent"]["ingest"]
    assert ing["exhaust_published"] is True

    r3 = server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "share_3d_slice",
                "arguments": {
                    "dataset_id": DS_SPRAY,
                    "grantee_account_id": ACCT_GRANTEE,
                    "bbox": list(IOWA_BBOX),
                    "ttl_sec": 3600,
                    "owner_secret": owner_secret,
                },
            },
        }
    )
    grant_id = r3["result"]["structuredContent"]["grant_id"]
    grant_read_secret = r3["result"]["structuredContent"]["grant_read_secret"]
    decrypted = client.read_shared_slice(
        dataset_id=DS_SPRAY,
        file_id=ing["file_id"],
        dek_id=ing["dek_id"],
        upload_id=ing["upload_id"],
        attempt_id=ing["attempt_id"],
        grant_id=grant_id,
        grantee_account_id=ACCT_GRANTEE,
        grant_read_secret=grant_read_secret,
    )
    assert decrypted["owner_name"] == "Confidential Grower"

    r4 = server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "revoke_access",
                "arguments": {"dataset_id": DS_SPRAY, "grant_id": grant_id, "owner_secret": owner_secret},
            },
        }
    )
    assert r4["result"]["structuredContent"]["op"] == "REVOKE"

    with pytest.raises(GrantAccessError) as exc_info:
        client.read_shared_slice(
            dataset_id=DS_SPRAY,
            file_id=ing["file_id"],
            dek_id=ing["dek_id"],
            upload_id=ing["upload_id"],
            attempt_id=ing["attempt_id"],
            grant_id=grant_id,
            grantee_account_id=ACCT_GRANTEE,
        grant_read_secret=grant_read_secret,
        )
    assert exc_info.value.status_code == 403
    assert exc_info.value.code == "GRANT_REVOKED"


def test_zero_ai_health_check_and_8_day_deadman_switch(phase1_env) -> None:
    conn, _, _, _ = phase1_env
    now_s = int(time.time())

    brief = tilbit_health.collect_health_brief(
        conn,
        last_restore_drill_unix_s=now_s - 3 * 86400,
        now_unix_s=now_s,
    )
    assert brief["ai_tokens_used"] == 0
    assert brief["1_binary_gate_status"]["status"] == "DONE"
    assert brief["2_burn_vs_cash"]["within_cap"] is True
    assert brief["3_system_health"]["pg17_reachable"] is True
    assert brief["3_system_health"]["restore_drill"]["status"] == "PASS"
    assert brief["3_system_health"]["restore_drill"]["deadman_tripped"] is False
    assert brief["4_builder_contribution_velocity"]["tier_a_preloaded_layers"] == 6
    assert brief["6_parking_lot_delta"]["deferred_items_logged"] >= 0  # internal parking lot not shipped publicly
    md = tilbit_health.format_markdown_brief(brief)
    assert "Tilbit v9 Zero-AI Weekly Brief" in md

    tripped = tilbit_health.evaluate_restore_drill_deadman(
        now_s - 9 * 86400,
        now_unix_s=now_s,
        max_age_days=8,
    )
    assert tripped.deadman_tripped is True
    assert tripped.status == "FAIL_DEADMAN_TRIPPED"

    missing = tilbit_health.evaluate_restore_drill_deadman(None, now_unix_s=now_s, max_age_days=8)
    assert missing.deadman_tripped is True
    assert missing.status == "FAIL_NO_DRILL_RECORDED"
