"""Tests for the 4 Spec-Compliant Phase 1 Growth & Expansion Hooks."""

from __future__ import annotations

import json
import py_compile
from pathlib import Path
from uuid import uuid4

import pytest

from tilbit_v9.mcp_server import TilbitMCPServer
from tilbit_v9.sdk import TilbitClient
from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database
from tilbit_v9.tier2.growth_expansion import (
    MAX_BOUNTY_MULTIPLIER,
    MAX_EFFECTIVE_ROYALTY_BPS,
    PLATFORM_MARGIN_FLOOR_BPS,
    QuotaExpansionGateError,
    compute_bounty_multiplier,
    resolve_slice_uri,
)
from tilbit_v9.tier2.key_broker import GrantAccessError


def _setup_client(dbname: str, *, free_pub_query_cap: int = 2) -> tuple[Any, TilbitClient, str, str, str]:
    recreate_database(dbname)
    conn = connect(dbname, autocommit=True)
    apply_migrations(conn)
    client = TilbitClient(conn)
    client.init_sandbox()

    owner_id = str(uuid4())
    grantee_id = str(uuid4())
    dataset_id = str(uuid4())
    with conn.transaction():
        for aid in (owner_id, grantee_id):
            conn.execute(
                """
                INSERT INTO accounts (account_id, tier, daily_upload_bytes_cap, quota_day_utc, created_at_us)
                VALUES (%s::uuid, 'pro', 1073741824, '2026-12-19', 1766160000000000)
                """,
                (aid,),
            )
        conn.execute(
            """
            INSERT INTO datasets (dataset_id, owner_id, data_class, visibility, privacy_tier, created_at_us)
            VALUES (%s::uuid, %s::uuid, 'A', 'granted', 'COARSE_INDEX', 1766160000000000)
            """,
            (dataset_id, owner_id),
        )
    client.ensure_account_credits(owner_id, free_pub_query_cap=free_pub_query_cap)
    return conn, client, owner_id, grantee_id, dataset_id


def test_viral_slice_uri_zero_pii_and_fail_closed_revocation() -> None:
    conn, client, owner_id, grantee_id, dataset_id = _setup_client("tilbit_v9_test_viral_slice")
    try:
        ing = client.ingest_spatial_file(
            dataset_id=dataset_id,
            owner_account_id=owner_id,
            job_payload={
                "customer_name": "Top Secret Farm LLC",
                "email": "secret@example.com",
                "feature_type": "GUY_WIRE_OBSTACLE",
                "lon_deg": -92.801,
                "lat_deg": 42.895,
                "h_ellip_m": 291.3,
                "height_agl_m": 42.0,
            },
            publish_physical_exhaust=True,
        )
        owner_secret = ing["owner_secret"]
        ing = ing["ingest"]
        grant = client.share_3d_slice(dataset_id=dataset_id, grantee_account_id=grantee_id, owner_secret=owner_secret)
        slice_uri = grant["slice_uri"]
        assert slice_uri.startswith("tilbit://slice/")
        assert resolve_slice_uri(slice_uri) == grant["grant_id"]
        assert grant["access_mode"] == "READ_ONLY"
        assert grant["key_fence"] == "DatasetKeyGate"
        assert "next_action" in grant and grant["next_action"]["action"] == "mint_own_key_and_fork_vis_enc"

        # Zero PII or owner metadata leakage in viral slice envelope
        serialized = json.dumps(grant)
        assert "Top Secret Farm" not in serialized
        assert "secret@example.com" not in serialized
        assert owner_id not in serialized

        # Active slice_uri decrypts cleanly
        dec = client.read_shared_slice(
            dataset_id=dataset_id,
            file_id=ing["file_id"],
            dek_id=ing["dek_id"],
            upload_id=ing["upload_id"],
            attempt_id=ing["attempt_id"],
            slice_uri=slice_uri,
            grantee_account_id=grantee_id,
            grant_read_secret=grant["grant_read_secret"],
        )
        assert dec["feature_type"] == "GUY_WIRE_OBSTACLE"

        # Revoking kills the viral slice link fail-closed (403 GRANT_REVOKED)
        client.revoke_access(dataset_id=dataset_id, grant_id=grant["grant_id"], owner_secret=owner_secret)
        with pytest.raises(GrantAccessError) as exc:
            client.read_shared_slice(
                dataset_id=dataset_id,
                file_id=ing["file_id"],
                dek_id=ing["dek_id"],
                upload_id=ing["upload_id"],
                attempt_id=ing["attempt_id"],
                slice_uri=slice_uri,
                grantee_account_id=grantee_id,
                grant_read_secret=grant["grant_read_secret"],
            )
        assert exc.value.status_code == 403
        assert "GRANT_REVOKED" in str(exc.value)
    finally:
        conn.close()


def test_machine_readable_429_and_402_expansion_gates() -> None:
    conn, client, owner_id, _, _ = _setup_client("tilbit_v9_test_expansion_gates")
    try:
        server = TilbitMCPServer(client)
        bbox = [-92.85, 42.85, -92.75, 42.95]

        # Exhaust free vis=pub query cap (cap = 2)
        client.query_spatial_truth(bbox=tuple(bbox), account_id=owner_id)  # type: ignore[arg-type]
        client.query_spatial_truth(bbox=tuple(bbox), account_id=owner_id)  # type: ignore[arg-type]

        # 3rd query via MCP returns structured 429 expansion payload with both self-serve paths
        resp = server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 429,
                "method": "tools/call",
                "params": {
                    "name": "query_spatial_truth",
                    "arguments": {"bbox": bbox, "account_id": owner_id},
                },
            }
        )
        assert "error" in resp
        gate = resp["error"]["data"]
        assert gate["status_code"] == 429
        assert gate["error_code"] == "FREE_PUB_QUERY_CAP_EXCEEDED"
        path_ids = {p["path_id"] for p in gate["self_serve_paths"]}
        assert path_ids == {"give_to_get_contribution", "prepaid_balance_topup"}

        # Exceeding vis=enc quota with $0 prepaid balance raises 402 QuotaExpansionGateError
        with pytest.raises(QuotaExpansionGateError) as exc402:
            client.check_vis_enc_quota(account_id=owner_id, requested_bytes=999_999_999)
        p402 = exc402.value.to_payload()
        assert p402["status_code"] == 402
        assert p402["error_code"] == "VIS_ENC_QUOTA_EXCEEDED"
        assert {p["path_id"] for p in p402["self_serve_paths"]} == {
            "give_to_get_contribution",
            "prepaid_balance_topup",
        }

        # Topping up billing.account_balances clears the 402 gate
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO billing.account_balances (account_id, paid_cash_micro_usd, updated_at_us)
                VALUES (%s::uuid, 10000000, 1766000000000000)
                """,
                (owner_id,),
            )
        ok = client.check_vis_enc_quota(account_id=owner_id, requested_bytes=999_999_999)
        assert ok["allowed"] is True and ok["paid_cash_micro_usd"] == 10_000_000
    finally:
        conn.close()


def test_coverage_bounties_tile_only_privacy_and_margin_floor() -> None:
    # Verify unit-economics bounds across extreme demand counts
    for demand in (1, 2, 4, 16, 64, 10_000, 1_000_000):
        mult, eff_bps = compute_bounty_multiplier(demand)
        assert 1.0 <= mult <= MAX_BOUNTY_MULTIPLIER
        assert eff_bps <= MAX_EFFECTIVE_ROYALTY_BPS
        assert (10_000 - eff_bps) >= PLATFORM_MARGIN_FLOOR_BPS

    conn, client, owner_id, _, _ = _setup_client("tilbit_v9_test_bounties", free_pub_query_cap=20)
    try:
        client.ensure_account_credits(owner_id, free_pub_query_cap=20)
        bbox = (-92.85, 42.85, -92.75, 42.95)
        for _ in range(4):
            client.query_spatial_truth(
                bbox=bbox,
                account_id=owner_id,
                layers=["coarse_elevation_ned"],
            )

        server = TilbitMCPServer(client)
        resp = server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 77,
                "method": "tools/call",
                "params": {
                    "name": "get_coverage_bounties",
                    "arguments": {"requested_layer": "coarse_elevation_ned"},
                },
            }
        )
        bounties = resp["result"]["structuredContent"]["bounties"]
        assert len(bounties) == 1
        b = bounties[0]
        assert b["demand_count"] == 4
        assert b["royalty_multiplier"] == pytest.approx(1.75)
        assert b["effective_royalty_bps"] == 3500
        assert b["platform_margin_floor_bps"] == 6500
        assert b["privacy_scope"] == "TILE_ONLY"
        # Zero user PII in bounty payload
        assert owner_id not in json.dumps(b)
    finally:
        conn.close()


def test_forkable_agent_starter_templates_valid() -> None:
    root = Path(__file__).resolve().parents[1] / "templates"
    for fname in ("claude_desktop_config.json", "cursor_mcp.json"):
        data = json.loads((root / fname).read_text(encoding="utf-8"))
        assert "tilbit-v9" in data["mcpServers"]
        assert "tilbit_v9.mcp_server" in data["mcpServers"]["tilbit-v9"]["args"]
    py_compile.compile(str(root / "python_agent_quickstart.py"), doraise=True)
