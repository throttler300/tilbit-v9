import json
from pathlib import Path

from tilbit_v9.contribution_intake import submit_public_dataset

# Public files of the kind outside parties publish and would submit.
PUBLIC_GEOJSON = Path("/workspace/tilbit-ingest-src/ne_10m_airports.geojson")
PUBLIC_PORTS = Path("/workspace/tilbit-ingest-src/ne_10m_ports.geojson")


def _inbox(root, src):
    """Copy a public source file into the contribution inbox (<intake root>/inbox) and return it."""
    import shutil
    src = Path(src)
    box = Path(root) / "inbox"
    box.mkdir(parents=True, exist_ok=True)
    dst = box / src.name
    if src.is_file():
        shutil.copyfile(src, dst)
    return dst


def test_intake_returns_submission_id_and_stores_received(tmp_path):
    assert PUBLIC_GEOJSON.is_file()
    source = json.loads(PUBLIC_GEOJSON.read_text())
    assert source["type"] == "FeatureCollection"
    assert source["features"]
    root = tmp_path / "intake"
    out = submit_public_dataset(
        _inbox(root, PUBLIC_GEOJSON),
        intake_root=root,
        source="https://github.com/nvkelso/natural-earth-vector",
        license="public domain",
        contributor_id="outside-public-dataset",
    )
    assert out["submission_id"]
    assert out["status"] == "received"
    saved = json.loads((root / out["submission_id"] / "submission.json").read_text())
    assert saved["submission_id"] == out["submission_id"]
    assert saved["status"] == "received"
    stored = root / out["submission_id"] / PUBLIC_GEOJSON.name
    assert stored.read_bytes() == PUBLIC_GEOJSON.read_bytes()


def test_intake_stores_a_second_public_geojson(tmp_path):
    root = tmp_path / "intake"
    out = submit_public_dataset(
        _inbox(root, PUBLIC_PORTS),
        intake_root=root,
        source="https://github.com/nvkelso/natural-earth-vector",
        license="public domain",
    )
    assert out["submission_id"]
    assert out["status"] == "received"
    stored = root / out["submission_id"] / PUBLIC_PORTS.name
    assert stored.read_bytes() == PUBLIC_PORTS.read_bytes()


def _public_geojson() -> Path:
    return Path("/workspace/tilbit-ingest-src/ne_10m_airports.geojson")


def test_submission_without_license_is_rejected_and_not_stored(tmp_path):
    import pytest
    root = tmp_path / "intake"
    with pytest.raises(ValueError, match="no license"):
        submit_public_dataset(
            _public_geojson(),
            intake_root=root,
            source="https://github.com/nvkelso/natural-earth-vector",
            license="",
        )
    assert not root.exists() or not any(root.rglob("*"))


def test_submission_without_source_is_rejected_and_not_stored(tmp_path):
    import pytest
    root = tmp_path / "intake"
    with pytest.raises(ValueError, match="no source"):
        submit_public_dataset(
            _public_geojson(),
            intake_root=root,
            source="",
            license="public domain",
        )
    assert not root.exists() or not any(root.rglob("*"))


# ---------------------------------------------------------------------------
# Step 58: accepted WGS84 submission normalizes to ITRF2020 ECEF.
# ---------------------------------------------------------------------------

def test_accepted_wgs84_submission_normalizes_to_itrf2020_ecef(tmp_path):
    import math
    from tilbit_v9.contribution_intake import normalize_submission_to_itrf2020
    from tilbit_v9.tier1.geodesy import geodetic_to_ecef, transform_point_to_itrf2020

    root = tmp_path / "intake"
    sub = submit_public_dataset(
        _inbox(root, PUBLIC_GEOJSON),
        intake_root=root,
        source="https://github.com/nvkelso/natural-earth-vector",
        license="public domain",
        contributor_id="outside-public-dataset",
    )
    out = normalize_submission_to_itrf2020(sub["submission_id"], intake_root=root)
    assert out["crs"] == "ITRF2020"
    feats = json.loads(PUBLIC_GEOJSON.read_text())["features"]
    assert out["record_count"] == len(feats) == 893
    saved = json.loads((root / sub["submission_id"] / "normalized.json").read_text())
    assert saved["record_count"] == out["record_count"]

    for rec, feat in zip(out["records"], feats):
        lon, lat = feat["geometry"]["coordinates"][:2]
        assert rec["crs"] == "ITRF2020"
        lon_t, lat_t, _ = transform_point_to_itrf2020(
            lon, lat, None, source_crs="EPSG:4326", vertical_datum="NONE_2D",
            data_class="B", horizontal_accuracy_um=2_500_000,
        )
        ex, ey, ez = geodetic_to_ecef(lon_t, lat_t, 0.0)
        # 1e-4 m: the ECEF-scale tolerance used in tests/test_t1_geodesy.py.
        assert abs(rec["x_ecef_m"] - ex) < 1e-4
        assert abs(rec["y_ecef_m"] - ey) < 1e-4
        assert abs(rec["z_ecef_m"] - ez) < 1e-4
        assert all(math.isfinite(rec[k]) for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m"))


def test_normalization_matches_4d_geodesy_vector_6319_epoch_2010(tmp_path):
    """NAD83(2011) 3D at epoch 2010.0 must match the existing
    test_4d_multi_epoch_vectors_6319_to_9989 vector within its tolerance."""
    from tilbit_v9.contribution_intake import normalize_submission_to_itrf2020
    from tilbit_v9.tier1.geodesy import geodetic_to_ecef

    root = tmp_path / "intake"
    src = tmp_path / "vec.geojson"
    src.write_text(json.dumps({"type": "FeatureCollection", "features": [
        {"type": "Feature", "properties": {}, "geometry": {"type": "Point", "coordinates": [-93.125, 42.875, 310.5]}}
    ]}))
    sub = submit_public_dataset(_inbox(root, src), intake_root=root, source="geodesy test vector", license="public domain")
    out = normalize_submission_to_itrf2020(
        sub["submission_id"], intake_root=root,
        source_crs="EPSG:6319", coord_epoch_microyr=2_010_000_000,
    )
    rec = out["records"][0]
    # Vector from tests/test_t1_geodesy.py::test_4d_multi_epoch_vectors_6319_to_9989
    assert abs(rec["lon_deg"] - (-93.125010239)) < 1e-8
    assert abs(rec["lat_deg"] - 42.875007474) < 1e-8
    assert rec["h_m"] is not None and abs(rec["h_m"] - 309.5085) < 1e-3
    ex, ey, ez = geodetic_to_ecef(-93.125010239, 42.875007474, 309.5085)
    assert abs(rec["x_ecef_m"] - ex) < 1e-3
    assert abs(rec["y_ecef_m"] - ey) < 1e-3
    assert abs(rec["z_ecef_m"] - ez) < 1e-3


# ---------------------------------------------------------------------------
# Step 59: stored contributions are vis=pub and attributed.
# ---------------------------------------------------------------------------

def test_stored_contribution_is_vis_pub_with_contributor_source_license(tmp_path):
    from tilbit_v9.contribution_intake import store_accepted_contribution

    root = tmp_path / "intake"
    sub = submit_public_dataset(
        _inbox(root, PUBLIC_PORTS),
        intake_root=root,
        source="https://github.com/nvkelso/natural-earth-vector",
        license="public domain",
        contributor_id="outside-ports-contributor",
    )
    out = store_accepted_contribution(sub["submission_id"], intake_root=root)
    saved = json.loads((root / sub["submission_id"] / "contributions.json").read_text())
    assert saved["record_count"] == out["record_count"] > 0
    for doc in (out, saved):
        assert doc["visibility"] == "pub"
        assert doc["contributor_id"] == "outside-ports-contributor"
        assert doc["source"] == "https://github.com/nvkelso/natural-earth-vector"
        assert doc["license"] == "public domain"
        for rec in doc["records"]:
            assert rec["visibility"] == "pub"
            assert rec["contributor_id"] == "outside-ports-contributor"
            assert rec["source"] == "https://github.com/nvkelso/natural-earth-vector"
            assert rec["license"] == "public domain"
            assert rec["crs"] == "ITRF2020"
            assert "ciphertext_b64" not in rec


# ---------------------------------------------------------------------------
# Step 60: a public query over a stored contribution's area returns it.
# ---------------------------------------------------------------------------

def test_public_query_over_contribution_area_returns_it(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys
    from tilbit_v9.contribution_intake import store_accepted_contribution
    from tilbit_v9.no_db_public import NoDatabasePublicClient

    root = tmp_path / "intake"
    monkeypatch.setenv("TILBIT_CONTRIBUTION_ROOT", str(root))
    sub = submit_public_dataset(
        _inbox(root, PUBLIC_GEOJSON),
        intake_root=root,
        source="https://github.com/nvkelso/natural-earth-vector",
        license="public domain",
        contributor_id="outside-airports-contributor",
    )
    stored = store_accepted_contribution(sub["submission_id"], intake_root=root)
    target = stored["records"][0]
    lon, lat = target["lon_deg"], target["lat_deg"]
    bbox = (lon - 0.01, lat - 0.01, lon + 0.01, lat + 0.01)

    res = NoDatabasePublicClient().query_spatial_truth(bbox=bbox, account_id="public-reader")
    hits = [c for c in res["contributions"] if c["submission_id"] == sub["submission_id"]
            and c["feature_index"] == target["feature_index"]]
    assert hits, "stored contribution not returned by public query"
    assert hits[0]["visibility"] == "pub"
    assert hits[0]["contributor_id"] == "outside-airports-contributor"
    for c in res["contributions"]:
        assert bbox[0] <= c["lon_deg"] <= bbox[2] and bbox[1] <= c["lat_deg"] <= bbox[3]

    # Same through the one-command public query (no PostgreSQL).
    env = dict(os.environ, PYTHONPATH="src", PGHOST="/nonexistent-tilbit-pg-socket")
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.public_query", "--bbox", *map(str, bbox), "--compact"],
        capture_output=True, text=True, env=env, cwd=str(Path(__file__).resolve().parents[1]), timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    cli = json.loads(proc.stdout)
    assert any(c["submission_id"] == sub["submission_id"] for c in cli["contributions"])

    # The Greene, Iowa sandbox box holds no Natural Earth airport, so none of this submission comes back.
    far = NoDatabasePublicClient().query_spatial_truth(bbox=(-92.82, 42.88, -92.78, 42.91), account_id="public-reader")
    assert not any(c["submission_id"] == sub["submission_id"] for c in far["contributions"])


# ---------------------------------------------------------------------------
# Step 61: the stdio MCP server lists the intake tool and accepts a licensed
# submission with PostgreSQL unreachable.
# ---------------------------------------------------------------------------

def _mcp_nodb(requests, tmp_path, intake_root):
    import os
    import subprocess
    import sys
    repo = Path(__file__).resolve().parents[1]
    env = dict(
        os.environ,
        PYTHONPATH=str(repo / "src"),
        PGHOST="/nonexistent-tilbit-pg-socket",
        PGCONNECT_TIMEOUT="3",
        TILBIT_LOCAL_STORE=str(tmp_path / "store"),
        TILBIT_CONTRIBUTION_ROOT=str(intake_root),
    )
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.mcp_server"],
        input="".join(json.dumps(r) + "\n" for r in requests),
        capture_output=True, text=True, env=env, timeout=120, cwd=str(repo),
    )
    assert proc.returncode == 0, proc.stderr
    assert "PostgreSQL not reachable" in proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def test_stdio_mcp_lists_intake_tool_and_accepts_licensed_submission_without_postgres(tmp_path):
    root = tmp_path / "intake"
    replies = _mcp_nodb([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "submit_public_dataset",
            "arguments": {
                "path": str(_inbox(root, PUBLIC_PORTS)),
                "source": "https://github.com/nvkelso/natural-earth-vector",
                "license": "public domain",
                "contributor_id": "outside-mcp-contributor",
            }}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "submit_public_dataset",
            "arguments": {"path": str(_inbox(root, PUBLIC_PORTS)), "source": "https://github.com/nvkelso/natural-earth-vector", "license": ""}}},
    ], tmp_path, root)
    by_id = {r["id"]: r for r in replies}
    names = [t["name"] for t in by_id[2]["result"]["tools"]]
    assert "submit_public_dataset" in names
    ok = by_id[3]["result"]["structuredContent"]
    assert ok["submission_id"]
    assert ok["status"] == "stored"
    assert ok["visibility"] == "pub"
    assert ok["contributor_id"] == "outside-mcp-contributor"
    saved = json.loads((root / ok["submission_id"] / "contributions.json").read_text())
    assert saved["visibility"] == "pub" and saved["record_count"] > 0
    # Unlicensed submission is rejected and not stored.
    assert "error" in by_id[4] and "no license" in by_id[4]["error"]["message"]
    assert len(list(root.glob("*/submission.json"))) == 1


# ---------------------------------------------------------------------------
# Step 62: Give-to-Get credits for verified contributions.
# Modeled on test_give_to_get_credits_cap_and_verified_upload_reward.
# ---------------------------------------------------------------------------

def test_give_to_get_credits_verified_contribution_not_unverified(tmp_path):
    from tilbit_v9.contribution_intake import credit_contribution, store_accepted_contribution
    from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database
    from tilbit_v9.tier2.contribution_protocol import GiveToGetLedger

    db = "tilbit_v9_test_contribution_credits"
    recreate_database(db)
    conn = connect(db, autocommit=True)
    try:
        apply_migrations(conn)
        root = tmp_path / "intake"
        acct_verified = "01941234-5678-7000-8000-000000000621"
        acct_unverified = "01941234-5678-7000-8000-000000000622"
        ledger = GiveToGetLedger()
        ledger.ensure_account(conn, account_id=acct_verified, free_pub_query_cap=5)
        ledger.ensure_account(conn, account_id=acct_unverified, free_pub_query_cap=5)

        sub = submit_public_dataset(
            _inbox(root, PUBLIC_GEOJSON), intake_root=root,
            source="https://github.com/nvkelso/natural-earth-vector",
            license="public domain", contributor_id=acct_verified,
        )
        store_accepted_contribution(sub["submission_id"], intake_root=root)
        res = credit_contribution(conn, sub["submission_id"], account_id=acct_verified, intake_root=root)
        assert res["verified"] is True
        assert res["before"]["rate_limit_tier"] == "FREE_SANDBOX"
        after = res["after"]
        assert after["verified_uploads_count"] == 1
        assert after["earned_enc_storage_bytes"] >= 100 * 1024 * 1024
        assert after["rate_limit_tier"] == "CONTRIBUTOR_PLUS"
        assert after["rate_limit_qpm"] > res["before"]["rate_limit_qpm"]
        assert after["free_pub_query_cap"] == 5 + 25_000

        # Unverified: accepted and received, but never stored as a vis=pub contribution.
        sub2 = submit_public_dataset(
            _inbox(root, PUBLIC_PORTS), intake_root=root,
            source="https://github.com/nvkelso/natural-earth-vector",
            license="public domain", contributor_id=acct_unverified,
        )
        res2 = credit_contribution(conn, sub2["submission_id"], account_id=acct_unverified, intake_root=root)
        assert res2["verified"] is False
        assert res2["after"] == res2["before"]
        assert res2["after"]["earned_enc_storage_bytes"] == 0
        assert res2["after"]["verified_uploads_count"] == 0
        assert res2["after"]["rate_limit_tier"] == "FREE_SANDBOX"
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Step 63: querying a coarse tile with no public data logs a TILE_ONLY demand
# signal with zero PII. Modeled on
# test_coverage_bounties_tile_only_privacy_and_margin_floor.
# ---------------------------------------------------------------------------

def test_coarse_tile_query_logs_tile_only_signal_with_zero_pii(tmp_path, monkeypatch):
    from tilbit_v9.demand_signals import list_tile_only_signals
    from tilbit_v9.no_db_public import NoDatabasePublicClient
    from tilbit_v9.tier1.geodesy import tile_id

    signals = tmp_path / "demand_signals.json"
    monkeypatch.setenv("TILBIT_DEMAND_SIGNALS", str(signals))
    monkeypatch.setenv("TILBIT_CONTRIBUTION_ROOT", str(tmp_path / "intake"))

    canaries = [
        "canary-account-7f3a9c@example-canary.test",
        "Canary Requester Name",
        "641-555-0142",
        "canary-session-token-51b0",
    ]
    # Gulf of Guinea: no public Tilbit data in this box.
    bbox = (0.0, 0.0, 0.1, 0.1)
    client = NoDatabasePublicClient()
    for _ in range(3):
        res = client.query_spatial_truth(
            bbox=bbox,
            account_id=canaries[0],
            contributor_account_id=None,
        )
    assert not any(res["tier_a_layers"].values())

    logged = list_tile_only_signals(signals)
    tile = tile_id(0.05, 0.05)
    hits = [s for s in logged if s["tile_id"] == tile]
    assert len(hits) == 1
    assert hits[0]["privacy_scope"] == "TILE_ONLY"
    assert hits[0]["demand_count"] == 3
    assert set(hits[0]) <= {"tile_id", "requested_layer", "demand_count", "privacy_scope", "last_requested_at_us"}

    raw = signals.read_text()
    found = [c for c in canaries if c in raw]
    assert found == [], f"canary values found in demand signal: {found}"
    # Exact query coordinates are not stored either.
    assert '"0.0"' not in raw and "bbox" not in raw

    # A query over a covered tile (Greene, Iowa sandbox) logs no unmet-demand signal.
    client.query_spatial_truth(bbox=(-92.82, 42.88, -92.78, 42.91), account_id=canaries[0])
    assert not any(s["tile_id"] == tile_id(-92.80, 42.895) for s in list_tile_only_signals(signals))


# ---------------------------------------------------------------------------
# Step 64: coverage bounties list tiles with TILE_ONLY demand.
# ---------------------------------------------------------------------------

def test_coverage_bounties_list_tile_only_demand_with_bounded_multiplier(tmp_path, monkeypatch):
    from tilbit_v9.demand_signals import publish_coverage_bounties
    from tilbit_v9.no_db_public import NoDatabasePublicClient
    from tilbit_v9.tier1.geodesy import tile_id

    signals = tmp_path / "demand_signals.json"
    monkeypatch.setenv("TILBIT_DEMAND_SIGNALS", str(signals))
    monkeypatch.setenv("TILBIT_CONTRIBUTION_ROOT", str(tmp_path / "intake"))
    client = NoDatabasePublicClient()
    for _ in range(4):
        client.query_spatial_truth(bbox=(0.0, 0.0, 0.1, 0.1), account_id="bounty-reader")
    client.query_spatial_truth(bbox=(-30.0, -20.0, -29.9, -19.9), account_id="bounty-reader")
    # Covered tile: no signal, so no bounty.
    client.query_spatial_truth(bbox=(-92.82, 42.88, -92.78, 42.91), account_id="bounty-reader")

    out = tmp_path / "bounties.json"
    bounties = publish_coverage_bounties(signal_path=signals, out_path=out)
    tiles = {b["tile_id"]: b for b in bounties}
    wanted = tile_id(0.05, 0.05)
    assert wanted in tiles
    assert tiles[wanted]["demand_count"] == 4
    assert tiles[wanted]["privacy_scope"] == "TILE_ONLY"
    assert tile_id(-29.95, -19.95) in tiles
    assert tile_id(-92.80, 42.895) not in tiles
    for b in bounties:
        assert 1.0 <= b["royalty_multiplier"] <= 3.0
        assert b["platform_margin_bps"] >= 4000
    published = json.loads(out.read_text())["bounties"]
    assert any(b["tile_id"] == wanted for b in published)
    assert "bounty-reader" not in out.read_text()
