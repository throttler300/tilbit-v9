"""MCP stdio tools against the local file store when PostgreSQL is unreachable."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tilbit_v9.local_store import LocalFileStore
from tilbit_v9.sdk import VIEW_PRESET_LAYERS

SRC = Path(__file__).resolve().parents[1] / "src"
NO_PG = {"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"}


def _mcp(requests: list[dict], store: Path) -> list[dict]:
    env = dict(os.environ, PYTHONPATH=str(SRC), TILBIT_LOCAL_STORE=str(store), **NO_PG)
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.mcp_server"],
        input="".join(json.dumps(r) + "\n" for r in requests),
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def _call(i: int, name: str, args: dict) -> dict:
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


def _content(resp: dict) -> dict:
    return resp["result"]["structuredContent"]


def test_ingest_spatial_file_stores_vis_enc_readable_only_with_owner_key(tmp_path: Path) -> None:
    store = tmp_path / "mcp"
    replies = _mcp([
        _call(1, "ingest_spatial_file", {
            "dataset_id": "mcp-nodb",
            "owner_account_id": "owner",
            "job_payload": {
                "lon": -87.6298,
                "lat": 41.8781,
                "properties": {"secret_value": "needle-owner-only", "layer": "faa_airspace_obstacles"},
            },
        }),
    ], store)
    body = _content(replies[0])
    ingest = body["ingest"]
    assert ingest["visibility"] == "enc"
    raw = Path(ingest["path"]).read_text()
    assert "needle-owner-only" not in raw
    assert "-87.6298" not in raw

    own = LocalFileStore(store).read_own_record(
        record_id=ingest["record_id"], owner_account_id="owner", owner_secret=body.get("owner_secret")
    )
    assert own["properties"]["secret_value"] == "needle-owner-only"

    from tilbit_v9.local_store import LocalStoreError
    import pytest
    with pytest.raises(LocalStoreError, match="OWNER_MISMATCH"):
        LocalFileStore(store).read_own_record(
            record_id=ingest["record_id"], owner_account_id="someone-else"
        )


def test_share_3d_slice_returns_grant_and_scoped_slice(tmp_path: Path) -> None:
    store = tmp_path / "mcp"
    replies = _mcp([
        _call(1, "ingest_spatial_file", {
            "dataset_id": "mcp-share",
            "owner_account_id": "owner",
            "job_payload": {
                "lon": -87.6298,
                "lat": 41.8781,
                "properties": {"secret_value": 42, "layer": "public_parcels"},
            },
        }),
    ], store)
    os_ = _content(replies[0])["owner_secret"]
    shared = _mcp([
        _call(2, "share_3d_slice", {"dataset_id": "mcp-share", "grantee_account_id": "bob", "owner_secret": os_}),
    ], store)
    grant = _content(shared[0])
    assert grant["grant_id"]
    read = _mcp([
        _call(3, "read_shared_slice", {"grant_id": grant["grant_id"], "grantee_account_id": "bob",
                                       "grant_read_secret": grant["grant_read_secret"]}),
    ], store)
    records = _content(read[0])["records"]
    assert len(records) == 1
    assert records[0]["properties"]["secret_value"] == 42
    assert records[0]["lon_deg"] == -87.6298


def test_revoke_access_makes_later_read_grant_revoked(tmp_path: Path) -> None:
    store = tmp_path / "mcp"
    replies = _mcp([
        _call(1, "ingest_spatial_file", {
            "dataset_id": "mcp-revoke",
            "owner_account_id": "owner",
            "job_payload": {"lon": -87.6298, "lat": 41.8781, "properties": {"secret_value": 7}},
        }),
    ], store)
    os_ = _content(replies[0])["owner_secret"]
    shared = _mcp([
        _call(2, "share_3d_slice", {"dataset_id": "mcp-revoke", "grantee_account_id": "bob", "owner_secret": os_}),
    ], store)
    gid = _content(shared[0])["grant_id"]
    grs = _content(shared[0])["grant_read_secret"]
    revoked = _mcp([
        _call(3, "revoke_access", {"dataset_id": "mcp-revoke", "grant_id": gid, "owner_secret": os_}),
    ], store)
    assert _content(revoked[0])["grant_key_deleted"] is True
    after = _mcp([
        _call(4, "read_shared_slice", {"grant_id": gid, "grantee_account_id": "bob", "grant_read_secret": grs}),
    ], store)
    assert "GRANT_REVOKED" in after[0]["error"]["message"]


def test_mcp_query_spatial_truth_view_returns_only_preset_layers(tmp_path: Path) -> None:
    store = tmp_path / "mcp"
    views = ("drone_hazards", "as_applied_audit", "elevation_profile")
    requests = [
        _call(i + 1, "query_spatial_truth", {
            "bbox": [-92.82, 42.88, -92.78, 42.91],
            "account_id": "a",
            "view": view,
        })
        for i, view in enumerate(views)
    ]
    requests += [
        _call(10, "get_credit_status", {"account_id": "a"}),
        _call(11, "get_coverage_bounties", {}),
        _call(12, "publish_exhaust", {
            "dataset_id": "mcp-nodb",
            "owner_account_id": "owner",
            "job_payload": {"lon": -92.80, "lat": 42.89},
        }),
        _call(13, "query_spatial_truth", {
            "bbox": [-92.82, 42.88, -92.78, 42.91],
            "account_id": "a",
            "lazy_hydrate_lidar": True,
        }),
    ]
    replies = _mcp(requests, store)
    seen = []
    for view, resp in zip(views, replies[:3]):
        body = _content(resp)
        layers = set(body["tier_a_layers"])
        assert layers == set(VIEW_PRESET_LAYERS[view]), (view, sorted(layers))
        seen.append(frozenset(layers))
    assert len(set(seen)) > 1
    for resp in replies[3:]:
        blob = json.dumps(resp)
        assert "DATABASE_REQUIRED" in blob, blob
