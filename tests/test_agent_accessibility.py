"""Agent-accessibility gate: new-account first query, silent JSON-RPC notifications, fail-closed revoke.

Live PostgreSQL 17 + PostGIS. Zero cloud spend.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from tilbit_v9.mcp_server import TilbitMCPServer
from tilbit_v9.sdk import TilbitClient
from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database
from tilbit_v9.tier2.contribution_protocol import GiveToGetLedger, canonical_account_id
from tilbit_v9.tier2.growth_expansion import QuotaExpansionGateError
from tilbit_v9.tier2.key_broker import GrantAccessError

TEST_DB = "tilbit_v9_agent_access_test"
IOWA_BBOX = (-92.82, 42.88, -92.78, 42.91)
REPO = Path(__file__).resolve().parents[1]


@pytest.fixture()
def env():
    recreate_database(TEST_DB)
    conn = connect(TEST_DB, autocommit=True)
    apply_migrations(conn)
    client = TilbitClient(conn)
    client.init_sandbox()
    yield conn, client, TilbitMCPServer(client)
    conn.close()


def _call(server, name, args, req_id=10):
    return server.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}}
    )


def test_new_uuid_account_first_query_succeeds(env):
    conn, client, server = env
    acct = str(uuid4())
    assert conn.execute("SELECT count(*) FROM accounts WHERE account_id = %s", (acct,)).fetchone()[0] == 0
    r = _call(server, "query_spatial_truth", {"bbox": list(IOWA_BBOX), "account_id": acct})
    assert "error" not in r, r
    payload = r["result"]["structuredContent"]
    assert payload["tier_a_layers"], "expected real public-layer results"
    cs = payload["credit_status"]
    assert cs["free_pub_queries_used"] == 1
    assert cs["free_pub_query_cap"] == GiveToGetLedger.DEFAULT_FREE_QUERY_CAP
    assert cs["earned_enc_storage_bytes"] == 0
    assert cs["rate_limit_tier"] == "FREE_SANDBOX"
    row = conn.execute("SELECT tier, daily_upload_bytes_cap FROM accounts WHERE account_id = %s", (acct,)).fetchone()
    assert row[0] == "free" and int(row[1]) == 0


def test_new_account_query_without_account_id_and_plain_label(env):
    conn, client, server = env
    r = _call(server, "query_spatial_truth", {"bbox": list(IOWA_BBOX)})
    assert "error" not in r, r
    assert r["result"]["structuredContent"]["tier_a_layers"]
    r2 = _call(server, "query_spatial_truth", {"bbox": list(IOWA_BBOX), "account_id": "my-agent"})
    assert "error" not in r2, r2
    assert r2["result"]["structuredContent"]["credit_status"]["account_id"] == canonical_account_id("my-agent")
    r3 = _call(server, "query_spatial_truth", {"bbox": list(IOWA_BBOX), "account_id": "my-agent"})
    assert r3["result"]["structuredContent"]["credit_status"]["free_pub_queries_used"] == 2


def test_auto_account_still_bounded_by_free_cap(env):
    conn, client, server = env
    acct = str(uuid4())
    client.query_spatial_truth(bbox=IOWA_BBOX, account_id=acct)
    conn.execute(
        "UPDATE give_to_get_credits SET free_pub_queries_used = free_pub_query_cap WHERE account_id = %s",
        (acct,),
    )
    with pytest.raises(QuotaExpansionGateError) as ei:
        client.query_spatial_truth(bbox=IOWA_BBOX, account_id=acct)
    assert ei.value.status_code == 429


def test_notifications_produce_no_response(env):
    _, _, server = env
    assert server.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}) is None
    assert server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == {"jsonrpc": "2.0", "id": 1, "result": {}}


def test_stdio_fresh_client_handshake_and_first_query():
    recreate_database("tilbit_v9_agent_access_stdio")
    proc = subprocess.Popen(
        [sys.executable, "-m", "tilbit_v9.mcp_server", "--sandbox", "--dbname", "tilbit_v9_agent_access_stdio"],
        cwd=REPO,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**__import__("os").environ, "PYTHONPATH": str(REPO / "src")},
    )
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "fresh", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "query_spatial_truth", "arguments": {"bbox": list(IOWA_BBOX), "account_id": str(uuid4())}}},
    ]
    out, err = proc.communicate("".join(json.dumps(m) + "\n" for m in msgs), timeout=120)
    assert proc.returncode == 0, err
    lines = [json.loads(l) for l in out.splitlines() if l.strip()]
    assert [m["id"] for m in lines] == [1, 2, 3], lines
    assert lines[0]["result"]["serverInfo"]["name"] == "tilbit-v9-mcp"
    assert "query_spatial_truth" in {t["name"] for t in lines[1]["result"]["tools"]}
    assert lines[2]["result"]["isError"] is False
    assert lines[2]["result"]["structuredContent"]["tier_a_layers"]


def test_new_accounts_quickstart_flow_revoke_fails_closed(env):
    conn, client, server = env
    owner, grantee, ds = str(uuid4()), "partner-agent", str(uuid4())
    ing = client.ingest_spatial_file(
        dataset_id=ds,
        owner_account_id=owner,
        job_payload={"feature_type": "guy_wire", "lon_deg": -92.801, "lat_deg": 42.895, "owner_name": "Confidential Grower"},
        publish_physical_exhaust=True,
    )
    owner_secret = ing["owner_secret"]
    ing = ing["ingest"]
    grant = client.share_3d_slice(dataset_id=ds, grantee_account_id=grantee, owner_secret=owner_secret)
    read_args = dict(
        dataset_id=ds,
        file_id=ing["file_id"],
        dek_id=ing["dek_id"],
        upload_id=ing["upload_id"],
        attempt_id=ing["attempt_id"],
        grant_id=grant["grant_id"],
        grantee_account_id=canonical_account_id(grantee),
        grant_read_secret=grant["grant_read_secret"],
    )
    assert client.read_shared_slice(**read_args)["owner_name"] == "Confidential Grower"
    # Stored bytes are TB9S ciphertext, not plaintext
    stored = client.store.get(f"vis_enc/{ds}/{ing['file_id']}.tb9s")
    assert b"Confidential Grower" not in stored
    _call(server, "revoke_access", {"dataset_id": ds, "grant_id": grant["grant_id"], "owner_secret": owner_secret})
    with pytest.raises(GrantAccessError) as ei:
        client.read_shared_slice(**read_args)
    assert ei.value.status_code == 403
    assert ei.value.code == "GRANT_REVOKED"


def test_ingest_into_other_accounts_dataset_rejected(env):
    conn, client, server = env
    owner, other, ds = str(uuid4()), str(uuid4()), str(uuid4())
    client.ingest_spatial_file(dataset_id=ds, owner_account_id=owner, job_payload={"feature_type": "pole"}, publish_physical_exhaust=False)
    with pytest.raises(PermissionError):
        client.ingest_spatial_file(dataset_id=ds, owner_account_id=other, job_payload={"feature_type": "pole"}, publish_physical_exhaust=False)
