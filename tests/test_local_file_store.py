"""Local file-backed store: write, encrypt, share, decrypt with grant, revoke, without PostgreSQL."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tilbit_v9.local_store import LocalFileStore, LocalStoreError

SRC = Path(__file__).resolve().parents[1] / "src"
NO_PG = {"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"}


def test_roundtrip_cli_passes_without_postgres(tmp_path: Path) -> None:
    env = dict(os.environ, PYTHONPATH=str(SRC), **NO_PG)
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.local_store", "--store", str(tmp_path / "s"), "roundtrip"],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["roundtrip_pass"] is True
    names = [s["step"] for s in out["steps"]]
    assert names == [
        "read_public", "write_encrypt", "share", "decrypt_with_grant", "revoke",
        "decrypt_after_revoke", "owner_read_after_revoke",
    ]


def test_ciphertext_hides_plaintext_and_grant_key_is_deleted(tmp_path: Path) -> None:
    st = LocalFileStore(tmp_path)
    w = st.write_spatial_record(
        dataset_id="ds", owner_account_id="alice", lon=-87.6298, lat=41.8781,
        properties={"secret_value": "needle-123"},
    )
    raw = Path(w["path"]).read_text()
    assert "needle-123" not in raw and "-87.6298" not in raw
    g = st.share_records(dataset_id="ds", grantee_account_id="bob")
    gid = g["grant_id"]
    assert st.read_with_grant(grant_id=gid)["records"][0]["properties"]["secret_value"] == "needle-123"
    saved_kek = (tmp_path / "grants" / gid / "grant.kek").read_bytes()
    st.revoke_grant(grant_id=gid)
    assert not (tmp_path / "grants" / gid / "grant.kek").exists()
    with pytest.raises(LocalStoreError, match="GRANT_REVOKED"):
        st.read_with_grant(grant_id=gid)
    # Even a copy of the grant key taken before revocation does not reopen a revoked grant
    # through this store, and the owner can still read.
    import base64

    with pytest.raises(LocalStoreError, match="GRANT_REVOKED"):
        st.read_with_grant(grant_id=gid, grant_kek_b64=base64.b64encode(saved_kek).decode())
    assert st.read_own_record(record_id=w["record_id"], owner_account_id="alice")["lon_deg"] == -87.6298


def test_wrong_grantee_expiry_class_c_and_tamper(tmp_path: Path) -> None:
    st = LocalFileStore(tmp_path)
    w = st.write_spatial_record(dataset_id="ds", owner_account_id="alice", lon=1.0, lat=2.0)
    with pytest.raises(LocalStoreError, match="CLASS_C_OVERLAY_ONLY"):
        st.write_spatial_record(dataset_id="ds", owner_account_id="alice", lon=1.0, lat=2.0, data_class="C")
    with pytest.raises(LocalStoreError, match="DATASET_OWNER_MISMATCH"):
        st.write_spatial_record(dataset_id="ds", owner_account_id="mallory", lon=1.0, lat=2.0)
    g = st.share_records(dataset_id="ds", grantee_account_id="bob")
    with pytest.raises(LocalStoreError, match="GRANTEE_MISMATCH"):
        st.read_with_grant(grant_id=g["grant_id"], grantee_account_id="mallory")
    with pytest.raises(LocalStoreError, match="GRANT_KEY_INVALID"):
        import base64

        st.read_with_grant(grant_id=g["grant_id"], grant_kek_b64=base64.b64encode(b"x" * 32).decode())
    expired = st.share_records(dataset_id="ds", grantee_account_id="bob", ttl_sec=1)
    gp = tmp_path / "grants" / expired["grant_id"] / "grant.json"
    doc = json.loads(gp.read_text())
    doc["expires_at_us"] = 1
    gp.write_text(json.dumps(doc))
    with pytest.raises(LocalStoreError, match="GRANT_EXPIRED"):
        st.read_with_grant(grant_id=expired["grant_id"])
    rp = Path(w["path"])
    rec = json.loads(rp.read_text())
    rec["privacy_tier"] = "TAMPERED"
    rp.write_text(json.dumps(rec))
    with pytest.raises(LocalStoreError, match="RECORD_AUTH_FAILED"):
        st.read_own_record(record_id=w["record_id"], owner_account_id="alice")


def _mcp(requests: list[dict], store: Path, extra_env: dict[str, str]) -> list[dict]:
    env = dict(os.environ, PYTHONPATH=str(SRC), TILBIT_LOCAL_STORE=str(store), **extra_env)
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.mcp_server"],
        input="".join(json.dumps(r) + "\n" for r in requests),
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    return [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]


def _call(i: int, name: str, args: dict) -> dict:
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


def test_mcp_without_postgres_roundtrip_across_processes(tmp_path: Path) -> None:
    store = tmp_path / "mcp"
    r1 = _mcp([
        _call(1, "query_spatial_truth", {"bbox": [-92.82, 42.88, -92.78, 42.91], "account_id": "a"}),
        _call(2, "ingest_spatial_file", {"dataset_id": "mcp-ds", "owner_account_id": "owner",
                                         "job_payload": {"lon": -87.6298, "lat": 41.8781, "properties": {"secret_value": 42}}}),
        _call(3, "share_3d_slice", {"dataset_id": "mcp-ds", "grantee_account_id": "bob"}),
        _call(4, "get_credit_status", {"account_id": "a"}),
    ], store, NO_PG)
    assert r1[0]["result"]["structuredContent"]["backend"] == "no_database_public_fallback"
    assert r1[1]["result"]["structuredContent"]["backend"] == "local_file_store"
    gid = r1[2]["result"]["structuredContent"]["grant_id"]
    assert "DATABASE_REQUIRED" in r1[3]["error"]["message"]

    r2 = _mcp([_call(5, "read_shared_slice", {"grant_id": gid, "grantee_account_id": "bob"})], store, NO_PG)
    rec = r2[0]["result"]["structuredContent"]["records"][0]
    assert rec["properties"]["secret_value"] == 42 and rec["lon_deg"] == -87.6298

    r3 = _mcp([_call(6, "revoke_access", {"dataset_id": "mcp-ds", "grant_id": gid})], store, NO_PG)
    assert r3[0]["result"]["structuredContent"]["grant_key_deleted"] is True

    r4 = _mcp([_call(7, "read_shared_slice", {"grant_id": gid, "grantee_account_id": "bob"})], store, NO_PG)
    assert "GRANT_REVOKED" in r4[0]["error"]["message"]
