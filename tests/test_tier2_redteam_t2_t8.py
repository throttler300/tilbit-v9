"""Phase 2 Adversarial Runtime Red-Team Suite (T2 through T8_DR_GAME_DAY) on Live PG17 + PostGIS."""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from uuid import uuid4

import psycopg
import pytest
from cryptography.exceptions import InvalidTag

from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database
from tilbit_v9.tier1.geodesy import GeodesyValidationError, tile_id
from tilbit_v9.tier2.anchoring import (
    RetryLimitExceededError,
    StaleLeaseError,
    begin_anchor_submission,
    finalize_anchor_submission,
)
from tilbit_v9.tier2.compaction import compact_dataset, gc_replaced_files
from tilbit_v9.tier2.dr import rebuild_from_worm
from tilbit_v9.tier2.erasure import ErasureError, erase_dataset
from tilbit_v9.tier2.ingest import IngestRecordInput, create_dataset, ingest_records
from tilbit_v9.tier2.key_broker import GrantAccessError, KeyBroker
from tilbit_v9.tier2.query import query_dataset
from tilbit_v9.tier2.storage import LocalWormObjectStore, WormImmutabilityError

REDTEAM_DB = "tilbit_v9_redteam_test"
NOW_US = 1797681600000000  # 2026-12-19T12:00:00Z
TODAY_UTC = "2026-12-19"

ACCT_OWNER = "01941234-5678-7000-8000-000000001001"
ACCT_G1 = "01941234-5678-7000-8000-000000001002"
ACCT_G2 = "01941234-5678-7000-8000-000000001003"


def _fresh_env() -> tuple[psycopg.Connection, LocalWormObjectStore, KeyBroker, list[dict], list[dict]]:
    recreate_database(REDTEAM_DB)
    conn = connect(REDTEAM_DB, autocommit=True)
    apply_migrations(conn)
    store = LocalWormObjectStore()
    kek = os.urandom(32)
    broker = KeyBroker(store=store, kek=kek)

    signing_keys = [{
        "signing_kid": "kid-1",
        "purpose": "file_receipt",
        "kms_key_arn": "arn:aws:kms:us-east-1:000000000000:key/test",
        "spki_der_b64": "AAAA",
        "created_at_us": NOW_US,
    }]
    accounts = [
        {"account_id": aid, "tier": "pro", "daily_upload_bytes_cap": 1073741824, "quota_day_utc": TODAY_UTC, "created_at_us": NOW_US}
        for aid in (ACCT_OWNER, ACCT_G1, ACCT_G2)
    ]
    with conn.transaction():
        for sk in signing_keys:
            conn.execute(
                "INSERT INTO signing_keys (signing_kid, purpose, kms_key_arn, spki_der_b64, active, created_at_us) VALUES (%s, %s, %s, %s, TRUE, %s)",
                (sk["signing_kid"], sk["purpose"], sk["kms_key_arn"], sk["spki_der_b64"], sk["created_at_us"]),
            )
        for a in accounts:
            conn.execute(
                "INSERT INTO accounts (account_id, tier, daily_upload_bytes_cap, quota_day_utc, created_at_us) VALUES (%s, %s, %s, %s, %s)",
                (a["account_id"], a["tier"], a["daily_upload_bytes_cap"], a["quota_day_utc"], a["created_at_us"]),
            )
    return conn, store, broker, accounts, signing_keys


# ---------------------------------------------------------------------------
# T2_INGEST_AND_QUERY
# ---------------------------------------------------------------------------

def test_t2_ingest_and_query_pub_and_enc_plus_adversarial_tamper() -> None:
    conn, store, broker, _, _ = _fresh_env()
    try:
        ds_pub = str(uuid4())
        ds_enc = str(uuid4())

        # Class C must be rejected immediately
        with pytest.raises(GeodesyValidationError, match="CLASS_C_REJECTED"):
            create_dataset(conn, store, dataset_id=str(uuid4()), owner_id=ACCT_OWNER, data_class="C", visibility="public", privacy_tier="NONE")

        create_dataset(conn, store, dataset_id=ds_pub, owner_id=ACCT_OWNER, data_class="B", visibility="public", privacy_tier="NONE", created_at_us=NOW_US)
        create_dataset(conn, store, dataset_id=ds_enc, owner_id=ACCT_OWNER, data_class="A", visibility="granted", privacy_tier="COARSE_INDEX", created_at_us=NOW_US)

        # Ingest records in two distinct tiles for vis=pub and vis=enc
        t_iowa = tile_id(-93.125, 42.875)
        t_ny = tile_id(-74.0, 40.7)
        assert t_iowa != t_ny

        rec_pub = [
            IngestRecordInput(record_id=str(uuid4()), lon=-93.125, lat=42.875, z=310.5, props={"site": "iowa"}, observed_at_us=NOW_US, coord_epoch_microyr=None),
            IngestRecordInput(record_id=str(uuid4()), lon=-74.0, lat=40.7, z=15.0, props={"site": "ny"}, observed_at_us=NOW_US, coord_epoch_microyr=None),
        ]
        res_pub = ingest_records(conn, store, broker, dataset_id=ds_pub, records=rec_pub, created_at_us=NOW_US)

        rec_enc = [
            IngestRecordInput(record_id=str(uuid4()), lon=-93.125, lat=42.875, z=310.5, props={"secret": "alpha"}, observed_at_us=NOW_US, coord_epoch_microyr=2_020_000_000),
            IngestRecordInput(record_id=str(uuid4()), lon=-74.0, lat=40.7, z=15.0, props={"secret": "beta"}, observed_at_us=NOW_US, coord_epoch_microyr=2_020_000_000),
        ]
        res_enc = ingest_records(conn, store, broker, dataset_id=ds_enc, records=rec_enc, created_at_us=NOW_US)

        # Staging must be cleaned up (P2 #6/#7)
        assert store.list_prefix("staging/") == []

        # Tile-pruned query on vis=pub -> 1 row with verified TBM9 inclusion proof
        page_pub = query_dataset(conn, store, broker, dataset_id=ds_pub, caller_account_id=ACCT_OWNER, tiles=[t_iowa], now_us=NOW_US)
        assert len(page_pub.rows) == 1
        assert page_pub.rows[0].properties == {"site": "iowa"}
        assert page_pub.rows[0].proof_verified is True

        # Tile-pruned query on vis=enc -> decrypts + verifies TBM9 inclusion proof
        page_enc = query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_OWNER, tiles=[t_ny], now_us=NOW_US)
        assert len(page_enc.rows) == 1
        assert page_enc.rows[0].properties == {"secret": "beta"}
        assert page_enc.rows[0].proof_verified is True

        # Metering recorded in 2026-12 partition with 0 rows in default
        c_dec = conn.execute("SELECT count(*) FROM metering.usage_meter_2026_12").fetchone()[0]
        c_def = conn.execute("SELECT count(*) FROM metering.usage_meter_default").fetchone()[0]
        assert c_dec == 2 and c_def == 0

        # WORM immutability: deleting receipt must raise WormImmutabilityError
        with pytest.raises(WormImmutabilityError):
            store.delete(res_enc.worm_receipt_key)

        # Adversarial: tamper ciphertext inside stored vis=enc file -> MUST fail closed (InvalidTag)
        tampered = store.get_json(res_enc.r2_parquet_key)
        raw_ct = bytearray(base64.b64decode(tampered["rows"][0]["encrypted_envelope_b64"]))
        raw_ct[0] ^= 0xFF
        tampered["rows"][0]["encrypted_envelope_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        store.put_mutable(res_enc.r2_parquet_key, json.dumps(tampered).encode("utf-8"))
        with pytest.raises(InvalidTag):
            query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_OWNER, now_us=NOW_US)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# T3_KEY_LIFECYCLE_AND_NULL_EXPIRY
# ---------------------------------------------------------------------------

def test_t3_key_lifecycle_null_expiry_and_multigen_seal_sweep() -> None:
    conn, store, broker, _, _ = _fresh_env()
    try:
        ds_enc = str(uuid4())
        create_dataset(conn, store, dataset_id=ds_enc, owner_id=ACCT_OWNER, data_class="A", visibility="granted", privacy_tier="COARSE_INDEX", created_at_us=NOW_US)
        res = ingest_records(
            conn, store, broker, dataset_id=ds_enc,
            records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.125, lat=42.875, z=310.5, props={"k": "v"}, observed_at_us=NOW_US)],
            created_at_us=NOW_US,
        )

        # P2 #2: Grant with expires_at_us IS NULL (non-expiring) MUST succeed!
        g_null = str(uuid4())
        broker.issue_grant(conn, grant_id=g_null, dataset_id=ds_enc, grantee_account_id=ACCT_G1, allowed_classes=["A"], expires_at_us=None, created_at_us=NOW_US)
        page = query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G1, grant_id=g_null, now_us=NOW_US + 10_000_000)
        assert len(page.rows) == 1 and page.rows[0].properties == {"k": "v"}

        # Grant with past expiry MUST fail closed
        g_exp = str(uuid4())
        broker.issue_grant(conn, grant_id=g_exp, dataset_id=ds_enc, grantee_account_id=ACCT_G2, allowed_classes=["A"], expires_at_us=NOW_US - 1, created_at_us=NOW_US)
        with pytest.raises(GrantAccessError, match="GRANT_EXPIRED"):
            query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G2, grant_id=g_exp, now_us=NOW_US)

        # P2 #1: Simulate a straggler key at gen=2 (new_gen) AND gen=1 -> sealAndPurge MUST sweep ALL generations!
        straggler_dek = str(uuid4())
        broker.publish_key(conn, dataset_id=ds_enc, dek_id=straggler_dek, dek=os.urandom(32), purpose="annotation_archive", write_fence_gen=2)
        assert len(store.list_prefix(f"keys/")) >= 2

        # Bump to ERASING (gen=2) and verify publish_key rejects non-ACTIVE dataset (P2 #1)
        with conn.transaction():
            conn.execute("UPDATE datasets SET status = 'ERASING', dek_write_fence_gen = 2 WHERE dataset_id = %s", (ds_enc,))
        with pytest.raises(GrantAccessError, match="DATASET_NOT_ACTIVE"):
            broker.publish_key(conn, dataset_id=ds_enc, dek_id=str(uuid4()), dek=os.urandom(32), purpose="annotation_archive", write_fence_gen=2)

        purged = broker.seal_and_purge(conn, dataset_id=ds_enc, new_write_fence_gen=2)
        assert purged >= 4  # R2 + DR across gen=1 and gen=2
        assert store.list_prefix(f"keys/committed/{ds_enc}/") == []
        assert store.list_prefix(f"keys/annotations/{ds_enc}/") == []
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# T4_ERASURE_UNDER_FIRE
# ---------------------------------------------------------------------------

def test_t4_erasure_under_fire_concurrent_enc_and_bounded_ctid_scrub() -> None:
    conn, store, broker, _, _ = _fresh_env()
    try:
        ds_pub = str(uuid4())
        ds_enc = str(uuid4())
        create_dataset(conn, store, dataset_id=ds_pub, owner_id=ACCT_OWNER, data_class="B", visibility="public", privacy_tier="NONE", created_at_us=NOW_US)
        create_dataset(conn, store, dataset_id=ds_enc, owner_id=ACCT_OWNER, data_class="A", visibility="granted", privacy_tier="COARSE_INDEX", created_at_us=NOW_US)

        # Public dataset MUST reject /erase (422)
        with pytest.raises(ErasureError, match="422"):
            erase_dataset(conn, store, broker, dataset_id=ds_pub, now_us=NOW_US)

        # Ingest records spanning 5 distinct tiles so bounded ctid scrub (batch=2) takes 3 batches [2, 2, 1]
        recs = [
            IngestRecordInput(record_id=str(uuid4()), lon=-95.0 + i * 2.0, lat=42.0, z=300.0, props={"i": i}, observed_at_us=NOW_US)
            for i in range(5)
        ]
        ingest_records(conn, store, broker, dataset_id=ds_enc, records=recs, created_at_us=NOW_US)
        assert conn.execute("SELECT count(*) FROM parquet_file_tiles WHERE dataset_id = %s", (ds_enc,)).fetchone()[0] == 5

        # Session A holds an open vis=enc DEK+annotation TX while Session B runs erase_dataset!
        ready = threading.Event()
        release = threading.Event()
        a_errors: list[BaseException] = []

        def session_a() -> None:
            try:
                with connect(REDTEAM_DB, autocommit=False) as ca:
                    with ca.transaction():
                        dek_a = str(uuid4())
                        ev_a = str(uuid4())
                        ca.execute(
                            """
                            INSERT INTO dek_registry (dek_id, dataset_id, file_id, purpose, data_class, write_fence_gen, r2_key_path, s3_dr_key_path, state, created_at_us)
                            VALUES (%s, %s, NULL, 'annotation_archive', 'A', 1, 'r2://k/fire', 's3://k/fire', 'ACTIVE', %s)
                            """,
                            (dek_a, ds_enc, NOW_US),
                        )
                        ca.execute(
                            "INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, created_at_us) VALUES (%s, %s, 'RECORD_DISPUTED', 'fire-ev', repeat('a', 64), %s)",
                            (ev_a, ds_enc, NOW_US),
                        )
                        ca.execute(
                            "INSERT INTO event_annotations (event_id, dataset_id, annotation_sha256, dek_id, encrypted_envelope, s3_dr_mirror_key, created_at_us) VALUES (%s, %s, repeat('1', 64), %s, decode('beef', 'hex'), 's3://dr/f.enc', %s)",
                            (ev_a, ds_enc, dek_a, NOW_US),
                        )
                        ready.set()
                        release.wait(timeout=5.0)
            except BaseException as exc:
                a_errors.append(exc)
                ready.set()

        t = threading.Thread(target=session_a, daemon=True)
        t.start()
        assert ready.wait(timeout=5.0)

        eres = erase_dataset(conn, store, broker, dataset_id=ds_enc, scrub_batch_size=2, now_us=NOW_US)
        release.set()
        t.join(timeout=5.0)
        assert not a_errors, f"Session A failed: {a_errors}"

        print(f"\n[T4_ERASURE] Step 0 latency={eres.step0_latency_ms:.2f} ms, batches={eres.scrub_batch_counts}, purged_keys={eres.purged_key_objects}")
        assert eres.step0_latency_ms < 500.0
        assert eres.scrub_batch_counts == [2, 2, 1]
        assert max(eres.scrub_batch_counts) <= 2
        assert conn.execute("SELECT count(*) FROM parquet_file_tiles WHERE dataset_id = %s", (ds_enc,)).fetchone()[0] == 0

        # Erased ciphertext is permanently undecryptable
        with pytest.raises(GrantAccessError, match="DATASET_ERASED"):
            query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_OWNER, now_us=NOW_US)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# T5_REKOR_CRASH_RECOVERY
# ---------------------------------------------------------------------------

def test_t5_rekor_crash_recovery_and_worm_receipt_gate() -> None:
    conn, store, broker, _, _ = _fresh_env()
    try:
        ds = str(uuid4())
        create_dataset(conn, store, dataset_id=ds, owner_id=ACCT_OWNER, data_class="B", visibility="public", privacy_tier="NONE", created_at_us=NOW_US)
        ingest_records(
            conn, store, broker, dataset_id=ds,
            records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.125, lat=42.875, z=310.5, props={"x": 1}, observed_at_us=NOW_US, coord_epoch_microyr=None)],
            created_at_us=NOW_US,
        )
        # Insert an UNRECEIPTED event (worm_receipt_written = FALSE) -> MUST NOT be anchored (P2 #4)
        unreceipted_ev = str(uuid4())
        with conn.transaction():
            conn.execute(
                "INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, worm_receipt_written, created_at_us) VALUES (%s, %s, 'RECORD_DISPUTED', 'unreceipted-1', repeat('9', 64), FALSE, %s)",
                (unreceipted_ev, ds, NOW_US + 1),
            )

        # Runner-1 starts SUBMITTING and crashes (does not finalize)
        att1 = begin_anchor_submission(conn, anchor_date=TODAY_UTC, runner_id="runner-1", lease_ttl_us=10_000_000, now_us=NOW_US)
        assert att1.leaf_count == 1  # Only the 1 receipted FILE_INGESTED event!
        assert conn.execute("SELECT anchor_date FROM event_log WHERE event_id = %s", (unreceipted_ev,)).fetchone()[0] is None

        # Runner-2 cannot steal active lease before expiry
        with pytest.raises(StaleLeaseError):
            begin_anchor_submission(conn, anchor_date=TODAY_UTC, runner_id="runner-2", lease_ttl_us=10_000_000, now_us=NOW_US + 5_000_000)

        # After lease expiry, Runner-2 reclaims lease, resets SUBMITTING -> NONE, re-acquires NONE -> SUBMITTING
        att2 = begin_anchor_submission(conn, anchor_date=TODAY_UTC, runner_id="runner-2", lease_ttl_us=10_000_000, now_us=NOW_US + 15_000_000)
        assert att2.rekor_retry_count == 1 and att2.leaf_count == 1

        # Stale Runner-1 wakes up and tries to finalize -> MUST fail closed (StaleLeaseError)!
        with pytest.raises(StaleLeaseError):
            finalize_anchor_submission(conn, store, anchor_date=TODAY_UTC, runner_id="runner-1")

        # Runner-2 finalizes cleanly
        manifest_key = finalize_anchor_submission(conn, store, anchor_date=TODAY_UTC, runner_id="runner-2")
        assert store.exists(manifest_key)
        row = conn.execute("SELECT state, rekor_state, tsa_state, last_known_tree_size, rekor_retry_count FROM merkle_roots WHERE anchor_date = %s", (TODAY_UTC,)).fetchone()
        assert row == ("ANCHORED", "SUBMITTED", "SUBMITTED", 1, 1)

        # Also verify retry cap <= 3 on a separate day
        day2 = "2026-12-20"
        t = NOW_US
        begin_anchor_submission(conn, anchor_date=day2, runner_id="r0", lease_ttl_us=1000, now_us=t)
        for i in range(1, 4):
            t += 2000
            att = begin_anchor_submission(conn, anchor_date=day2, runner_id=f"r{i}", lease_ttl_us=1000, now_us=t)
            assert att.rekor_retry_count == i
        with pytest.raises(RetryLimitExceededError):
            begin_anchor_submission(conn, anchor_date=day2, runner_id="r4", lease_ttl_us=1000, now_us=t + 2000)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# T6_ZERO_COLLATERAL_REVOCATION
# ---------------------------------------------------------------------------

def test_t6_zero_collateral_grant_revocation_mid_pagination() -> None:
    conn, store, broker, _, _ = _fresh_env()
    try:
        ds_enc = str(uuid4())
        create_dataset(conn, store, dataset_id=ds_enc, owner_id=ACCT_OWNER, data_class="A", visibility="granted", privacy_tier="COARSE_INDEX", created_at_us=NOW_US)
        recs = [
            IngestRecordInput(record_id=str(uuid4()), lon=-93.125, lat=42.875, z=300.0 + i, props={"idx": i}, observed_at_us=NOW_US)
            for i in range(6)
        ]
        ingest_records(conn, store, broker, dataset_id=ds_enc, records=recs, created_at_us=NOW_US)

        g1 = str(uuid4())
        g2 = str(uuid4())
        broker.issue_grant(conn, grant_id=g1, dataset_id=ds_enc, grantee_account_id=ACCT_G1, allowed_classes=["A"], created_at_us=NOW_US)
        broker.issue_grant(conn, grant_id=g2, dataset_id=ds_enc, grantee_account_id=ACCT_G2, allowed_classes=["A"], created_at_us=NOW_US)

        # Both G1 and G2 fetch page 1 (limit=2) and hold live pagination cursors
        p1_g1 = query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G1, grant_id=g1, limit=2, now_us=NOW_US)
        p1_g2 = query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G2, grant_id=g2, limit=2, now_us=NOW_US)
        assert len(p1_g1.rows) == 2 and p1_g1.next_cursor is not None
        assert len(p1_g2.rows) == 2 and p1_g2.next_cursor is not None

        # Revoke G1 mid-pagination!
        broker.revoke_grant(conn, dataset_id=ds_enc, grant_id=g1, revoked_at_us=NOW_US + 100)

        # G1's cursor MUST fail immediately (403 GRANT_REVOKED)
        with pytest.raises(GrantAccessError, match="GRANT_REVOKED"):
            query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G1, grant_id=g1, limit=2, cursor=p1_g1.next_cursor, now_us=NOW_US + 200)

        # G2's active cursor MUST finish all remaining pages with ZERO errors and ZERO collateral 409s!
        g2_all = list(p1_g2.rows)
        cur = p1_g2.next_cursor
        while cur is not None:
            pg = query_dataset(conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G2, grant_id=g2, limit=2, cursor=cur, now_us=NOW_US + 200)
            g2_all.extend(pg.rows)
            cur = pg.next_cursor
        assert len(g2_all) == 6
        assert all(r.proof_verified for r in g2_all)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# T7_MULTI_GEN_COMPACTION
# ---------------------------------------------------------------------------

def test_t7_multi_gen_compaction_gc_marker_and_full_file_stop() -> None:
    conn, store, broker, _, _ = _fresh_env()
    try:
        ds = str(uuid4())
        create_dataset(conn, store, dataset_id=ds, owner_id=ACCT_OWNER, data_class="A", visibility="granted", privacy_tier="COARSE_INDEX", created_at_us=NOW_US)

        # Gen 1: ingest 3 small files (2 rows each)
        f1 = ingest_records(conn, store, broker, dataset_id=ds, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=300.0 + i, props={"g": 1, "i": i}, observed_at_us=NOW_US) for i in range(2)], created_at_us=NOW_US)
        f2 = ingest_records(conn, store, broker, dataset_id=ds, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=310.0 + i, props={"g": 1, "i": i}, observed_at_us=NOW_US) for i in range(2)], created_at_us=NOW_US + 1)

        # Compact Gen 1 -> Gen 2 (4 rows)
        c1 = compact_dataset(conn, store, broker, dataset_id=ds, max_rows_per_file=6, now_us=NOW_US + 10)
        assert c1 is not None and c1.row_count == 4

        # Ingest 1 more small file (2 rows), then compact Gen 2 + f3 -> Gen 3 (6 rows == max_rows_per_file)
        f3 = ingest_records(conn, store, broker, dataset_id=ds, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=320.0 + i, props={"g": 2, "i": i}, observed_at_us=NOW_US) for i in range(2)], created_at_us=NOW_US + 20)
        c2 = compact_dataset(conn, store, broker, dataset_id=ds, max_rows_per_file=6, now_us=NOW_US + 30)
        assert c2 is not None and c2.row_count == 6

        # GC purges replaced files once and stamps gc_purged_at_us; second GC run is a 0-op!
        purged_1 = gc_replaced_files(conn, store, dataset_id=ds, now_us=NOW_US + 40)
        assert len(purged_1) == 4  # f1, f2, c1, f3
        purged_2 = gc_replaced_files(conn, store, dataset_id=ds, now_us=NOW_US + 50)
        assert purged_2 == []

        # Original .merkle sidecars MUST survive GC; replaced .parquet blobs MUST be gone
        assert not store.exists(f1.r2_parquet_key) and store.exists(f1.r2_merkle_key)
        assert not store.exists(f2.r2_parquet_key) and store.exists(f2.r2_merkle_key)

        # Ingest another full 6-row file -> 2 full files MUST NOT re-compact forever (P2 #5 stop condition)
        ingest_records(conn, store, broker, dataset_id=ds, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=330.0 + i, props={"g": 3, "i": i}, observed_at_us=NOW_US) for i in range(6)], created_at_us=NOW_US + 60)
        c3 = compact_dataset(conn, store, broker, dataset_id=ds, max_rows_per_file=6, now_us=NOW_US + 70)
        assert c3 is None

        # All 12 records query and verify TBM9 inclusion proofs cleanly
        page = query_dataset(conn, store, broker, dataset_id=ds, caller_account_id=ACCT_OWNER, limit=50, now_us=NOW_US + 80)
        assert len(page.rows) == 12 and all(r.proof_verified for r in page.rows)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# T8_DR_GAME_DAY
# ---------------------------------------------------------------------------

def test_t8_dr_game_day_full_pg_drop_and_worm_rebuild() -> None:
    conn, store, broker, accounts, signing_keys = _fresh_env()
    ds_pub = str(uuid4())
    ds_enc = str(uuid4())
    ds_erased = str(uuid4())
    g_active = str(uuid4())
    g_revoked = str(uuid4())

    try:
        create_dataset(conn, store, dataset_id=ds_pub, owner_id=ACCT_OWNER, data_class="B", visibility="public", privacy_tier="NONE", created_at_us=NOW_US)
        create_dataset(conn, store, dataset_id=ds_enc, owner_id=ACCT_OWNER, data_class="A", visibility="granted", privacy_tier="COARSE_INDEX", created_at_us=NOW_US)
        create_dataset(conn, store, dataset_id=ds_erased, owner_id=ACCT_OWNER, data_class="A", visibility="private", privacy_tier="TILE_ONLY", created_at_us=NOW_US)

        # Populate vis=pub with 2 rounds of compaction (Gen 1 -> Gen 2 -> Gen 3) + GC!
        p1 = ingest_records(conn, store, broker, dataset_id=ds_pub, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=300.0, props={"p": 1}, observed_at_us=NOW_US, coord_epoch_microyr=None)], created_at_us=NOW_US)
        p2 = ingest_records(conn, store, broker, dataset_id=ds_pub, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=301.0, props={"p": 2}, observed_at_us=NOW_US, coord_epoch_microyr=None)], created_at_us=NOW_US + 1)
        pc1 = compact_dataset(conn, store, broker, dataset_id=ds_pub, max_rows_per_file=10, now_us=NOW_US + 2)
        assert pc1 is not None
        p3 = ingest_records(conn, store, broker, dataset_id=ds_pub, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=302.0, props={"p": 3}, observed_at_us=NOW_US, coord_epoch_microyr=None)], created_at_us=NOW_US + 3)
        pc2 = compact_dataset(conn, store, broker, dataset_id=ds_pub, max_rows_per_file=10, now_us=NOW_US + 4)
        assert pc2 is not None
        gc_replaced_files(conn, store, dataset_id=ds_pub, now_us=NOW_US + 5)

        # Populate vis=enc with 2 rounds of compaction + GC + 1 active grant + 1 revoked grant!
        e1 = ingest_records(conn, store, broker, dataset_id=ds_enc, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=400.0, props={"e": 1}, observed_at_us=NOW_US)], created_at_us=NOW_US + 10)
        e2 = ingest_records(conn, store, broker, dataset_id=ds_enc, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=401.0, props={"e": 2}, observed_at_us=NOW_US)], created_at_us=NOW_US + 11)
        ec1 = compact_dataset(conn, store, broker, dataset_id=ds_enc, max_rows_per_file=10, now_us=NOW_US + 12)
        assert ec1 is not None
        e3 = ingest_records(conn, store, broker, dataset_id=ds_enc, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=402.0, props={"e": 3}, observed_at_us=NOW_US)], created_at_us=NOW_US + 13)
        ec2 = compact_dataset(conn, store, broker, dataset_id=ds_enc, max_rows_per_file=10, now_us=NOW_US + 14)
        assert ec2 is not None
        gc_replaced_files(conn, store, dataset_id=ds_enc, now_us=NOW_US + 15)

        broker.issue_grant(conn, grant_id=g_active, dataset_id=ds_enc, grantee_account_id=ACCT_G1, allowed_classes=["A"], created_at_us=NOW_US + 20)
        broker.issue_grant(conn, grant_id=g_revoked, dataset_id=ds_enc, grantee_account_id=ACCT_G2, allowed_classes=["A"], created_at_us=NOW_US + 21)
        broker.revoke_grant(conn, dataset_id=ds_enc, grant_id=g_revoked, revoked_at_us=NOW_US + 22)

        # Populate and cryptographically ERASE ds_erased!
        ingest_records(conn, store, broker, dataset_id=ds_erased, records=[IngestRecordInput(record_id=str(uuid4()), lon=-93.1, lat=42.8, z=500.0, props={"secret": "burn"}, observed_at_us=NOW_US)], created_at_us=NOW_US + 30)
        erase_dataset(conn, store, broker, dataset_id=ds_erased, now_us=NOW_US + 35)
    finally:
        conn.close()

    # =========================================================================
    # DISASTER STRIKES: COMPLETELY DROP AND RECREATE THE POSTGRESQL DATABASE!
    # =========================================================================
    recreate_database(REDTEAM_DB)
    dr_conn = connect(REDTEAM_DB, autocommit=True)
    try:
        apply_migrations(dr_conn)
        summary = rebuild_from_worm(dr_conn, store, accounts=accounts, signing_keys=signing_keys)
        print(f"\n[T8_DR_GAME_DAY] {summary}")

        # 1. Exact counts: 3 datasets (1 erased), 2 grants (1 revoked), 2 live terminal Gen-3 files, 8 superseded Gen-1/2 files, 6 live records
        assert summary.restored_datasets == 3
        assert summary.erased_datasets == 1
        assert summary.restored_grants == 2
        assert summary.revoked_grants == 1
        assert summary.live_files == 2
        assert summary.superseded_files == 8
        assert summary.restored_records == 6

        # 2. ZERO resurrection of Gen 1 / Gen 2 compacted-away originals
        live_fids = {str(r[0]) for r in dr_conn.execute("SELECT file_id FROM parquet_files WHERE state = 'COMMITTED'").fetchall()}
        assert live_fids == {pc2.new_file_id, ec2.new_file_id}

        # 3. 100% of surviving live vis=pub and vis=enc records restore bit-exact and pass TBM9 proof checks
        pub_page = query_dataset(dr_conn, store, broker, dataset_id=ds_pub, caller_account_id=ACCT_OWNER, now_us=NOW_US + 100)
        assert sorted(r.properties["p"] for r in pub_page.rows) == [1, 2, 3]
        assert all(r.proof_verified for r in pub_page.rows)

        enc_page = query_dataset(dr_conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G1, grant_id=g_active, now_us=NOW_US + 100)
        assert sorted(r.properties["e"] for r in enc_page.rows) == [1, 2, 3]
        assert all(r.proof_verified for r in enc_page.rows)

        # 4. Revoked grant REMAINS revoked after full DB rebuild
        with pytest.raises(GrantAccessError, match="GRANT_REVOKED"):
            query_dataset(dr_conn, store, broker, dataset_id=ds_enc, caller_account_id=ACCT_G2, grant_id=g_revoked, now_us=NOW_US + 100)

        # 5. ZERO resurrection of cryptographically erased dataset or its records
        erased_row = dr_conn.execute("SELECT status, physical_cleanup_state, dek_write_fence_gen FROM datasets WHERE dataset_id = %s", (ds_erased,)).fetchone()
        assert erased_row == ("ERASED", "COMPLETE", 2)
        assert dr_conn.execute("SELECT count(*) FROM record_locator WHERE dataset_id = %s", (ds_erased,)).fetchone()[0] == 0
        with pytest.raises(GrantAccessError, match="DATASET_ERASED"):
            query_dataset(dr_conn, store, broker, dataset_id=ds_erased, caller_account_id=ACCT_OWNER, now_us=NOW_US + 100)
    finally:
        dr_conn.close()
