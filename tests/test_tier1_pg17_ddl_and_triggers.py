"""Live PostgreSQL 17 + PostGIS DDL, 5 Triggers, Metering Partitions & 2-Session Concurrency Gate."""

from __future__ import annotations

import threading
import time
import psycopg
import pytest

from tilbit_v9.tier1.db import apply_migrations, connect, list_applied_migrations, recreate_database

TEST_DB = "tilbit_v9_core_test"
NOW_US = 1766016000000000
TODAY_UTC = "2026-12-19"

ACCT_OWNER = "01941234-5678-7000-8000-000000000001"
ACCT_GRANTEE = "01941234-5678-7000-8000-000000000002"
DS_PUB = "01941234-5678-7000-8000-000000000010"
DS_PRIV = "01941234-5678-7000-8000-000000000011"
DS_GRANTED = "01941234-5678-7000-8000-000000000012"
FILE_PUB = "01941234-5678-7000-8000-000000000020"
FILE_ENC = "01941234-5678-7000-8000-000000000021"
ATTEMPT_1 = "01941234-5678-7000-8000-000000000030"
DEK_ENC = "01941234-5678-7000-8000-000000000040"
DEK_ANN = "01941234-5678-7000-8000-000000000041"
GRANT_1 = "01941234-5678-7000-8000-000000000050"
REC_PUB = "01941234-5678-7000-8000-000000000060"
EV_PUB = "01941234-5678-7000-8000-000000000070"
EV_ENC = "01941234-5678-7000-8000-000000000071"


@pytest.fixture(scope="module")
def pg_conn() -> psycopg.Connection:
    recreate_database(TEST_DB)
    conn = connect(TEST_DB, autocommit=True)
    applied = apply_migrations(conn)
    assert applied == [
        "001_tier1_core_ddl.sql",
        "002_tier2_operational_ddl.sql",
        "003_initial_metering_partitions.sql",
        "004_tier2_p2_operational_columns.sql",
        "005_billing_guard.sql",
        "006_phase1_lean_launch_protocol.sql",
        "007_phase1_growth_expansion.sql",
    ]
    assert list(list_applied_migrations(conn)) == applied

    # Seed signing_keys, accounts, and 3 datasets (public, private, granted)
    with conn.transaction():
        conn.execute(
            """
            INSERT INTO signing_keys (signing_kid, purpose, kms_key_arn, spki_der_b64, active, created_at_us)
            VALUES ('kid-1', 'file_receipt', 'arn:aws:kms:us-east-1:000000000000:key/test', 'AAAA', TRUE, %s)
            """,
            (NOW_US,),
        )
        for aid in (ACCT_OWNER, ACCT_GRANTEE):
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
            VALUES
              (%s, %s, 'B', 'public', 'NONE', %s),
              (%s, %s, 'A', 'private', 'TILE_ONLY', %s),
              (%s, %s, 'A', 'granted', 'COARSE_INDEX', %s)
            """,
            (DS_PUB, ACCT_OWNER, NOW_US, DS_PRIV, ACCT_OWNER, NOW_US, DS_GRANTED, ACCT_OWNER, NOW_US),
        )
        conn.execute(
            """
            INSERT INTO dek_registry (dek_id, dataset_id, file_id, purpose, data_class, write_fence_gen, r2_key_path, s3_dr_key_path, state, created_at_us)
            VALUES
              (%s, %s, %s, 'parquet_file', 'A', 1, 'r2://k/1', 's3://k/1', 'ACTIVE', %s),
              (%s, %s, NULL, 'annotation_archive', 'A', 1, 'r2://k/2', 's3://k/2', 'ACTIVE', %s)
            """,
            (DEK_ENC, DS_GRANTED, FILE_ENC, NOW_US, DEK_ANN, DS_GRANTED, NOW_US),
        )
        conn.execute(
            """
            INSERT INTO parquet_files (
              file_id, dataset_id, owner_id, attempt_id, is_original_ingest,
              data_class, visibility, privacy_tier, dim, primary_tile, ym,
              r2_parquet_key, r2_merkle_key, row_count, byte_size,
              file_sha256, file_merkle_root, file_receipt_sig_b64, signing_kid,
              lon_min, lon_max, lat_min, lat_max, state, created_at_us
            ) VALUES (
              %s, %s, %s, %s, TRUE,
              'B', 'public', 'NONE', '3d', 'T360_180', '2026-12',
              'r2://d/pub1.parquet', 'r2://d/pub1.merkle', 2, 1024,
              repeat('a', 64), repeat('b', 64), 'sig', 'kid-1',
              0.0, 0.5, 0.0, 0.5, 'COMMITTED', %s
            )
            """,
            (FILE_PUB, DS_PUB, ACCT_OWNER, ATTEMPT_1, NOW_US),
        )
        conn.execute(
            """
            INSERT INTO parquet_files (
              file_id, dataset_id, owner_id, attempt_id, is_original_ingest,
              data_class, visibility, privacy_tier, dim, primary_tile, ym,
              r2_parquet_key, r2_merkle_key, dek_id, file_nonce_prefix_b64,
              row_count, byte_size, file_sha256, file_merkle_root, file_receipt_sig_b64,
              signing_kid, lon_min, lon_max, lat_min, lat_max, state, created_at_us
            ) VALUES (
              %s, %s, %s, %s, TRUE,
              'A', 'granted', 'COARSE_INDEX', '3d', 'T360_180', '2026-12',
              'r2://d/enc1.parquet', 'r2://d/enc1.merkle', %s, 'AQIDBAUGBwg=',
              2, 1024, repeat('a', 64), repeat('b', 64), 'sig',
              'kid-1', 0.0, 0.5, 0.0, 0.5, 'COMMITTED', %s
            )
            """,
            (FILE_ENC, DS_GRANTED, ACCT_OWNER, ATTEMPT_1, DEK_ENC, NOW_US),
        )
    yield conn
    conn.close()


def test_schema_and_extensions_loaded(pg_conn: psycopg.Connection) -> None:
    row = pg_conn.execute("SELECT PostGIS_Version()").fetchone()
    assert row is not None and row[0].startswith("3.5")
    tables = pg_conn.execute(
        """
        SELECT table_schema || '.' || table_name
        FROM information_schema.tables
        WHERE table_schema IN ('public', 'metering') AND table_type = 'BASE TABLE'
        """
    ).fetchall()
    table_set = {r[0] for r in tables}
    for must_have in (
        "public.datasets", "public.parquet_files", "public.grants", "public.dek_registry",
        "public.record_locator", "public.event_log", "public.event_annotations",
        "metering.usage_meter", "metering.usage_meter_2026_12", "metering.usage_meter_2027_01",
    ):
        assert must_have in table_set


def test_trigger_1_datasets_immutable(pg_conn: psycopg.Connection) -> None:
    with pytest.raises(psycopg.errors.RaiseException, match="immutable"):
        with pg_conn.transaction():
            pg_conn.execute("UPDATE datasets SET visibility = 'private' WHERE dataset_id = %s", (DS_PUB,))

    with pytest.raises(psycopg.errors.RaiseException, match="strictly increment"):
        with pg_conn.transaction():
            pg_conn.execute("UPDATE datasets SET status = 'ERASING' WHERE dataset_id = %s", (DS_PRIV,))

    with pytest.raises(psycopg.errors.RaiseException, match="strictly monotonic"):
        with pg_conn.transaction():
            pg_conn.execute(
                "UPDATE datasets SET status = 'ERASED', dek_write_fence_gen = 2 WHERE dataset_id = %s",
                (DS_PRIV,),
            )

    with pg_conn.transaction():
        pg_conn.execute(
            "UPDATE datasets SET status = 'ERASING', dek_write_fence_gen = dek_write_fence_gen + 1, physical_cleanup_state = 'PENDING' WHERE dataset_id = %s",
            (DS_PRIV,),
        )
        pg_conn.execute(
            "UPDATE datasets SET status = 'ERASED', physical_cleanup_state = 'COMPLETE' WHERE dataset_id = %s",
            (DS_PRIV,),
        )

    with pytest.raises(psycopg.errors.RaiseException, match="strictly monotonic"):
        with pg_conn.transaction():
            pg_conn.execute("UPDATE datasets SET status = 'ACTIVE' WHERE dataset_id = %s", (DS_PRIV,))


def test_trigger_2_grants_vis(pg_conn: psycopg.Connection) -> None:
    with pytest.raises(psycopg.errors.RaiseException, match="visibility = granted"):
        with pg_conn.transaction():
            pg_conn.execute(
                """
                INSERT INTO grants (grant_id, dataset_id, grantee_account_id, allowed_classes, bbox_w, bbox_s, bbox_e, bbox_n, created_at_us)
                VALUES (%s, %s, %s, ARRAY['B'], -10, -10, 10, 10, %s)
                """,
                ("01941234-5678-7000-8000-000000000051", DS_PUB, ACCT_GRANTEE, NOW_US),
            )
    with pg_conn.transaction():
        pg_conn.execute(
            """
            INSERT INTO grants (grant_id, dataset_id, grantee_account_id, allowed_classes, bbox_w, bbox_s, bbox_e, bbox_n, created_at_us)
            VALUES (%s, %s, %s, ARRAY['A'], -10, -10, 10, 10, %s)
            """,
            (GRANT_1, DS_GRANTED, ACCT_GRANTEE, NOW_US),
        )
        pg_conn.execute("UPDATE grants SET revoked_at_us = %s WHERE grant_id = %s", (NOW_US + 1, GRANT_1))

    with pytest.raises(psycopg.errors.RaiseException, match="cannot be cleared"):
        with pg_conn.transaction():
            pg_conn.execute("UPDATE grants SET revoked_at_us = NULL WHERE grant_id = %s", (GRANT_1,))


def test_trigger_3_dek_dataset_encrypted(pg_conn: psycopg.Connection) -> None:
    with pytest.raises(psycopg.errors.RaiseException, match="public datasets have zero DEKs"):
        with pg_conn.transaction():
            pg_conn.execute(
                """
                INSERT INTO dek_registry (dek_id, dataset_id, file_id, purpose, data_class, write_fence_gen, r2_key_path, s3_dr_key_path, state, created_at_us)
                VALUES (%s, %s, NULL, 'annotation_archive', 'B', 1, 'r2://k/bad', 's3://k/bad', 'ACTIVE', %s)
                """,
                ("01941234-5678-7000-8000-000000000049", DS_PUB, NOW_US),
            )


def test_trigger_4_rl_row_index_bounds(pg_conn: psycopg.Connection) -> None:
    with pg_conn.transaction():
        pg_conn.execute(
            """
            INSERT INTO record_locator (
              record_id, dataset_id, file_id, row_index, original_file_id, original_leaf_index,
              original_payload_sha256, record_commitment, updated_at_us
            ) VALUES (%s, %s, %s, 1, %s, 1, repeat('c', 64), repeat('e', 64), %s)
            """,
            (REC_PUB, DS_PUB, FILE_PUB, FILE_PUB, NOW_US),
        )

    with pytest.raises(psycopg.errors.RaiseException, match="row_index"):
        with pg_conn.transaction():
            pg_conn.execute(
                """
                INSERT INTO record_locator (
                  record_id, dataset_id, file_id, row_index, original_file_id, original_leaf_index,
                  original_payload_sha256, record_commitment, updated_at_us
                ) VALUES (%s, %s, %s, 2, %s, 0, repeat('c', 64), repeat('e', 64), %s)
                """,
                ("01941234-5678-7000-8000-000000000061", DS_PUB, FILE_PUB, FILE_PUB, NOW_US),
            )


def test_trigger_5_event_annotations_vis_match(pg_conn: psycopg.Connection) -> None:
    with pg_conn.transaction():
        pg_conn.execute(
            """
            INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, created_at_us)
            VALUES
              (%s, %s, 'RECORD_DISPUTED', 'ev-pub-1', repeat('f', 64), %s),
              (%s, %s, 'RECORD_DISPUTED', 'ev-enc-1', repeat('f', 64), %s)
            """,
            (EV_PUB, DS_PUB, NOW_US, EV_ENC, DS_GRANTED, NOW_US),
        )
    with pg_conn.transaction():
        pg_conn.execute(
            """
            INSERT INTO event_annotations (event_id, dataset_id, annotation_sha256, dek_id, plaintext_json, s3_dr_mirror_key, created_at_us)
            VALUES (%s, %s, repeat('1', 64), NULL, '{"note":"ok"}', 's3://dr/a1.json', %s)
            """,
            (EV_PUB, DS_PUB, NOW_US),
        )
    with pytest.raises(psycopg.errors.RaiseException, match="encrypted dataset event_annotations"):
        with pg_conn.transaction():
            pg_conn.execute(
                """
                INSERT INTO event_annotations (event_id, dataset_id, annotation_sha256, dek_id, plaintext_json, s3_dr_mirror_key, created_at_us)
                VALUES (%s, %s, repeat('1', 64), NULL, '{"note":"bad"}', 's3://dr/a2.enc', %s)
                """,
                (EV_ENC, DS_GRANTED, NOW_US),
            )
    with pg_conn.transaction():
        pg_conn.execute(
            """
            INSERT INTO event_annotations (event_id, dataset_id, annotation_sha256, dek_id, encrypted_envelope, s3_dr_mirror_key, created_at_us)
            VALUES (%s, %s, repeat('1', 64), %s, decode('deadbeef', 'hex'), 's3://dr/a2.enc', %s)
            """,
            (EV_ENC, DS_GRANTED, DEK_ANN, NOW_US),
        )


def test_metering_partition_routing(pg_conn: psycopg.Connection) -> None:
    with pg_conn.transaction():
        pg_conn.execute(
            """
            INSERT INTO metering.usage_meter (account_id, dataset_id, op_type, units, day_utc, created_at_us)
            VALUES
              (%s, %s, 'QUERY_ROWS', 42, '2026-12-19', %s),
              (%s, %s, 'INGEST_BYTES', 4096, '2027-01-15', %s)
            """,
            (ACCT_OWNER, DS_PUB, NOW_US, ACCT_OWNER, DS_PUB, NOW_US),
        )
    c_dec = pg_conn.execute("SELECT count(*) FROM metering.usage_meter_2026_12").fetchone()[0]
    c_jan = pg_conn.execute("SELECT count(*) FROM metering.usage_meter_2027_01").fetchone()[0]
    c_def = pg_conn.execute("SELECT count(*) FROM metering.usage_meter_default").fetchone()[0]
    assert c_dec == 1 and c_jan == 1 and c_def == 0


def test_live_2session_concurrency_vis_pub_and_vis_enc_vs_erase_step0(pg_conn: psycopg.Connection) -> None:
    """Prove /erase Step 0 (FOR NO KEY UPDATE) completes < 500 ms with zero deadlock
    while concurrent vis=pub and vis=enc commit transactions are open.
    """
    ds_pub_c = "01941234-5678-7000-8000-000000000901"
    ds_enc_c = "01941234-5678-7000-8000-000000000902"
    with pg_conn.transaction():
        pg_conn.execute(
            """
            INSERT INTO datasets (dataset_id, owner_id, data_class, visibility, privacy_tier, created_at_us)
            VALUES
              (%s, %s, 'B', 'public', 'NONE', %s),
              (%s, %s, 'A', 'granted', 'COARSE_INDEX', %s)
            """,
            (ds_pub_c, ACCT_OWNER, NOW_US, ds_enc_c, ACCT_OWNER, NOW_US),
        )

    def _run_concurrency_case(ds_id: str, is_enc: bool) -> float:
        ready = threading.Event()
        release = threading.Event()
        errors: list[BaseException] = []

        def session_a() -> None:
            try:
                with connect(TEST_DB) as conn_a:
                    with conn_a.transaction():
                        if is_enc:
                            dek_id = "01941234-5678-7000-8000-000000000911"
                            ev_id = "01941234-5678-7000-8000-000000000912"
                            conn_a.execute(
                                """
                                INSERT INTO dek_registry (dek_id, dataset_id, file_id, purpose, data_class, write_fence_gen, r2_key_path, s3_dr_key_path, state, created_at_us)
                                VALUES (%s, %s, NULL, 'annotation_archive', 'A', 1, 'r2://k/conc', 's3://k/conc', 'ACTIVE', %s)
                                """,
                                (dek_id, ds_id, NOW_US),
                            )
                            conn_a.execute(
                                "INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, created_at_us) VALUES (%s, %s, 'RECORD_DISPUTED', 'conc-enc-ev', repeat('a', 64), %s)",
                                (ev_id, ds_id, NOW_US),
                            )
                            conn_a.execute(
                                "INSERT INTO event_annotations (event_id, dataset_id, annotation_sha256, dek_id, encrypted_envelope, s3_dr_mirror_key, created_at_us) VALUES (%s, %s, repeat('1', 64), %s, decode('beef', 'hex'), 's3://dr/c.enc', %s)",
                                (ev_id, ds_id, dek_id, NOW_US),
                            )
                        else:
                            ev_id = "01941234-5678-7000-8000-000000000922"
                            conn_a.execute(
                                "INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, created_at_us) VALUES (%s, %s, 'RECORD_DISPUTED', 'conc-pub-ev', repeat('a', 64), %s)",
                                (ev_id, ds_id, NOW_US),
                            )
                            conn_a.execute(
                                """INSERT INTO event_annotations (event_id, dataset_id, annotation_sha256, dek_id, plaintext_json, s3_dr_mirror_key, created_at_us) VALUES (%s, %s, repeat('1', 64), NULL, '{"ok":1}', 's3://dr/c.json', %s)""",
                                (ev_id, ds_id, NOW_US),
                            )
                        ready.set()
                        release.wait(timeout=5.0)
            except BaseException as exc:
                errors.append(exc)
                ready.set()

        t = threading.Thread(target=session_a, daemon=True)
        t.start()
        assert ready.wait(timeout=5.0)

        t0 = time.perf_counter()
        with connect(TEST_DB) as conn_b:
            conn_b.execute("SET lock_timeout = '500ms'")
            with conn_b.transaction():
                conn_b.execute("SELECT 1 FROM datasets WHERE dataset_id = %s FOR NO KEY UPDATE", (ds_id,))
                conn_b.execute(
                    "UPDATE datasets SET status = 'ERASING', dek_write_fence_gen = dek_write_fence_gen + 1 WHERE dataset_id = %s",
                    (ds_id,),
                )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        release.set()
        t.join(timeout=5.0)
        assert not errors, f"Session A raised: {errors}"
        return elapsed_ms

    pub_ms = _run_concurrency_case(ds_pub_c, is_enc=False)
    enc_ms = _run_concurrency_case(ds_enc_c, is_enc=True)
    print(f"\n[CONCURRENCY] vis=pub /erase Step 0: {pub_ms:.2f} ms | vis=enc /erase Step 0: {enc_ms:.2f} ms")
    assert pub_ms < 500.0
    assert enc_ms < 500.0
