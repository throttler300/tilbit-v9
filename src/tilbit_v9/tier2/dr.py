"""Tier 2 Disaster Recovery Step 2a -> 2b -> 2c Full PostgreSQL Rebuild from WORM.

Closes Claude R25 P1-3: accepts compaction groups strictly by receipt completeness
(never requiring GC'd Gen 1 / Gen 2 .parquet blobs to exist) and verifies surviving
objects strictly for terminal live_file_ids U original_ingest_files (.merkle).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

import psycopg

from tilbit_v9.tier2.storage import LocalWormObjectStore


class DrVerificationError(RuntimeError):
    """Raised when WORM/object inventory fails DR Step 2c integrity checks."""


@dataclass(frozen=True, slots=True)
class DrRebuildSummary:
    restored_datasets: int
    erased_datasets: int
    restored_grants: int
    revoked_grants: int
    live_files: int
    superseded_files: int
    restored_records: int


def rebuild_from_worm(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    *,
    accounts: Sequence[dict[str, Any]],
    signing_keys: Sequence[dict[str, Any]],
) -> DrRebuildSummary:
    """Rebuild an entire empty PostgreSQL 17 catalog strictly from WORM receipts + object store."""
    # Bootstrap accounts & signing_keys (from catalog-roots snapshot in production)
    with conn.transaction():
        for sk in signing_keys:
            conn.execute(
                """
                INSERT INTO signing_keys (signing_kid, purpose, kms_key_arn, spki_der_b64, active, created_at_us)
                VALUES (%s, %s, %s, %s, TRUE, %s)
                ON CONFLICT (signing_kid) DO NOTHING
                """,
                (sk["signing_kid"], sk["purpose"], sk["kms_key_arn"], sk["spki_der_b64"], sk["created_at_us"]),
            )
        for acct in accounts:
            conn.execute(
                """
                INSERT INTO accounts (account_id, tier, daily_upload_bytes_cap, quota_day_utc, created_at_us)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (account_id) DO NOTHING
                """,
                (acct["account_id"], acct["tier"], acct["daily_upload_bytes_cap"], acct["quota_day_utc"], acct["created_at_us"]),
            )

    # ------------------------------------------------------------------
    # Step 2a: Restore Datasets & Apply WORM Erasure Tombstones
    # ------------------------------------------------------------------
    erased_ds: set[str] = set()
    dataset_ids: list[str] = []
    for key in store.list_prefix("datasets/"):
        if not key.endswith("/marker.json"):
            continue
        m = store.get_json(key)
        ds_id = m["dataset_id"]
        dataset_ids.append(ds_id)
        tomb_key = f"worm/tombstones/{ds_id}.json"
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO datasets (
                  dataset_id, owner_id, data_class, visibility, privacy_tier,
                  datasets_marker_written, created_at_us
                ) VALUES (%s, %s, %s, %s, %s, TRUE, %s)
                """,
                (ds_id, m["owner_id"], m["data_class"], m["visibility"], m["privacy_tier"], m["created_at_us"]),
            )
            conn.execute("INSERT INTO dataset_counters (dataset_id) VALUES (%s)", (ds_id,))
            if store.exists(tomb_key):
                tomb = store.get_json(tomb_key)
                erased_ds.add(ds_id)
                # Respect monotonic trigger: ACTIVE -> ERASING (bump gen) -> ERASED
                conn.execute(
                    """
                    UPDATE datasets
                    SET status = 'ERASING',
                        dek_write_fence_gen = %s,
                        physical_cleanup_state = 'PENDING'
                    WHERE dataset_id = %s
                    """,
                    (int(tomb["new_dek_write_fence_gen"]), ds_id),
                )
                conn.execute(
                    """
                    UPDATE datasets
                    SET status = 'ERASED', physical_cleanup_state = 'COMPLETE'
                    WHERE dataset_id = %s
                    """,
                    (ds_id,),
                )

    # ------------------------------------------------------------------
    # Step 2b: Restore Grants & Apply WORM Revocation Ledger
    # ------------------------------------------------------------------
    restored_grants = 0
    revoked_grants = 0
    for key in store.list_prefix("worm/grants/"):
        g = store.get_json(key)
        ds_id = g["dataset_id"]
        if ds_id in erased_ds:
            continue
        gid = g["grant_id"]
        bw, bs, be, bn = g["bbox"]
        rev_key = f"worm/revocations/{ds_id}/{gid}.json"
        rev_at = store.get_json(rev_key)["created_at_us"] if store.exists(rev_key) else None
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO grants (
                  grant_id, dataset_id, grantee_account_id, allowed_classes,
                  bbox_w, bbox_s, bbox_e, bbox_n, expires_at_us, revoked_at_us, created_at_us
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    gid, ds_id, g["grantee_account_id"], g["allowed_classes"],
                    bw, bs, be, bn, g["expires_at_us"], rev_at, g["created_at_us"],
                ),
            )
        restored_grants += 1
        if rev_at is not None:
            revoked_grants += 1

    # ------------------------------------------------------------------
    # Step 2c: Receipt-Completeness Compaction Replay (Claude R25 P1-3)
    # ------------------------------------------------------------------
    total_live_files = 0
    total_superseded_files = 0
    total_records = 0

    for ds_id in dataset_ids:
        if ds_id in erased_ds:
            # ZERO resurrection of cryptographically erased data!
            continue

        file_receipts: dict[str, dict[str, Any]] = {}
        compaction_receipts: list[dict[str, Any]] = []
        for rkey in store.list_prefix(f"worm/receipts/{ds_id}/"):
            doc = store.get_json(rkey)
            if doc.get("op") == "FILE_COMPACTED":
                compaction_receipts.append(doc)
            elif "file_id" in doc:
                file_receipts[doc["file_id"]] = doc

        # Accept compaction groups strictly by receipt completeness (NOT object existence of GC'd files!)
        superseded_by: dict[str, tuple[str, int]] = {}
        for comp in compaction_receipts:
            old_ids = comp["old_file_ids"]
            new_ids = comp["new_file_ids"]
            if all(fid in file_receipts for fid in old_ids) and all(fid in file_receipts for fid in new_ids):
                for old_fid in old_ids:
                    superseded_by[old_fid] = (comp["compaction_lock_id"], int(comp["created_at_us"]))

        live_file_ids = {fid for fid in file_receipts if fid not in superseded_by}
        original_ingest_ids = {fid for fid, r in file_receipts.items() if r["is_original_ingest"]}

        # Verify surviving objects strictly for terminal live_file_ids (data + merkle)
        # and original_ingest_files (merkle only — GC'd Gen 1/2 .parquet blobs are NOT required!)
        for fid in live_file_ids:
            r = file_receipts[fid]
            if not store.exists(r["r2_parquet_key"]):
                raise DrVerificationError(f"Missing live .parquet object for {fid}: {r['r2_parquet_key']}")
            if not store.exists(r["r2_merkle_key"]):
                raise DrVerificationError(f"Missing live .merkle object for {fid}: {r['r2_merkle_key']}")
        for fid in original_ingest_ids:
            r = file_receipts[fid]
            if not store.exists(r["r2_merkle_key"]):
                raise DrVerificationError(f"Missing original .merkle object for {fid}: {r['r2_merkle_key']}")

        # Restore into PG17 atomically
        with conn.transaction():
            # Insert all files (originals first so record_locator.original_file_id FK is satisfied)
            ordered_fids = sorted(file_receipts.keys(), key=lambda f: (0 if file_receipts[f]["is_original_ingest"] else 1, file_receipts[f]["created_at_us"], f))
            for fid in ordered_fids:
                r = file_receipts[fid]
                is_live = fid in live_file_ids
                state = "COMMITTED" if is_live else "COMPACTED_REPLACED"
                rep_cid, rep_at = superseded_by.get(fid, (None, None))
                gc_at = rep_at if (not is_live and not store.exists(r["r2_parquet_key"])) else None

                if r["dek_id"] is not None:
                    dek_state = "ACTIVE" if is_live else "ARCHIVED"
                    conn.execute(
                        """
                        INSERT INTO dek_registry (
                          dek_id, dataset_id, file_id, purpose, data_class, write_fence_gen,
                          r2_key_path, s3_dr_key_path, state, created_at_us
                        ) VALUES (%s, %s, %s, 'parquet_file', %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            r["dek_id"], ds_id, fid, r["data_class"], r["write_fence_gen"],
                            r["r2_key_path"], r["s3_dr_key_path"], dek_state, r["created_at_us"],
                        ),
                    )

                conn.execute(
                    """
                    INSERT INTO parquet_files (
                      file_id, dataset_id, owner_id, attempt_id, created_by_compaction_id, is_original_ingest,
                      data_class, visibility, privacy_tier, dim, primary_tile, ym,
                      r2_parquet_key, r2_merkle_key, dek_id, file_nonce_prefix_b64,
                      row_count, byte_size, file_sha256, file_merkle_root, file_receipt_sig_b64,
                      signing_kid, lon_min, lon_max, lat_min, lat_max, state,
                      replaced_at_us, replaced_by_compaction_id, gc_purged_at_us,
                      worm_receipt_written, s3_dr_mirrored, created_at_us
                    ) VALUES (
                      %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, %s,
                      %s, %s, %s, %s, %s,
                      %s, %s, %s, %s, %s, %s,
                      %s, %s, %s,
                      TRUE, TRUE, %s
                    )
                    """,
                    (
                        fid, ds_id, r["owner_id"], r["attempt_id"], r["created_by_compaction_id"], r["is_original_ingest"],
                        r["data_class"], r["visibility"], r["privacy_tier"], r["dim"], r["primary_tile"], r["ym"],
                        r["r2_parquet_key"], r["r2_merkle_key"], r["dek_id"], r["file_nonce_prefix_b64"],
                        r["row_count"], r["byte_size"], r["file_sha256"], r["file_merkle_root"], r["file_receipt_sig_b64"],
                        r["signing_kid"], r["lon_min"], r["lon_max"], r["lat_min"], r["lat_max"], state,
                        rep_at, rep_cid, gc_at, r["created_at_us"],
                    ),
                )

                if is_live:
                    for t in r["tiles"]:
                        conn.execute(
                            "INSERT INTO parquet_file_tiles (geo_cell_deg, file_id, dataset_id) VALUES (%s, %s, %s)",
                            (t, fid, ds_id),
                        )
                    for rr in r["records"]:
                        conn.execute(
                            """
                            INSERT INTO record_locator (
                              record_id, dataset_id, client_record_id, file_id, row_index,
                              original_file_id, original_leaf_index, original_payload_sha256,
                              record_commitment, updated_at_us
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                rr["record_id"], ds_id, rr["client_record_id"], fid, rr["row_index"],
                                rr["original_file_id"], rr["original_leaf_index"],
                                rr["original_payload_sha256"], rr["record_commitment"], r["created_at_us"],
                            ),
                        )
                        conn.execute(
                            "INSERT INTO record_status (record_id, dataset_id, updated_at_us) VALUES (%s, %s, %s)",
                            (rr["record_id"], ds_id, r["created_at_us"]),
                        )
                        total_records += 1

        total_live_files += len(live_file_ids)
        total_superseded_files += len(superseded_by)

    return DrRebuildSummary(
        restored_datasets=len(dataset_ids),
        erased_datasets=len(erased_ds),
        restored_grants=restored_grants,
        revoked_grants=revoked_grants,
        live_files=total_live_files,
        superseded_files=total_superseded_files,
        restored_records=total_records,
    )
