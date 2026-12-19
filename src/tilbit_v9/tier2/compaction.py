"""Tier 2 Multi-Generation ACID Compaction & Terminal-Marker GC (P2 #5)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import psycopg

from tilbit_v9.tier1.crypto import (
    build_row_aad,
    decrypt_row_envelope,
    encrypt_row_envelope,
    jcs_dumps,
)
from tilbit_v9.tier1.merkle import Tbm9Tree, build_l1_leaf_preimage
from tilbit_v9.tier2.key_broker import KeyBroker
from tilbit_v9.tier2.storage import LocalWormObjectStore


@dataclass(frozen=True, slots=True)
class CompactionResult:
    compaction_lock_id: str
    old_file_ids: list[str]
    new_file_id: str
    row_count: int
    file_merkle_root: str


def compact_dataset(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    key_broker: KeyBroker,
    *,
    dataset_id: str,
    max_rows_per_file: int = 50_000,
    signing_kid: str = "kid-1",
    now_us: int | None = None,
) -> CompactionResult | None:
    """Compact eligible under-full COMMITTED files into a single new generation file.

    Skips already-full files (row_count >= max_rows_per_file) so full outputs are
    never re-compacted forever (P2 #5).
    """
    now = int(time.time() * 1_000_000) if now_us is None else now_us
    ds_row = conn.execute(
        "SELECT owner_id, data_class, visibility, privacy_tier, status, dek_write_fence_gen FROM datasets WHERE dataset_id = %s",
        (dataset_id,),
    ).fetchone()
    if ds_row is None or ds_row[4] != "ACTIVE":
        return None
    owner_id, data_class, visibility, privacy_tier, _, wf_gen = (
        str(ds_row[0]), str(ds_row[1]), str(ds_row[2]), str(ds_row[3]), str(ds_row[4]), int(ds_row[5])
    )
    is_enc = visibility in ("private", "granted")

    # Select only under-full COMMITTED files (P2 #5 stop condition)
    candidates = conn.execute(
        """
        SELECT file_id, r2_parquet_key, dek_id, file_nonce_prefix_b64, dim, primary_tile, ym,
               lon_min, lon_max, lat_min, lat_max, row_count
        FROM parquet_files
        WHERE dataset_id = %s AND state = 'COMMITTED' AND row_count < %s
        ORDER BY created_at_us ASC, file_id ASC
        """,
        (dataset_id, max_rows_per_file),
    ).fetchall()
    if len(candidates) < 2:
        return None

    # Pack candidates up to max_rows_per_file
    selected = []
    running_rows = 0
    for c in candidates:
        if selected and running_rows + int(c[11]) > max_rows_per_file:
            break
        selected.append(c)
        running_rows += int(c[11])
    if len(selected) < 2:
        return None

    lock_id = str(uuid4())
    old_file_ids = sorted(str(c[0]) for c in selected)
    new_fid = str(uuid4())
    new_att = str(uuid4())

    with conn.transaction():
        conn.execute(
            """
            INSERT INTO compaction_jobs (compaction_lock_id, dataset_id, old_file_ids, state, lease_expires_at_us, created_at_us, updated_at_us)
            VALUES (%s, %s, %s, 'RUNNING', %s, %s, %s)
            """,
            (lock_id, dataset_id, old_file_ids, now + 900_000_000, now, now),
        )

    # Read all rows (decrypting vis=enc under old DEKs)
    merged_items: list[tuple[dict[str, Any], bytes | None]] = []
    tiles_set: set[str] = set()
    lons_min: list[float] = []
    lons_max: list[float] = []
    lats_min: list[float] = []
    lats_max: list[float] = []

    for c in selected:
        old_fid = str(c[0])
        pq_key = str(c[1])
        old_dek_id = str(c[2]) if c[2] is not None else None
        old_nonce_b64 = str(c[3]) if c[3] is not None else None
        if c[7] is not None:
            lons_min.append(float(c[7]))
            lons_max.append(float(c[8]))
            lats_min.append(float(c[9]))
            lats_max.append(float(c[10]))

        doc = store.get_json(pq_key)
        old_dek_bytes: bytes | None = None
        old_nonce_prefix: bytes | None = None
        if is_enc:
            assert old_dek_id is not None and old_nonce_b64 is not None
            old_dek_bytes = key_broker.unwrap_file_dek(
                conn,
                dataset_id=dataset_id,
                file_id=old_fid,
                dek_id=old_dek_id,
                caller_account_id=owner_id,
                now_us=now,
            )
            old_nonce_prefix = base64.b64decode(old_nonce_b64)

        for row in doc["rows"]:
            tiles_set.add(row["primary_tile"])
            if is_enc:
                assert old_dek_bytes is not None and old_nonce_prefix is not None and old_dek_id is not None
                old_aad = build_row_aad(
                    dek_id=old_dek_id,
                    file_nonce_prefix_64b=old_nonce_prefix,
                    row_index=int(row["row_index"]),
                    file_id=old_fid,
                    dataset_id=dataset_id,
                    record_id=row["record_id"],
                    owner_id=row["owner_id"],
                    data_class=row["data_class"],
                    visibility=row["visibility"],
                    privacy_tier=row["privacy_tier"],
                    observed_at_us=row["observed_at_us"],
                    source_crs=row["source_crs"],
                    coord_epoch_microyr=row["coord_epoch_microyr"],
                    vertical_datum=row["vertical_datum"],
                    transform_pipeline_id=row["transform_pipeline_id"],
                    record_commitment=bytes.fromhex(row["record_commitment"]),
                )
                cbor_pt = decrypt_row_envelope(
                    dek=old_dek_bytes,
                    file_nonce_prefix_64b=old_nonce_prefix,
                    row_index=int(row["row_index"]),
                    encrypted_envelope=base64.b64decode(row["encrypted_envelope_b64"]),
                    aad=old_aad,
                )
                merged_items.append((row, cbor_pt))
            else:
                merged_items.append((row, None))

    # Deterministic sort by record_id for compacted output
    merged_items.sort(key=lambda pair: pair[0]["record_id"])

    new_dek_id: str | None = None
    new_dek_bytes: bytes | None = None
    new_nonce_prefix: bytes | None = None
    r2_key_path: str | None = None
    dr_key_path: str | None = None
    if is_enc:
        new_dek_id = str(uuid4())
        new_dek_bytes = os.urandom(32)
        new_nonce_prefix = os.urandom(8)
        r2_key_path, dr_key_path = key_broker.publish_key(
            conn,
            dataset_id=dataset_id,
            dek_id=new_dek_id,
            dek=new_dek_bytes,
            purpose="parquet_file",
            write_fence_gen=wf_gen,
            file_id=new_fid,
        )

    new_rows: list[dict[str, Any]] = []
    l1_preimages: list[bytes] = []
    receipt_records: list[dict[str, Any]] = []

    for ridx, (old_row, cbor_pt) in enumerate(merged_items):
        new_row = dict(old_row)
        new_row["row_index"] = ridx
        if is_enc:
            assert new_dek_id is not None and new_dek_bytes is not None and new_nonce_prefix is not None and cbor_pt is not None
            new_aad = build_row_aad(
                dek_id=new_dek_id,
                file_nonce_prefix_64b=new_nonce_prefix,
                row_index=ridx,
                file_id=new_fid,
                dataset_id=dataset_id,
                record_id=new_row["record_id"],
                owner_id=new_row["owner_id"],
                data_class=new_row["data_class"],
                visibility=new_row["visibility"],
                privacy_tier=new_row["privacy_tier"],
                observed_at_us=new_row["observed_at_us"],
                source_crs=new_row["source_crs"],
                coord_epoch_microyr=new_row["coord_epoch_microyr"],
                vertical_datum=new_row["vertical_datum"],
                transform_pipeline_id=new_row["transform_pipeline_id"],
                record_commitment=bytes.fromhex(new_row["record_commitment"]),
            )
            new_enc = encrypt_row_envelope(
                dek=new_dek_bytes,
                file_nonce_prefix_64b=new_nonce_prefix,
                row_index=ridx,
                row_cbor=cbor_pt,
                aad=new_aad,
            )
            new_payload_sha = hashlib.sha256(new_enc).digest()
            new_row["encrypted_envelope_b64"] = base64.b64encode(new_enc).decode("ascii")
            new_row["payload_sha256"] = new_payload_sha.hex()
        else:
            new_payload_sha = bytes.fromhex(new_row["payload_sha256"])

        l1_preimages.append(
            build_l1_leaf_preimage(
                record_id=new_row["record_id"],
                producer_sig=None,
                payload_sha256=new_payload_sha,
                plaintext_commitment=bytes.fromhex(new_row["plaintext_commitment"]),
                record_commitment=bytes.fromhex(new_row["record_commitment"]),
                data_class=data_class,
            )
        )
        new_rows.append(new_row)
        receipt_records.append({
            "record_id": new_row["record_id"],
            "row_index": ridx,
            "original_file_id": new_row["original_file_id"],
            "original_leaf_index": int(new_row["original_leaf_index"]),
            "original_payload_sha256": new_row["original_payload_sha256"],
            "record_commitment": new_row["record_commitment"],
            "client_record_id": new_row.get("client_record_id"),
        })

    tree = Tbm9Tree.from_leaf_preimages(l1_preimages)
    merkle_bytes = tree.to_tbm9_bytes()
    file_merkle_root = tree.root.hex()

    dim = str(selected[0][4])
    primary_tile = str(selected[0][5])
    ym = str(selected[0][6])
    vis_tag = "enc" if is_enc else "pub"
    r2_parquet_key = f"data/v9/ds={dataset_id}/class={data_class}/vis={vis_tag}/dim={dim}/geo={primary_tile}/ym={ym}/{new_fid}/{new_att}.parquet"
    r2_merkle_key = f"merkle/v9/ds={dataset_id}/class={data_class}/vis={vis_tag}/dim={dim}/geo={primary_tile}/ym={ym}/{new_fid}/{new_att}.merkle"

    nonce_b64 = base64.b64encode(new_nonce_prefix).decode("ascii") if new_nonce_prefix else None
    file_payload = json.dumps(
        {
            "v": 9,
            "file_id": new_fid,
            "dataset_id": dataset_id,
            "visibility": visibility,
            "privacy_tier": privacy_tier,
            "dek_id": new_dek_id,
            "file_nonce_prefix_b64": nonce_b64,
            "rows": new_rows,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    file_sha256 = hashlib.sha256(file_payload).hexdigest()

    store.put_immutable(r2_parquet_key, file_payload)
    store.put_immutable(r2_merkle_key, merkle_bytes)

    lon_min = min(lons_min) if lons_min else None
    lon_max = max(lons_max) if lons_max else None
    lat_min = min(lats_min) if lats_min else None
    lat_max = max(lats_max) if lats_max else None

    # Write WORM file receipt + WORM compaction receipt
    file_receipt = {
        "v": 9,
        "op": "FILE_COMPACTED_OUTPUT",
        "file_id": new_fid,
        "dataset_id": dataset_id,
        "owner_id": owner_id,
        "attempt_id": new_att,
        "is_original_ingest": False,
        "created_by_compaction_id": lock_id,
        "data_class": data_class,
        "visibility": visibility,
        "privacy_tier": privacy_tier,
        "dim": dim,
        "primary_tile": primary_tile,
        "ym": ym,
        "r2_parquet_key": r2_parquet_key,
        "r2_merkle_key": r2_merkle_key,
        "dek_id": new_dek_id,
        "r2_key_path": r2_key_path,
        "s3_dr_key_path": dr_key_path,
        "write_fence_gen": wf_gen,
        "file_nonce_prefix_b64": nonce_b64,
        "row_count": len(new_rows),
        "byte_size": len(file_payload),
        "file_sha256": file_sha256,
        "file_merkle_root": file_merkle_root,
        "file_receipt_sig_b64": "local-sig-v9",
        "signing_kid": signing_kid,
        "lon_min": lon_min,
        "lon_max": lon_max,
        "lat_min": lat_min,
        "lat_max": lat_max,
        "tiles": sorted(tiles_set),
        "records": receipt_records,
        "created_at_us": now,
    }
    store.put_json_immutable(f"worm/receipts/{dataset_id}/file_{new_fid}.json", file_receipt)

    compact_receipt = {
        "v": 9,
        "op": "FILE_COMPACTED",
        "compaction_lock_id": lock_id,
        "dataset_id": dataset_id,
        "old_file_ids": old_file_ids,
        "new_file_ids": [new_fid],
        "created_at_us": now,
    }
    store.put_json_immutable(f"worm/receipts/{dataset_id}/compact_{lock_id}.json", compact_receipt)

    ev_id = str(uuid4())
    ev_sha = hashlib.sha256(
        jcs_dumps({
            "compaction_lock_id": lock_id,
            "new_files": [{
                "file_id": new_fid,
                "file_merkle_root": file_merkle_root,
                "file_receipt_sig_b64": "local-sig-v9",
                "file_sha256": file_sha256,
            }],
            "old_file_ids": old_file_ids,
        })
    ).hexdigest()

    # Single-transaction ACID compaction commit
    with conn.transaction():
        if is_enc:
            assert new_dek_id is not None and r2_key_path is not None and dr_key_path is not None
            conn.execute(
                """
                INSERT INTO dek_registry (
                  dek_id, dataset_id, file_id, purpose, data_class, write_fence_gen,
                  r2_key_path, s3_dr_key_path, state, created_at_us
                ) VALUES (%s, %s, %s, 'parquet_file', %s, %s, %s, %s, 'ACTIVE', %s)
                """,
                (new_dek_id, dataset_id, new_fid, data_class, wf_gen, r2_key_path, dr_key_path, now),
            )

        conn.execute(
            """
            INSERT INTO parquet_files (
              file_id, dataset_id, owner_id, attempt_id, created_by_compaction_id, is_original_ingest,
              data_class, visibility, privacy_tier, dim, primary_tile, ym,
              r2_parquet_key, r2_merkle_key, dek_id, file_nonce_prefix_b64,
              row_count, byte_size, file_sha256, file_merkle_root, file_receipt_sig_b64,
              signing_kid, lon_min, lon_max, lat_min, lat_max, state,
              worm_receipt_written, s3_dr_mirrored, created_at_us
            ) VALUES (
              %s, %s, %s, %s, %s, FALSE,
              %s, %s, %s, %s, %s, %s,
              %s, %s, %s, %s,
              %s, %s, %s, %s, 'local-sig-v9',
              %s, %s, %s, %s, %s, 'COMMITTED',
              TRUE, TRUE, %s
            )
            """,
            (
                new_fid, dataset_id, owner_id, new_att, lock_id,
                data_class, visibility, privacy_tier, dim, primary_tile, ym,
                r2_parquet_key, r2_merkle_key, new_dek_id, nonce_b64,
                len(new_rows), len(file_payload), file_sha256, file_merkle_root,
                signing_kid, lon_min, lon_max, lat_min, lat_max, now,
            ),
        )

        for t in sorted(tiles_set):
            conn.execute(
                "INSERT INTO parquet_file_tiles (geo_cell_deg, file_id, dataset_id) VALUES (%s, %s, %s)",
                (t, new_fid, dataset_id),
            )

        for rr in receipt_records:
            conn.execute(
                """
                UPDATE record_locator
                SET file_id = %s, row_index = %s, updated_at_us = %s
                WHERE record_id = %s AND dataset_id = %s
                """,
                (new_fid, rr["row_index"], now, rr["record_id"], dataset_id),
            )

        conn.execute(
            """
            UPDATE parquet_files
            SET state = 'COMPACTED_REPLACED',
                replaced_at_us = %s,
                replaced_by_compaction_id = %s
            WHERE dataset_id = %s AND file_id = ANY(%s)
            """,
            (now, lock_id, dataset_id, old_file_ids),
        )
        conn.execute(
            "DELETE FROM parquet_file_tiles WHERE dataset_id = %s AND file_id = ANY(%s)",
            (dataset_id, old_file_ids),
        )
        conn.execute(
            """
            UPDATE compaction_jobs
            SET state = 'COMMITTED', new_file_ids = %s, updated_at_us = %s
            WHERE compaction_lock_id = %s
            """,
            ([new_fid], now, lock_id),
        )
        conn.execute(
            """
            INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, worm_receipt_written, created_at_us)
            VALUES (%s, %s, 'FILE_COMPACTED', %s, %s, TRUE, %s)
            """,
            (ev_id, dataset_id, f"compact:{lock_id}", ev_sha, now),
        )

    return CompactionResult(
        compaction_lock_id=lock_id,
        old_file_ids=old_file_ids,
        new_file_id=new_fid,
        row_count=len(new_rows),
        file_merkle_root=file_merkle_root,
    )


def gc_replaced_files(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    *,
    dataset_id: str,
    now_us: int | None = None,
) -> list[str]:
    """Purge replaced .parquet blobs once and stamp gc_purged_at_us terminal marker (P2 #5).

    Preserves .merkle sidecars forever for historical Level 1 proofs.
    """
    now = int(time.time() * 1_000_000) if now_us is None else now_us
    rows = conn.execute(
        """
        SELECT file_id, r2_parquet_key
        FROM parquet_files
        WHERE dataset_id = %s AND state = 'COMPACTED_REPLACED' AND gc_purged_at_us IS NULL
        ORDER BY file_id
        """,
        (dataset_id,),
    ).fetchall()
    purged_ids: list[str] = []
    for fid_u, pq_key in rows:
        fid = str(fid_u)
        store.delete(str(pq_key))
        with conn.transaction():
            conn.execute(
                "UPDATE parquet_files SET gc_purged_at_us = %s WHERE file_id = %s AND gc_purged_at_us IS NULL",
                (now, fid),
            )
        purged_ids.append(fid)
    return purged_ids
