"""Tier 2 Unified Single-Path Ingest Pipeline (vis=pub and vis=enc).

Executes real Tier 1 geodesy, canonical CBOR, TB9S staging encryption, AES-256-GCM
row encryption, TBM9 Level 1 Merkle sidecars, WORM commit receipts, and live PG17 commits.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence
from uuid import uuid4

import psycopg

from tilbit_v9.tier1.crypto import (
    build_row_aad,
    compute_canonical_geom_commitment,
    compute_plaintext_commitment,
    compute_record_commitment,
    encode_row_cbor,
    encrypt_row_envelope,
    jcs_dumps,
    tb9s_decrypt_stream,
    tb9s_encrypt_stream,
)
from tilbit_v9.tier1.geodesy import (
    encode_morton_114,
    encode_point_wkb,
    geodetic_to_ecef,
    tile_id,
    transform_point_to_itrf2020,
    validate_data_class,
)
from tilbit_v9.tier1.merkle import Tbm9Tree, build_l1_leaf_preimage
from tilbit_v9.tier2.key_broker import KeyBroker
from tilbit_v9.tier2.storage import LocalWormObjectStore


@dataclass(frozen=True, slots=True)
class IngestRecordInput:
    record_id: str
    lon: float
    lat: float
    z: float | None
    props: dict[str, Any]
    observed_at_us: int
    source_crs: str = "EPSG:9989"
    vertical_datum: str = "ELLIPSOID_GRS80"
    coord_epoch_microyr: int | None = 2_020_000_000
    horizontal_accuracy_um: int | None = None
    vertical_accuracy_um: int | None = None
    sensor_grade: str = "RTK_GNSS"
    client_record_id: str | None = None


@dataclass(frozen=True, slots=True)
class IngestCommitResult:
    file_id: str
    attempt_id: str
    dek_id: str | None
    row_count: int
    file_merkle_root: str
    r2_parquet_key: str
    r2_merkle_key: str
    worm_receipt_key: str


def create_dataset(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    *,
    dataset_id: str,
    owner_id: str,
    data_class: str,
    visibility: str,
    privacy_tier: str,
    created_at_us: int | None = None,
) -> dict[str, Any]:
    dc = validate_data_class(data_class)  # Rejects Class C immediately
    now = int(time.time() * 1_000_000) if created_at_us is None else created_at_us
    marker = {
        "v": 9,
        "dataset_id": dataset_id,
        "owner_id": owner_id,
        "data_class": dc,
        "visibility": visibility,
        "privacy_tier": privacy_tier,
        "created_at_us": now,
    }
    store.put_json_immutable(f"datasets/{dataset_id}/marker.json", marker)
    with conn.transaction():
        conn.execute(
            """
            INSERT INTO datasets (
              dataset_id, owner_id, data_class, visibility, privacy_tier,
              datasets_marker_written, created_at_us
            ) VALUES (%s, %s, %s, %s, %s, TRUE, %s)
            """,
            (dataset_id, owner_id, dc, visibility, privacy_tier, now),
        )
        conn.execute(
            "INSERT INTO dataset_counters (dataset_id) VALUES (%s) ON CONFLICT DO NOTHING",
            (dataset_id,),
        )
    return marker


def ingest_records(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    key_broker: KeyBroker,
    *,
    dataset_id: str,
    records: Sequence[IngestRecordInput],
    signing_kid: str = "kid-1",
    transform_pipeline_id: str = "tb9-xform-v9-local",
    file_id: str | None = None,
    attempt_id: str | None = None,
    created_at_us: int | None = None,
) -> IngestCommitResult:
    if not records:
        raise ValueError("Cannot ingest empty record batch")

    ds_row = conn.execute(
        """
        SELECT owner_id, data_class, visibility, privacy_tier, status, dek_write_fence_gen
        FROM datasets WHERE dataset_id = %s
        """,
        (dataset_id,),
    ).fetchone()
    if ds_row is None:
        raise ValueError(f"Dataset {dataset_id} not found")
    owner_id, data_class, visibility, privacy_tier, status, wf_gen = (
        str(ds_row[0]), str(ds_row[1]), str(ds_row[2]), str(ds_row[3]), str(ds_row[4]), int(ds_row[5])
    )
    if status != "ACTIVE":
        raise PermissionError(f"Dataset {dataset_id} is in status={status}")

    now = int(time.time() * 1_000_000) if created_at_us is None else created_at_us
    fid = str(uuid4()) if file_id is None else file_id
    att_id = str(uuid4()) if attempt_id is None else attempt_id
    upload_id = str(uuid4())
    is_enc = visibility in ("private", "granted")
    dim = "3d" if records[0].vertical_datum != "NONE_2D" else "2d"

    staging_key = f"staging/{dataset_id}/{upload_id}/{att_id}.{'enc' if is_enc else 'pub'}"
    staging_dek = os.urandom(32) if is_enc else None

    try:
        # Stage payload (vis=enc uses real TB9S chunked AES-256-GCM framing)
        raw_stage_input = json.dumps(
            [{"record_id": r.record_id, "props": r.props} for r in records]
        ).encode("utf-8")
        if is_enc:
            assert staging_dek is not None
            framed = tb9s_encrypt_stream(
                raw_stage_input,
                staging_dek=staging_dek,
                dataset_id=dataset_id,
                upload_id=upload_id,
                staging_attempt_id=att_id,
            )
            store.put_mutable(staging_key, framed)
            # Worker reads and decrypts TB9S stream before row processing
            _ = tb9s_decrypt_stream(
                store.get(staging_key),
                staging_dek=staging_dek,
                dataset_id=dataset_id,
                upload_id=upload_id,
                staging_attempt_id=att_id,
            )
        else:
            store.put_mutable(staging_key, raw_stage_input)

        dek_id: str | None = None
        dek_bytes: bytes | None = None
        nonce_prefix: bytes | None = None
        r2_key_path: str | None = None
        dr_key_path: str | None = None
        if is_enc:
            dek_id = str(uuid4())
            dek_bytes = os.urandom(32)
            nonce_prefix = os.urandom(8)
            r2_key_path, dr_key_path = key_broker.publish_key(
                conn,
                dataset_id=dataset_id,
                dek_id=dek_id,
                dek=dek_bytes,
                purpose="parquet_file",
                write_fence_gen=wf_gen,
                file_id=fid,
            )

        # Transform & build canonical rows
        prepared: list[dict[str, Any]] = []
        tiles_set: set[str] = set()
        lons: list[float] = []
        lats: list[float] = []

        for r in records:
            lon, lat, h = transform_point_to_itrf2020(
                r.lon, r.lat, r.z,
                source_crs=r.source_crs,
                vertical_datum=r.vertical_datum,
                data_class=data_class,
                coord_epoch_microyr=r.coord_epoch_microyr,
                horizontal_accuracy_um=r.horizontal_accuracy_um,
            )
            x, y, z_ecef = geodetic_to_ecef(lon, lat, 0.0 if h is None else h)
            morton = encode_morton_114(x, y, z_ecef)
            ptile = tile_id(lon, lat)
            tiles_set.add(ptile)
            lons.append(lon)
            lats.append(lat)

            wkb = encode_point_wkb(lon, lat, h)
            props_jcs = jcs_dumps(r.props)
            salt = os.urandom(16) if is_enc else (b"\x00" * 16)
            cg_comm = compute_canonical_geom_commitment(salt_16b=salt, canonical_geometry_wkb=wkb)
            pt_comm = compute_plaintext_commitment(salt_16b=salt, source_geometry_wkb=wkb, props_jcs_utf8=props_jcs)
            rec_comm = compute_record_commitment(
                record_id=r.record_id,
                dataset_id=dataset_id,
                owner_id=owner_id,
                data_class=data_class,
                visibility=visibility,
                privacy_tier=privacy_tier,
                observed_at_us=r.observed_at_us,
                source_crs=r.source_crs,
                coord_epoch_microyr=r.coord_epoch_microyr,
                vertical_datum=r.vertical_datum,
                horizontal_accuracy_um=r.horizontal_accuracy_um,
                vertical_accuracy_um=r.vertical_accuracy_um,
                sensor_grade=r.sensor_grade,
                transform_pipeline_id=transform_pipeline_id,
                canonical_geom_commitment=cg_comm,
                plaintext_commitment=pt_comm,
            )
            prepared.append({
                "rec": r,
                "lon": lon,
                "lat": lat,
                "h": h,
                "morton": morton,
                "primary_tile": ptile,
                "wkb": wkb,
                "props_jcs": props_jcs,
                "salt": salt,
                "pt_comm": pt_comm,
                "rec_comm": rec_comm,
            })

        # Privacy-tier-safe canonical sort order (§2.3)
        if not is_enc:
            prepared.sort(key=lambda item: (item["morton"], item["rec"].record_id))
        elif privacy_tier == "COARSE_INDEX":
            # Encrypted rows carry no clear morton prefix, and row order must not leak one either:
            # order by record_id (random UUID), same as the other encrypted tiers.
            prepared.sort(key=lambda item: item["rec"].record_id)
        else:
            prepared.sort(key=lambda item: item["rec"].record_id)

        stored_rows: list[dict[str, Any]] = []
        l1_preimages: list[bytes] = []
        receipt_records: list[dict[str, Any]] = []

        for row_idx, item in enumerate(prepared):
            r = item["rec"]
            if is_enc:
                assert dek_id is not None and dek_bytes is not None and nonce_prefix is not None
                row_cbor = encode_row_cbor(
                    props_jcs_utf8=item["props_jcs"],
                    salt_16b=item["salt"],
                    canonical_wkb=item["wkb"],
                    source_wkb=item["wkb"],
                    client_record_id=r.client_record_id,
                )
                aad = build_row_aad(
                    dek_id=dek_id,
                    file_nonce_prefix_64b=nonce_prefix,
                    row_index=row_idx,
                    file_id=fid,
                    dataset_id=dataset_id,
                    record_id=r.record_id,
                    owner_id=owner_id,
                    data_class=data_class,
                    visibility=visibility,
                    privacy_tier=privacy_tier,
                    observed_at_us=r.observed_at_us,
                    source_crs=r.source_crs,
                    coord_epoch_microyr=r.coord_epoch_microyr,
                    vertical_datum=r.vertical_datum,
                    transform_pipeline_id=transform_pipeline_id,
                    record_commitment=item["rec_comm"],
                )
                enc_env = encrypt_row_envelope(
                    dek=dek_bytes,
                    file_nonce_prefix_64b=nonce_prefix,
                    row_index=row_idx,
                    row_cbor=row_cbor,
                    aad=aad,
                )
                payload_sha = hashlib.sha256(enc_env).digest()
                row_doc: dict[str, Any] = {
                    "row_index": row_idx,
                    "record_id": r.record_id,
                    "dataset_id": dataset_id,
                    "owner_id": owner_id,
                    "data_class": data_class,
                    "visibility": visibility,
                    "privacy_tier": privacy_tier,
                    "observed_at_us": r.observed_at_us,
                    "source_crs": r.source_crs,
                    "coord_epoch_microyr": r.coord_epoch_microyr,
                    "vertical_datum": r.vertical_datum,
                    "transform_pipeline_id": transform_pipeline_id,
                    "primary_tile": item["primary_tile"],
                    "morton_114": None,  # encrypted rows: no clear morton prefix (14 chars locate to ~3 m)
                    "encrypted_envelope_b64": base64.b64encode(enc_env).decode("ascii"),
                    "payload_sha256": payload_sha.hex(),
                    "plaintext_commitment": item["pt_comm"].hex(),
                    "record_commitment": item["rec_comm"].hex(),
                    "original_file_id": fid,
                    "original_leaf_index": row_idx,
                    "original_payload_sha256": payload_sha.hex(),
                }
            else:
                payload_sha = item["pt_comm"]
                row_doc = {
                    "row_index": row_idx,
                    "record_id": r.record_id,
                    "dataset_id": dataset_id,
                    "owner_id": owner_id,
                    "data_class": data_class,
                    "visibility": visibility,
                    "privacy_tier": privacy_tier,
                    "observed_at_us": r.observed_at_us,
                    "source_crs": r.source_crs,
                    "coord_epoch_microyr": r.coord_epoch_microyr,
                    "vertical_datum": r.vertical_datum,
                    "transform_pipeline_id": transform_pipeline_id,
                    "primary_tile": item["primary_tile"],
                    "morton_114": item["morton"],
                    "canonical_geometry_wkb_hex": item["wkb"].hex(),
                    "properties_json": item["props_jcs"].decode("utf-8"),
                    "client_record_id": r.client_record_id,
                    "payload_sha256": payload_sha.hex(),
                    "plaintext_commitment": item["pt_comm"].hex(),
                    "record_commitment": item["rec_comm"].hex(),
                    "original_file_id": fid,
                    "original_leaf_index": row_idx,
                    "original_payload_sha256": payload_sha.hex(),
                }

            l1_pre = build_l1_leaf_preimage(
                record_id=r.record_id,
                producer_sig=None,
                payload_sha256=payload_sha,
                plaintext_commitment=item["pt_comm"],
                record_commitment=item["rec_comm"],
                data_class=data_class,
            )
            l1_preimages.append(l1_pre)
            stored_rows.append(row_doc)
            receipt_records.append({
                "record_id": r.record_id,
                "row_index": row_idx,
                "original_file_id": fid,
                "original_leaf_index": row_idx,
                "original_payload_sha256": payload_sha.hex(),
                "record_commitment": item["rec_comm"].hex(),
                "client_record_id": None if is_enc else r.client_record_id,
            })

        tree = Tbm9Tree.from_leaf_preimages(l1_preimages)
        merkle_bytes = tree.to_tbm9_bytes()
        file_merkle_root = tree.root.hex()

        primary_tile = prepared[0]["primary_tile"]
        dt_utc = datetime.fromtimestamp(prepared[0]["rec"].observed_at_us / 1_000_000, tz=timezone.utc)
        ym = dt_utc.strftime("%Y-%m")
        vis_tag = "enc" if is_enc else "pub"
        r2_parquet_key = f"data/v9/ds={dataset_id}/class={data_class}/vis={vis_tag}/dim={dim}/geo={primary_tile}/ym={ym}/{fid}/{att_id}.parquet"
        r2_merkle_key = f"merkle/v9/ds={dataset_id}/class={data_class}/vis={vis_tag}/dim={dim}/geo={primary_tile}/ym={ym}/{fid}/{att_id}.merkle"

        file_payload = json.dumps(
            {
                "v": 9,
                "file_id": fid,
                "dataset_id": dataset_id,
                "visibility": visibility,
                "privacy_tier": privacy_tier,
                "dek_id": dek_id,
                "file_nonce_prefix_b64": base64.b64encode(nonce_prefix).decode("ascii") if nonce_prefix else None,
                "rows": stored_rows,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        file_sha256 = hashlib.sha256(file_payload).hexdigest()

        store.put_immutable(r2_parquet_key, file_payload)
        store.put_immutable(r2_merkle_key, merkle_bytes)

        # Encrypted (vis=enc / vis=granted) files never store exact coordinate bounds in
        # plaintext metadata, whatever the privacy tier. Public files keep their bounds.
        keep_bounds = (not is_enc) and privacy_tier != "TILE_ONLY"
        lon_min = min(lons) if keep_bounds else None
        lon_max = max(lons) if keep_bounds else None
        lat_min = min(lats) if keep_bounds else None
        lat_max = max(lats) if keep_bounds else None
        nonce_b64 = base64.b64encode(nonce_prefix).decode("ascii") if nonce_prefix else None

        # Immutable WORM commit receipt (for DR Step 2c)
        worm_receipt_key = f"worm/receipts/{dataset_id}/file_{fid}.json"
        receipt_doc = {
            "v": 9,
            "op": "FILE_INGESTED",
            "file_id": fid,
            "dataset_id": dataset_id,
            "owner_id": owner_id,
            "attempt_id": att_id,
            "is_original_ingest": True,
            "created_by_compaction_id": None,
            "data_class": data_class,
            "visibility": visibility,
            "privacy_tier": privacy_tier,
            "dim": dim,
            "primary_tile": primary_tile,
            "ym": ym,
            "r2_parquet_key": r2_parquet_key,
            "r2_merkle_key": r2_merkle_key,
            "dek_id": dek_id,
            "r2_key_path": r2_key_path,
            "s3_dr_key_path": dr_key_path,
            "write_fence_gen": wf_gen,
            "file_nonce_prefix_b64": nonce_b64,
            "row_count": len(stored_rows),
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
        store.put_json_immutable(worm_receipt_key, receipt_doc)

        ev_id = str(uuid4())
        ev_payload_sha = hashlib.sha256(
            jcs_dumps({
                "attempt_id": att_id,
                "file_id": fid,
                "file_merkle_root": file_merkle_root,
                "file_receipt_sig_b64": "local-sig-v9",
                "file_sha256": file_sha256,
                "row_count": len(stored_rows),
                "signing_kid": signing_kid,
            })
        ).hexdigest()

        # Atomic PG17 commit (respecting record_locator -> record_status FK order!)
        with conn.transaction():
            if is_enc:
                assert dek_id is not None and r2_key_path is not None and dr_key_path is not None
                conn.execute(
                    """
                    INSERT INTO dek_registry (
                      dek_id, dataset_id, file_id, purpose, data_class, write_fence_gen,
                      r2_key_path, s3_dr_key_path, state, created_at_us
                    ) VALUES (%s, %s, %s, 'parquet_file', %s, %s, %s, %s, 'ACTIVE', %s)
                    """,
                    (dek_id, dataset_id, fid, data_class, wf_gen, r2_key_path, dr_key_path, now),
                )

            conn.execute(
                """
                INSERT INTO parquet_files (
                  file_id, dataset_id, owner_id, attempt_id, is_original_ingest,
                  data_class, visibility, privacy_tier, dim, primary_tile, ym,
                  r2_parquet_key, r2_merkle_key, dek_id, file_nonce_prefix_b64,
                  row_count, byte_size, file_sha256, file_merkle_root, file_receipt_sig_b64,
                  signing_kid, lon_min, lon_max, lat_min, lat_max, state,
                  worm_receipt_written, s3_dr_mirrored, created_at_us
                ) VALUES (
                  %s, %s, %s, %s, TRUE,
                  %s, %s, %s, %s, %s, %s,
                  %s, %s, %s, %s,
                  %s, %s, %s, %s, 'local-sig-v9',
                  %s, %s, %s, %s, %s, 'COMMITTED',
                  TRUE, TRUE, %s
                )
                """,
                (
                    fid, dataset_id, owner_id, att_id,
                    data_class, visibility, privacy_tier, dim, primary_tile, ym,
                    r2_parquet_key, r2_merkle_key, dek_id, nonce_b64,
                    len(stored_rows), len(file_payload), file_sha256, file_merkle_root,
                    signing_kid, lon_min, lon_max, lat_min, lat_max, now,
                ),
            )

            for t in sorted(tiles_set):
                conn.execute(
                    "INSERT INTO parquet_file_tiles (geo_cell_deg, file_id, dataset_id) VALUES (%s, %s, %s)",
                    (t, fid, dataset_id),
                )

            for rr in receipt_records:
                conn.execute(
                    """
                    INSERT INTO record_locator (
                      record_id, dataset_id, client_record_id, file_id, row_index,
                      original_file_id, original_leaf_index, original_payload_sha256,
                      record_commitment, updated_at_us
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        rr["record_id"], dataset_id, rr["client_record_id"], fid, rr["row_index"],
                        rr["original_file_id"], rr["original_leaf_index"],
                        rr["original_payload_sha256"], rr["record_commitment"], now,
                    ),
                )
                conn.execute(
                    "INSERT INTO record_status (record_id, dataset_id, updated_at_us) VALUES (%s, %s, %s)",
                    (rr["record_id"], dataset_id, now),
                )

            conn.execute(
                """
                INSERT INTO event_log (
                  event_id, dataset_id, event_type, subject_file_id,
                  idempotency_key, payload_sha256, worm_receipt_written, created_at_us
                ) VALUES (%s, %s, 'FILE_INGESTED', %s, %s, %s, TRUE, %s)
                """,
                (ev_id, dataset_id, fid, f"ingest:{fid}", ev_payload_sha, now),
            )

        return IngestCommitResult(
            file_id=fid,
            attempt_id=att_id,
            dek_id=dek_id,
            row_count=len(stored_rows),
            file_merkle_root=file_merkle_root,
            r2_parquet_key=r2_parquet_key,
            r2_merkle_key=r2_merkle_key,
            worm_receipt_key=worm_receipt_key,
        )
    finally:
        # Always clean up staging objects on both success and failure (P2 #6/#7)
        store.delete(staging_key)
