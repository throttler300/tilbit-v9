"""Tier 2 Tile-Pruned Query, Decrypt, TBM9 Inclusion Proof Verification & Metering."""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence

import psycopg

from tilbit_v9.tier1.crypto import build_row_aad, decode_row_cbor, decrypt_row_envelope
from tilbit_v9.tier1.merkle import Tbm9Tree, build_l1_leaf_preimage, hash_leaf, verify_inclusion_proof
from tilbit_v9.tier2.key_broker import GrantAccessError, KeyBroker
from tilbit_v9.tier2.storage import LocalWormObjectStore


@dataclass(frozen=True, slots=True)
class QueryRow:
    record_id: str
    file_id: str
    row_index: int
    primary_tile: str
    properties: dict[str, Any]
    canonical_wkb: bytes
    proof_verified: bool


@dataclass(frozen=True, slots=True)
class QueryPage:
    rows: list[QueryRow]
    next_cursor: str | None


def query_dataset(
    conn: psycopg.Connection,
    store: LocalWormObjectStore,
    key_broker: KeyBroker,
    *,
    dataset_id: str,
    caller_account_id: str,
    grant_id: str | None = None,
    tiles: Sequence[str] | None = None,
    limit: int = 50,
    cursor: str | None = None,
    now_us: int | None = None,
) -> QueryPage:
    now = int(time.time() * 1_000_000) if now_us is None else now_us
    if store.exists(f"worm/tombstones/{dataset_id}.json"):
        raise GrantAccessError("DATASET_ERASED", 410, "Dataset cryptographically erased")

    ds_row = conn.execute(
        "SELECT owner_id, visibility, status FROM datasets WHERE dataset_id = %s",
        (dataset_id,),
    ).fetchone()
    if ds_row is None or ds_row[2] != "ACTIVE":
        raise GrantAccessError("DATASET_NOT_ACTIVE", 410, "Dataset is not ACTIVE")

    owner_id, visibility = str(ds_row[0]), str(ds_row[1])
    offset = 0
    if cursor is not None:
        offset = key_broker.validate_cursor(
            conn,
            cursor=cursor,
            expected_dataset_id=dataset_id,
            caller_account_id=caller_account_id,
            expected_grant_id=grant_id,
            now_us=now,
        )
    elif visibility != "public" and caller_account_id != owner_id:
        if grant_id is None:
            raise GrantAccessError("GRANT_REQUIRED", 403, "Encrypted dataset requires grant_id")
        key_broker.validate_grant_access(
            conn,
            dataset_id=dataset_id,
            grant_id=grant_id,
            grantee_account_id=caller_account_id,
            now_us=now,
        )

    if tiles is not None:
        file_rows = conn.execute(
            """
            SELECT DISTINCT pf.file_id, pf.r2_parquet_key, pf.r2_merkle_key,
                            pf.dek_id, pf.file_nonce_prefix_b64, pf.file_merkle_root
            FROM parquet_files pf
            JOIN parquet_file_tiles pft ON pft.file_id = pf.file_id AND pft.dataset_id = pf.dataset_id
            WHERE pf.dataset_id = %s AND pf.state = 'COMMITTED' AND pft.geo_cell_deg = ANY(%s)
            ORDER BY pf.file_id
            """,
            (dataset_id, list(tiles)),
        ).fetchall()
    else:
        file_rows = conn.execute(
            """
            SELECT file_id, r2_parquet_key, r2_merkle_key,
                   dek_id, file_nonce_prefix_b64, file_merkle_root
            FROM parquet_files
            WHERE dataset_id = %s AND state = 'COMMITTED'
            ORDER BY file_id
            """,
            (dataset_id,),
        ).fetchall()

    matched: list[QueryRow] = []
    grant_scope: tuple[set[str], float, float, float, float] | None = None
    if visibility != "public" and grant_id is not None and caller_account_id != owner_id:
        srow = conn.execute(
            "SELECT allowed_classes, bbox_w, bbox_s, bbox_e, bbox_n FROM grants WHERE grant_id = %s AND dataset_id = %s",
            (grant_id, dataset_id),
        ).fetchone()
        if srow is None:
            raise GrantAccessError("GRANT_NOT_FOUND", 403, f"Grant {grant_id} not found")
        grant_scope = ({str(c).strip() for c in (srow[0] or [])}, float(srow[1]), float(srow[2]), float(srow[3]), float(srow[4]))
    for fid_u, pq_key, mk_key, dek_u, nonce_b64, expected_root_hex in file_rows:
        fid = str(fid_u)
        dek_id = str(dek_u) if dek_u is not None else None
        doc = store.get_json(pq_key)
        tree = Tbm9Tree.from_tbm9_bytes(store.get(mk_key))
        if tree.root.hex() != expected_root_hex:
            raise ValueError(f"TBM9 root mismatch for file {fid}")

        dek_bytes: bytes | None = None
        nonce_prefix: bytes | None = None
        if visibility != "public":
            assert dek_id is not None and nonce_b64 is not None
            dek_bytes = key_broker.unwrap_file_dek(
                conn,
                dataset_id=dataset_id,
                file_id=fid,
                dek_id=dek_id,
                caller_account_id=caller_account_id,
                grant_id=grant_id,
                now_us=now,
            )
            nonce_prefix = base64.b64decode(nonce_b64)

        for row in doc["rows"]:
            if tiles is not None and row["primary_tile"] not in tiles:
                continue
            ridx = int(row["row_index"])
            if visibility != "public":
                assert dek_bytes is not None and nonce_prefix is not None and dek_id is not None
                aad = build_row_aad(
                    dek_id=dek_id,
                    file_nonce_prefix_64b=nonce_prefix,
                    row_index=ridx,
                    file_id=fid,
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
                enc_env = base64.b64decode(row["encrypted_envelope_b64"])
                cbor_bytes = decrypt_row_envelope(
                    dek=dek_bytes,
                    file_nonce_prefix_64b=nonce_prefix,
                    row_index=ridx,
                    encrypted_envelope=enc_env,
                    aad=aad,
                )
                dec = decode_row_cbor(cbor_bytes)
                props = json.loads(dec["p"])
                wkb = dec["cg"]
            else:
                props = json.loads(row["properties_json"])
                wkb = bytes.fromhex(row["canonical_geometry_wkb_hex"])

            if grant_scope is not None:
                # Enforce the grant's stored allowed_classes and bbox on every returned row.
                allowed, bw, bs, be, bn = grant_scope
                if str(row["data_class"]).strip() not in allowed:
                    continue
                from shapely import from_wkb

                geom = from_wkb(bytes(wkb))
                lon, lat = float(geom.x), float(geom.y)
                in_lon = (bw <= lon <= be) if bw <= be else (lon >= bw or lon <= be)
                if not (in_lon and bs <= lat <= bn):
                    continue

            # Verify Level 1 TBM9 inclusion proof on every returned row
            l1_pre = build_l1_leaf_preimage(
                record_id=row["record_id"],
                producer_sig=None,
                payload_sha256=bytes.fromhex(row["payload_sha256"]),
                plaintext_commitment=bytes.fromhex(row["plaintext_commitment"]),
                record_commitment=bytes.fromhex(row["record_commitment"]),
                data_class=row["data_class"],
            )
            proof = tree.inclusion_proof(ridx)
            ok = verify_inclusion_proof(
                leaf_hash=hash_leaf(l1_pre),
                leaf_index=ridx,
                tree_size=tree.size,
                proof=proof,
                expected_root=bytes.fromhex(expected_root_hex),
            )
            if not ok:
                raise ValueError(f"TBM9 inclusion proof failed for record {row['record_id']}")

            matched.append(
                QueryRow(
                    record_id=row["record_id"],
                    file_id=fid,
                    row_index=ridx,
                    primary_tile=row["primary_tile"],
                    properties=props,
                    canonical_wkb=wkb,
                    proof_verified=True,
                )
            )

    page_rows = matched[offset : offset + limit]
    next_cursor = (
        key_broker.issue_cursor(dataset_id=dataset_id, grant_id=grant_id, offset=offset + limit)
        if offset + limit < len(matched)
        else None
    )

    # Record metering on every query execution
    day_utc = datetime.fromtimestamp(now / 1_000_000, tz=timezone.utc).date()
    with conn.transaction():
        conn.execute(
            """
            INSERT INTO metering.usage_meter (
              account_id, dataset_id, grant_id, op_type, units, rows_returned, day_utc, created_at_us
            ) VALUES (%s, %s, %s, 'QUERY_ROWS', %s, %s, %s, %s)
            """,
            (caller_account_id, dataset_id, grant_id, len(page_rows), len(page_rows), day_utc, now),
        )

    return QueryPage(rows=page_rows, next_cursor=next_cursor)
