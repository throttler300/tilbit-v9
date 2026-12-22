"""Local file-backed Tilbit store: write, encrypt, share, decrypt, revoke without PostgreSQL.

Used by the stdio MCP server (only when PostgreSQL is not reachable), by the Python SDK
(``tilbit_v9.sdk.LocalFileStore``) and by the CLI ``python -m tilbit_v9.local_store``.

Cryptography is the locked Tier 1 envelope crypto, unchanged:
  * row plaintext  = ``encode_row_cbor`` (deterministic CBOR of props JCS, salt, WKB),
  * commitments    = ``compute_plaintext_commitment`` / ``compute_canonical_geom_commitment``
                     / ``compute_record_commitment`` (TILBIT9P / TILBIT9G / TILBIT9R),
  * row encryption = ``encrypt_row_envelope`` / ``decrypt_row_envelope``
                     (AES-256-GCM, TILBIT9A AAD, nonce = file prefix || row_index),
  * DEK wrapping   = ``wrap_dek_local`` / ``unwrap_dek_local`` (purpose ``parquet_file``).
No byte contract is modified; this store lives beside them.

Key layout (all local files, mode 0600):
  <root>/master.kek                         owner key-encryption key (KEK)
  <root>/records/<record_id>.json           ciphertext + owner-wrapped DEK + AAD metadata
  <root>/grants/<grant_id>/grant.kek        per-grant KEK, deleted on revocation
  <root>/grants/<grant_id>/grant.json       grant metadata + DEK wrapped under grant.kek

A grant capability handed to a grantee is the unguessable ``grant_id``. The DEK is
wrapped under a per-grant KEK that never leaves the owner's store. Decryption with a
grant is performed by this store, which unwraps with ``grant.kek``. Revocation deletes
``grant.kek``, after which the grant can no longer unwrap the DEK.

Honest limits: revocation is enforced by this store. It cannot erase a plaintext or DEK
that a grantee already decrypted and copied before revocation, and anyone holding
``master.kek`` (the owner) can always decrypt. Grant expiry is checked against local time.
Layer 1 row commitments only admit Class A/B, so Class C records are rejected here.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Sequence
from uuid import UUID, uuid4, uuid5

from tilbit_v9.tier1.crypto import (
    build_row_aad,
    compute_canonical_geom_commitment,
    compute_plaintext_commitment,
    compute_record_commitment,
    decode_row_cbor,
    decrypt_row_envelope,
    encode_row_cbor,
    encrypt_row_envelope,
    jcs_dumps,
    unwrap_dek_local,
    wrap_dek_local,
)
from tilbit_v9.tier1.geodesy import encode_morton_114, encode_point_wkb, geodetic_to_ecef
from tilbit_v9.caller_auth import hash_secret, new_secret, secret_matches
from tilbit_v9.tier2.contribution_protocol import canonical_account_id

STORE_FORMAT = "tilbit-v9-local-file-store-v1"
BACKEND = "local_file_store"
_DATASET_NS = UUID("6f1c2d3e-4b5a-4c6d-8e7f-9012a3b4c5d6")
LOCAL_PIPELINE_ID = "tilbit-v9-local-file-store:EPSG:4979->ITRF2020-ECEF"

_META_KEYS = (
    "record_id", "dataset_id", "owner_id", "data_class", "visibility", "privacy_tier",
    "observed_at_us", "source_crs", "coord_epoch_microyr", "vertical_datum",
    "transform_pipeline_id",
)


class LocalStoreError(RuntimeError):
    """Fail-closed error from the local file store (code prefix is machine-readable)."""


def default_store_root() -> Path:
    env = os.environ.get("TILBIT_LOCAL_STORE")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".tilbit-v9" / "local-store"


def _dataset_uuid(dataset_id: str) -> str:
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        raise LocalStoreError("INVALID_DATASET_ID: dataset_id must be a non-empty string")
    label = dataset_id.strip()
    try:
        return str(UUID(label))
    except ValueError:
        return str(uuid5(_DATASET_NS, label))


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{uuid4().hex[:8]}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))



def _record_layer(record: dict[str, Any]) -> str | None:
    props = record.get("properties") or {}
    for key in ("layer", "layer_id", "target_layer_id"):
        value = props.get(key)
        if value:
            return str(value)
    for key in ("layer", "layer_id", "target_layer_id"):
        value = record.get(key)
        if value:
            return str(value)
    return None


def _apply_view(records: list[dict[str, Any]], view: str | None) -> list[dict[str, Any]]:
    """Keep only records whose layer is in the named view preset. No view returns all."""
    if view is None:
        return records
    from tilbit_v9.sdk import VIEW_PRESET_LAYERS

    if view not in VIEW_PRESET_LAYERS:
        raise LocalStoreError(f"UNKNOWN_VIEW: {view!r}")
    allowed = set(VIEW_PRESET_LAYERS[view])
    return [rec for rec in records if _record_layer(rec) in allowed]


class LocalFileStore:
    """File-backed encrypted spatial record store with grant/revoke."""

    backend = BACKEND

    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self.root = Path(root).expanduser() if root is not None else default_store_root()
        for sub in ("records", "grants"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
            os.chmod(self.root / sub, 0o700)
        os.chmod(self.root, 0o700)
        self._kek_path = self.root / "master.kek"
        if not self._kek_path.exists():
            _write_private(self._kek_path, os.urandom(32))
        self._kek = self._kek_path.read_bytes()
        if len(self._kek) != 32:
            raise LocalStoreError("INVALID_MASTER_KEK: master.kek must be 32 bytes")

    def _record_path(self, record_id: str) -> Path:
        return self.root / "records" / f"{UUID(str(record_id))}.json"

    def _grant_dir(self, grant_id: str) -> Path:
        return self.root / "grants" / str(UUID(str(grant_id)))

    def _load_record(self, record_id: str) -> dict[str, Any]:
        try:
            path = self._record_path(record_id)
        except ValueError as exc:
            raise LocalStoreError(f"RECORD_NOT_FOUND: {record_id!r}") from exc
        if not path.exists():
            raise LocalStoreError(f"RECORD_NOT_FOUND: {record_id}")
        return _read_json(path)

    def _dataset_records(self, dataset_uuid: str) -> list[dict[str, Any]]:
        out = []
        for p in sorted((self.root / "records").glob("*.json")):
            rec = _read_json(p)
            if rec["dataset_id"] == dataset_uuid:
                out.append(rec)
        return out

    # ------------------------------------------------------------------ write
    def write_spatial_record(
        self,
        *,
        dataset_id: str,
        owner_account_id: str,
        lon: float,
        lat: float,
        h_m: float | None = None,
        properties: dict[str, Any] | None = None,
        data_class: str = "A",
        owner_secret: str | None = None,
    ) -> dict[str, Any]:
        """Encrypt one spatial point record into the local file store (vis=enc).

        The first write of a dataset returns ``owner_secret`` once. Later writes to the
        same dataset, and every share or revoke, must present it.
        """
        if data_class not in ("A", "B"):
            raise LocalStoreError(
                f"CLASS_C_OVERLAY_ONLY: data_class must be 'A' or 'B' for the Tier 1 row "
                f"envelope; got {data_class!r}. Class C stays an overlay outside Layer 1."
            )
        lon_f, lat_f = float(lon), float(lat)
        if not (-180.0 <= lon_f <= 180.0 and -90.0 <= lat_f <= 90.0):
            raise LocalStoreError("INVALID_COORDINATE: lon must be in [-180,180], lat in [-90,90]")
        ds = _dataset_uuid(dataset_id)
        owner = canonical_account_id(owner_account_id)
        existing = self._dataset_records(ds)
        if existing and existing[0]["owner_id"] != owner:
            raise LocalStoreError(f"DATASET_OWNER_MISMATCH: dataset {dataset_id} is owned by another account")
        issued_owner_secret: str | None = None
        if existing or self._owner_auth_path(ds).exists():
            # Appending to an existing dataset requires proof of ownership.
            if not self._owner_secret_ok(ds, owner_secret):
                raise LocalStoreError(
                    "OWNER_AUTH_REQUIRED: writing to an existing dataset requires the owner_secret "
                    "returned by its first write"
                )

        record_id = str(uuid4())
        file_id = str(uuid4())
        dek_id = str(uuid4())
        dek = os.urandom(32)
        nonce_prefix = os.urandom(8)
        salt = os.urandom(16)
        observed_at_us = int(time.time() * 1_000_000)
        props = dict(properties or {})
        props_jcs = jcs_dumps(props)
        h = 0.0 if h_m is None else float(h_m)
        wkb = encode_point_wkb(lon_f, lat_f, None if h_m is None else h)
        vertical_datum = "NONE_2D" if h_m is None else "ELLIPSOID_GRS80"
        source_crs = "EPSG:4326" if h_m is None else "EPSG:4979"
        meta = {
            "record_id": record_id,
            "dataset_id": ds,
            "owner_id": owner,
            "data_class": data_class,
            "visibility": "enc",
            "privacy_tier": "COARSE_INDEX",
            "observed_at_us": observed_at_us,
            "source_crs": source_crs,
            "coord_epoch_microyr": None,
            "vertical_datum": vertical_datum,
            "transform_pipeline_id": LOCAL_PIPELINE_ID,
        }
        pt_comm = compute_plaintext_commitment(
            salt_16b=salt, source_geometry_wkb=wkb, props_jcs_utf8=props_jcs
        )
        cg_comm = compute_canonical_geom_commitment(salt_16b=salt, canonical_geometry_wkb=wkb)
        rec_comm = compute_record_commitment(
            **meta,
            horizontal_accuracy_um=None,
            vertical_accuracy_um=None,
            sensor_grade="UNSPECIFIED",
            canonical_geom_commitment=cg_comm,
            plaintext_commitment=pt_comm,
        )
        row_cbor = encode_row_cbor(
            props_jcs_utf8=props_jcs,
            salt_16b=salt,
            canonical_wkb=wkb,
            source_wkb=wkb,
            client_record_id=None,
        )
        aad = build_row_aad(
            dek_id=dek_id,
            file_nonce_prefix_64b=nonce_prefix,
            row_index=0,
            file_id=file_id,
            record_commitment=rec_comm,
            **meta,
        )
        ciphertext = encrypt_row_envelope(
            dek=dek, file_nonce_prefix_64b=nonce_prefix, row_index=0, row_cbor=row_cbor, aad=aad
        )
        owner_env = wrap_dek_local(
            kek=self._kek, dek=dek, dataset_id=ds, dek_id=dek_id,
            purpose="parquet_file", write_fence_gen=0, file_id=file_id,
        )
        stored = {
            "format": STORE_FORMAT,
            **meta,
            "dataset_label": dataset_id,
            "file_id": file_id,
            "dek_id": dek_id,
            "row_index": 0,
            "file_nonce_prefix_hex": nonce_prefix.hex(),
            "sensor_grade": "UNSPECIFIED",
            "record_commitment_hex": rec_comm.hex(),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "owner_dek_envelope": owner_env,
            "cipher": "AES-256-GCM Tier 1 row envelope (encrypt_row_envelope)",
        }
        _write_private(self._record_path(record_id), json.dumps(stored, indent=2, sort_keys=True).encode())
        if not existing and not self._owner_auth_path(ds).exists():
            issued_owner_secret = new_secret()
            self._ensure_auth_dir()
            _write_private(
                self._owner_auth_path(ds),
                json.dumps({"dataset_id": ds, "owner_secret_sha256": hash_secret(issued_owner_secret)}).encode(),
            )
        out = {
            "record_id": record_id,
            "dataset_id": ds,
            "dataset_label": dataset_id,
            "owner_account_id": owner,
            "file_id": file_id,
            "dek_id": dek_id,
            "record_commitment_hex": rec_comm.hex(),
            "encrypted_bytes": len(ciphertext),
            "visibility": "enc",
            "data_class": data_class,
            "path": str(self._record_path(record_id)),
            "backend": BACKEND,
        }
        if issued_owner_secret is not None:
            out["owner_secret"] = issued_owner_secret
        return out

    # ------------------------------------------------------------------ auth helpers
    def _ensure_auth_dir(self) -> None:
        d = self.root / "owners"
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    def _owner_auth_path(self, dataset_uuid: str) -> Path:
        return self.root / "owners" / f"{dataset_uuid}.json"

    def _owner_secret_ok(self, dataset_uuid: str, presented: object) -> bool:
        path = self._owner_auth_path(dataset_uuid)
        if not path.exists():
            return False
        try:
            stored = _read_json(path).get("owner_secret_sha256")
        except (OSError, ValueError):
            return False
        return secret_matches(presented, stored)

    def _require_owner_secret(self, dataset_uuid: str, presented: object) -> None:
        if not self._owner_secret_ok(dataset_uuid, presented):
            raise LocalStoreError(
                "OWNER_AUTH_REQUIRED: this operation requires the dataset owner_secret "
                "returned by the dataset's first write"
            )

    # ------------------------------------------------------------------ decrypt helpers
    def _decrypt_record(self, rec: dict[str, Any], dek: bytes) -> dict[str, Any]:
        from cryptography.exceptions import InvalidTag
        from shapely import from_wkb

        prefix = bytes.fromhex(rec["file_nonce_prefix_hex"])
        meta = {k: rec[k] for k in _META_KEYS}
        aad = build_row_aad(
            dek_id=rec["dek_id"],
            file_nonce_prefix_64b=prefix,
            row_index=int(rec["row_index"]),
            file_id=rec["file_id"],
            record_commitment=bytes.fromhex(rec["record_commitment_hex"]),
            **meta,
        )
        try:
            plain = decrypt_row_envelope(
                dek=dek, file_nonce_prefix_64b=prefix, row_index=int(rec["row_index"]),
                encrypted_envelope=base64.b64decode(rec["ciphertext_b64"]), aad=aad,
            )
        except InvalidTag as exc:
            raise LocalStoreError("RECORD_AUTH_FAILED: ciphertext or metadata was modified") from exc
        row = decode_row_cbor(plain)
        geom = from_wkb(bytes(row["cg"]))
        lon, lat = float(geom.x), float(geom.y)
        has_z = bool(geom.has_z)
        h = float(geom.z) if has_z else 0.0
        x, y, z = geodetic_to_ecef(lon, lat, h)
        return {
            "record_id": rec["record_id"],
            "dataset_id": rec["dataset_id"],
            "data_class": rec["data_class"],
            "lon_deg": lon,
            "lat_deg": lat,
            "h_m": h if has_z else None,
            "x_ecef_m": x,
            "y_ecef_m": y,
            "z_ecef_m": z,
            "morton_114": encode_morton_114(x, y, z),
            "crs": "ITRF2020",
            "properties": json.loads(row["p"]),
            "observed_at_us": rec["observed_at_us"],
        }

    def _owner_dek(self, rec: dict[str, Any]) -> bytes:
        return unwrap_dek_local(
            kek=self._kek, envelope=rec["owner_dek_envelope"],
            expected_dataset_id=rec["dataset_id"], expected_dek_id=rec["dek_id"],
            expected_purpose="parquet_file", expected_write_fence_gen=0,
            expected_file_id=rec["file_id"],
        )

    def read_own_record(
        self, *, record_id: str, owner_account_id: str, view: str | None = None, owner_secret: str | None = None
    ) -> dict[str, Any]:
        rec = self._load_record(record_id)
        if rec["owner_id"] != canonical_account_id(owner_account_id):
            raise LocalStoreError("OWNER_MISMATCH: record is owned by another account")
        self._require_owner_secret(rec["dataset_id"], owner_secret)
        plain = {**self._decrypt_record(rec, self._owner_dek(rec)), "backend": BACKEND}
        if view is None:
            return plain
        kept = _apply_view([plain], view)
        if not kept:
            return {"record_id": record_id, "view": view, "records": [], "backend": BACKEND}
        return {**kept[0], "view": view}

    # ------------------------------------------------------------------ share
    def share_records(
        self,
        *,
        grantee_account_id: str,
        dataset_id: str | None = None,
        record_id: str | None = None,
        owner_account_id: str | None = None,
        ttl_sec: int = 3600,
        owner_secret: str | None = None,
    ) -> dict[str, Any]:
        """Issue a grant over one record or every record in a dataset.

        Requires the dataset ``owner_secret``. Returns ``grant_read_secret`` once; a reader
        must present it together with the grant id.
        """
        if record_id is not None:
            recs = [self._load_record(record_id)]
            ds = recs[0]["dataset_id"]
            if dataset_id is not None and _dataset_uuid(dataset_id) != ds:
                raise LocalStoreError("DATASET_MISMATCH: record is not in that dataset")
        elif dataset_id is not None:
            ds = _dataset_uuid(dataset_id)
            recs = self._dataset_records(ds)
        else:
            raise LocalStoreError("MISSING_TARGET: dataset_id or record_id is required")
        if not recs:
            raise LocalStoreError(f"DATASET_NOT_FOUND: no local records for dataset {dataset_id!r}")
        owner = recs[0]["owner_id"]
        self._require_owner_secret(ds, owner_secret)
        if owner_account_id is not None and canonical_account_id(owner_account_id) != owner:
            raise LocalStoreError("OWNER_MISMATCH: dataset is owned by another account")
        grantee = canonical_account_id(grantee_account_id)

        grant_id = str(uuid4())
        grant_kek = os.urandom(32)
        grant_read_secret = new_secret()
        now_us = int(time.time() * 1_000_000)
        expires_at_us = now_us + int(ttl_sec) * 1_000_000 if int(ttl_sec) > 0 else None
        wrapped = {}
        for rec in recs:
            dek = self._owner_dek(rec)
            wrapped[rec["record_id"]] = wrap_dek_local(
                kek=grant_kek, dek=dek, dataset_id=rec["dataset_id"], dek_id=rec["dek_id"],
                purpose="parquet_file", write_fence_gen=0, file_id=rec["file_id"],
            )
        gdir = self._grant_dir(grant_id)
        gdir.mkdir(parents=True, exist_ok=False)
        os.chmod(gdir, 0o700)
        _write_private(gdir / "grant.kek", grant_kek)
        grant_doc = {
            "format": STORE_FORMAT,
            "grant_id": grant_id,
            "dataset_id": ds,
            "owner_id": owner,
            "grantee_account_id": grantee,
            "record_ids": [r["record_id"] for r in recs],
            "created_at_us": now_us,
            "expires_at_us": expires_at_us,
            "revoked_at_us": None,
            "grant_dek_envelopes": wrapped,
            "grant_read_secret_sha256": hash_secret(grant_read_secret),
        }
        _write_private(gdir / "grant.json", json.dumps(grant_doc, indent=2, sort_keys=True).encode())
        return {
            "grant_id": grant_id,
            "dataset_id": ds,
            "grantee_account_id": grantee,
            "record_ids": grant_doc["record_ids"],
            "expires_at_us": expires_at_us,
            "grant_capability": {"grant_id": grant_id, "grant_read_secret": grant_read_secret},
            "grant_read_secret": grant_read_secret,
            "backend": BACKEND,
        }

    # ------------------------------------------------------------------ read with grant
    def read_with_grant(
        self,
        *,
        grant_id: str,
        grant_kek_b64: str | None = None,
        grantee_account_id: str | None = None,
        view: str | None = None,
        grant_read_secret: str | None = None,
    ) -> dict[str, Any]:
        """Decrypt the granted records. Fails closed if revoked, expired, or wrong key.

        Requires ``grant_read_secret`` issued with the grant: the grant id alone is not a
        capability. The per-grant KEK stays in this store. ``grant_kek_b64`` is optional;
        if given it must match the stored grant KEK.
        """
        try:
            gdir = self._grant_dir(grant_id)
        except ValueError as exc:
            raise LocalStoreError(f"GRANT_NOT_FOUND: {grant_id!r}") from exc
        gpath = gdir / "grant.json"
        if not gpath.exists():
            raise LocalStoreError(f"GRANT_NOT_FOUND: {grant_id}")
        grant = _read_json(gpath)
        if grant.get("revoked_at_us") is not None or not (gdir / "grant.kek").exists():
            raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked")
        if grant.get("expires_at_us") is not None and int(time.time() * 1_000_000) > grant["expires_at_us"]:
            raise LocalStoreError(f"GRANT_EXPIRED: grant {grant_id} expired")
        if not secret_matches(grant_read_secret, grant.get("grant_read_secret_sha256")):
            raise LocalStoreError(
                "GRANTEE_AUTH_REQUIRED: read requires the grant_read_secret issued with this grant"
            )
        if grantee_account_id is not None and canonical_account_id(grantee_account_id) != grant["grantee_account_id"]:
            raise LocalStoreError("GRANTEE_MISMATCH: grant was issued to another account")
        stored_kek = (gdir / "grant.kek").read_bytes()
        if grant_kek_b64 is None:
            presented = stored_kek
        else:
            try:
                presented = base64.b64decode(grant_kek_b64, validate=True)
            except Exception as exc:  # noqa: BLE001
                raise LocalStoreError("GRANT_KEY_INVALID: grant_kek_b64 is not valid base64") from exc
            import hmac

            if not hmac.compare_digest(presented, stored_kek):
                raise LocalStoreError("GRANT_KEY_INVALID: capability does not match this grant")
        records = []
        for rid in grant["record_ids"]:
            rec = self._load_record(rid)
            try:
                dek = unwrap_dek_local(
                    kek=presented, envelope=grant["grant_dek_envelopes"][rid],
                    expected_dataset_id=rec["dataset_id"], expected_dek_id=rec["dek_id"],
                    expected_purpose="parquet_file", expected_write_fence_gen=0,
                    expected_file_id=rec["file_id"],
                )
            except Exception as exc:  # noqa: BLE001
                raise LocalStoreError("GRANT_KEY_INVALID: capability cannot unwrap this grant") from exc
            records.append(self._decrypt_record(rec, dek))
        filtered = _apply_view(records, view)
        out = {
            "grant_id": grant["grant_id"],
            "dataset_id": grant["dataset_id"],
            "records": filtered,
            "backend": BACKEND,
        }
        if view is not None:
            out["view"] = view
        return out

    # ------------------------------------------------------------------ revoke
    def revoke_grant(
        self,
        *,
        grant_id: str,
        dataset_id: str | None = None,
        owner_account_id: str | None = None,
        owner_secret: str | None = None,
    ) -> dict[str, Any]:
        try:
            gdir = self._grant_dir(grant_id)
        except ValueError as exc:
            raise LocalStoreError(f"GRANT_NOT_FOUND: {grant_id!r}") from exc
        gpath = gdir / "grant.json"
        if not gpath.exists():
            raise LocalStoreError(f"GRANT_NOT_FOUND: {grant_id}")
        grant = _read_json(gpath)
        if dataset_id is not None and _dataset_uuid(dataset_id) != grant["dataset_id"]:
            raise LocalStoreError("DATASET_MISMATCH: grant belongs to another dataset")
        self._require_owner_secret(grant["dataset_id"], owner_secret)
        if owner_account_id is not None and canonical_account_id(owner_account_id) != grant["owner_id"]:
            raise LocalStoreError("OWNER_MISMATCH: grant belongs to another owner")
        kek_path = gdir / "grant.kek"
        if kek_path.exists():
            _write_private(kek_path, os.urandom(32))  # overwrite, then unlink
            kek_path.unlink()
        if grant.get("revoked_at_us") is None:
            grant["revoked_at_us"] = int(time.time() * 1_000_000)
        _write_private(gpath, json.dumps(grant, indent=2, sort_keys=True).encode())
        from tilbit_v9 import portable_share

        portable_share._anchor_owner_revocation(self, grant["grant_id"])
        portable_share._revoke_published_revocations(self, grant["grant_id"])
        from tilbit_v9 import revocation_service as _rs

        _rs.revoke_channels(self, grant["grant_id"])
        statuses_updated = self._revoke_linked_portable_statuses(gdir, grant["revoked_at_us"])
        return {
            "grant_id": grant["grant_id"],
            "dataset_id": grant["dataset_id"],
            "revoked": True,
            "portable_statuses_updated": statuses_updated,
            "revoked_at_us": grant["revoked_at_us"],
            "grant_key_deleted": not kek_path.exists(),
            "backend": BACKEND,
        }

    def _revoke_linked_portable_statuses(self, gdir: Path, revoked_at_us: int) -> int:
        """Mark every local portable-share status file exported for this grant as revoked (signed)."""
        link = gdir / "portable_status_paths.json"
        if not link.exists():
            return 0
        try:
            paths = json.loads(link.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        from tilbit_v9 import portable_share

        updated = 0
        for item in paths if isinstance(paths, list) else []:
            try:
                portable_share.revoke_status_file(self, Path(item))
                updated += 1
            except Exception:  # noqa: BLE001  (missing/moved status file: nothing to update)
                continue
        return updated

    def list_records(self, *, dataset_id: str | None = None) -> list[dict[str, Any]]:
        """List stored ciphertext metadata only (never plaintext coordinates)."""
        recs = (
            self._dataset_records(_dataset_uuid(dataset_id))
            if dataset_id is not None
            else [_read_json(p) for p in sorted((self.root / "records").glob("*.json"))]
        )
        return [
            {k: r[k] for k in ("record_id", "dataset_id", "dataset_label", "owner_id", "data_class", "observed_at_us")}
            for r in recs
        ]


# ---------------------------------------------------------------------- MCP adapter
class LocalFileStoreMCPAdapter:
    """No-PostgreSQL MCP client: public reads from fixtures, writes/shares via local files.

    ``query_spatial_truth`` is delegated unchanged to ``NoDatabasePublicClient``.
    ``ingest_spatial_file``, ``share_3d_slice``, ``read_shared_slice`` and ``revoke_access``
    use the local file store. Credits, bounties, exhaust publishing and lazy LiDAR
    hydration still fail closed with ``DATABASE_REQUIRED``.
    """

    backend = BACKEND

    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        from tilbit_v9.no_db_public import NoDatabasePublicClient

        self._public = NoDatabasePublicClient()
        self.store = LocalFileStore(root)

    def query_spatial_truth(self, **kwargs: Any) -> dict[str, Any]:
        return self._public.query_spatial_truth(**kwargs)

    def ingest_spatial_file(
        self,
        *,
        dataset_id: str,
        owner_account_id: str,
        job_payload: dict[str, Any],
        owner_secret: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        jp = dict(job_payload or {})
        lon = jp.get("lon", jp.get("lon_deg"))
        lat = jp.get("lat", jp.get("lat_deg"))
        if lon is None or lat is None:
            raise LocalStoreError(
                "LOCAL_STORE_INVALID_PAYLOAD: without PostgreSQL, ingest_spatial_file writes one "
                "encrypted point record to the local file store and job_payload must contain "
                "lon and lat (optional h_m, properties, data_class)."
            )
        props = jp.get("properties")
        if props is None:
            props = {
                k: v for k, v in jp.items()
                if k not in ("lon", "lat", "lon_deg", "lat_deg", "h_m", "data_class", "properties")
            }
        res = self.store.write_spatial_record(
            dataset_id=dataset_id,
            owner_account_id=owner_account_id,
            lon=lon,
            lat=lat,
            h_m=jp.get("h_m"),
            properties=props,
            data_class=str(jp.get("data_class", "A")),
            owner_secret=owner_secret,
        )
        out = {"ingest": res, "credit_status": None, "backend": BACKEND}
        if "owner_secret" in res:
            out["owner_secret"] = res["owner_secret"]
        return out

    def share_3d_slice(
        self,
        *,
        dataset_id: str,
        grantee_account_id: str,
        ttl_sec: int = 3600,
        owner_secret: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        return self.store.share_records(
            dataset_id=dataset_id, grantee_account_id=grantee_account_id, ttl_sec=ttl_sec,
            owner_secret=owner_secret,
        )

    def read_shared_slice(
        self,
        *,
        grant_id: str | None = None,
        grant_kek_b64: str | None = None,
        grantee_account_id: str | None = None,
        view: str | None = None,
        grant_read_secret: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        if not grant_id:
            raise LocalStoreError(
                "MISSING_GRANT: without PostgreSQL, read_shared_slice needs grant_id "
                "from share_3d_slice grant_capability"
            )
        return self.store.read_with_grant(
            grant_id=grant_id,
            grant_kek_b64=grant_kek_b64,
            grantee_account_id=grantee_account_id,
            view=view,
            grant_read_secret=grant_read_secret,
        )

    def revoke_access(
        self, *, dataset_id: str, grant_id: str, owner_secret: str | None = None
    ) -> dict[str, Any]:
        return self.store.revoke_grant(grant_id=grant_id, dataset_id=dataset_id, owner_secret=owner_secret)

    def publish_exhaust(self, **kwargs: Any) -> dict[str, Any]:
        return self._public.publish_exhaust(**kwargs)

    def get_credit_status(self, **kwargs: Any) -> dict[str, Any]:
        return self._public.get_credit_status(**kwargs)

    def get_coverage_bounties(self, **kwargs: Any) -> list[dict[str, Any]]:
        return self._public.get_coverage_bounties(**kwargs)

    def set_user_filter(self, **kwargs: Any) -> dict[str, Any]:
        return self._public.set_user_filter(**kwargs)

    def get_user_filter(self, **kwargs: Any) -> dict[str, Any] | None:
        return self._public.get_user_filter(**kwargs)

    def delete_user_filter(self, **kwargs: Any) -> dict[str, Any]:
        return self._public.delete_user_filter(**kwargs)

    def list_user_filters(self, **kwargs: Any) -> list[dict[str, Any]]:
        return self._public.list_user_filters(**kwargs)


# ---------------------------------------------------------------------- CLI
def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m tilbit_v9.local_store",
        description=(
            "Local file-backed Tilbit store (no PostgreSQL): read public data, write and "
            "encrypt a spatial record, share a grant, decrypt with the grant, revoke it."
        ),
    )
    p.add_argument("--store", default=None, help="Store directory (default $TILBIT_LOCAL_STORE or ~/.tilbit-v9/local-store)")
    sub = p.add_subparsers(dest="cmd", required=True)
    rp = sub.add_parser("read-public", help="Public sandbox layers (same as python -m tilbit_v9.public_query)")
    rp.add_argument("--bbox", nargs=4, type=float, default=[-92.82, 42.88, -92.78, 42.91])
    rp.add_argument("--account", default="my-agent")
    w = sub.add_parser("write", help="Write and encrypt one spatial point record")
    w.add_argument("--dataset", required=True)
    w.add_argument("--owner", required=True)
    w.add_argument("--lon", type=float, required=True)
    w.add_argument("--lat", type=float, required=True)
    w.add_argument("--h", type=float, default=None)
    w.add_argument("--props", default="{}", help="JSON object of properties")
    w.add_argument("--data-class", default="A")
    w.add_argument("--owner-secret", default=None, help="Required when the dataset already exists")
    o = sub.add_parser("read-own", help="Owner decrypt of one record")
    o.add_argument("--record", required=True)
    o.add_argument("--owner", required=True)
    o.add_argument("--owner-secret", default=None, help="Dataset owner secret from the first write")
    s = sub.add_parser("share", help="Issue a grant for a dataset or one record")
    s.add_argument("--dataset", default=None)
    s.add_argument("--record", default=None)
    s.add_argument("--grantee", required=True)
    s.add_argument("--ttl", type=int, default=3600)
    s.add_argument("--owner-secret", default=None, help="Dataset owner secret from the first write")
    d = sub.add_parser("decrypt", help="Decrypt with a grant capability")
    d.add_argument("--grant", required=True)
    d.add_argument("--grant-kek", default=None, help="Optional; must match the stored grant key if given")
    d.add_argument("--grantee", default=None)
    d.add_argument("--grant-read-secret", default=None, help="grant_read_secret from the share response")
    r = sub.add_parser("revoke", help="Revoke a grant (deletes the grant key)")
    r.add_argument("--grant", required=True)
    r.add_argument("--dataset", default=None)
    r.add_argument("--owner-secret", default=None, help="Dataset owner secret from the first write")
    ls = sub.add_parser("list", help="List ciphertext metadata")
    ls.add_argument("--dataset", default=None)
    sub.add_parser("roundtrip", help="Run write, encrypt, share, decrypt, revoke, confirm revoked fails")
    return p


def run_roundtrip(root: Path) -> dict[str, Any]:
    from tilbit_v9.no_db_public import NoDatabasePublicClient

    steps: list[dict[str, Any]] = []
    pub = NoDatabasePublicClient().query_spatial_truth(
        bbox=(-92.82, 42.88, -92.78, 42.91), account_id="roundtrip"
    )
    steps.append({"step": "read_public", "ok": bool(pub["tier_a_layers"]),
                  "layers": len(pub["tier_a_layers"]), "backend": pub["backend"]})
    st = LocalFileStore(root)
    w = st.write_spatial_record(
        dataset_id="roundtrip-dataset", owner_account_id="roundtrip-owner",
        lon=-87.6298, lat=41.8781, h_m=180.7,
        properties={"note": "local store round trip", "secret_value": 42},
    )
    raw = Path(w["path"]).read_bytes()
    plaintext_absent = b"secret_value" not in raw and b"-87.6298" not in raw
    steps.append({"step": "write_encrypt", "ok": plaintext_absent, "record_id": w["record_id"],
                  "encrypted_bytes": w["encrypted_bytes"], "plaintext_absent_on_disk": plaintext_absent,
                  "cipher": "AES-256-GCM Tier 1 row envelope"})
    owner_secret = w.get("owner_secret")
    g = st.share_records(dataset_id="roundtrip-dataset", grantee_account_id="roundtrip-grantee", ttl_sec=600,
                         owner_secret=owner_secret)
    cap = g["grant_capability"]
    steps.append({"step": "share", "ok": True, "grant_id": g["grant_id"]})
    d = st.read_with_grant(grant_id=cap["grant_id"], grantee_account_id="roundtrip-grantee",
                           grant_read_secret=cap.get("grant_read_secret"))
    rec = d["records"][0]
    match = rec["properties"].get("secret_value") == 42 and abs(rec["lon_deg"] + 87.6298) < 1e-12
    steps.append({"step": "decrypt_with_grant", "ok": match, "lon_deg": rec["lon_deg"],
                  "lat_deg": rec["lat_deg"], "ecef_m": [rec["x_ecef_m"], rec["y_ecef_m"], rec["z_ecef_m"]],
                  "properties": rec["properties"]})
    rv = st.revoke_grant(grant_id=g["grant_id"], dataset_id="roundtrip-dataset", owner_secret=owner_secret)
    steps.append({"step": "revoke", "ok": rv["revoked"] and rv["grant_key_deleted"], **rv})
    try:
        LocalFileStore(root).read_with_grant(grant_id=cap["grant_id"],
                                             grantee_account_id="roundtrip-grantee",
                                             grant_read_secret=cap.get("grant_read_secret"))
        steps.append({"step": "decrypt_after_revoke", "ok": False, "error": None})
    except LocalStoreError as exc:
        steps.append({"step": "decrypt_after_revoke", "ok": str(exc).startswith("GRANT_REVOKED"), "error": str(exc)})
    own = LocalFileStore(root).read_own_record(record_id=w["record_id"], owner_account_id="roundtrip-owner",
                                               owner_secret=owner_secret)
    steps.append({"step": "owner_read_after_revoke", "ok": own["properties"].get("secret_value") == 42})
    return {"roundtrip_pass": all(s["ok"] for s in steps), "store": str(root), "steps": steps,
            "postgresql_used": False}


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    # A generated secret can begin with "-"; argparse would read it as an option.
    # Join "--owner-secret VALUE" / "--grant-read-secret VALUE" into "--opt=VALUE".
    fixed: list[str] = []
    i = 0
    while i < len(raw):
        if raw[i] in ("--owner-secret", "--grant-read-secret") and i + 1 < len(raw):
            fixed.append(raw[i] + "=" + raw[i + 1])
            i += 2
            continue
        fixed.append(raw[i])
        i += 1
    args = _parser().parse_args(fixed)
    root = Path(args.store).expanduser() if args.store else default_store_root()
    try:
        if args.cmd == "read-public":
            from tilbit_v9.no_db_public import NoDatabasePublicClient

            out: Any = NoDatabasePublicClient().query_spatial_truth(
                bbox=tuple(args.bbox), account_id=args.account  # type: ignore[arg-type]
            )
        elif args.cmd == "roundtrip":
            import tempfile

            rt_root = Path(args.store) if args.store else Path(tempfile.mkdtemp(prefix="tilbit-roundtrip-"))
            out = run_roundtrip(rt_root)
            print(json.dumps(out, indent=2, default=str))
            return 0 if out["roundtrip_pass"] else 1
        else:
            st = LocalFileStore(root)
            if args.cmd == "write":
                out = st.write_spatial_record(
                    dataset_id=args.dataset, owner_account_id=args.owner, lon=args.lon, lat=args.lat,
                    h_m=args.h, properties=json.loads(args.props), data_class=args.data_class,
                    owner_secret=args.owner_secret,
                )
            elif args.cmd == "read-own":
                out = st.read_own_record(record_id=args.record, owner_account_id=args.owner,
                                         owner_secret=args.owner_secret)
            elif args.cmd == "share":
                out = st.share_records(dataset_id=args.dataset, record_id=args.record,
                                       grantee_account_id=args.grantee, ttl_sec=args.ttl,
                                       owner_secret=args.owner_secret)
            elif args.cmd == "decrypt":
                out = st.read_with_grant(grant_id=args.grant, grant_kek_b64=args.grant_kek,
                                         grantee_account_id=args.grantee,
                                         grant_read_secret=args.grant_read_secret)
            elif args.cmd == "revoke":
                out = st.revoke_grant(grant_id=args.grant, dataset_id=args.dataset,
                                      owner_secret=args.owner_secret)
            elif args.cmd == "list":
                out = st.list_records(dataset_id=args.dataset)
            else:  # pragma: no cover
                raise LocalStoreError(f"unknown command {args.cmd}")
    except (LocalStoreError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
