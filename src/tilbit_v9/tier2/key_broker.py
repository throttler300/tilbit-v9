"""Tier 2 Key Broker & DatasetKeyGate: Storage-Native Access Control,
NULL-Expiry Grants (P2 #2), All-Generation sealAndPurge (P2 #1), and
Grant-Scoped Zero-Collateral Cursor Revocation (P2 #3 / T6 Gate).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any
from uuid import UUID, uuid4

import psycopg

from tilbit_v9.tier1.crypto import jcs_dumps, unwrap_dek_local, wrap_dek_local
from tilbit_v9.tier1.merkle import compute_grant_revocation_payload_sha256
from tilbit_v9.tier2.storage import LocalWormObjectStore


class GrantAccessError(PermissionError):
    """Raised when dataset/grant access or cursor validation fails closed."""

    def __init__(self, code: str, status_code: int, message: str) -> None:
        self.code = code
        self.status_code = status_code
        super().__init__(f"[{status_code} {code}] {message}")


class KeyBroker:
    """Authoritative DatasetKeyGate + Key Broker over live PG17 and LocalWormObjectStore."""

    def __init__(
        self,
        store: LocalWormObjectStore,
        kek: bytes,
        cursor_secret: bytes | None = None,
    ) -> None:
        if len(kek) != 32:
            raise ValueError("KEK must be 32 bytes")
        self.store = store
        self._kek = kek
        if cursor_secret is None:
            # No constant in source: random secret persisted 0600 beside the KEK.
            from tilbit_v9.caller_auth import default_key_dir, load_or_create_private_key

            cursor_secret = load_or_create_private_key(default_key_dir() / "cursor_hmac.key", 32)
        if len(cursor_secret) < 32:
            raise ValueError("cursor secret must be at least 32 bytes")
        self._cursor_secret = cursor_secret

    # ------------------------------------------------------------------
    # Key Vault Publication & Unwrap (P2 #1: status='ACTIVE' + gen fence)
    # ------------------------------------------------------------------

    def publish_key(
        self,
        conn: psycopg.Connection,
        *,
        dataset_id: str,
        dek_id: str,
        dek: bytes,
        purpose: str,
        write_fence_gen: int,
        file_id: str | None = None,
    ) -> tuple[str, str]:
        row = conn.execute(
            "SELECT status, visibility, dek_write_fence_gen FROM datasets WHERE dataset_id = %s",
            (dataset_id,),
        ).fetchone()
        if row is None:
            raise GrantAccessError("DATASET_NOT_FOUND", 404, f"Dataset {dataset_id} not found")
        status, visibility, current_gen = row
        if status != "ACTIVE":
            raise GrantAccessError("DATASET_NOT_ACTIVE", 409, f"Cannot publish key for dataset in status={status}")
        if visibility not in ("private", "granted"):
            raise GrantAccessError("PUBLIC_DATASET_NO_DEK", 422, "Public datasets cannot hold DEKs")
        if write_fence_gen < current_gen:
            raise GrantAccessError("STALE_WRITE_FENCE_GEN", 409, f"gen {write_fence_gen} < {current_gen}")
        if self.store.exists(f"worm/tombstones/{dataset_id}.json"):
            raise GrantAccessError("DATASET_ERASED", 410, "WORM erasure tombstone exists")

        env = wrap_dek_local(
            kek=self._kek,
            dek=dek,
            dataset_id=dataset_id,
            dek_id=dek_id,
            purpose=purpose,
            write_fence_gen=write_fence_gen,
            file_id=file_id,
        )
        if purpose == "parquet_file":
            assert file_id is not None
            r2_key = f"keys/committed/{dataset_id}/gen={write_fence_gen}/{file_id}/{dek_id}.key"
            dr_key = f"keys-dr/committed/{dataset_id}/gen={write_fence_gen}/{file_id}/{dek_id}.key"
        else:
            r2_key = f"keys/annotations/{dataset_id}/gen={write_fence_gen}/{dek_id}.key"
            dr_key = f"keys-dr/annotations/{dataset_id}/gen={write_fence_gen}/{dek_id}.key"

        raw = jcs_dumps(env)
        self.store.put_immutable(r2_key, raw)
        self.store.put_immutable(dr_key, raw)
        return r2_key, dr_key

    def unwrap_file_dek(
        self,
        conn: psycopg.Connection,
        *,
        dataset_id: str,
        file_id: str,
        dek_id: str,
        caller_account_id: str,
        grant_id: str | None = None,
        now_us: int | None = None,
    ) -> bytes:
        now = int(time.time() * 1_000_000) if now_us is None else now_us
        if self.store.exists(f"worm/tombstones/{dataset_id}.json"):
            raise GrantAccessError("DATASET_ERASED", 410, "Dataset cryptographically erased")

        ds_row = conn.execute(
            "SELECT owner_id, status FROM datasets WHERE dataset_id = %s",
            (dataset_id,),
        ).fetchone()
        if ds_row is None or ds_row[1] != "ACTIVE":
            raise GrantAccessError("DATASET_NOT_ACTIVE", 410, "Dataset is not ACTIVE")

        owner_id = str(ds_row[0])
        if caller_account_id != owner_id:
            if grant_id is None:
                raise GrantAccessError("GRANT_REQUIRED", 403, "Non-owner caller requires grant_id")
            self.validate_grant_access(
                conn,
                dataset_id=dataset_id,
                grant_id=grant_id,
                grantee_account_id=caller_account_id,
                now_us=now,
            )

        dek_row = conn.execute(
            """
            SELECT r2_key_path, write_fence_gen, state
            FROM dek_registry
            WHERE dek_id = %s AND dataset_id = %s AND file_id = %s AND purpose = 'parquet_file'
            """,
            (dek_id, dataset_id, file_id),
        ).fetchone()
        if dek_row is None or dek_row[2] == "ERASED":
            raise GrantAccessError("DEK_ERASED", 410, "DEK is missing or ERASED")
        r2_key_path, wf_gen, _ = dek_row
        if not self.store.exists(r2_key_path):
            raise GrantAccessError("DEK_PURGED", 410, "Wrapped DEK physically purged from key vault")

        env = json.loads(self.store.get(r2_key_path).decode("utf-8"))
        return unwrap_dek_local(
            kek=self._kek,
            envelope=env,
            expected_dataset_id=dataset_id,
            expected_dek_id=dek_id,
            expected_purpose="parquet_file",
            expected_write_fence_gen=wf_gen,
            expected_file_id=file_id,
        )

    def seal_and_purge(
        self,
        conn: psycopg.Connection,
        *,
        dataset_id: str,
        new_write_fence_gen: int,
    ) -> int:
        """P2 #1: Sweep ALL generations (not only gen < new_gen) across committed & annotations."""
        purged = 0
        for prefix in (
            f"keys/committed/{dataset_id}/",
            f"keys-dr/committed/{dataset_id}/",
            f"keys/annotations/{dataset_id}/",
            f"keys-dr/annotations/{dataset_id}/",
        ):
            for key in self.store.list_prefix(prefix):
                if self.store.delete(key):
                    purged += 1

        with conn.transaction():
            conn.execute(
                "UPDATE dek_registry SET state = 'ERASED' WHERE dataset_id = %s AND state <> 'ERASED'",
                (dataset_id,),
            )
        return purged

    # ------------------------------------------------------------------
    # Grants, NULL-Expiry Validation (P2 #2), and Revocation
    # ------------------------------------------------------------------

    def issue_grant(
        self,
        conn: psycopg.Connection,
        *,
        grant_id: str,
        dataset_id: str,
        grantee_account_id: str,
        allowed_classes: list[str],
        bbox: tuple[float, float, float, float] = (-180.0, -89.5, 180.0, 89.5),
        expires_at_us: int | None = None,
        created_at_us: int | None = None,
    ) -> dict[str, Any]:
        now = int(time.time() * 1_000_000) if created_at_us is None else created_at_us
        bw, bs, be, bn = bbox
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO grants (
                  grant_id, dataset_id, grantee_account_id, allowed_classes,
                  bbox_w, bbox_s, bbox_e, bbox_n, expires_at_us, created_at_us
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (grant_id, dataset_id, grantee_account_id, allowed_classes, bw, bs, be, bn, expires_at_us, now),
            )
            conn.execute(
                """
                INSERT INTO dataset_counters (dataset_id, lifetime_grants_count)
                VALUES (%s, 1)
                ON CONFLICT (dataset_id) DO UPDATE
                SET lifetime_grants_count = dataset_counters.lifetime_grants_count + 1
                """,
                (dataset_id,),
            )
        # Also persist WORM grant creation record for DR rebuild
        grant_rec = {
            "grant_id": grant_id,
            "dataset_id": dataset_id,
            "grantee_account_id": grantee_account_id,
            "allowed_classes": allowed_classes,
            "bbox": [bw, bs, be, bn],
            "expires_at_us": expires_at_us,
            "created_at_us": now,
        }
        self.store.put_json_immutable(f"worm/grants/{dataset_id}/{grant_id}.json", grant_rec)
        return grant_rec

    def revoke_grant(
        self,
        conn: psycopg.Connection,
        *,
        dataset_id: str,
        grant_id: str,
        event_id: str | None = None,
        revoked_at_us: int | None = None,
    ) -> dict[str, Any]:
        now = int(time.time() * 1_000_000) if revoked_at_us is None else revoked_at_us
        ev_id = str(uuid4()) if event_id is None else event_id
        payload_sha = compute_grant_revocation_payload_sha256(
            dataset_id=dataset_id,
            grant_id=grant_id,
            revoked_at_us=now,
        ).hex()
        marker = {
            "v": 9,
            "op": "REVOKE",
            "dataset_id": dataset_id,
            "grant_id": grant_id,
            "event_id": ev_id,
            "idempotency_key": f"revoke:{grant_id}",
            "created_at_us": now,
            "payload_sha256": payload_sha,
        }
        # Write WORM revocation BEFORE PG commit so PITR never resurrects revoked grants
        self.store.put_json_immutable(f"worm/revocations/{dataset_id}/{grant_id}.json", marker)
        with conn.transaction():
            conn.execute(
                "UPDATE grants SET revoked_at_us = %s WHERE grant_id = %s AND dataset_id = %s AND revoked_at_us IS NULL",
                (now, grant_id, dataset_id),
            )
            conn.execute(
                "UPDATE dataset_counters SET revocation_epoch = revocation_epoch + 1 WHERE dataset_id = %s",
                (dataset_id,),
            )
            conn.execute(
                """
                INSERT INTO event_log (event_id, dataset_id, event_type, idempotency_key, payload_sha256, worm_receipt_written, created_at_us)
                VALUES (%s, %s, 'GRANT_REVOKED', %s, %s, TRUE, %s)
                ON CONFLICT (dataset_id, idempotency_key) DO NOTHING
                """,
                (ev_id, dataset_id, f"revoke:{grant_id}", payload_sha, now),
            )
        return marker

    def validate_grant_access(
        self,
        conn: psycopg.Connection,
        *,
        dataset_id: str,
        grant_id: str,
        grantee_account_id: str,
        now_us: int | None = None,
    ) -> None:
        """P2 #2: Evaluates (expires_at_us IS NULL OR expires_at_us > now_us) + WORM checks."""
        now = int(time.time() * 1_000_000) if now_us is None else now_us
        if self.store.exists(f"worm/tombstones/{dataset_id}.json"):
            raise GrantAccessError("DATASET_ERASED", 410, "Dataset erased in WORM")
        if self.store.exists(f"worm/revocations/{dataset_id}/{grant_id}.json"):
            raise GrantAccessError("GRANT_REVOKED", 403, f"Grant {grant_id} revoked in WORM")

        row = conn.execute(
            """
            SELECT g.revoked_at_us, g.expires_at_us, d.status
            FROM grants g
            JOIN datasets d ON d.dataset_id = g.dataset_id
            WHERE g.grant_id = %s AND g.dataset_id = %s AND g.grantee_account_id = %s
            """,
            (grant_id, dataset_id, grantee_account_id),
        ).fetchone()
        if row is None:
            raise GrantAccessError("GRANT_NOT_FOUND", 403, f"Grant {grant_id} not found for caller")
        revoked_at_us, expires_at_us, ds_status = row
        if ds_status != "ACTIVE":
            raise GrantAccessError("DATASET_NOT_ACTIVE", 410, f"Dataset status={ds_status}")
        if revoked_at_us is not None:
            raise GrantAccessError("GRANT_REVOKED", 403, f"Grant {grant_id} is revoked")
        if expires_at_us is not None and expires_at_us <= now:
            raise GrantAccessError("GRANT_EXPIRED", 403, f"Grant {grant_id} expired at {expires_at_us}")

    def enforce_grant_scope(
        self,
        conn: psycopg.Connection,
        *,
        dataset_id: str,
        grant_id: str,
        data_class: str | None,
        lon: float | None,
        lat: float | None,
    ) -> None:
        """Enforce the grant's stored allowed_classes and bbox on the record being read.

        Fails closed when the class is unknown, when the job has no coordinates, or when
        the coordinates fall outside the granted bbox (antimeridian-crossing boxes
        supported when bbox_w > bbox_e).
        """
        row = conn.execute(
            """
            SELECT allowed_classes, bbox_w, bbox_s, bbox_e, bbox_n
            FROM grants WHERE grant_id = %s AND dataset_id = %s
            """,
            (grant_id, dataset_id),
        ).fetchone()
        if row is None:
            raise GrantAccessError("GRANT_NOT_FOUND", 403, f"Grant {grant_id} not found")
        allowed, bw, bs, be, bn = row
        allowed_set = {str(c).strip() for c in (allowed or [])}
        if data_class is None or str(data_class).strip() not in allowed_set:
            raise GrantAccessError(
                "GRANT_SCOPE_CLASS", 403, f"Grant {grant_id} does not allow data class {data_class!r}"
            )
        if lon is None or lat is None:
            raise GrantAccessError(
                "GRANT_SCOPE_BBOX", 403, "Record location unknown; cannot confirm it is inside the grant bbox"
            )
        bw, bs, be, bn = float(bw), float(bs), float(be), float(bn)
        in_lon = (bw <= lon <= be) if bw <= be else (lon >= bw or lon <= be)
        if not (in_lon and bs <= lat <= bn):
            raise GrantAccessError(
                "GRANT_SCOPE_BBOX", 403, f"Record is outside the bbox granted by grant {grant_id}"
            )

    # ------------------------------------------------------------------
    # Grant-Scoped Pagination Cursors (P2 #3 / T6 Zero Collateral 409)
    # ------------------------------------------------------------------

    def issue_cursor(self, *, dataset_id: str, grant_id: str | None, offset: int) -> str:
        """Bind cursor strictly to (dataset_id, grant_id, offset) — NEVER dataset-wide revocation_epoch."""
        body = jcs_dumps({"dataset_id": dataset_id, "grant_id": grant_id, "offset": offset})
        mac = hmac.new(self._cursor_secret, b"TB9-CURSOR-V1" + body, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac + body).decode("ascii")

    def validate_cursor(
        self,
        conn: psycopg.Connection,
        *,
        cursor: str,
        expected_dataset_id: str,
        caller_account_id: str,
        expected_grant_id: str | None,
        now_us: int | None = None,
    ) -> int:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        if len(raw) < 33:
            raise GrantAccessError("INVALID_CURSOR", 400, "Malformed cursor")
        mac, body = raw[:32], raw[32:]
        expected_mac = hmac.new(self._cursor_secret, b"TB9-CURSOR-V1" + body, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise GrantAccessError("INVALID_CURSOR_MAC", 400, "Cursor signature mismatch")
        obj = json.loads(body.decode("utf-8"))
        if obj.get("dataset_id") != expected_dataset_id or obj.get("grant_id") != expected_grant_id:
            raise GrantAccessError("CURSOR_SCOPE_MISMATCH", 403, "Cursor bound to different dataset/grant")
        if expected_grant_id is not None:
            self.validate_grant_access(
                conn,
                dataset_id=expected_dataset_id,
                grant_id=expected_grant_id,
                grantee_account_id=caller_account_id,
                now_us=now_us,
            )
        return int(obj["offset"])
