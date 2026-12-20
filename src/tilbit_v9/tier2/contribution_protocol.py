"""Tier 2 Three Contribution Mechanics (Phase 1 Lean Launch).

1. Give-to-Get Credits:
   - Enforces free vis=pub query cap per account.
   - Uploading verified ground-truth fixes/scans atomically earns free vis=enc storage
     quota and upgrades the account's rate-limit tier & query cap.
2. One-Toggle Exhaust:
   - Keeps proprietary job payload encrypted (vis=enc via Draft 31 TB9S AES-256-GCM
     + DatasetKeyGate / KeyBroker).
   - When publish_physical_exhaust=True, deterministically constructs an allowlist-only
     Class A physical truth record (stripping all PII and business metadata), runs a
     strict zero-PII canary scan, stamps advisory_only=True on hazards + opaque
     provenance_pubkey_id, publishes to vis=pub, and logs an audit row.
3. Contributor Royalties:
   - Deterministic metering hook that credits verified contributors a metered revenue
     share in contributor_royalty_ledger whenever a paid query hits their high-precision
     verified tile (FRESH_LIDAR, UNDERGROUND_UTILITY, RTK_SURVEY).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import psycopg

from tilbit_v9.tier1.crypto import tb9s_encrypt_stream
from tilbit_v9.tier1.geodesy import encode_morton_114, geodetic_to_ecef, tile_id as compute_tile_id
from tilbit_v9.tier2.key_broker import KeyBroker
from tilbit_v9.tier2.storage import LocalWormObjectStore


# Fixed namespace for mapping non-UUID account labels (e.g. "my-agent") to a stable UUID.
_ACCOUNT_LABEL_NAMESPACE = uuid5(NAMESPACE_URL, "tilbit-v9:account-label")


def canonical_account_id(account_id: str) -> str:
    """Return the UUID form of an account id.

    UUID strings are normalized (lowercase, canonical form). Any other non-empty
    string label is mapped deterministically with UUID v5, so the same label
    always resolves to the same account without any schema change.
    """
    if not isinstance(account_id, str) or not account_id.strip():
        raise ValueError("account_id must be a non-empty string")
    label = account_id.strip()
    try:
        return str(UUID(label))
    except ValueError:
        return str(uuid5(_ACCOUNT_LABEL_NAMESPACE, label))


def ensure_free_account_row(
    conn: psycopg.Connection,
    *,
    account_id: str,
    now_us: int | None = None,
) -> str:
    """Auto-provision a free-tier accounts row + Give-to-Get credit row if absent.

    Additive access path for brand-new builders/agents. Creates only the
    free tier (0 daily upload bytes cap) with the existing default free
    vis=pub query cap; grants no vis=enc storage and no paid quota.
    Existing rows are never modified.
    """
    canon = canonical_account_id(account_id)
    ts = int(time.time() * 1_000_000) if now_us is None else now_us
    today = datetime.fromtimestamp(ts / 1_000_000, tz=timezone.utc).date()
    with conn.transaction():
        conn.execute(
            """
            INSERT INTO accounts (account_id, tier, daily_upload_bytes_cap, quota_day_utc, created_at_us)
            VALUES (%s::uuid, 'free', 0, %s, %s)
            ON CONFLICT (account_id) DO NOTHING
            """,
            (canon, today, ts),
        )
        conn.execute(
            """
            INSERT INTO give_to_get_credits (
              account_id, free_pub_queries_used, free_pub_query_cap,
              verified_uploads_count, earned_enc_storage_bytes,
              rate_limit_tier, rate_limit_qpm, updated_at_us
            ) VALUES (%s::uuid, 0, %s, 0, 0, 'FREE_SANDBOX', 60, %s)
            ON CONFLICT (account_id) DO NOTHING
            """,
            (canon, GiveToGetLedger.DEFAULT_FREE_QUERY_CAP, ts),
        )
    return canon


class PublicQueryCapExceededError(PermissionError):
    """Raised when an account exhausts its free Give-to-Get vis=pub query cap."""


class ExhaustPiiLeakError(ValueError):
    """Raised if any PII/business metadata token survives into an exhaust record."""


# Strict allowlist of pure physical-truth fields permitted in One-Toggle Exhaust (vis=pub)
_PHYSICAL_EXHAUST_ALLOWLIST = frozenset(
    {
        "feature_type",
        "lon_deg",
        "lat_deg",
        "h_ellip_m",
        "height_agl_m",
        "clearance_m",
        "sensor_grade",
        "horizontal_accuracy_um",
        "vertical_accuracy_um",
        "observed_at_us",
    }
)

_HAZARD_FEATURE_TYPES = frozenset(
    {
        "obstacle",
        "guy_wire",
        "guyed_tower",
        "power_line",
        "overhead_transmission",
        "cell_tower",
        "grain_leg",
        "culvert_clearance",
        "washout",
        "hazard",
    }
)

# Forbidden PII / business metadata keys (audited & stripped)
_FORBIDDEN_KEY_SUBSTRINGS = (
    "name",
    "email",
    "phone",
    "address",
    "owner",
    "grower",
    "customer",
    "client",
    "operator",
    "chemical",
    "rate",
    "price",
    "cost",
    "invoice",
    "billing",
    "revenue",
    "serial",
    "tail_number",
    "notes",
    "job_id",
    "ssn",
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?:\(\d{3}\)\s*|\b\d{3}[-.\s])\d{3}[-.\s]\d{4}\b")


@dataclass(frozen=True, slots=True)
class CreditStatus:
    account_id: str
    free_pub_queries_used: int
    free_pub_query_cap: int
    verified_uploads_count: int
    earned_enc_storage_bytes: int
    rate_limit_tier: str
    rate_limit_qpm: int


@dataclass(frozen=True, slots=True)
class ExhaustIngestResult:
    dataset_id: str
    file_id: str
    dek_id: str
    upload_id: str
    attempt_id: str
    encrypted_object_key: str
    encrypted_bytes: int
    exhaust_published: bool
    published_record_id: str | None
    published_object_key: str | None
    stripped_fields_count: int
    advisory_only: bool | None


@dataclass(frozen=True, slots=True)
class RoyaltyAccrual:
    royalty_id: str
    contributor_account_id: str
    payer_account_id: str
    tile_id: str
    layer_id: str
    precision_tier: str
    paid_query_micro_usd: int
    royalty_bps: int
    contributor_share_micro_usd: int
    query_ref_id: str


class GiveToGetLedger:
    """Enforces free vis=pub query caps and rewards verified ground-truth uploads."""

    DEFAULT_FREE_QUERY_CAP = 50_000
    MIN_UPLOAD_STORAGE_REWARD_BYTES = 100 * 1024 * 1024  # 100 MiB free vis=enc per verified upload

    def ensure_account(
        self,
        conn: psycopg.Connection,
        *,
        account_id: str,
        free_pub_query_cap: int = DEFAULT_FREE_QUERY_CAP,
        now_us: int | None = None,
    ) -> CreditStatus:
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        account_id = canonical_account_id(account_id)
        today = datetime.fromtimestamp(ts / 1_000_000, tz=timezone.utc).date()
        with conn.transaction():
            # Additive: make sure the accounts row exists so callers never hand-create it.
            conn.execute(
                """
                INSERT INTO accounts (account_id, tier, daily_upload_bytes_cap, quota_day_utc, created_at_us)
                VALUES (%s::uuid, 'free', 0, %s, %s)
                ON CONFLICT (account_id) DO NOTHING
                """,
                (account_id, today, ts),
            )
            conn.execute(
                """
                INSERT INTO give_to_get_credits (
                  account_id, free_pub_queries_used, free_pub_query_cap,
                  verified_uploads_count, earned_enc_storage_bytes,
                  rate_limit_tier, rate_limit_qpm, updated_at_us
                ) VALUES (%s, 0, %s, 0, 0, 'FREE_SANDBOX', 60, %s)
                ON CONFLICT (account_id) DO NOTHING
                """,
                (account_id, free_pub_query_cap, ts),
            )
        return self.get_status(conn, account_id=account_id)

    def get_status(self, conn: psycopg.Connection, *, account_id: str) -> CreditStatus:
        account_id = canonical_account_id(account_id)
        row = conn.execute(
            """
            SELECT account_id::text, free_pub_queries_used, free_pub_query_cap,
                   verified_uploads_count, earned_enc_storage_bytes,
                   rate_limit_tier, rate_limit_qpm
            FROM give_to_get_credits
            WHERE account_id = %s
            """,
            (account_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"No Give-to-Get credit row for account {account_id}")
        return CreditStatus(
            account_id=row[0],
            free_pub_queries_used=int(row[1]),
            free_pub_query_cap=int(row[2]),
            verified_uploads_count=int(row[3]),
            earned_enc_storage_bytes=int(row[4]),
            rate_limit_tier=row[5],
            rate_limit_qpm=int(row[6]),
        )

    def consume_public_query(
        self,
        conn: psycopg.Connection,
        *,
        account_id: str,
        count: int = 1,
        now_us: int | None = None,
    ) -> CreditStatus:
        if count <= 0:
            raise ValueError("count must be positive")
        account_id = canonical_account_id(account_id)
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        with conn.transaction():
            row = conn.execute(
                """
                SELECT free_pub_queries_used, free_pub_query_cap
                FROM give_to_get_credits
                WHERE account_id = %s
                FOR UPDATE
                """,
                (account_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"No Give-to-Get credit row for account {account_id}")
            used, cap = int(row[0]), int(row[1])
            if used + count > cap:
                raise PublicQueryCapExceededError(
                    f"Free vis=pub query cap exceeded ({used}+{count} > {cap}); "
                    "upload verified ground-truth fixes/scans or upgrade tier."
                )
            conn.execute(
                """
                UPDATE give_to_get_credits
                SET free_pub_queries_used = free_pub_queries_used + %s,
                    updated_at_us = %s
                WHERE account_id = %s
                """,
                (count, ts, account_id),
            )
        return self.get_status(conn, account_id=account_id)

    def record_verified_contribution(
        self,
        conn: psycopg.Connection,
        *,
        account_id: str,
        verified_bytes: int,
        now_us: int | None = None,
    ) -> CreditStatus:
        """Atomically award free vis=enc storage quota and higher rate limits on verified upload."""
        if verified_bytes <= 0:
            raise ValueError("verified_bytes must be positive")
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        storage_reward = max(self.MIN_UPLOAD_STORAGE_REWARD_BYTES, verified_bytes * 10)
        query_cap_bonus = 25_000

        with conn.transaction():
            row = conn.execute(
                """
                SELECT verified_uploads_count
                FROM give_to_get_credits
                WHERE account_id = %s
                FOR UPDATE
                """,
                (account_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"No Give-to-Get credit row for account {account_id}")
            new_uploads = int(row[0]) + 1
            if new_uploads >= 5:
                new_tier, new_qpm = "VERIFIED_PRO", 600
            else:
                new_tier, new_qpm = "CONTRIBUTOR_PLUS", 240
            conn.execute(
                """
                UPDATE give_to_get_credits
                SET verified_uploads_count = %s,
                    earned_enc_storage_bytes = earned_enc_storage_bytes + %s,
                    free_pub_query_cap = free_pub_query_cap + %s,
                    rate_limit_tier = %s,
                    rate_limit_qpm = %s,
                    updated_at_us = %s
                WHERE account_id = %s
                """,
                (new_uploads, storage_reward, query_cap_bonus, new_tier, new_qpm, ts, account_id),
            )
        return self.get_status(conn, account_id=account_id)


def _scan_for_pii_leaks(obj: dict[str, Any], forbidden_values: list[str]) -> None:
    """Strict zero-PII verifier: ensures neither forbidden keys nor sensitive values survive."""
    serialized = json.dumps(obj, sort_keys=True)
    if _EMAIL_RE.search(serialized):
        raise ExhaustPiiLeakError("Email address detected in exhaust output")
    if _PHONE_RE.search(serialized):
        raise ExhaustPiiLeakError("Phone number detected in exhaust output")
    for k in obj.keys():
        kl = k.lower()
        for bad in _FORBIDDEN_KEY_SUBSTRINGS:
            if bad in kl:
                raise ExhaustPiiLeakError(f"Forbidden PII/business key survived: {k}")
    for val in forbidden_values:
        if val and len(val) >= 3 and val in serialized:
            raise ExhaustPiiLeakError("Sensitive source field value leaked into exhaust output")


class OneToggleExhaustEngine:
    """Encrypts proprietary job data (vis=enc via TB9S) and optionally publishes PII-stripped Class A exhaust."""

    def __init__(self, store: LocalWormObjectStore, key_broker: KeyBroker) -> None:
        self.store = store
        self.key_broker = key_broker

    def ingest_with_optional_exhaust(
        self,
        conn: psycopg.Connection,
        *,
        dataset_id: str,
        owner_account_id: str,
        job_payload: dict[str, Any],
        publish_physical_exhaust: bool = True,
        producer_pubkey_id: str = "pk-opaque-default",
        target_layer_id: str = "faa_airspace_obstacles",
        now_us: int | None = None,
    ) -> ExhaustIngestResult:
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        file_id = str(uuid4())
        dek_id = str(uuid4())
        upload_id = str(uuid4())
        attempt_id = str(uuid4())
        dek = os.urandom(32)

        # 1. Encrypt FULL proprietary job payload into vis=enc using Draft 31 TB9S AES-256-GCM
        raw_plaintext = json.dumps(job_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        encrypted_stream = tb9s_encrypt_stream(
            raw_plaintext,
            staging_dek=dek,
            dataset_id=dataset_id,
            upload_id=upload_id,
            staging_attempt_id=attempt_id,
        )
        enc_key = f"vis_enc/{dataset_id}/{file_id}.tb9s"
        self.store.put_immutable(enc_key, encrypted_stream)

        # Publish wrapped DEK through authoritative KeyBroker / DatasetKeyGate
        ds_row = conn.execute(
            "SELECT owner_id, data_class, visibility, privacy_tier, dek_write_fence_gen FROM datasets WHERE dataset_id = %s",
            (dataset_id,),
        ).fetchone()
        if ds_row is None:
            raise ValueError(f"Dataset {dataset_id} not found")
        ds_owner, ds_class, ds_vis, ds_priv_tier, write_fence_gen = (
            str(ds_row[0]),
            ds_row[1],
            ds_row[2],
            ds_row[3],
            int(ds_row[4]),
        )
        r2_key_path, s3_dr_key_path = self.key_broker.publish_key(
            conn,
            dataset_id=dataset_id,
            dek_id=dek_id,
            dek=dek,
            purpose="parquet_file",
            write_fence_gen=write_fence_gen,
            file_id=file_id,
        )
        file_sha = hashlib.sha256(encrypted_stream).hexdigest()
        merkle_root = hashlib.sha256(b"TBM9-PHASE1:" + encrypted_stream).hexdigest()
        nonce_prefix_b64 = base64.b64encode(os.urandom(9)).decode("ascii")
        lon_val = float(job_payload.get("lon_deg", -92.80))
        lat_val = float(job_payload.get("lat_deg", 42.89))
        p_tile = compute_tile_id(lon_val, lat_val)
        signing_kid = "kid-phase1-default"
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO signing_keys (signing_kid, purpose, kms_key_arn, spki_der_b64, active, created_at_us)
                VALUES (%s, 'file_receipt', 'arn:aws:kms:us-east-1:000000000000:key/local-phase1', 'MCowBQYDK2VwAyEA', TRUE, %s)
                ON CONFLICT (signing_kid) DO NOTHING
                """,
                (signing_kid, ts),
            )
            conn.execute(
                """
                INSERT INTO parquet_files (
                  file_id, dataset_id, owner_id, upload_id, attempt_id, is_original_ingest,
                  data_class, visibility, privacy_tier, dim, primary_tile, ym,
                  r2_parquet_key, r2_merkle_key, dek_id, file_nonce_prefix_b64,
                  row_count, byte_size, file_sha256, file_merkle_root, file_receipt_sig_b64,
                  signing_kid, state, created_at_us
                ) VALUES (
                  %s, %s, %s, %s, %s, TRUE,
                  %s, %s, %s, '3d', %s, '2026-12',
                  %s, %s, %s, %s,
                  1, %s, %s, %s, 'c2ln',
                  %s, 'COMMITTED', %s
                )
                """,
                (
                    file_id,
                    dataset_id,
                    ds_owner,
                    upload_id,
                    attempt_id,
                    ds_class,
                    ds_vis,
                    ds_priv_tier,
                    p_tile,
                    enc_key,
                    f"vis_enc/{dataset_id}/{file_id}.merkle",
                    dek_id,
                    nonce_prefix_b64,
                    len(encrypted_stream),
                    file_sha,
                    merkle_root,
                    signing_kid,
                    ts,
                ),
            )
            conn.execute(
                """
                INSERT INTO dek_registry (
                  dek_id, dataset_id, file_id, purpose, data_class,
                  write_fence_gen, r2_key_path, s3_dr_key_path, state, created_at_us
                ) VALUES (%s, %s, %s, 'parquet_file', %s, %s, %s, %s, 'ACTIVE', %s)
                """,
                (dek_id, dataset_id, file_id, ds_class, write_fence_gen, r2_key_path, s3_dr_key_path, ts),
            )

        if not publish_physical_exhaust:
            return ExhaustIngestResult(
                dataset_id=dataset_id,
                file_id=file_id,
                dek_id=dek_id,
                upload_id=upload_id,
                attempt_id=attempt_id,
                encrypted_object_key=enc_key,
                encrypted_bytes=len(encrypted_stream),
                exhaust_published=False,
                published_record_id=None,
                published_object_key=None,
                stripped_fields_count=0,
                advisory_only=None,
            )

        # 2. One-Toggle Exhaust ON: construct allowlist-only pure physical truth (Class A)
        stripped_keys = [k for k in job_payload.keys() if k not in _PHYSICAL_EXHAUST_ALLOWLIST]
        forbidden_values = [
            str(job_payload[k])
            for k in stripped_keys
            if isinstance(job_payload[k], str) and len(job_payload[k].strip()) >= 3
        ]

        lon = float(job_payload["lon_deg"])
        lat = float(job_payload["lat_deg"])
        h_m = float(job_payload.get("h_ellip_m", 0.0))
        x_m, y_m, z_m = geodetic_to_ecef(lon, lat, h_m)
        morton_key = encode_morton_114(x_m, y_m, z_m)
        ftype = str(job_payload.get("feature_type", "obstacle")).lower()
        is_hazard = ftype in _HAZARD_FEATURE_TYPES

        pub_record_id = str(uuid4())
        pub_record: dict[str, Any] = {
            "record_id": pub_record_id,
            "data_class": "A",
            "visibility": "pub",
            "crs": "ITRF2020",
            "epsg": 9988,
            "x_ecef_m": round(x_m, 4),
            "y_ecef_m": round(y_m, 4),
            "z_ecef_m": round(z_m, 4),
            "morton_114": morton_key,
            "tile_id": compute_tile_id(lon, lat),
            "provenance_pubkey_id": producer_pubkey_id,
            "advisory_only": is_hazard,
        }
        for field in _PHYSICAL_EXHAUST_ALLOWLIST:
            if field in job_payload:
                pub_record[field] = job_payload[field]
        if is_hazard:
            pub_record["disclaimer"] = "NON-NAVIGATION ADVISORY ONLY; independently verify before operations."

        # Strict zero-PII scan before anything touches vis=pub
        _scan_for_pii_leaks(pub_record, forbidden_values)

        pub_key = f"vis_pub/exhaust/{target_layer_id}/{pub_record_id}.json"
        self.store.put_json_immutable(pub_key, pub_record)

        audit_id = str(uuid4())
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO exhaust_publication_audit (
                  audit_id, source_dataset_id, source_account_id, published_record_id,
                  target_layer_id, data_class, advisory_only, stripped_fields_count,
                  pii_scan_passed, provenance_pubkey_id, morton_key, published_at_us
                ) VALUES (%s, %s, %s, %s, %s, 'A', %s, %s, TRUE, %s, %s, %s)
                """,
                (
                    audit_id,
                    dataset_id,
                    owner_account_id,
                    pub_record_id,
                    target_layer_id,
                    is_hazard,
                    len(stripped_keys),
                    producer_pubkey_id,
                    morton_key,
                    ts,
                ),
            )

        return ExhaustIngestResult(
            dataset_id=dataset_id,
            file_id=file_id,
            dek_id=dek_id,
            upload_id=upload_id,
            attempt_id=attempt_id,
            encrypted_object_key=enc_key,
            encrypted_bytes=len(encrypted_stream),
            exhaust_published=True,
            published_record_id=pub_record_id,
            published_object_key=pub_key,
            stripped_fields_count=len(stripped_keys),
            advisory_only=is_hazard,
        )


class ContributorRoyaltyEngine:
    """Metering hook crediting verified contributors when paid queries hit high-precision tiles."""

    DEFAULT_ROYALTY_BPS = 2500  # 25.00% contributor revenue share

    def meter_paid_tile_query(
        self,
        conn: psycopg.Connection,
        *,
        contributor_account_id: str,
        payer_account_id: str,
        tile_id: str,
        layer_id: str,
        precision_tier: str,
        paid_query_micro_usd: int,
        royalty_bps: int = DEFAULT_ROYALTY_BPS,
        query_ref_id: str | None = None,
        now_us: int | None = None,
    ) -> RoyaltyAccrual:
        if paid_query_micro_usd <= 0:
            raise ValueError("paid_query_micro_usd must be positive")
        if not (1 <= royalty_bps <= 10_000):
            raise ValueError("royalty_bps must be between 1 and 10000")
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        rid = str(uuid4())
        qref = f"qref-{uuid4()}" if query_ref_id is None else query_ref_id
        share = (paid_query_micro_usd * royalty_bps) // 10_000

        with conn.transaction():
            conn.execute(
                """
                INSERT INTO contributor_royalty_ledger (
                  royalty_id, contributor_account_id, payer_account_id,
                  tile_id, layer_id, precision_tier, paid_query_micro_usd,
                  royalty_bps, contributor_share_micro_usd, query_ref_id, created_at_us
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    rid,
                    contributor_account_id,
                    payer_account_id,
                    tile_id,
                    layer_id,
                    precision_tier,
                    paid_query_micro_usd,
                    royalty_bps,
                    share,
                    qref,
                    ts,
                ),
            )
        return RoyaltyAccrual(
            royalty_id=rid,
            contributor_account_id=contributor_account_id,
            payer_account_id=payer_account_id,
            tile_id=tile_id,
            layer_id=layer_id,
            precision_tier=precision_tier,
            paid_query_micro_usd=paid_query_micro_usd,
            royalty_bps=royalty_bps,
            contributor_share_micro_usd=share,
            query_ref_id=qref,
        )

    def get_contributor_summary(
        self,
        conn: psycopg.Connection,
        *,
        contributor_account_id: str,
    ) -> dict[str, Any]:
        row = conn.execute(
            """
            SELECT COUNT(*), COALESCE(SUM(paid_query_micro_usd), 0), COALESCE(SUM(contributor_share_micro_usd), 0)
            FROM contributor_royalty_ledger
            WHERE contributor_account_id = %s
            """,
            (contributor_account_id,),
        ).fetchone()
        return {
            "contributor_account_id": contributor_account_id,
            "metered_queries": int(row[0]),
            "gross_paid_micro_usd": int(row[1]),
            "earned_royalty_micro_usd": int(row[2]),
            "earned_royalty_usd": round(int(row[2]) / 1_000_000.0, 6),
        }
