"""Minimal Tilbit v9 Python SDK (Phase 1 Lean Launch).

Exposes the 4-call quickstart + contribution protocol over live PostgreSQL 17,
LocalWormObjectStore, Draft 31 TB9S AES-256-GCM, and DatasetKeyGate (KeyBroker):
  1. query_spatial_truth(...)
  2. ingest_spatial_file(...)
  3. share_3d_slice(...) / read_shared_slice(...)
  4. revoke_access(...)
  + get_credit_status(...) / publish_exhaust(...) / get_contributor_royalties(...)
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from dataclasses import asdict
from typing import Any
from uuid import uuid4

import psycopg

from tilbit_v9.caller_auth import (
    CallerAuthError,
    PgAuthStore,
    default_key_dir,
    load_or_create_private_key,
)
from tilbit_v9.tier1.crypto import tb9s_decrypt_stream
from tilbit_v9.tier2.contribution_protocol import canonical_account_id
from tilbit_v9.tier2.contribution_protocol import (
    ensure_free_account_row,
    ContributorRoyaltyEngine,
    GiveToGetLedger,
    OneToggleExhaustEngine,
    PublicQueryCapExceededError,
)
from tilbit_v9.tier2.growth_expansion import (
    CoverageBountyLedger,
    QuotaExpansionGateError,
    ViralSliceManager,
    resolve_slice_uri,
)
from tilbit_v9.tier2.key_broker import KeyBroker
from tilbit_v9.tier2.public_data_capture import PublicDataCaptureEngine
from pathlib import Path
from tilbit_v9.tier2.storage import LocalWormObjectStore
from tilbit_v9.user_filters import (
    UserFilterProfile,
    UserFilterStore,
    apply_user_filter_to_query_result,
    validate_user_filter_profile,
)


def _database_instance_key(conn: psycopg.Connection) -> str:
    """Identify this database instance, including recreation.

    The database OID changes when a database is dropped and recreated, and the earliest
    account creation time distinguishes a re-seeded database, so owner secrets registered
    for a previous instance are not inherited.
    """
    info = conn.info
    try:
        row = conn.execute(
            "SELECT d.oid::text, (SELECT min(created_at_us) FROM accounts) FROM pg_database d "
            "WHERE d.datname = current_database()"
        ).fetchone()
        oid, first_acct = (row[0], row[1]) if row else ("?", None)
    except psycopg.Error:
        oid, first_acct = "?", None
    return f"{info.host}:{info.port}/{info.dbname}/{oid}/{first_acct}"


def load_kek() -> bytes:
    """Load the PostgreSQL-path key-encryption key. There is no default key in source.

    Order: $TILBIT_KEK_FILE (raw 32 bytes; missing or wrong length fails closed),
    otherwise a random key persisted at $TILBIT_KEY_DIR/pg_master.kek (0600),
    default ~/.tilbit-v9/keys/pg_master.kek, created on first use.
    """
    env_file = os.environ.get("TILBIT_KEK_FILE")
    if env_file:
        path = Path(env_file).expanduser()
        if not path.is_file():
            raise CallerAuthError("KEK_UNAVAILABLE: TILBIT_KEK_FILE does not exist")
        data = path.read_bytes()
        if len(data) != 32:
            raise CallerAuthError("KEK_UNAVAILABLE: TILBIT_KEK_FILE must hold exactly 32 bytes")
        return data
    return load_or_create_private_key(default_key_dir() / "pg_master.kek", 32)


VIEW_PRESET_LAYERS: dict[str, list[str]] = {
    "drone_hazards": ["faa_airspace_obstacles", "public_roads_utilities"],
    "as_applied_audit": ["public_parcels", "usda_ssurgo_soils", "fema_floodplains"],
    "elevation_profile": ["coarse_elevation_ned"],
}


class TilbitClient:
    """Minimal Python SDK client for Tilbit v9 Layers 1-3."""

    def __init__(
        self,
        conn: psycopg.Connection,
        *,
        store: LocalWormObjectStore | None = None,
        kek: bytes | None = None,
        public_capture: PublicDataCaptureEngine | None = None,
        filter_config_path: str | Path | None = None,
    ) -> None:
        self.conn = conn
        self.store = LocalWormObjectStore() if store is None else store
        self.key_broker = KeyBroker(self.store, kek=kek if kek is not None else load_kek())
        self.auth = PgAuthStore(db_key=_database_instance_key(conn))
        self.public_capture = (
            PublicDataCaptureEngine(self.store) if public_capture is None else public_capture
        )
        self.credits = GiveToGetLedger()
        self.exhaust = OneToggleExhaustEngine(self.store, self.key_broker)
        self.royalties = ContributorRoyaltyEngine()
        self.viral_slices = ViralSliceManager()
        self.bounties = CoverageBountyLedger()
        self._filter_config_path = filter_config_path

    def _filter_store(self, filter_config: str | Path | None = None) -> UserFilterStore:
        return UserFilterStore(filter_config if filter_config is not None else self._filter_config_path)

    def set_user_filter(
        self,
        *,
        user_id: str,
        profile: UserFilterProfile | dict[str, Any],
        filter_config: str | Path | None = None,
    ) -> dict[str, Any]:
        return self._filter_store(filter_config).set_profile(user_id, profile)

    def get_user_filter(
        self,
        *,
        user_id: str,
        filter_config: str | Path | None = None,
    ) -> dict[str, Any] | None:
        prof = self._filter_store(filter_config).get_profile(user_id)
        return prof.to_dict() if prof is not None else None

    def delete_user_filter(
        self,
        *,
        user_id: str,
        filter_config: str | Path | None = None,
    ) -> dict[str, Any]:
        deleted = self._filter_store(filter_config).delete_profile(user_id)
        return {"user_id": user_id, "deleted": deleted}

    def list_user_filters(
        self,
        *,
        filter_config: str | Path | None = None,
    ) -> list[dict[str, Any]]:
        return self._filter_store(filter_config).list_profiles()

    def init_sandbox(self) -> dict[str, Any]:
        """Seed the 6 pre-loaded Iowa vis=pub layers and register lazy-hydrated 3DEP LiDAR."""
        return self.public_capture.seed_iowa_sandbox(self.conn)

    def ensure_account_credits(
        self,
        account_id: str,
        *,
        free_pub_query_cap: int = GiveToGetLedger.DEFAULT_FREE_QUERY_CAP,
    ) -> dict[str, Any]:
        return asdict(
            self.credits.ensure_account(
                self.conn,
                account_id=account_id,
                free_pub_query_cap=free_pub_query_cap,
            )
        )

    # ------------------------------------------------------------------
    # 1. query_spatial_truth
    # ------------------------------------------------------------------
    def query_spatial_truth(
        self,
        *,
        bbox: tuple[float, float, float, float],
        account_id: str,
        layers: list[str] | None = None,
        view: str | None = None,
        user_id: str | None = None,
        filter_config: str | Path | None = None,
        user_filter: UserFilterProfile | dict[str, Any] | None = None,
        lazy_hydrate_lidar: bool = False,
        paid_query_micro_usd: int = 0,
        contributor_account_id: str | None = None,
        precision_tier: str = "FRESH_LIDAR",
        mode: str = "sandbox",
    ) -> dict[str, Any]:
        """Query pre-loaded vis=pub layers and optionally lazy-hydrate USGS 3DEP LiDAR."""
        # Additive access path: brand-new accounts (UUID or plain label) are auto-provisioned
        # on first public query as free tier with the existing default free query cap only.
        account_id = ensure_free_account_row(self.conn, account_id=account_id)
        # Enforce Give-to-Get free query cap on unpaid queries with machine-readable 429 gate
        credit_status = None
        if paid_query_micro_usd <= 0:
            try:
                credit_status = asdict(
                    self.credits.consume_public_query(self.conn, account_id=account_id, count=1)
                )
            except PublicQueryCapExceededError as exc:
                st = self.credits.get_status(self.conn, account_id=account_id)
                raise QuotaExpansionGateError(
                    status_code=429,
                    error_code="FREE_PUB_QUERY_CAP_EXCEEDED",
                    message=str(exc),
                    account_id=account_id,
                    used=st.free_pub_queries_used,
                    limit=st.free_pub_query_cap,
                    unit="vis_pub_queries",
                ) from exc
        else:
            credit_status = asdict(self.credits.get_status(self.conn, account_id=account_id))

        target_layers = layers
        if target_layers is None and view in VIEW_PRESET_LAYERS:
            target_layers = VIEW_PRESET_LAYERS[view]

        tier_a = self.public_capture.query_preloaded_layers(
            self.conn,
            bbox=bbox,
            layers=target_layers,
            mode=mode,
        )

        # Log privacy-preserving TILE_ONLY unmet-demand bounty if coarse elevation hit
        bw, bs, be, bn = bbox
        center_lon = 0.5 * (bw + be)
        center_lat = 0.5 * (bs + bn)
        if "coarse_elevation_ned" in tier_a:
            self.bounties.record_unmet_demand(
                self.conn,
                lon_deg=center_lon,
                lat_deg=center_lat,
                requested_layer="coarse_elevation_ned",
            )

        lidar_info: dict[str, Any] | None = None
        royalty_info: dict[str, Any] | None = None
        if lazy_hydrate_lidar:
            hydration = self.public_capture.hydrate_or_fetch_lidar_tile(
                self.conn,
                bbox=bbox,
                mode=mode,
            )
            if not hydration.cache_hit:
                self.bounties.record_unmet_demand(
                    self.conn,
                    lon_deg=center_lon,
                    lat_deg=center_lat,
                    requested_layer="usgs_3dep_lidar",
                )
            lidar_info = asdict(hydration)
            if paid_query_micro_usd > 0 and contributor_account_id is not None:
                accrual = self.royalties.meter_paid_tile_query(
                    self.conn,
                    contributor_account_id=contributor_account_id,
                    payer_account_id=account_id,
                    tile_id=hydration.tile_id,
                    layer_id=hydration.layer_id,
                    precision_tier=precision_tier,
                    paid_query_micro_usd=paid_query_micro_usd,
                )
                royalty_info = asdict(accrual)

        result: dict[str, Any] = {
            "bbox": list(bbox),
            "view": view,
            "tier_a_layers": tier_a,
            "tier_b_lidar": lidar_info,
            "royalty_accrual": royalty_info,
            "credit_status": credit_status,
        }
        active_profile: UserFilterProfile | None = None
        if user_filter is not None:
            active_profile = validate_user_filter_profile(user_filter, user_id=user_id)
        elif user_id is not None:
            active_profile = self._filter_store(filter_config).require_profile(user_id)
        if active_profile is not None:
            result = apply_user_filter_to_query_result(result, active_profile)
        return result

    # ------------------------------------------------------------------
    # 2. ingest_spatial_file (TB9S vis=enc + optional One-Toggle Exhaust)
    # ------------------------------------------------------------------
    def ingest_spatial_file(
        self,
        *,
        dataset_id: str,
        owner_account_id: str,
        job_payload: dict[str, Any],
        publish_physical_exhaust: bool = True,
        producer_pubkey_id: str = "pk-opaque-sdk",
        target_layer_id: str = "faa_airspace_obstacles",
        owner_secret: str | None = None,
    ) -> dict[str, Any]:
        """Encrypt proprietary spatial job into vis=enc (TB9S) and optionally emit PII-stripped Class A exhaust.

        The first ingest of a dataset returns ``owner_secret`` once. Later ingests into the
        same dataset must present it.
        """
        owner_account_id = ensure_free_account_row(self.conn, account_id=owner_account_id)
        existed = self._dataset_exists(dataset_id)
        self._ensure_granted_dataset(dataset_id=dataset_id, owner_account_id=owner_account_id)
        issued_owner_secret: str | None = None
        # A dataset row created outside the SDK (pre-provisioned) has no owner secret yet;
        # its first SDK ingest claims it and returns the secret once.
        if self.auth.owner_registered(dataset_id):
            if not self.auth.verify_owner(dataset_id, owner_secret):
                raise CallerAuthError(
                    "OWNER_AUTH_REQUIRED: ingest into an existing dataset requires the owner_secret "
                    "returned by its first ingest"
                )
        else:
            issued_owner_secret = self.auth.register_owner(dataset_id)
            if issued_owner_secret is None and not self.auth.verify_owner(dataset_id, owner_secret):
                raise CallerAuthError("OWNER_AUTH_REQUIRED: dataset owner secret already registered")
        res = self.exhaust.ingest_with_optional_exhaust(
            self.conn,
            dataset_id=dataset_id,
            owner_account_id=owner_account_id,
            job_payload=job_payload,
            publish_physical_exhaust=publish_physical_exhaust,
            producer_pubkey_id=producer_pubkey_id,
            target_layer_id=target_layer_id,
        )
        # If physical ground truth was verified & contributed, reward Give-to-Get credits
        credit_status = None
        if publish_physical_exhaust and res.exhaust_published:
            credit_status = asdict(
                self.credits.record_verified_contribution(
                    self.conn,
                    account_id=owner_account_id,
                    verified_bytes=max(1024, res.encrypted_bytes),
                )
            )
        out: dict[str, Any] = {
            "ingest": asdict(res),
            "credit_status": credit_status,
        }
        if issued_owner_secret is not None:
            out["owner_secret"] = issued_owner_secret
        return out

    def publish_exhaust(
        self,
        *,
        dataset_id: str,
        owner_account_id: str,
        job_payload: dict[str, Any],
        producer_pubkey_id: str = "pk-opaque-sdk",
        target_layer_id: str = "faa_airspace_obstacles",
        owner_secret: str | None = None,
    ) -> dict[str, Any]:
        """Explicit helper for One-Toggle Exhaust publication."""
        return self.ingest_spatial_file(
            dataset_id=dataset_id,
            owner_account_id=owner_account_id,
            job_payload=job_payload,
            publish_physical_exhaust=True,
            producer_pubkey_id=producer_pubkey_id,
            target_layer_id=target_layer_id,
            owner_secret=owner_secret,
        )

    # ------------------------------------------------------------------
    # 3. share_3d_slice & read_shared_slice (DatasetKeyGate live fence)
    # ------------------------------------------------------------------
    def share_3d_slice(
        self,
        *,
        dataset_id: str,
        grantee_account_id: str,
        bbox: tuple[float, float, float, float] = (-92.85, 42.85, -92.75, 42.95),
        allowed_classes: list[str] | None = None,
        ttl_sec: int = 3600,
        owner_secret: str | None = None,
    ) -> dict[str, Any]:
        """Issue a time-bounded, spatially-scoped grant backed by DatasetKeyGate + WORM.

        Requires the dataset ``owner_secret``. The response carries ``grant_read_secret``
        once; the grantee must present it to read.
        """
        self._require_dataset_owner_secret(dataset_id, owner_secret)
        grantee_account_id = ensure_free_account_row(self.conn, account_id=grantee_account_id)
        grant_id = str(uuid4())
        now_us = int(time.time() * 1_000_000)
        expires_at_us = now_us + int(ttl_sec) * 1_000_000 if ttl_sec > 0 else None
        grant = self.key_broker.issue_grant(
            self.conn,
            grant_id=grant_id,
            dataset_id=dataset_id,
            grantee_account_id=grantee_account_id,
            allowed_classes=allowed_classes or ["A"],
            bbox=bbox,
            expires_at_us=expires_at_us,
            created_at_us=now_us,
        )
        viral = self.viral_slices.register_viral_slice(
            self.conn,
            grant_id=grant_id,
            dataset_id=dataset_id,
            now_us=now_us,
        )
        grant_read_secret = self.auth.register_grant(grant_id, dataset_id)
        return {**grant, **viral, "grant_read_secret": grant_read_secret}

    def read_shared_slice(
        self,
        *,
        dataset_id: str,
        file_id: str,
        dek_id: str,
        upload_id: str,
        attempt_id: str,
        grant_id: str | None = None,
        slice_uri: str | None = None,
        grantee_account_id: str,
        grant_read_secret: str | None = None,
        owner_secret: str | None = None,
    ) -> dict[str, Any]:
        """Validate live grant via DatasetKeyGate, unwrap DEK, and decrypt TB9S vis=enc payload.

        A grantee must present ``grant_read_secret`` for the grant. A caller reading as the
        dataset owner must present the dataset ``owner_secret``. Naming an account id is
        not proof of identity. Grant class and bbox scope are enforced on the decrypted job.
        """
        resolved_grant_id = resolve_slice_uri(slice_uri) if slice_uri is not None else grant_id
        try:
            caller = canonical_account_id(grantee_account_id)
        except (ValueError, TypeError) as exc:
            raise CallerAuthError("CALLER_AUTH_REQUIRED: grantee_account_id is required") from exc
        owner_row = self.conn.execute(
            "SELECT owner_id::text FROM datasets WHERE dataset_id = %s::uuid", (dataset_id,)
        ).fetchone()
        is_owner = owner_row is not None and str(owner_row[0]) == caller
        if is_owner and resolved_grant_id is None:
            if not self.auth.verify_owner(dataset_id, owner_secret):
                raise CallerAuthError("OWNER_AUTH_REQUIRED: owner read requires the dataset owner_secret")
        else:
            if not resolved_grant_id:
                raise ValueError("Either grant_id or slice_uri must be provided")
            if not self.auth.verify_grant_secret(resolved_grant_id, dataset_id, grant_read_secret):
                raise CallerAuthError(
                    "GRANTEE_AUTH_REQUIRED: read requires the grant_read_secret issued with this grant"
                )
        dek = self.key_broker.unwrap_file_dek(
            self.conn,
            dataset_id=dataset_id,
            file_id=file_id,
            dek_id=dek_id,
            caller_account_id=caller,
            grant_id=resolved_grant_id,
        )
        framed = self.store.get(f"vis_enc/{dataset_id}/{file_id}.tb9s")
        plaintext = tb9s_decrypt_stream(
            framed,
            staging_dek=dek,
            dataset_id=dataset_id,
            upload_id=upload_id,
            staging_attempt_id=attempt_id,
        )
        payload = json.loads(plaintext.decode("utf-8"))
        if resolved_grant_id is not None:
            self._enforce_grant_scope(
                dataset_id=dataset_id, file_id=file_id, grant_id=resolved_grant_id, payload=payload
            )
        return payload

    # ------------------------------------------------------------------
    # 4. revoke_access (live fail-closed <= 5 s)
    # ------------------------------------------------------------------
    def revoke_access(self, *, dataset_id: str, grant_id: str, owner_secret: str | None = None) -> dict[str, Any]:
        """Revoke a grant in WORM + PG17; subsequent reads fail closed immediately.

        Requires the dataset ``owner_secret``.
        """
        self._require_dataset_owner_secret(dataset_id, owner_secret)
        return self.key_broker.revoke_grant(
            self.conn,
            dataset_id=dataset_id,
            grant_id=grant_id,
        )

    def _dataset_exists(self, dataset_id: str) -> bool:
        try:
            row = self.conn.execute(
                "SELECT 1 FROM datasets WHERE dataset_id = %s::uuid", (dataset_id,)
            ).fetchone()
        except psycopg.errors.DataError:
            return False
        return row is not None

    def _require_dataset_owner_secret(self, dataset_id: str, owner_secret: object) -> None:
        if not self.auth.verify_owner(dataset_id, owner_secret):
            raise CallerAuthError(
                "OWNER_AUTH_REQUIRED: this operation requires the dataset owner_secret "
                "returned by the dataset's first ingest"
            )

    def _enforce_grant_scope(
        self, *, dataset_id: str, file_id: str, grant_id: str, payload: Any
    ) -> None:
        row = self.conn.execute(
            "SELECT data_class FROM parquet_files WHERE file_id = %s::uuid AND dataset_id = %s::uuid",
            (file_id, dataset_id),
        ).fetchone()
        if row is None:
            row = self.conn.execute(
                "SELECT data_class FROM datasets WHERE dataset_id = %s::uuid", (dataset_id,)
            ).fetchone()
        data_class = str(row[0]).strip() if row is not None else None
        lon = lat = None
        if isinstance(payload, dict):
            try:
                lon = float(payload.get("lon_deg", payload.get("lon")))
                lat = float(payload.get("lat_deg", payload.get("lat")))
            except (TypeError, ValueError):
                lon = lat = None
        self.key_broker.enforce_grant_scope(
            self.conn,
            dataset_id=dataset_id,
            grant_id=grant_id,
            data_class=data_class,
            lon=lon,
            lat=lat,
        )

    def _ensure_granted_dataset(self, *, dataset_id: str, owner_account_id: str) -> None:
        """Create the caller's dataset row on first ingest if it does not exist yet.

        Mirrors the documented quickstart defaults (Class A, visibility=granted,
        privacy_tier=COARSE_INDEX). Existing dataset rows are never modified, and
        ingesting into a dataset owned by another account is rejected.
        """
        now_us = int(time.time() * 1_000_000)
        with self.conn.transaction():
            self.conn.execute(
                """
                INSERT INTO datasets (dataset_id, owner_id, data_class, visibility, privacy_tier, created_at_us)
                VALUES (%s::uuid, %s::uuid, 'A', 'granted', 'COARSE_INDEX', %s)
                ON CONFLICT (dataset_id) DO NOTHING
                """,
                (dataset_id, owner_account_id, now_us),
            )
            row = self.conn.execute(
                "SELECT owner_id::text FROM datasets WHERE dataset_id = %s::uuid",
                (dataset_id,),
            ).fetchone()
        if row is not None and str(row[0]) != owner_account_id:
            raise PermissionError(f"Dataset {dataset_id} is owned by a different account")

    def get_credit_status(self, *, account_id: str) -> dict[str, Any]:
        return asdict(self.credits.get_status(self.conn, account_id=account_id))

    def get_contributor_royalties(self, *, contributor_account_id: str) -> dict[str, Any]:
        return self.royalties.get_contributor_summary(
            self.conn,
            contributor_account_id=contributor_account_id,
        )

    def check_vis_enc_quota(
        self,
        *,
        account_id: str,
        requested_bytes: int,
    ) -> dict[str, Any]:
        """Enforce vis=enc storage quota; raise machine-readable 402 QuotaExpansionGateError if exceeded."""
        st = self.credits.get_status(self.conn, account_id=account_id)
        bal = self.conn.execute(
            "SELECT paid_cash_micro_usd FROM billing.account_balances WHERE account_id = %s::uuid",
            (account_id,),
        ).fetchone()
        paid_micro = int(bal[0]) if bal is not None else 0
        if requested_bytes > st.earned_enc_storage_bytes and paid_micro <= 0:
            raise QuotaExpansionGateError(
                status_code=402,
                error_code="VIS_ENC_QUOTA_EXCEEDED",
                message=(
                    f"Requested {requested_bytes} bytes exceeds free vis=enc quota "
                    f"({st.earned_enc_storage_bytes} bytes) and prepaid balance is 0."
                ),
                account_id=account_id,
                used=requested_bytes,
                limit=st.earned_enc_storage_bytes,
                unit="vis_enc_bytes",
            )
        return {
            "allowed": True,
            "requested_bytes": requested_bytes,
            "free_enc_quota_bytes": st.earned_enc_storage_bytes,
            "paid_cash_micro_usd": paid_micro,
        }

    def get_coverage_bounties(
        self,
        *,
        requested_layer: str | None = None,
        min_demand: int = 1,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Return privacy-preserving TILE_ONLY unmet-demand coverage bounties & royalty multipliers."""
        return self.bounties.list_bounties(
            self.conn,
            requested_layer=requested_layer,
            min_demand=min_demand,
            limit=limit,
        )

def query_public_spatial_truth(
    *,
    bbox: tuple[float, float, float, float] = (-92.82, 42.88, -92.78, 42.91),
    account_id: str = "my-agent",
    layers: list[str] | None = None,
    view: str | None = None,
    user_id: str | None = None,
    filter_config: str | Path | None = None,
    user_filter: UserFilterProfile | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the 6 public sandbox layers without a PostgreSQL connection.

    This is the Python SDK path for the same no-database public read fallback
    used by the MCP server and by ``python -m tilbit_v9.public_query``.
    It never connects to PostgreSQL. Private ingest, sharing, and revocation
    still require ``TilbitClient`` and a local PostgreSQL 17 + PostGIS database.
    """
    from tilbit_v9.no_db_public import NoDatabasePublicClient

    return NoDatabasePublicClient(filter_config_path=filter_config).query_spatial_truth(
        bbox=bbox,
        account_id=account_id,
        layers=layers,
        view=view,
        user_id=user_id,
        filter_config=filter_config,
        user_filter=user_filter,
    )


def user_filter_store(path: str | Path | None = None) -> UserFilterStore:
    """Return a JSON file-backed UserFilterStore (zero PostgreSQL)."""
    return UserFilterStore(path)



def local_file_store(root: str | None = None):
    """Return a LocalFileStore: write, encrypt, share, decrypt and revoke without PostgreSQL.

    Uses the existing Tier 1 row-envelope crypto. Default root is $TILBIT_LOCAL_STORE or
    ~/.tilbit-v9/local-store. See ``python -m tilbit_v9.local_store --help``.
    """
    from tilbit_v9.local_store import LocalFileStore

    return LocalFileStore(root)


from tilbit_v9.local_store import LocalFileStore  # noqa: E402  (SDK re-export)
