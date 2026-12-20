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
import time
from dataclasses import asdict
from typing import Any
from uuid import uuid4

import psycopg

from tilbit_v9.tier1.crypto import tb9s_decrypt_stream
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
from tilbit_v9.tier2.storage import LocalWormObjectStore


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
    ) -> None:
        self.conn = conn
        self.store = LocalWormObjectStore() if store is None else store
        self.key_broker = KeyBroker(self.store, kek=kek or (b"K" * 32))
        self.public_capture = (
            PublicDataCaptureEngine(self.store) if public_capture is None else public_capture
        )
        self.credits = GiveToGetLedger()
        self.exhaust = OneToggleExhaustEngine(self.store, self.key_broker)
        self.royalties = ContributorRoyaltyEngine()
        self.viral_slices = ViralSliceManager()
        self.bounties = CoverageBountyLedger()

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

        return {
            "bbox": list(bbox),
            "view": view,
            "tier_a_layers": tier_a,
            "tier_b_lidar": lidar_info,
            "royalty_accrual": royalty_info,
            "credit_status": credit_status,
        }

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
    ) -> dict[str, Any]:
        """Encrypt proprietary spatial job into vis=enc (TB9S) and optionally emit PII-stripped Class A exhaust."""
        owner_account_id = ensure_free_account_row(self.conn, account_id=owner_account_id)
        self._ensure_granted_dataset(dataset_id=dataset_id, owner_account_id=owner_account_id)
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
        return {
            "ingest": asdict(res),
            "credit_status": credit_status,
        }

    def publish_exhaust(
        self,
        *,
        dataset_id: str,
        owner_account_id: str,
        job_payload: dict[str, Any],
        producer_pubkey_id: str = "pk-opaque-sdk",
        target_layer_id: str = "faa_airspace_obstacles",
    ) -> dict[str, Any]:
        """Explicit helper for One-Toggle Exhaust publication."""
        return self.ingest_spatial_file(
            dataset_id=dataset_id,
            owner_account_id=owner_account_id,
            job_payload=job_payload,
            publish_physical_exhaust=True,
            producer_pubkey_id=producer_pubkey_id,
            target_layer_id=target_layer_id,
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
    ) -> dict[str, Any]:
        """Issue a time-bounded, spatially-scoped grant backed by DatasetKeyGate + WORM."""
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
        return {**grant, **viral}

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
    ) -> dict[str, Any]:
        """Validate live grant via DatasetKeyGate, unwrap DEK, and decrypt TB9S vis=enc payload."""
        resolved_grant_id = resolve_slice_uri(slice_uri) if slice_uri is not None else grant_id
        if not resolved_grant_id:
            raise ValueError("Either grant_id or slice_uri must be provided")
        dek = self.key_broker.unwrap_file_dek(
            self.conn,
            dataset_id=dataset_id,
            file_id=file_id,
            dek_id=dek_id,
            caller_account_id=grantee_account_id,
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
        return json.loads(plaintext.decode("utf-8"))

    # ------------------------------------------------------------------
    # 4. revoke_access (live fail-closed <= 5 s)
    # ------------------------------------------------------------------
    def revoke_access(self, *, dataset_id: str, grant_id: str) -> dict[str, Any]:
        """Revoke a grant in WORM + PG17; subsequent reads fail closed immediately."""
        return self.key_broker.revoke_grant(
            self.conn,
            dataset_id=dataset_id,
            grant_id=grant_id,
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
) -> dict[str, Any]:
    """Return the 6 public sandbox layers without a PostgreSQL connection.

    This is the Python SDK path for the same no-database public read fallback
    used by the MCP server and by ``python -m tilbit_v9.public_query``.
    It never connects to PostgreSQL. Private ingest, sharing, and revocation
    still require ``TilbitClient`` and a local PostgreSQL 17 + PostGIS database.
    """
    from tilbit_v9.no_db_public import NoDatabasePublicClient

    return NoDatabasePublicClient().query_spatial_truth(
        bbox=bbox,
        account_id=account_id,
        layers=layers,
        view=view,
    )



def local_file_store(root: str | None = None):
    """Return a LocalFileStore: write, encrypt, share, decrypt and revoke without PostgreSQL.

    Uses the existing Tier 1 row-envelope crypto. Default root is $TILBIT_LOCAL_STORE or
    ~/.tilbit-v9/local-store. See ``python -m tilbit_v9.local_store --help``.
    """
    from tilbit_v9.local_store import LocalFileStore

    return LocalFileStore(root)


from tilbit_v9.local_store import LocalFileStore  # noqa: E402  (SDK re-export)
