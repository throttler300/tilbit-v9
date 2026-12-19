"""Tier 2/3 Spec-Compliant Phase 1 Growth & Expansion Hooks.

1. Viral 3D Slice Sharing (tilbit://slice/<opaque_grant_id>):
   - Portable read-only URI + 1-command MCP quickstart + next_action fork hint.
   - Strictly opaque UUIDs only (zero owner PII/metadata); bound to DatasetKeyGate
     so revoke_access fails closed immediately (403 GRANT_REVOKED).
2. Machine-Readable Expansion Gates (HTTP 402 / 429 structured payloads):
   - Deterministic self-serve paths when free vis=pub query cap (429) or vis=enc
     storage quota (402) is reached:
       (a) Give-to-Get verified Class A physical truth contribution
       (b) Prepaid balance top-up via PG17 atomic billing guard (migrations/005_billing_guard.sql)
3. Unmet-Demand Coverage Bounty Ledger:
   - Privacy-preserving TILE_ONLY per-tile demand signals (tile_morton_id, requested_layer,
     demand_count, zero user PII).
   - Bounded Contributor Royalty multiplier (1.0x -> 3.0x) capped by a hard unit-economics
     platform margin floor (>= 40% net platform share).
"""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass
from typing import Any

import psycopg

from tilbit_v9.tier1.geodesy import encode_morton_114, geodetic_to_ecef
from tilbit_v9.tier2.contribution_protocol import PublicQueryCapExceededError


SLICE_URI_RE = re.compile(
    r"^tilbit://slice/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)

# Unit-economics guardrails for Coverage Bounty Royalty Multiplier
BASE_ROYALTY_BPS = 2_000          # 20.0% base contributor royalty
MAX_BOUNTY_MULTIPLIER = 3.0       # Hard 3.0x cap
MAX_EFFECTIVE_ROYALTY_BPS = 6_000 # Hard 60.0% contributor cap -> >= 40.0% platform margin floor
PLATFORM_MARGIN_FLOOR_BPS = 10_000 - MAX_EFFECTIVE_ROYALTY_BPS  # 4,000 bps (40%)


class QuotaExpansionGateError(PublicQueryCapExceededError):
    """Machine-readable 402/429 expansion gate error with self-serve Give-to-Get & Prepaid paths."""

    def __init__(
        self,
        *,
        status_code: int,
        error_code: str,
        message: str,
        account_id: str,
        used: int,
        limit: int,
        unit: str,
    ) -> None:
        if status_code not in (402, 429):
            raise ValueError(f"Expansion gate status_code must be 402 or 429, got {status_code}")
        self.status_code = status_code
        self.error_code = error_code
        self.account_id = account_id
        self.used = used
        self.limit = limit
        self.unit = unit
        super().__init__(message)

    def to_payload(self) -> dict[str, Any]:
        return build_expansion_gate_payload(
            status_code=self.status_code,
            error_code=self.error_code,
            message=str(self),
            used=self.used,
            limit=self.limit,
            unit=self.unit,
        )


def build_expansion_gate_payload(
    *,
    status_code: int,
    error_code: str,
    message: str,
    used: int,
    limit: int,
    unit: str,
) -> dict[str, Any]:
    """Deterministic machine-readable 402/429 expansion payload for external AI agents."""
    return {
        "status_code": status_code,
        "error_code": error_code,
        "message": message,
        "quota": {
            "used": int(used),
            "limit": int(limit),
            "unit": unit,
        },
        "self_serve_paths": [
            {
                "path_id": "give_to_get_contribution",
                "title": "Upload verified Class A physical truth for instant Give-to-Get credits",
                "mcp_tool": "ingest_spatial_file",
                "required_arguments": {
                    "publish_physical_exhaust": True,
                },
                "reward": {
                    "free_pub_query_cap_delta": 25,
                    "free_enc_quota_bytes_delta": 50 * 1024 * 1024,
                    "rate_limit_tier_upgrade": "CONTRIBUTOR",
                },
            },
            {
                "path_id": "prepaid_balance_topup",
                "title": "Top up prepaid balance via atomic PG17 billing guard",
                "billing_table": "billing.account_balances",
                "migration": "migrations/005_billing_guard.sql",
                "settlement_currency": "micro_usd",
                "min_topup_micro_usd": 5_000_000,  # $5.00
                "atomic_reservation_table": "billing.billing_reservations",
            },
        ],
    }


def resolve_slice_uri(slice_uri: str) -> str:
    """Validate a portable tilbit://slice/<opaque_grant_id> URI and return its grant_id."""
    m = SLICE_URI_RE.match(slice_uri.strip())
    if not m:
        raise ValueError(f"Invalid Tilbit slice URI (expected tilbit://slice/<uuid>): {slice_uri!r}")
    return m.group(1)


class ViralSliceManager:
    """Registers and formats privacy-preserving tilbit://slice/<opaque_grant_id> share links."""

    def register_viral_slice(
        self,
        conn: psycopg.Connection,
        *,
        grant_id: str,
        dataset_id: str,
        now_us: int | None = None,
    ) -> dict[str, Any]:
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        slice_uri = f"tilbit://slice/{grant_id}"
        # Strict format check ensures zero PII can ever be smuggled into the URI
        resolve_slice_uri(slice_uri)
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO viral_slice_links (slice_uri, grant_id, dataset_id, created_at_us)
                VALUES (%s, %s::uuid, %s::uuid, %s)
                ON CONFLICT (slice_uri) DO NOTHING
                """,
                (slice_uri, grant_id, dataset_id, ts),
            )
        return {
            "slice_uri": slice_uri,
            "access_mode": "READ_ONLY",
            "key_fence": "DatasetKeyGate",
            "mcp_quickstart": (
                "python3 -m tilbit_v9.mcp_server --sandbox  "
                f"# then read slice_uri={slice_uri} with your grantee_account_id"
            ),
            "next_action": {
                "action": "mint_own_key_and_fork_vis_enc",
                "summary": (
                    "This slice is read-only and revocable in <= 5s via DatasetKeyGate. "
                    "Mint your own Tilbit key to fork or store private vis=enc layers."
                ),
                "mcp_tool": "ingest_spatial_file",
                "default_exhaust_toggle": True,
            },
        }


def compute_bounty_multiplier(demand_count: int) -> tuple[float, int]:
    """Compute bounded Contributor Royalty multiplier (1.0x -> 3.0x) and effective bps.

    Guarantees effective_royalty_bps <= MAX_EFFECTIVE_ROYALTY_BPS (6000 bps = 60%),
    preserving >= 40% gross platform margin floor at all demand levels.
    """
    n = max(1, int(demand_count))
    if n <= 1:
        mult = 1.0
    else:
        # Smooth logarithmic ramp: 1 -> 1.0x, 4 -> 1.75x, 16 -> 2.5x, >= 64 -> 3.0x
        mult = min(MAX_BOUNTY_MULTIPLIER, round(1.0 + 0.375 * math.log2(n), 4))
    mult = max(1.0, min(MAX_BOUNTY_MULTIPLIER, mult))
    effective_bps = min(MAX_EFFECTIVE_ROYALTY_BPS, int(round(BASE_ROYALTY_BPS * mult)))
    return mult, effective_bps


@dataclass(frozen=True, slots=True)
class CoverageBountyRecord:
    tile_morton_id: str
    requested_layer: str
    demand_count: int
    royalty_multiplier: float
    effective_royalty_bps: int
    platform_margin_floor_bps: int
    last_requested_at_us: int


class CoverageBountyLedger:
    """Privacy-preserving TILE_ONLY unmet-demand ledger (zero user PII)."""

    def record_unmet_demand(
        self,
        conn: psycopg.Connection,
        *,
        lon_deg: float,
        lat_deg: float,
        requested_layer: str,
        now_us: int | None = None,
    ) -> CoverageBountyRecord:
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        x_m, y_m, z_m = geodetic_to_ecef(lon_deg, lat_deg, 0.0)
        tile_morton_id = encode_morton_114(x_m, y_m, z_m)[:12]
        with conn.transaction():
            row = conn.execute(
                """
                INSERT INTO coverage_demand_bounties (
                  tile_morton_id, requested_layer, demand_count, last_requested_at_us
                ) VALUES (%s, %s, 1, %s)
                ON CONFLICT (tile_morton_id, requested_layer) DO UPDATE SET
                  demand_count = coverage_demand_bounties.demand_count + 1,
                  last_requested_at_us = EXCLUDED.last_requested_at_us
                RETURNING tile_morton_id, requested_layer, demand_count, last_requested_at_us
                """,
                (tile_morton_id, requested_layer, ts),
            ).fetchone()
        assert row is not None
        mult, eff_bps = compute_bounty_multiplier(int(row[2]))
        return CoverageBountyRecord(
            tile_morton_id=str(row[0]),
            requested_layer=str(row[1]),
            demand_count=int(row[2]),
            royalty_multiplier=mult,
            effective_royalty_bps=eff_bps,
            platform_margin_floor_bps=10_000 - eff_bps,
            last_requested_at_us=int(row[3]),
        )

    def list_bounties(
        self,
        conn: psycopg.Connection,
        *,
        requested_layer: str | None = None,
        min_demand: int = 1,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        if requested_layer is not None:
            rows = conn.execute(
                """
                SELECT tile_morton_id, requested_layer, demand_count, last_requested_at_us
                FROM coverage_demand_bounties
                WHERE requested_layer = %s AND demand_count >= %s
                ORDER BY demand_count DESC, last_requested_at_us DESC
                LIMIT %s
                """,
                (requested_layer, int(min_demand), int(limit)),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT tile_morton_id, requested_layer, demand_count, last_requested_at_us
                FROM coverage_demand_bounties
                WHERE demand_count >= %s
                ORDER BY demand_count DESC, last_requested_at_us DESC
                LIMIT %s
                """,
                (int(min_demand), int(limit)),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            demand = int(r[2])
            mult, eff_bps = compute_bounty_multiplier(demand)
            out.append(
                {
                    "tile_morton_id": str(r[0]),
                    "requested_layer": str(r[1]),
                    "demand_count": demand,
                    "royalty_multiplier": mult,
                    "effective_royalty_bps": eff_bps,
                    "platform_margin_floor_bps": 10_000 - eff_bps,
                    "last_requested_at_us": int(r[3]),
                    "privacy_scope": "TILE_ONLY",
                }
            )
        return out
