"""No-PostgreSQL public read fallback for the Tilbit v9 stdio MCP server.

When local PostgreSQL 17 is not installed or not reachable, the MCP server can still
start and answer ``query_spatial_truth`` for the 6 pre-loaded public (vis=pub) Iowa
sandbox layers. Records come from the exact same deterministic fixtures
(``_IOWA_SANDBOX_RECORDS``) and the exact same ITRF2020 ECEF + 114-bit Morton
normalization (``_normalize_record_ecef``) that ``seed_iowa_sandbox`` writes into the
PostgreSQL-backed object store, so the layer contents are byte-identical to the
seeded sandbox. No data is invented.

Everything that needs durable state (private ingest/encryption, sharing, revocation,
credits, bounties, exhaust publishing, LiDAR hydration cache) fails closed with
``DatabaseRequiredError``.
"""

from __future__ import annotations

import json
from pathlib import Path


from typing import Any

from tilbit_v9.sdk import VIEW_PRESET_LAYERS
from tilbit_v9.tier2.contribution_protocol import GiveToGetLedger, canonical_account_id
from tilbit_v9.tier2.public_data_capture import (
    TIER_A_LAYER_DEFS,
    _IOWA_SANDBOX_RECORDS,
    _normalize_record_ecef,
)

DATABASE_REQUIRED_MESSAGE = (
    "DATABASE_REQUIRED: '{tool}' requires the full local PostgreSQL 17 + PostGIS database. "
    "This Tilbit MCP server is running in the no-database public read fallback "
    "(PostgreSQL was not reachable at startup), which only serves query_spatial_truth "
    "over the public sandbox layers. Install PostgreSQL 17 + PostGIS 3 and restart to enable it."
)


class DatabaseRequiredError(RuntimeError):
    """Raised (fail closed) when a tool needs the full local PostgreSQL database."""



_OPEN_DATASETS = (
    ("natural_earth_places", "public/natural-earth-places.json"),
    ("natural_earth_ports", "public/natural-earth-ports.json"),
    ("natural_earth_airports", "public/natural-earth-airports.json"),
    ("ourairports_large_airports", "public/ourairports-large-airports.json"),
)


def _public_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "public"


def _open_layers_for_bbox(bbox: tuple[float, float, float, float]) -> dict[str, Any]:
    """Return copied public-domain datasets whose points fall inside bbox."""
    bw, bs, be, bn = bbox
    sources = json.loads((_public_dir() / "ingested-sources.json").read_text())
    by_file = {item["file"]: item for item in sources.get("datasets", [])}
    out: dict[str, Any] = {}
    for layer_id, rel in _OPEN_DATASETS:
        path = _public_dir().parent / rel
        doc = json.loads(path.read_text())
        meta = by_file.get(rel, {})
        records = []
        for rec in doc.get("records", []):
            lon = float(rec["lon_deg"])
            lat = float(rec["lat_deg"])
            if bw <= lon <= be and bs <= lat <= bn:
                item = dict(rec)
                item["source_file"] = meta.get("source_file") or doc.get("source_file") or rel
                item["license"] = meta.get("license") or doc.get("license")
                item["source_repo"] = meta.get("source_repo") or doc.get("source_repo")
                records.append(item)
        out[layer_id] = {
            "records": records,
            "source_file": meta.get("source_file") or doc.get("source_file") or rel,
            "license": meta.get("license") or doc.get("license"),
            "copied_file": rel,
        }
    return out


class NoDatabasePublicClient:
    """Read-only public-layer client backed purely by the in-repo sandbox fixtures."""

    backend = "no_database_public_fallback"

    def __init__(self) -> None:
        self._layers: dict[str, list[dict[str, Any]]] = {
            d["layer_id"]: [_normalize_record_ecef(r) for r in _IOWA_SANDBOX_RECORDS[d["layer_id"]]]
            for d in TIER_A_LAYER_DEFS
        }
        self._used: dict[str, int] = {}

    def _require_db(self, tool: str) -> None:
        raise DatabaseRequiredError(DATABASE_REQUIRED_MESSAGE.format(tool=tool))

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
        **_: Any,
    ) -> dict[str, Any]:
        if lazy_hydrate_lidar:
            self._require_db("query_spatial_truth(lazy_hydrate_lidar=true)")
        if paid_query_micro_usd > 0 or contributor_account_id is not None:
            self._require_db("query_spatial_truth(paid_query_micro_usd/contributor_account_id)")
        canon = canonical_account_id(account_id)
        cap = GiveToGetLedger.DEFAULT_FREE_QUERY_CAP
        used = self._used.get(canon, 0) + 1
        self._used[canon] = used

        target_layers = layers
        if target_layers is None and view in VIEW_PRESET_LAYERS:
            target_layers = VIEW_PRESET_LAYERS[view]
        requested = (
            list(target_layers)
            if target_layers is not None
            else [d["layer_id"] for d in TIER_A_LAYER_DEFS]
        )
        bw, bs, be, bn = bbox
        tier_a: dict[str, list[dict[str, Any]]] = {}
        for lid in requested:
            if lid == "usgs_3dep_lidar":
                continue
            tier_a[lid] = [
                dict(rec)
                for rec in self._layers.get(lid, [])
                if bw <= float(rec["lon_deg"]) <= be and bs <= float(rec["lat_deg"]) <= bn
            ]
        return {
            "bbox": list(bbox),
            "view": view,
            "tier_a_layers": tier_a,
            "open_layers": _open_layers_for_bbox(bbox),
            "tier_b_lidar": None,
            "royalty_accrual": None,
            "credit_status": asdict_credit(canon, used, cap),
            "backend": self.backend,
        }

    def ingest_spatial_file(self, **_: Any) -> dict[str, Any]:
        self._require_db("ingest_spatial_file")
        raise AssertionError("unreachable")

    def publish_exhaust(self, **_: Any) -> dict[str, Any]:
        self._require_db("publish_exhaust")
        raise AssertionError("unreachable")

    def share_3d_slice(self, **_: Any) -> dict[str, Any]:
        self._require_db("share_3d_slice")
        raise AssertionError("unreachable")

    def revoke_access(self, **_: Any) -> dict[str, Any]:
        self._require_db("revoke_access")
        raise AssertionError("unreachable")

    def get_credit_status(self, **_: Any) -> dict[str, Any]:
        self._require_db("get_credit_status")
        raise AssertionError("unreachable")

    def get_coverage_bounties(self, **_: Any) -> list[dict[str, Any]]:
        self._require_db("get_coverage_bounties")
        raise AssertionError("unreachable")


def asdict_credit(account_id: str, used: int, cap: int) -> dict[str, Any]:
    """Same shape as Give-to-Get CreditStatus, counted in memory for this process only."""
    return {
        "account_id": account_id,
        "free_pub_queries_used": used,
        "free_pub_query_cap": cap,
        "verified_uploads_count": 0,
        "earned_enc_storage_bytes": 0,
        "rate_limit_tier": "FREE_SANDBOX",
        "rate_limit_qpm": 60,
    }


