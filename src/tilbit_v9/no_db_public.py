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

import gzip
import struct
import json
from pathlib import Path


from typing import Any

from tilbit_v9.sdk import VIEW_PRESET_LAYERS
from tilbit_v9.user_filters import (
    UserFilterProfile,
    UserFilterStore,
    apply_user_filter_to_query_result,
    validate_user_filter_profile,
)
from tilbit_v9.tier2.contribution_protocol import GiveToGetLedger, canonical_account_id
from tilbit_v9.tier2.growth_expansion import QuotaExpansionGateError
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

_FAA_DOF_LAYER = "faa_digital_obstacle_file"
_FAA_DOF_FILE = "public/faa-dof-obstacles.json.gz"
_FEET_TO_METERS = 0.3048


def _public_dir() -> Path:
    root = Path(__file__).resolve().parents[2]
    assets = root / "workers" / "tilbit-v9-query" / "assets"
    if (assets / "ingested-sources.json").exists():
        return assets
    return root / "public"


def _open_layers_for_bbox(bbox: tuple[float, float, float, float]) -> dict[str, Any]:
    """Return copied public-domain datasets whose points fall inside bbox."""
    bw, bs, be, bn = bbox
    sources = json.loads((_public_dir() / "ingested-sources.json").read_text())
    by_file = {item["file"]: item for item in sources.get("datasets", [])}
    out: dict[str, Any] = {}
    for layer_id, rel in _OPEN_DATASETS:
        path = _public_dir() / Path(rel).name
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
    _add_faa_obstacles(out, bbox, by_file)
    _add_census_primary_roads(out, bbox, by_file)
    return out


def _add_faa_obstacles(
    out: dict[str, Any],
    bbox: tuple[float, float, float, float],
    by_file: dict[str, Any],
) -> None:
    """Add FAA Digital Obstacle File records inside bbox.

    FAA source values are copied unchanged. ECEF coordinates are derived fields.
    """
    from tilbit_v9.tier1.geodesy import geodetic_to_ecef

    bw, bs, be, bn = bbox
    path = _public_dir() / "faa-dof-obstacles.json.gz"
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        doc = json.load(fh)
    meta = by_file.get(_FAA_DOF_FILE, {})
    records = []
    for rec in doc.get("records", []):
        lon = float(rec["lon_deg"])
        lat = float(rec["lat_deg"])
        if not (bw <= lon <= be and bs <= lat <= bn):
            continue
        item = dict(rec)
        h_m = float(rec["amsl_ft"]) * _FEET_TO_METERS
        x_m, y_m, z_m = geodetic_to_ecef(lon, lat, h_m)
        item["h_msl_m"] = round(h_m, 4)
        item["height_note"] = (
            "FAA AMSL height in feet, converted to meters. "
            "Not geoid-corrected to ellipsoidal height."
        )
        item["crs"] = "ITRF2020"
        item["x_ecef_m"] = round(x_m, 4)
        item["y_ecef_m"] = round(y_m, 4)
        item["z_ecef_m"] = round(z_m, 4)
        item["advisory_only"] = True
        item["source_file"] = meta.get("source_file") or _FAA_DOF_FILE
        item["license"] = meta.get("license") or "public domain"
        item["source_repo"] = meta.get("source_repo")
        records.append(item)
    out[_FAA_DOF_LAYER] = {
        "records": records,
        "source_file": meta.get("source_file") or _FAA_DOF_FILE,
        "license": meta.get("license") or "public domain",
        "copied_file": _FAA_DOF_FILE,
        "advisory_only": True,
    }



_CENSUS_ROADS_LAYER = "census_tiger_primary_roads"
_CENSUS_ROADS_FILE = "public/census-tiger-primary-roads.bin.gz"


def _add_census_primary_roads(
    out: dict[str, Any],
    bbox: tuple[float, float, float, float],
    by_file: dict[str, Any],
) -> None:
    """Add Census TIGER/Line 2025 primary roads that meet the query box."""
    bw, bs, be, bn = bbox
    path = _public_dir() / "census-tiger-primary-roads.bin.gz"
    raw = gzip.open(path, "rb").read()
    meta = by_file.get(_CENSUS_ROADS_FILE, {})
    count = struct.unpack_from("<I", raw, 0)[0]
    pos = 4
    records = []
    for _ in range(count):
        lid_len = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
        linearid = raw[pos:pos + lid_len].decode("ascii")
        pos += lid_len
        name_len = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
        name = raw[pos:pos + name_len].decode("utf-8")
        pos += name_len
        rttyp = raw[pos:pos + 1].decode("ascii").strip()
        pos += 1
        mtfcc_len = raw[pos]
        pos += 1
        mtfcc = raw[pos:pos + mtfcc_len].decode("ascii")
        pos += mtfcc_len
        npoints = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        coords = []
        xmin = ymin = float("inf")
        xmax = ymax = float("-inf")
        inside = False
        for _i in range(npoints):
            lon_i, lat_i = struct.unpack_from("<ii", raw, pos)
            pos += 8
            lon = lon_i / 1e5
            lat = lat_i / 1e5
            coords.append([lon, lat])
            if lon < xmin:
                xmin = lon
            if lon > xmax:
                xmax = lon
            if lat < ymin:
                ymin = lat
            if lat > ymax:
                ymax = lat
            if bw <= lon <= be and bs <= lat <= bn:
                inside = True
        if not inside:
            continue
        if xmax < bw or xmin > be or ymax < bs or ymin > bn:
            continue
        records.append({
            "linearid": linearid,
            "name": name,
            "rttyp": rttyp,
            "mtfcc": mtfcc,
            "lon_deg": coords[0][0],
            "lat_deg": coords[0][1],
            "vertex_count": npoints,
            "source_crs": "NAD83",
            "source_file": meta.get("source_file") or _CENSUS_ROADS_FILE,
            "license": meta.get("license"),
            "source_repo": meta.get("source_repo"),
        })
    out[_CENSUS_ROADS_LAYER] = {
        "records": records,
        "source_file": meta.get("source_file") or _CENSUS_ROADS_FILE,
        "license": meta.get("license"),
        "copied_file": _CENSUS_ROADS_FILE,
    }


class NoDatabasePublicClient:
    """Read-only public-layer client backed purely by the in-repo sandbox fixtures."""

    backend = "no_database_public_fallback"

    def __init__(self, *, filter_config_path: str | Path | None = None) -> None:
        self._layers: dict[str, list[dict[str, Any]]] = {
            d["layer_id"]: [_normalize_record_ecef(r) for r in _IOWA_SANDBOX_RECORDS[d["layer_id"]]]
            for d in TIER_A_LAYER_DEFS
        }
        self._used: dict[str, int] = {}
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

    def _require_db(self, tool: str) -> None:
        raise DatabaseRequiredError(DATABASE_REQUIRED_MESSAGE.format(tool=tool))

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
        **_: Any,
    ) -> dict[str, Any]:
        if lazy_hydrate_lidar:
            self._require_db("query_spatial_truth(lazy_hydrate_lidar=true)")
        if paid_query_micro_usd > 0 or contributor_account_id is not None:
            self._require_db("query_spatial_truth(paid_query_micro_usd/contributor_account_id)")
        canon = canonical_account_id(account_id)
        cap = GiveToGetLedger.DEFAULT_FREE_QUERY_CAP
        used = self._used.get(canon, 0)
        # Step 69: contribution driver K1. A call over the free cap returns the same
        # structured 429 gate, naming the Give-to-Get path, that the PostgreSQL path returns.
        if used + 1 > cap:
            raise QuotaExpansionGateError(
                status_code=429,
                error_code="FREE_PUB_QUERY_CAP_EXCEEDED",
                message=(
                    f"Free vis=pub query cap exceeded ({used}+1 > {cap}); "
                    "upload verified ground-truth fixes/scans or upgrade tier."
                ),
                account_id=canon,
                used=used,
                limit=cap,
                unit="vis_pub_queries",
            )
        used += 1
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
        result = {
            "bbox": list(bbox),
            "view": view,
            "tier_a_layers": tier_a,
            "open_layers": _open_layers_for_bbox(bbox),
            "tier_b_lidar": None,
            "royalty_accrual": None,
            "credit_status": asdict_credit(canon, used, cap),
            "backend": self.backend,
        }
        # Step 60: stored vis=pub contributions inside the bbox are part of the public result.
        from tilbit_v9.contribution_intake import public_contributions_in_bbox

        result["contributions"] = public_contributions_in_bbox(tuple(bbox))  # type: ignore[arg-type]
        # Step 63: a coarse tile with no public data logs a TILE_ONLY demand signal (zero PII).
        from tilbit_v9.demand_signals import log_query_demand_if_uncovered

        log_query_demand_if_uncovered(result, tuple(bbox))  # type: ignore[arg-type]
        active_profile: UserFilterProfile | None = None
        if user_filter is not None:
            active_profile = validate_user_filter_profile(user_filter, user_id=user_id)
        elif user_id is not None:
            active_profile = self._filter_store(filter_config).require_profile(user_id)
        if active_profile is not None:
            result = apply_user_filter_to_query_result(result, active_profile)
        return result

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


