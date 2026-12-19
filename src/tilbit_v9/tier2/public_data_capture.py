"""Tier 2 Two-Tier Public Data Capture & Lazy-Hydration Engine (Phase 1 Lean Launch).

Tier A (Pre-loaded lightweight vis=pub national layers, Iowa county sandbox):
  1. faa_airspace_obstacles (Class A, advisory_only=True)
  2. usda_ssurgo_soils (Class B)
  3. fema_floodplains (Class B, advisory_only=True)
  4. public_parcels (Class A)
  5. public_roads_utilities (Class A, advisory_only=True)
  6. coarse_elevation_ned (Class B)

Tier B (Lazy-hydrated heavy vis=pub datasets):
  - usgs_3dep_lidar: Never bulk-mirrored upfront. On first query for an unhydrated tile,
    fetches source points, normalizes to canonical ITRF2020 ECEF 3D Parquet with 114-bit
    Morton keys and source SHA-256 fingerprint, caches permanently in vis=pub object store
    + pub_tile_hydration_cache, and serves all subsequent queries from cache with zero re-hydration.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import time
from dataclasses import dataclass
from typing import Any, Callable

import pyarrow as pa
import pyarrow.parquet as pq
import psycopg

from tilbit_v9.tier1.geodesy import encode_morton_114, geodetic_to_ecef, tile_id as compute_tile_id
from tilbit_v9.tier2.live_federal_feeds import FederalFeedError, LiveFederalFeedsClient
from tilbit_v9.tier2.storage import LocalWormObjectStore


TIER_A_LAYER_DEFS: tuple[dict[str, Any], ...] = (
    {
        "layer_id": "faa_airspace_obstacles",
        "tier": "TIER_A_PRELOADED",
        "title": "FAA Airspace & Vertical Obstacles (Iowa Sandbox)",
        "source_authority": "FAA DOF / NASR",
        "data_class": "A",
        "advisory_only": True,
    },
    {
        "layer_id": "usda_ssurgo_soils",
        "tier": "TIER_A_PRELOADED",
        "title": "USDA SSURGO Soil Survey (Iowa Sandbox)",
        "source_authority": "USDA NRCS SSURGO",
        "data_class": "B",
        "advisory_only": False,
    },
    {
        "layer_id": "fema_floodplains",
        "tier": "TIER_A_PRELOADED",
        "title": "FEMA National Flood Hazard Layer (Iowa Sandbox)",
        "source_authority": "FEMA NFHL",
        "data_class": "B",
        "advisory_only": True,
    },
    {
        "layer_id": "public_parcels",
        "tier": "TIER_A_PRELOADED",
        "title": "Public Cadastral Parcels (Butler/Floyd County, IA)",
        "source_authority": "Iowa GIS Open Data",
        "data_class": "A",
        "advisory_only": False,
    },
    {
        "layer_id": "public_roads_utilities",
        "tier": "TIER_A_PRELOADED",
        "title": "Public Roads & Transmission Utility Corridors",
        "source_authority": "Iowa DOT / HIFLD Public",
        "data_class": "A",
        "advisory_only": True,
    },
    {
        "layer_id": "coarse_elevation_ned",
        "tier": "TIER_A_PRELOADED",
        "title": "Coarse 10m Elevation Baseline (NED)",
        "source_authority": "USGS 3DEP 1/3 Arc-Second",
        "data_class": "B",
        "advisory_only": False,
    },
)

TIER_B_LIDAR_LAYER_DEF: dict[str, Any] = {
    "layer_id": "usgs_3dep_lidar",
    "tier": "TIER_B_LAZY_HYDRATED",
    "title": "USGS 3DEP High-Res LiDAR (Lazy-Hydrated ECEF 3D Parquet)",
    "source_authority": "USGS 3DEP Entwine / LAZ",
    "data_class": "A",
    "advisory_only": False,
}


# Deterministic Iowa sandbox (Greene / Butler County, IA: ~42.89N, -92.80W)
_IOWA_SANDBOX_RECORDS: dict[str, list[dict[str, Any]]] = {
    "faa_airspace_obstacles": [
        {
            "feature_id": "faa-ia-obs-001",
            "feature_type": "guyed_tower",
            "lon_deg": -92.8012,
            "lat_deg": 42.8934,
            "h_ellip_m": 312.5,
            "height_agl_m": 61.0,
            "advisory_only": True,
            "disclaimer": "NON-NAVIGATION ADVISORY ONLY; verify visually before flight.",
        },
        {
            "feature_id": "faa-ia-obs-002",
            "feature_type": "grain_leg_elevator",
            "lon_deg": -92.7965,
            "lat_deg": 42.8961,
            "h_ellip_m": 304.2,
            "height_agl_m": 38.4,
            "advisory_only": True,
            "disclaimer": "NON-NAVIGATION ADVISORY ONLY; verify visually before flight.",
        },
    ],
    "usda_ssurgo_soils": [
        {
            "feature_id": "ssurgo-ia-012-138B",
            "map_unit": "138B",
            "soil_name": "Clarion loam, 2 to 6 percent slopes",
            "drainage_class": "well_drained",
            "lon_deg": -92.8050,
            "lat_deg": 42.8910,
            "h_ellip_m": 298.0,
            "advisory_only": False,
        },
    ],
    "fema_floodplains": [
        {
            "feature_id": "fema-ia-shellrock-ae",
            "flood_zone": "AE",
            "waterbody": "Shell Rock River",
            "base_flood_elev_m": 289.4,
            "lon_deg": -92.7980,
            "lat_deg": 42.8902,
            "h_ellip_m": 289.4,
            "advisory_only": True,
        },
    ],
    "public_parcels": [
        {
            "feature_id": "parcel-butler-t93n-r17w-s12",
            "county": "Butler, IA",
            "plss": "T93N R17W SEC 12 NE1/4",
            "acres": 158.4,
            "lon_deg": -92.8030,
            "lat_deg": 42.8940,
            "h_ellip_m": 299.1,
            "advisory_only": False,
        },
    ],
    "public_roads_utilities": [
        {
            "feature_id": "util-ia-69kv-line-01",
            "corridor_type": "overhead_transmission_69kv",
            "clearance_m": 11.2,
            "lon_deg": -92.8001,
            "lat_deg": 42.8920,
            "h_ellip_m": 301.8,
            "advisory_only": True,
        },
    ],
    "coarse_elevation_ned": [
        {
            "feature_id": "ned10m-ia-greene-center",
            "resolution_m": 10.0,
            "lon_deg": -92.8000,
            "lat_deg": 42.8930,
            "h_ellip_m": 297.6,
            "advisory_only": False,
        },
    ],
}


@dataclass(frozen=True, slots=True)
class HydrationResult:
    layer_id: str
    tile_id: str
    morton_prefix: str
    cache_hit: bool
    parquet_object_key: str
    parquet_sha256_hex: str
    source_sha256_hex: str
    point_count: int
    compressed_bytes: int
    hit_count: int
    sample_points: list[dict[str, Any]]


def default_usgs_3dep_source_fetcher(
    tile_key: str,
    bbox: tuple[float, float, float, float],
    *,
    grid_n: int = 8,
) -> tuple[str, bytes, list[dict[str, Any]]]:
    """Deterministic offline USGS 3DEP LiDAR tile source for $0 local verification.

    In production Phase 1+, this callable swaps to an HTTP range-reader against
    USGS 3DEP Entwine / COG endpoints while keeping the exact ECEF Parquet cache contract.
    """
    bw, bs, be, bn = bbox
    points: list[dict[str, Any]] = []
    for ix in range(grid_n):
        fx = (ix + 0.5) / grid_n
        lon = bw + (be - bw) * fx
        for iy in range(grid_n):
            fy = (iy + 0.5) / grid_n
            lat = bs + (bn - bs) * fy
            # Smooth Iowa rolling terrain + deterministic micro-relief
            h_ellip = 295.0 + 3.2 * math.sin(fx * math.pi) * math.cos(fy * math.pi) + 0.15 * ((ix + iy) % 3)
            points.append(
                {
                    "lon_deg": round(lon, 7),
                    "lat_deg": round(lat, 7),
                    "h_ellip_m": round(h_ellip, 4),
                    "intensity": 120 + ((ix * 7 + iy * 13) % 80),
                    "classification": 2,  # ASPRS Ground
                }
            )
    source_uri = f"https://rockyweb.usgs.gov/vdelivery/Datasets/Staged/Elevation/LPC/Projects/IA_Statewide/{tile_key}.laz"
    raw_bytes = json.dumps({"source_uri": source_uri, "points": points}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return source_uri, raw_bytes, points


def _normalize_record_ecef(rec: dict[str, Any]) -> dict[str, Any]:
    lon = float(rec["lon_deg"])
    lat = float(rec["lat_deg"])
    h = float(rec.get("h_ellip_m", 0.0))
    x_m, y_m, z_m = geodetic_to_ecef(lon, lat, h)
    morton = encode_morton_114(x_m, y_m, z_m)
    out = dict(rec)
    out["crs"] = "ITRF2020"
    out["epsg"] = 9988
    out["x_ecef_m"] = round(x_m, 4)
    out["y_ecef_m"] = round(y_m, 4)
    out["z_ecef_m"] = round(z_m, 4)
    out["morton_114"] = morton
    out["tile_id"] = compute_tile_id(lon, lat)
    return out


class PublicDataCaptureEngine:
    """Two-Tier vis=pub data manager: pre-loaded lightweight layers + lazy-hydrated 3DEP LiDAR."""

    def __init__(
        self,
        store: LocalWormObjectStore,
        lidar_fetcher: Callable[[str, tuple[float, float, float, float]], tuple[str, bytes, list[dict[str, Any]]]] | None = None,
        live_feeds: LiveFederalFeedsClient | None = None,
    ) -> None:
        self.store = store
        self._lidar_fetcher = default_usgs_3dep_source_fetcher if lidar_fetcher is None else lidar_fetcher
        self._live_feeds = live_feeds

    def seed_iowa_sandbox(self, conn: psycopg.Connection, *, now_us: int | None = None) -> dict[str, Any]:
        """Pre-load the 6 lightweight Tier A vis=pub layers and register Tier B lazy 3DEP LiDAR."""
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        seeded_layers: list[str] = []

        with conn.transaction():
            for layer_def in TIER_A_LAYER_DEFS:
                lid = layer_def["layer_id"]
                normalized = [_normalize_record_ecef(r) for r in _IOWA_SANDBOX_RECORDS[lid]]
                payload_bytes = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
                obj_key = f"vis_pub/{lid}/iowa_sandbox.json"
                if not self.store.exists(obj_key):
                    self.store.put_immutable(obj_key, payload_bytes)
                conn.execute(
                    """
                    INSERT INTO pub_layer_catalog (
                      layer_id, tier, title, source_authority, data_class,
                      advisory_only, preloaded_record_count, storage_bytes, created_at_us, updated_at_us
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (layer_id) DO UPDATE SET
                      preloaded_record_count = EXCLUDED.preloaded_record_count,
                      storage_bytes = EXCLUDED.storage_bytes,
                      updated_at_us = EXCLUDED.updated_at_us
                    """,
                    (
                        lid,
                        layer_def["tier"],
                        layer_def["title"],
                        layer_def["source_authority"],
                        layer_def["data_class"],
                        layer_def["advisory_only"],
                        len(normalized),
                        len(payload_bytes),
                        ts,
                        ts,
                    ),
                )
                seeded_layers.append(lid)

            # Register Tier B USGS 3DEP LiDAR with 0 preloaded records (strictly lazy-hydrated)
            conn.execute(
                """
                INSERT INTO pub_layer_catalog (
                  layer_id, tier, title, source_authority, data_class,
                  advisory_only, preloaded_record_count, storage_bytes, created_at_us, updated_at_us
                ) VALUES (%s, %s, %s, %s, %s, %s, 0, 0, %s, %s)
                ON CONFLICT (layer_id) DO NOTHING
                """,
                (
                    TIER_B_LIDAR_LAYER_DEF["layer_id"],
                    TIER_B_LIDAR_LAYER_DEF["tier"],
                    TIER_B_LIDAR_LAYER_DEF["title"],
                    TIER_B_LIDAR_LAYER_DEF["source_authority"],
                    TIER_B_LIDAR_LAYER_DEF["data_class"],
                    TIER_B_LIDAR_LAYER_DEF["advisory_only"],
                    ts,
                    ts,
                ),
            )

        return {
            "tier_a_preloaded_layers": seeded_layers,
            "tier_b_lazy_layers": [TIER_B_LIDAR_LAYER_DEF["layer_id"]],
        }

    def list_catalog(self, conn: psycopg.Connection) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT layer_id, tier, title, source_authority, data_class, advisory_only,
                   preloaded_record_count, storage_bytes
            FROM pub_layer_catalog
            ORDER BY tier, layer_id
            """
        ).fetchall()
        return [
            {
                "layer_id": r[0],
                "tier": r[1],
                "title": r[2],
                "source_authority": r[3],
                "data_class": r[4],
                "advisory_only": r[5],
                "preloaded_record_count": r[6],
                "storage_bytes": r[7],
            }
            for r in rows
        ]

    def query_preloaded_layers(
        self,
        conn: psycopg.Connection,
        *,
        bbox: tuple[float, float, float, float],
        layers: list[str] | None = None,
        mode: str = "sandbox",
    ) -> dict[str, list[dict[str, Any]]]:
        """Query lightweight Tier A vis=pub layers filtered by bounding box.

        mode="sandbox" (default): deterministic local Iowa fixtures (zero network).
        mode="live": lazy-hydrate real unauthenticated US federal feeds on cache miss
                     and cache permanently in vis=pub object store.
        """
        bw, bs, be, bn = bbox
        requested = layers if layers is not None else [d["layer_id"] for d in TIER_A_LAYER_DEFS]
        results: dict[str, list[dict[str, Any]]] = {}

        for lid in requested:
            if lid == "usgs_3dep_lidar":
                continue
            obj_key = f"vis_pub/{lid}/iowa_sandbox.json"
            if not self.store.exists(obj_key):
                results[lid] = []
                continue
            records = self.store.get_json(obj_key)
            matched = [
                rec
                for rec in records
                if bw <= float(rec["lon_deg"]) <= be and bs <= float(rec["lat_deg"]) <= bn
            ]
            # Also include any One-Toggle Exhaust Class A records published into this layer
            for key in self.store.list_prefix(f"vis_pub/exhaust/{lid}/"):
                ex_rec = self.store.get_json(key)
                if bw <= float(ex_rec["lon_deg"]) <= be and bs <= float(ex_rec["lat_deg"]) <= bn:
                    matched.append(ex_rec)
            if mode == "live" and not matched:
                matched = self._fetch_and_cache_live_layer(lid, bbox)
            results[lid] = matched
        return results

    def _fetch_and_cache_live_layer(
        self,
        layer_id: str,
        bbox: tuple[float, float, float, float],
    ) -> list[dict[str, Any]]:
        bw, bs, be, bn = bbox
        center_lon = 0.5 * (bw + be)
        center_lat = 0.5 * (bs + bn)
        t_id = compute_tile_id(center_lon, center_lat)
        cache_key = f"vis_pub/live_cache/{layer_id}/{t_id}.json"
        if self.store.exists(cache_key):
            return list(self.store.get_json(cache_key))

        feeds = self._live_feeds if self._live_feeds is not None else LiveFederalFeedsClient()
        if layer_id == "fema_floodplains":
            res = feeds.fetch_fema_nfhl(lon_deg=center_lon, lat_deg=center_lat)
        elif layer_id == "usda_ssurgo_soils":
            res = feeds.fetch_usda_ssurgo(lon_deg=center_lon, lat_deg=center_lat)
        elif layer_id == "faa_airspace_obstacles":
            res = feeds.fetch_faa_airspace(bbox=bbox)
        elif layer_id == "coarse_elevation_ned":
            res = feeds.fetch_usgs_epqs_elevation(lon_deg=center_lon, lat_deg=center_lat)
        else:
            return []

        payload = json.dumps(res.records, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.store.put_immutable(cache_key, payload)
        return res.records

    def hydrate_or_fetch_lidar_tile(
        self,
        conn: psycopg.Connection,
        *,
        bbox: tuple[float, float, float, float],
        layer_id: str = "usgs_3dep_lidar",
        now_us: int | None = None,
        mode: str = "sandbox",
    ) -> HydrationResult:
        """Lazy-hydrate a USGS 3DEP LiDAR tile into v9 ECEF 3D Parquet on first query; cache permanently."""
        ts = int(time.time() * 1_000_000) if now_us is None else now_us
        bw, bs, be, bn = bbox
        center_lon = 0.5 * (bw + be)
        center_lat = 0.5 * (bs + bn)
        t_id = compute_tile_id(center_lon, center_lat)

        # 1. Check permanent vis=pub hydration cache first
        existing = conn.execute(
            """
            SELECT morton_prefix, source_sha256, parquet_object_key, parquet_sha256,
                   point_count, compressed_bytes, hit_count
            FROM pub_tile_hydration_cache
            WHERE layer_id = %s AND tile_id = %s
            """,
            (layer_id, t_id),
        ).fetchone()

        if existing is not None:
            morton_prefix, src_sha, pq_key, pq_sha, pt_count, comp_bytes, prev_hits = existing
            raw_parquet = self.store.get(pq_key)
            if hashlib.sha256(raw_parquet).digest() != bytes(pq_sha):
                raise ValueError(f"Cached Parquet integrity mismatch for {pq_key}")
            table = pq.read_table(io.BytesIO(raw_parquet))
            sample = table.slice(0, min(5, table.num_rows)).to_pylist()
            new_hits = int(prev_hits) + 1
            with conn.transaction():
                conn.execute(
                    """
                    UPDATE pub_tile_hydration_cache
                    SET hit_count = %s, last_hit_at_us = %s
                    WHERE layer_id = %s AND tile_id = %s
                    """,
                    (new_hits, ts, layer_id, t_id),
                )
            return HydrationResult(
                layer_id=layer_id,
                tile_id=t_id,
                morton_prefix=morton_prefix,
                cache_hit=True,
                parquet_object_key=pq_key,
                parquet_sha256_hex=bytes(pq_sha).hex(),
                source_sha256_hex=bytes(src_sha).hex(),
                point_count=int(pt_count),
                compressed_bytes=int(comp_bytes),
                hit_count=new_hits,
                sample_points=sample,
            )

        # 2. Cache MISS: fetch from USGS 3DEP source, normalize to ITRF2020 ECEF 3D Parquet
        if mode == "live":
            feeds = self._live_feeds if self._live_feeds is not None else LiveFederalFeedsClient()
            fetcher = feeds.build_live_lidar_tile_fetcher()
        else:
            fetcher = self._lidar_fetcher
        source_uri, raw_source_bytes, raw_points = fetcher(t_id, bbox)
        source_sha = hashlib.sha256(raw_source_bytes).digest()

        xs, ys, zs, mortons, lons, lats, hs, intensities, classes = [], [], [], [], [], [], [], [], []
        for p in raw_points:
            lon = float(p["lon_deg"])
            lat = float(p["lat_deg"])
            h = float(p["h_ellip_m"])
            x_m, y_m, z_m = geodetic_to_ecef(lon, lat, h)
            m114 = encode_morton_114(x_m, y_m, z_m)
            xs.append(x_m)
            ys.append(y_m)
            zs.append(z_m)
            mortons.append(m114)
            lons.append(lon)
            lats.append(lat)
            hs.append(h)
            intensities.append(int(p.get("intensity", 0)))
            classes.append(int(p.get("classification", 2)))

        # Common Morton prefix for spatial pruning
        morton_prefix = mortons[0][:12] if mortons else ""
        schema = pa.schema(
            [
                ("x_ecef_m", pa.float64()),
                ("y_ecef_m", pa.float64()),
                ("z_ecef_m", pa.float64()),
                ("morton_114", pa.string()),
                ("lon_deg", pa.float64()),
                ("lat_deg", pa.float64()),
                ("h_ellip_m", pa.float64()),
                ("intensity", pa.int32()),
                ("classification", pa.int16()),
            ],
            metadata={
                b"tilbit_schema_version": b"v9-ecef-parquet-1",
                b"crs": b"ITRF2020",
                b"epsg": b"9988",
                b"source_sha256": source_sha.hex().encode("ascii"),
                b"tile_id": t_id.encode("ascii"),
            },
        )
        table = pa.table(
            {
                "x_ecef_m": xs,
                "y_ecef_m": ys,
                "z_ecef_m": zs,
                "morton_114": mortons,
                "lon_deg": lons,
                "lat_deg": lats,
                "h_ellip_m": hs,
                "intensity": intensities,
                "classification": classes,
            },
            schema=schema,
        )
        buf = io.BytesIO()
        pq.write_table(table, buf, compression="zstd")
        parquet_bytes = buf.getvalue()
        parquet_sha = hashlib.sha256(parquet_bytes).digest()
        pq_key = f"vis_pub/{layer_id}/{t_id}.parquet"

        self.store.put_immutable(pq_key, parquet_bytes)
        with conn.transaction():
            conn.execute(
                """
                INSERT INTO pub_tile_hydration_cache (
                  layer_id, tile_id, morton_prefix, source_uri, source_sha256,
                  parquet_object_key, parquet_sha256, point_count, compressed_bytes,
                  bbox_w, bbox_s, bbox_e, bbox_n, hydrated_at_us, last_hit_at_us, hit_count
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0)
                """,
                (
                    layer_id,
                    t_id,
                    morton_prefix,
                    source_uri,
                    source_sha,
                    pq_key,
                    parquet_sha,
                    len(raw_points),
                    len(parquet_bytes),
                    bw,
                    bs,
                    be,
                    bn,
                    ts,
                    ts,
                ),
            )
            conn.execute(
                """
                UPDATE pub_layer_catalog
                SET storage_bytes = storage_bytes + %s,
                    updated_at_us = %s
                WHERE layer_id = %s
                """,
                (len(parquet_bytes), ts, layer_id),
            )

        sample = table.slice(0, min(5, table.num_rows)).to_pylist()
        return HydrationResult(
            layer_id=layer_id,
            tile_id=t_id,
            morton_prefix=morton_prefix,
            cache_hit=False,
            parquet_object_key=pq_key,
            parquet_sha256_hex=parquet_sha.hex(),
            source_sha256_hex=source_sha.hex(),
            point_count=len(raw_points),
            compressed_bytes=len(parquet_bytes),
            hit_count=0,
            sample_points=sample,
        )
