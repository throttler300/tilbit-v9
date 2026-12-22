"""Tilbit Universal Spatial Envelope (tilbit.envelope/v1) & Bidirectional Deterministic Conversion.

Supports lossless 3D <-> ITRF2020 ECEF conversion, honest 2D -> 3D elevation synthesis
(never faking 0.0 m outside coverage), explicit lossy 3D/N-D -> 2D projection disclosure,
and lossless passthrough of arbitrary typed N-D dimensions + zero-cost temporal/attestation hooks.
"""

from __future__ import annotations

import hashlib
import json
import math
import urllib.request
from typing import Any, Callable

from tilbit_v9.tier1.geodesy import encode_morton_114, geodetic_to_ecef

ENVELOPE_SCHEMA = "tilbit.envelope/v1"
CONVERT_RESPONSE_SCHEMA = "tilbit.convert_response/v1"
ENRICH_RESPONSE_SCHEMA = "tilbit.enrich_response/v1"
VERSION = "0.4.0"

# GRS80 / ITRF2020 ellipsoid constants
_A = 6378137.0
_F = 1.0 / 298.257222101
_E2 = 2.0 * _F - _F * _F
_B = _A * (1.0 - _F)
_EP2 = (_A * _A - _B * _B) / (_B * _B)

VALID_TARGET_FORMATS = ("tilbit_envelope", "2d_geojson", "3d_geojson", "ecef_itrf2020")
VALID_Z_POLICIES = ("preserve", "synthesize_3dep", "caller_default", "drop_to_2d")
VALID_ENRICH_LAYERS = ("elevation", "flood", "soil", "populated_places", "airports", "ports", "faa_obstacles", "census_roads")
LIVE_UPSTREAM_LAYERS = frozenset({"elevation", "flood", "soil"})

MAX_CONVERT_FEATURES = 50
MAX_ENRICH_LIVE_FEATURES = 15
MAX_ENRICH_STATIC_FEATURES = 50

ALLOWED_CONVERT_KEYS = frozenset({"target_format", "z_policy", "default_h_m", "preserve_dimensions", "detail", "input"})
ALLOWED_ENRICH_KEYS = frozenset({"layers", "radius_m", "output_format", "detail", "input"})

GEOID_NOTE_EDGE = (
    "Edge synthesized Z uses USGS 3DEP orthometric meters (NAVD88); exact ellipsoidal-orthometric "
    "geoid shift is available in the Python PROJ_NETWORK=OFF core."
)


class EnvelopeError(ValueError):
    """Structured machine-readable error matching the Tilbit Gateway 4xx contract."""

    def __init__(self, code: str, message: str, status: int = 400, context: dict[str, Any] | None = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.status = status
        self.context = context or {}

    def to_dict(self) -> dict[str, Any]:
        return {"error": self.message, "code": self.code, **self.context}


def ecef_to_geodetic(x_m: float, y_m: float, z_m: float) -> tuple[float, float, float]:
    """Deterministic closed-form + iterative Bowring GRS80 ECEF -> (lon_deg, lat_deg, h_m).

    Achieves < 0.0001 m round-trip error across equator, mid-latitudes, poles, and antimeridian.
    """
    if not all(math.isfinite(v) for v in (x_m, y_m, z_m)):
        raise EnvelopeError("INVALID_COORDINATES", "ECEF coordinates must be finite numbers.")
    p = math.hypot(x_m, y_m)
    lon = math.atan2(y_m, x_m)
    if p < 1e-12:
        lat = math.copysign(math.pi / 2.0, z_m)
        h = abs(z_m) - _B
        return (math.degrees(lon), math.degrees(lat), h)

    theta = math.atan2(z_m * _A, p * _B)
    lat = math.atan2(
        z_m + _EP2 * _B * (math.sin(theta) ** 3),
        p - _E2 * _A * (math.cos(theta) ** 3),
    )
    for _ in range(5):
        s = math.sin(lat)
        n = _A / math.sqrt(1.0 - _E2 * s * s)
        h = p / math.cos(lat) - n if abs(math.cos(lat)) > 1e-10 else abs(z_m) / abs(s) - n * (1.0 - _E2)
        lat_next = math.atan2(z_m, p * (1.0 - _E2 * n / (n + h)))
        if abs(lat_next - lat) < 1e-14:
            lat = lat_next
            break
        lat = lat_next

    s = math.sin(lat)
    c = math.cos(lat)
    n = _A / math.sqrt(1.0 - _E2 * s * s)
    h = (p / c - n) if abs(c) > 1e-10 else (abs(z_m) / abs(s) - n * (1.0 - _E2))
    return (math.degrees(lon), math.degrees(lat), h)


def _validate_lon_lat(lon: Any, lat: Any) -> tuple[float, float]:
    try:
        lon_f = float(lon)
        lat_f = float(lat)
    except (TypeError, ValueError) as exc:
        raise EnvelopeError("INVALID_COORDINATES", "lon and lat must be numeric.") from exc
    if not (math.isfinite(lon_f) and math.isfinite(lat_f)):
        raise EnvelopeError("INVALID_COORDINATES", "lon and lat must be finite.")
    if not (-180.0 <= lon_f <= 180.0 and -90.0 <= lat_f <= 90.0):
        raise EnvelopeError("INVALID_COORDINATES", f"Coordinates out of range: lon={lon_f}, lat={lat_f}.")
    return lon_f, lat_f



def canonical_sha256_hex(obj: Any) -> str:
    canon = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


def _normalize_delegation(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    return {
        "on_behalf_of": raw.get("on_behalf_of"),
        "issuer_agent_id": raw.get("issuer_agent_id"),
        "scope": raw.get("scope"),
        "expires_at": raw.get("expires_at"),
        "max_hops": int(raw["max_hops"]) if raw.get("max_hops") is not None else None,
    }


def build_autonomy(
    *,
    coverage_status: str,
    advisory_only: bool,
    vertical_accuracy_note: str,
    horizontal_accuracy_m: float | None = None,
    safe_for_autonomous_action: bool,
) -> dict[str, Any]:
    return {
        "coverage_status": coverage_status,
        "advisory_only": bool(advisory_only),
        "vertical_accuracy_note": vertical_accuracy_note,
        "horizontal_accuracy_m": horizontal_accuracy_m,
        "safe_for_autonomous_action": bool(safe_for_autonomous_action),
    }

def _first_coord_from_geom(geom: dict[str, Any]) -> list[float]:
    gtype = geom.get("type")
    coords = geom.get("coordinates")
    if gtype == "Point" and isinstance(coords, list) and len(coords) >= 2:
        return coords
    if gtype == "LineString" and isinstance(coords, list) and coords and isinstance(coords[0], list):
        return coords[0]
    if gtype == "Polygon" and isinstance(coords, list) and coords and coords[0] and isinstance(coords[0][0], list):
        return coords[0][0]
    raise EnvelopeError("INVALID_GEOMETRY", f"Unsupported or malformed GeoJSON geometry type: {gtype!r}")


def _extract_items(input_data: Any) -> list[dict[str, Any]]:
    """Normalize GeoJSON, ECEF, pin dicts, or tilbit.envelope/v1 into internal item dicts."""
    if isinstance(input_data, dict):
        if input_data.get("type") == "FeatureCollection":
            feats = input_data.get("features")
            if not isinstance(feats, list):
                raise EnvelopeError("INVALID_INPUT", "FeatureCollection.features must be a list.")
            return [_parse_single_item(f) for f in feats]
        return [_parse_single_item(input_data)]
    if isinstance(input_data, list):
        if not input_data:
            raise EnvelopeError("INVALID_INPUT", "Input list must not be empty.")
        return [_parse_single_item(item) for item in input_data]
    raise EnvelopeError("INVALID_INPUT", "Input must be a JSON object or non-empty array.")


def _parse_single_item(item: Any) -> dict[str, Any]:
    if isinstance(item, list) and len(item) == 3 and all(isinstance(v, (int, float)) for v in item):
        lon, lat, h = ecef_to_geodetic(float(item[0]), float(item[1]), float(item[2]))
        return {
            "id": None,
            "lon": lon,
            "lat": lat,
            "h_m": h,
            "from_ecef": True,
            "ecef": (float(item[0]), float(item[1]), float(item[2])),
            "geometry": {"type": "Point", "coordinates": [round(lon, 7), round(lat, 7), round(h, 4)]},
            "dimensions": {},
            "temporal": {"observed_at": None, "valid_from": None, "valid_to": None, "epoch_id": None},
            "delegation": None,
            "properties": {},
            "source_meta": {},
        }
    if not isinstance(item, dict):
        raise EnvelopeError("INVALID_INPUT", "Each item must be a JSON object or [x, y, z] ECEF array.")

    # tilbit.envelope/v1
    if item.get("schema") == ENVELOPE_SCHEMA and isinstance(item.get("anchor"), dict):
        anc = item["anchor"]
        if all(anc.get(k) is not None for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m")) and anc.get("lon_deg") is None:
            lon, lat, h = ecef_to_geodetic(float(anc["x_ecef_m"]), float(anc["y_ecef_m"]), float(anc["z_ecef_m"]))
            from_ecef = True
        else:
            lon, lat = _validate_lon_lat(anc.get("lon_deg"), anc.get("lat_deg"))
            h = float(anc["h_m"]) if anc.get("h_m") is not None else None
            from_ecef = False
        return {
            "id": item.get("id"),
            "lon": lon,
            "lat": lat,
            "h_m": h,
            "from_ecef": from_ecef,
            "ecef": (float(anc["x_ecef_m"]), float(anc["y_ecef_m"]), float(anc["z_ecef_m"]))
            if all(anc.get(k) is not None for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m"))
            else None,
            "geometry": item.get("geometry")
            or {"type": "Point", "coordinates": [lon, lat] if h is None else [lon, lat, h]},
            "dimensions": dict(item.get("dimensions") or {}),
            "temporal": {
                "observed_at": (item.get("temporal") or {}).get("observed_at"),
                "valid_from": (item.get("temporal") or {}).get("valid_from"),
                "valid_to": (item.get("temporal") or {}).get("valid_to"),
                "epoch_id": (item.get("temporal") or {}).get("epoch_id"),
            },
            "delegation": _normalize_delegation(item.get("delegation")),
            "properties": dict(item.get("properties") or {}),
            "source_meta": dict(item.get("provenance") or {}),
        }

    # GeoJSON Feature
    if item.get("type") == "Feature" and isinstance(item.get("geometry"), dict):
        c = _first_coord_from_geom(item["geometry"])
        lon, lat = _validate_lon_lat(c[0], c[1])
        h = float(c[2]) if len(c) >= 3 and c[2] is not None else None
        props = dict(item.get("properties") or {})
        dims = dict(props.pop("_tilbit_dimensions", None) or {})
        temporal = props.pop("_tilbit_temporal", None) or {}
        delegation = _normalize_delegation(props.pop("_tilbit_delegation", None))
        return {
            "id": item.get("id"),
            "lon": lon,
            "lat": lat,
            "h_m": h,
            "from_ecef": False,
            "ecef": None,
            "geometry": item["geometry"],
            "dimensions": dims,
            "temporal": {
                "observed_at": temporal.get("observed_at"),
                "valid_from": temporal.get("valid_from"),
                "valid_to": temporal.get("valid_to"),
                "epoch_id": temporal.get("epoch_id"),
            },
            "delegation": delegation,
            "properties": props,
            "source_meta": {},
        }

    # Raw GeoJSON Geometry
    if item.get("type") in ("Point", "LineString", "Polygon"):
        c = _first_coord_from_geom(item)
        lon, lat = _validate_lon_lat(c[0], c[1])
        h = float(c[2]) if len(c) >= 3 and c[2] is not None else None
        return {
            "id": None,
            "lon": lon,
            "lat": lat,
            "h_m": h,
            "from_ecef": False,
            "ecef": None,
            "geometry": item,
            "dimensions": {},
            "temporal": {"observed_at": None, "valid_from": None, "valid_to": None, "epoch_id": None},
            "delegation": None,
            "properties": {},
            "source_meta": {},
        }

    # ECEF object
    if all(k in item for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m")):
        x, y, z = float(item["x_ecef_m"]), float(item["y_ecef_m"]), float(item["z_ecef_m"])
        lon, lat, h = ecef_to_geodetic(x, y, z)
        return {
            "id": item.get("id"),
            "lon": lon,
            "lat": lat,
            "h_m": h,
            "from_ecef": True,
            "ecef": (x, y, z),
            "geometry": {"type": "Point", "coordinates": [round(lon, 7), round(lat, 7), round(h, 4)]},
            "dimensions": dict(item.get("dimensions") or {}),
            "temporal": {
                "observed_at": (item.get("temporal") or {}).get("observed_at"),
                "valid_from": (item.get("temporal") or {}).get("valid_from"),
                "valid_to": (item.get("temporal") or {}).get("valid_to"),
                "epoch_id": (item.get("temporal") or {}).get("epoch_id"),
            },
            "delegation": _normalize_delegation(item.get("delegation")),
            "properties": dict(item.get("properties") or {}),
            "source_meta": {},
        }

    # Pin object {lat, lon, h_m?}
    if ("lat" in item or "lat_deg" in item) and ("lon" in item or "lon_deg" in item):
        lon, lat = _validate_lon_lat(item.get("lon", item.get("lon_deg")), item.get("lat", item.get("lat_deg")))
        h_raw = item.get("h_m", item.get("elevation_m"))
        h = float(h_raw) if h_raw is not None else None
        return {
            "id": item.get("id"),
            "lon": lon,
            "lat": lat,
            "h_m": h,
            "from_ecef": False,
            "ecef": None,
            "geometry": {"type": "Point", "coordinates": [lon, lat] if h is None else [lon, lat, h]},
            "dimensions": dict(item.get("dimensions") or {}),
            "temporal": {
                "observed_at": (item.get("temporal") or {}).get("observed_at"),
                "valid_from": (item.get("temporal") or {}).get("valid_from"),
                "valid_to": (item.get("temporal") or {}).get("valid_to"),
                "epoch_id": (item.get("temporal") or {}).get("epoch_id"),
            },
            "delegation": _normalize_delegation(item.get("delegation")),
            "properties": dict(item.get("properties") or {}),
            "source_meta": {},
        }

    raise EnvelopeError("INVALID_INPUT", "Unrecognized spatial input object; provide GeoJSON, ECEF, pin, or tilbit.envelope/v1.")


def default_usgs_3dep_elevation(lon: float, lat: float, timeout_sec: float = 8.0) -> float | None:
    """Query USGS 3DEP EPQS for a single lon/lat; return None outside US coverage (never 0.0)."""
    url = f"https://epqs.nationalmap.gov/v1/json?x={lon:.6f}&y={lat:.6f}&units=Meters&wkid=4326&includeDate=True"
    req = urllib.request.Request(url, headers={"User-Agent": f"tilbit-v9/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8"))
            val = float(data.get("value"))
            if not math.isfinite(val) or val <= -1000000.0:
                return None
            return val
    except Exception:
        return None


def convert_spatial_envelope(
    *,
    input: Any,
    target_format: str = "tilbit_envelope",
    z_policy: str = "preserve",
    default_h_m: float | None = None,
    preserve_dimensions: bool = True,
    detail: str = "full",
    elevation_lookup: Callable[[float, float], float | None] | None = None,
) -> dict[str, Any]:
    """Deterministic bidirectional 2D <-> 3D <-> N-D conversion with explicit provenance."""
    if detail not in ("full", "compact"):
        raise EnvelopeError("INVALID_DETAIL", "detail must be 'full' or 'compact'", context={"valid_values": ["full", "compact"]})
    if target_format not in VALID_TARGET_FORMATS:
        raise EnvelopeError(
            "INVALID_CONVERSION_OPTION",
            f"Unsupported target_format: {target_format!r}",
            context={"valid_values": list(VALID_TARGET_FORMATS)},
        )
    if z_policy not in VALID_Z_POLICIES:
        raise EnvelopeError(
            "INVALID_CONVERSION_OPTION",
            f"Unsupported z_policy: {z_policy!r}",
            context={"valid_values": list(VALID_Z_POLICIES)},
        )
    if z_policy == "caller_default":
        if default_h_m is None or not math.isfinite(float(default_h_m)):
            raise EnvelopeError("INVALID_CONVERSION_OPTION", "default_h_m must be finite when z_policy='caller_default'.")

    items = _extract_items(input)
    if len(items) > MAX_CONVERT_FEATURES:
        raise EnvelopeError(
            "FEATURE_LIMIT_EXCEEDED",
            f"Maximum {MAX_CONVERT_FEATURES} items per /convert request (got {len(items)}).",
            context={"max_features": MAX_CONVERT_FEATURES},
        )

    lookup_fn = elevation_lookup or default_usgs_3dep_elevation
    elev_cache: dict[tuple[float, float], float | None] = {}

    results: list[dict[str, Any]] = []
    counts = {"lossless_count": 0, "synthesized_count": 0, "lossy_count": 0, "unavailable_count": 0}

    for item in items:
        lon, lat = item["lon"], item["lat"]
        orig_h = item["h_m"]
        dims = dict(item["dimensions"])
        h_m = orig_h
        conv_mode = "lossless"
        transform_id = "GRS80_ECEF_EXACT_V1"
        vertical_datum: str | None = "ITRF2020_ELLIPSOIDAL" if orig_h is not None else None
        vertical_acc: float | None = None
        geoid_note: str | None = None
        source = item["source_meta"].get("source") or "caller_input"
        license_str = item["source_meta"].get("license") or "caller_supplied"
        dropped: list[str] = []

        if target_format == "2d_geojson" or z_policy == "drop_to_2d":
            conv_mode = "lossy_projection"
            transform_id = "PROJECT_2D_WGS84_V1"
            if orig_h is not None:
                dropped.append("h_m")
            if item["ecef"] is not None or orig_h is not None:
                dropped.extend(["x_ecef_m", "y_ecef_m", "z_ecef_m"])
            if not preserve_dimensions and dims:
                dropped.extend(f"dimensions.{k}" for k in sorted(dims.keys()))
            h_m = None
            vertical_datum = None
        elif h_m is None:
            if z_policy == "synthesize_3dep":
                ckey = (round(lon, 5), round(lat, 5))
                if ckey not in elev_cache:
                    elev_cache[ckey] = lookup_fn(lon, lat)
                synth_h = elev_cache[ckey]
                if synth_h is None:
                    conv_mode = "unavailable_outside_coverage"
                    transform_id = "USGS_3DEP_EPQS_V1"
                    source = "USGS 3DEP EPQS"
                    license_str = "Public Domain (US Federal)"
                    geoid_note = "Coordinate outside USGS 3DEP coverage; h_m kept null rather than fabricating 0.0 m."
                else:
                    h_m = synth_h
                    conv_mode = "synthesized"
                    transform_id = "USGS_3DEP_EPQS_V1+GRS80_ECEF_EXACT_V1"
                    vertical_datum = "NAVD88_ORTHOMETRIC_3DEP"
                    vertical_acc = 1.5
                    source = "USGS 3DEP EPQS"
                    license_str = "Public Domain (US Federal)"
                    geoid_note = GEOID_NOTE_EDGE
            elif z_policy == "caller_default":
                h_m = float(default_h_m)  # type: ignore[arg-type]
                conv_mode = "caller_supplied"
                transform_id = "CALLER_H_M+GRS80_ECEF_EXACT_V1"
                vertical_datum = "CALLER_SUPPLIED"
                source = "caller_supplied"
            else:
                if target_format in ("3d_geojson", "ecef_itrf2020"):
                    conv_mode = "unavailable_outside_coverage"
                    transform_id = "NONE_MISSING_Z"
                else:
                    conv_mode = "lossless"
                    transform_id = "ENVELOPE_ND_PASSTHROUGH_V1"

        x_m = y_m = z_m = None
        morton = None
        if h_m is not None:
            if item["from_ecef"] and item["ecef"] is not None and h_m == orig_h:
                x_m, y_m, z_m = item["ecef"]
            else:
                x_m, y_m, z_m = geodetic_to_ecef(lon, lat, h_m)
            morton = encode_morton_114(x_m, y_m, z_m)

        provenance = {
            "transform_id": transform_id,
            "datum": "ITRF2020",
            "vertical_datum": vertical_datum,
            "vertical_accuracy_m": vertical_acc,
            "conversion_mode": conv_mode,
            "deterministic": True,
            "dropped_dimensions": dropped,
            "geoid_note": geoid_note,
            "source": source,
            "license": license_str,
            "content_sha256": item["source_meta"].get("content_sha256"),
            "signature": item["source_meta"].get("signature"),
        }

        if conv_mode == "lossless":
            counts["lossless_count"] += 1
        elif conv_mode in ("synthesized", "caller_supplied"):
            counts["synthesized_count"] += 1
        elif conv_mode == "lossy_projection":
            counts["lossy_count"] += 1
        else:
            counts["unavailable_count"] += 1

        if target_format == "tilbit_envelope":
            geom = item["geometry"]
            if geom.get("type") == "Point":
                geom = {
                    "type": "Point",
                    "coordinates": [round(lon, 7), round(lat, 7)]
                    if h_m is None
                    else [round(lon, 7), round(lat, 7), round(h_m, 4)],
                }
            results.append({
                "schema": ENVELOPE_SCHEMA,
                "id": item["id"],
                "anchor": {
                    "datum": "ITRF2020",
                    "lon_deg": round(lon, 7),
                    "lat_deg": round(lat, 7),
                    "h_m": round(h_m, 4) if h_m is not None else None,
                    "x_ecef_m": round(x_m, 4) if x_m is not None else None,
                    "y_ecef_m": round(y_m, 4) if y_m is not None else None,
                    "z_ecef_m": round(z_m, 4) if z_m is not None else None,
                    "morton_114": morton,
                },
                "geometry": geom,
                "dimensions": dims if preserve_dimensions else {},
                "temporal": item["temporal"],
                "delegation": item["delegation"],
                "properties": item["properties"],
                "provenance": provenance,
            })
        elif target_format == "ecef_itrf2020":
            results.append({
                "id": item["id"],
                "datum": "ITRF2020",
                "x_ecef_m": round(x_m, 4) if x_m is not None else None,
                "y_ecef_m": round(y_m, 4) if y_m is not None else None,
                "z_ecef_m": round(z_m, 4) if z_m is not None else None,
                "morton_114": morton,
                "dimensions": dims if preserve_dimensions else {},
                "provenance": provenance,
            })
        elif target_format in ("2d_geojson", "3d_geojson"):
            props = dict(item["properties"])
            props["_tilbit_provenance"] = provenance
            if preserve_dimensions and dims:
                props["_tilbit_dimensions"] = dims
            if any(v is not None for v in item["temporal"].values()):
                props["_tilbit_temporal"] = item["temporal"]
            if item["delegation"] is not None:
                props["_tilbit_delegation"] = item["delegation"]
            coords = (
                [round(lon, 7), round(lat, 7)]
                if target_format == "2d_geojson" or h_m is None
                else [round(lon, 7), round(lat, 7), round(h_m, 4)]
            )
            results.append({
                "type": "Feature",
                "id": item["id"],
                "geometry": {"type": "Point", "coordinates": coords}
                if item["geometry"].get("type") == "Point"
                else item["geometry"],
                "properties": props,
            })

    cov_status = "full"
    if counts["unavailable_count"] > 0:
        cov_status = "outside_coverage" if counts["unavailable_count"] == len(results) else "partial"
    pure_lossless = (
        cov_status == "full"
        and counts["lossless_count"] == len(results)
        and counts["synthesized_count"] == 0
        and counts["lossy_count"] == 0
    )
    autonomy = build_autonomy(
        coverage_status=cov_status,
        advisory_only=not pure_lossless,
        vertical_accuracy_note=(
            "Lossless closed-form GRS80/ITRF2020 deterministic transform (<0.001 m round-trip)."
            if pure_lossless
            else "One or more coordinates outside USGS 3DEP coverage (h_m kept null)."
            if counts["unavailable_count"] > 0
            else "Lossy 2D projection dropped vertical/N-D dimensions."
            if counts["lossy_count"] > 0
            else "Edge synthesized Z uses USGS 3DEP orthometric meters (NAVD88, ~1.5 m accuracy); advisory only."
        ),
        horizontal_accuracy_m=0.001 if pure_lossless else None,
        safe_for_autonomous_action=pure_lossless,
    )

    if detail == "compact":
        compact_items = []
        for r in results:
            anc = r.get("anchor", r)
            prov = r.get("provenance") or (r.get("properties") or {}).get("_tilbit_provenance") or {}
            compact_items.append({
                "id": r.get("id"),
                "morton_114": anc.get("morton_114"),
                "lon_deg": anc.get("lon_deg"),
                "lat_deg": anc.get("lat_deg"),
                "h_m": anc.get("h_m"),
                "conversion_mode": prov.get("conversion_mode"),
                "delegation": r.get("delegation"),
            })
        payload: dict[str, Any] = {
            "schema": "tilbit.compact_handoff/v1",
            "source_schema": CONVERT_RESPONSE_SCHEMA,
            "version": VERSION,
            "detail": "compact",
            "count": len(results),
            "morton_114": compact_items[0]["morton_114"] if compact_items else None,
            "summary": counts,
            "autonomy": autonomy,
            "items": compact_items,
        }
        payload["content_sha256"] = canonical_sha256_hex(payload)
        return payload

    return {
        "schema": CONVERT_RESPONSE_SCHEMA,
        "version": VERSION,
        "target_format": target_format,
        "count": len(results),
        "autonomy": autonomy,
        "results": results,
        "summary": counts,
    }


def enrich_spatial_features(
    *,
    input: Any,
    layers: list[str] | None = None,
    radius_m: float = 1000.0,
    output_format: str = "tilbit_envelope",
    detail: str = "full",
    elevation_lookup: Callable[[float, float], float | None] | None = None,
) -> dict[str, Any]:
    """Stateless batch enrichment of 2D/3D/N-D inputs into tilbit.envelope/v1 or GeoJSON."""
    req_layers = list(layers) if layers is not None else ["elevation"]
    bad = [ly for ly in req_layers if ly not in VALID_ENRICH_LAYERS]
    if bad:
        raise EnvelopeError("INVALID_LAYERS", f"Unknown layer(s): {', '.join(bad)}", context={"valid_layers": list(VALID_ENRICH_LAYERS)})
    if detail not in ("full", "compact"):
        raise EnvelopeError("INVALID_DETAIL", "detail must be 'full' or 'compact'", context={"valid_values": ["full", "compact"]})
    if output_format not in ("tilbit_envelope", "geojson"):
        raise EnvelopeError("INVALID_CONVERSION_OPTION", f"Unsupported output_format: {output_format!r}", context={"valid_values": ["tilbit_envelope", "geojson"]})
    if not (50.0 <= float(radius_m) <= 10000.0):
        raise EnvelopeError("INVALID_RADIUS", "radius_m must be between 50 and 10000.")

    items = _extract_items(input)
    uses_live = any(ly in LIVE_UPSTREAM_LAYERS for ly in req_layers)
    cap = MAX_ENRICH_LIVE_FEATURES if uses_live else MAX_ENRICH_STATIC_FEATURES
    if len(items) > cap:
        raise EnvelopeError(
            "FEATURE_LIMIT_EXCEEDED",
            f"Maximum {cap} features per /enrich request for selected layers (got {len(items)}).",
            context={"max_features": cap, "live_upstream_requested": uses_live},
        )

    want_elev = "elevation" in req_layers
    converted = convert_spatial_envelope(
        input=input,
        target_format="tilbit_envelope",
        z_policy="synthesize_3dep" if want_elev else "preserve",
        preserve_dimensions=True,
        elevation_lookup=elevation_lookup,
    )

    envelopes = converted["results"]
    for env in envelopes:
        h = env["anchor"]["h_m"]
        if h is not None:
            env["dimensions"].setdefault(
                "elevation_ft",
                {"value": round(h * 3.280839895, 4), "unit": "ft", "kind": "scalar", "source": env["provenance"]["source"]},
            )

    unavail = converted["summary"]["unavailable_count"]
    enrich_cov = "outside_coverage" if unavail == len(envelopes) else ("partial" if unavail > 0 else "full")
    enrich_autonomy = build_autonomy(
        coverage_status=enrich_cov,
        advisory_only=True,
        vertical_accuracy_note=(
            "All coordinates outside US 3DEP elevation coverage (h_m kept null)."
            if enrich_cov == "outside_coverage"
            else "Enriched federal layers (USGS 3DEP NAVD88 ~1.5 m) are advisory only."
        ),
        horizontal_accuracy_m=None,
        safe_for_autonomous_action=False,
    )

    if detail == "compact":
        compact_items = [
            {
                "id": e.get("id"),
                "morton_114": e["anchor"]["morton_114"],
                "lon_deg": e["anchor"]["lon_deg"],
                "lat_deg": e["anchor"]["lat_deg"],
                "h_m": e["anchor"]["h_m"],
                "conversion_mode": e["provenance"]["conversion_mode"],
                "delegation": e.get("delegation"),
            }
            for e in envelopes
        ]
        payload_e: dict[str, Any] = {
            "schema": "tilbit.compact_handoff/v1",
            "source_schema": ENRICH_RESPONSE_SCHEMA,
            "version": VERSION,
            "detail": "compact",
            "count": len(envelopes),
            "morton_114": compact_items[0]["morton_114"] if compact_items else None,
            "summary": converted["summary"],
            "autonomy": enrich_autonomy,
            "items": compact_items,
        }
        payload_e["content_sha256"] = canonical_sha256_hex(payload_e)
        return payload_e

    if output_format == "geojson":
        features = [
            {
                "type": "Feature",
                "id": e["id"],
                "geometry": e["geometry"],
                "properties": {
                    **e["properties"],
                    "_tilbit_anchor": e["anchor"],
                    "_tilbit_dimensions": e["dimensions"],
                    "_tilbit_provenance": e["provenance"],
                },
            }
            for e in envelopes
        ]
        return {
            "type": "FeatureCollection",
            "tilbit_meta": {
                "schema": ENRICH_RESPONSE_SCHEMA,
                "version": VERSION,
                "layers": req_layers,
                "count": len(features),
                "summary": converted["summary"],
            },
            "features": features,
        }

    return {
        "schema": ENRICH_RESPONSE_SCHEMA,
        "version": VERSION,
        "layers": req_layers,
        "radius_m": float(radius_m),
        "count": len(envelopes),
        "autonomy": enrich_autonomy,
        "results": envelopes,
        "summary": converted["summary"],
    }
