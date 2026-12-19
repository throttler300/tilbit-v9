"""Tier 1 Irreversible Kernel: Open 3D ITRF2020/ECEF Geodesy, 114-Bit Morton,
13-CRS 4D PROJ Pipelines, Gnomonic Green's Theorem Centroid, and Canonical ISO WKB.

Zero Google S2 dependency. Pure Layers 1-3 physical truth (Class A / Class B only; Class C rejected).
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from dataclasses import dataclass
from typing import Literal, Sequence

import pyproj
from shapely.geometry import LineString, MultiLineString, MultiPoint, MultiPolygon, Point, Polygon
from shapely.validation import explain_validity

# ---------------------------------------------------------------------------
# Normative Constants (§1.3, §2.1, §2.2, §2.3)
# ---------------------------------------------------------------------------

ECEF_MIN_M = -10_000_000.0
ECEF_MAX_M = 10_000_000.0
MORTON_SCALE = 10_000.0  # 0.1 mm grid
MORTON_MAX_Q = 200_000_000_000  # 2 * 10^7 * 10^4 (38 bits/axis)
BASE32HEX_ALPHABET = "0123456789abcdefghijklmnopqrstuv"

GRS80_A = 6_378_137.0
GRS80_INV_F = 298.257222101
GRS80_F = 1.0 / GRS80_INV_F
GRS80_E2 = 2.0 * GRS80_F - GRS80_F * GRS80_F

MAX_LAT_DEG = 89.5
MAX_RECORD_WKB_BYTES = 4_194_304  # 4 MiB
WGS84_ENSEMBLE_FLOOR_UM = 2_000_000  # 2.0 m
EPOCH_MICROYR_MIN = 1_900_000_000
EPOCH_MICROYR_MAX = 2_999_999_999
CLASS_B_DEFAULT_EPOCH_YR = 2020.0

UUIDV7_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)

DataClass = Literal["A", "B"]
VerticalDatum = Literal["ELLIPSOID_GRS80", "NAVD88_GEOID18", "EGM2008", "NONE_2D"]


class GeodesyValidationError(ValueError):
    """Raised on any HTTP 422-class Tier 1 geodetic/addressing contract violation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# 13 Allowlisted CRS EPSG Codes & Exact 4D PROJ Pipelines (§2.2)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class CrsSpec:
    epsg: str
    dim: Literal["2d", "3d"]
    target_epsg: Literal["EPSG:9990", "EPSG:9989"]
    pipeline: str
    class_b_only: bool = False
    ensemble_floor_um: int | None = None
    is_geocentric: bool = False
    is_projected: bool = False


def _helmert_pipeline(helmert: str) -> str:
    return (
        "+proj=pipeline "
        "+step +proj=unitconvert +xy_in=deg +z_in=m +xy_out=rad +z_out=m "
        "+step +proj=cart +ellps=GRS80 "
        f"+step {helmert} "
        "+step +inv +proj=cart +ellps=GRS80 "
        "+step +proj=unitconvert +xy_in=rad +z_in=m +xy_out=deg +z_out=m"
    )


_HELMERT_ITRF2014 = (
    "+proj=helmert +x=0.0014 +y=0.0009 +z=-0.0014 +s=0.00042 "
    "+dy=0.0001 +dz=-0.0002 +t_epoch=2015 +convention=position_vector"
)
_HELMERT_NAD83_2011 = (
    "+inv +proj=helmert +x=1.0039 +y=-1.90961 +z=-0.54117 "
    "+rx=0.02678138 +ry=-0.00042027 +rz=0.01093206 +s=-5.109e-05 "
    "+dx=0.00079 +dy=-0.0007 +dz=-0.00124 +drx=6.667e-05 +dry=-0.00075744 "
    "+drz=-5.133e-05 +ds=-7.201e-05 +t_epoch=2010 +convention=coordinate_frame"
)
_HELMERT_NAD83_PA11 = (
    "+inv +proj=helmert +x=0.9095 +y=-2.0133 +z=-0.5859 "
    "+rx=0.022749 +ry=0.02656 +rz=-0.025706 +s=0.0017 "
    "+dx=0.0001 +dy=0 +dz=-0.0017 +drx=-0.000384 +dry=0.001007 "
    "+drz=-0.002186 +ds=0.00011 +t_epoch=2010 +convention=coordinate_frame"
)
_HELMERT_NAD83_MA11 = (
    "+inv +proj=helmert +x=0.9095 +y=-2.0133 +z=-0.5859 "
    "+rx=0.028711 +ry=0.011785 +rz=0.004417 +s=0.0017 "
    "+dx=0.0001 +dy=0 +dz=-0.0017 +drx=-2e-05 +dry=0.000105 "
    "+drz=-0.000347 +ds=0.00011 +t_epoch=2010 +convention=coordinate_frame"
)

ALLOWED_CRS: dict[str, CrsSpec] = {
    # 3D (7 codes -> EPSG:9989)
    "EPSG:9988": CrsSpec(
        epsg="EPSG:9988",
        dim="3d",
        target_epsg="EPSG:9989",
        pipeline="+proj=pipeline +step +inv +proj=cart +ellps=GRS80 +step +proj=unitconvert +xy_in=rad +xy_out=deg",
        is_geocentric=True,
    ),
    "EPSG:9989": CrsSpec(
        epsg="EPSG:9989",
        dim="3d",
        target_epsg="EPSG:9989",
        pipeline="+proj=noop",
    ),
    "EPSG:7912": CrsSpec(
        epsg="EPSG:7912",
        dim="3d",
        target_epsg="EPSG:9989",
        pipeline=_helmert_pipeline(_HELMERT_ITRF2014),
    ),
    "EPSG:6319": CrsSpec(
        epsg="EPSG:6319",
        dim="3d",
        target_epsg="EPSG:9989",
        pipeline=_helmert_pipeline(_HELMERT_NAD83_2011),
    ),
    "EPSG:6321": CrsSpec(
        epsg="EPSG:6321",
        dim="3d",
        target_epsg="EPSG:9989",
        pipeline=_helmert_pipeline(_HELMERT_NAD83_PA11),
    ),
    "EPSG:6324": CrsSpec(
        epsg="EPSG:6324",
        dim="3d",
        target_epsg="EPSG:9989",
        pipeline=_helmert_pipeline(_HELMERT_NAD83_MA11),
    ),
    "EPSG:4979": CrsSpec(
        epsg="EPSG:4979",
        dim="3d",
        target_epsg="EPSG:9989",
        pipeline="+proj=noop",
        ensemble_floor_um=WGS84_ENSEMBLE_FLOOR_UM,
    ),
    # 2D (6 codes -> EPSG:9990)
    "EPSG:9990": CrsSpec(
        epsg="EPSG:9990",
        dim="2d",
        target_epsg="EPSG:9990",
        pipeline="+proj=noop",
    ),
    "EPSG:6318": CrsSpec(
        epsg="EPSG:6318",
        dim="2d",
        target_epsg="EPSG:9990",
        pipeline=_helmert_pipeline(_HELMERT_NAD83_2011),
    ),
    "EPSG:6322": CrsSpec(
        epsg="EPSG:6322",
        dim="2d",
        target_epsg="EPSG:9990",
        pipeline=_helmert_pipeline(_HELMERT_NAD83_PA11),
    ),
    "EPSG:6325": CrsSpec(
        epsg="EPSG:6325",
        dim="2d",
        target_epsg="EPSG:9990",
        pipeline=_helmert_pipeline(_HELMERT_NAD83_MA11),
    ),
    "EPSG:4326": CrsSpec(
        epsg="EPSG:4326",
        dim="2d",
        target_epsg="EPSG:9990",
        pipeline="+proj=noop",
        ensemble_floor_um=WGS84_ENSEMBLE_FLOOR_UM,
    ),
    "EPSG:3857": CrsSpec(
        epsg="EPSG:3857",
        dim="2d",
        target_epsg="EPSG:9990",
        pipeline=(
            "+proj=pipeline +step +inv +proj=webmerc +lat_0=0 +lon_0=0 "
            "+x_0=0 +y_0=0 +ellps=WGS84 "
            "+step +proj=unitconvert +xy_in=rad +xy_out=deg"
        ),
        class_b_only=True,
        is_projected=True,
    ),
}

CRS_2D_CODES = frozenset(k for k, v in ALLOWED_CRS.items() if v.dim == "2d")
CRS_3D_CODES = frozenset(k for k, v in ALLOWED_CRS.items() if v.dim == "3d")

VERTICAL_DATUM_ALLOWED_CRS: dict[str, frozenset[str]] = {
    "NONE_2D": CRS_2D_CODES,
    "ELLIPSOID_GRS80": CRS_3D_CODES,
    "NAVD88_GEOID18": frozenset({"EPSG:6319"}),
    "EGM2008": frozenset({"EPSG:7912", "EPSG:9989", "EPSG:4979"}),
}

_TRANSFORMER_CACHE: dict[str, pyproj.Transformer] = {}


def _get_transformer(pipeline: str) -> pyproj.Transformer:
    tr = _TRANSFORMER_CACHE.get(pipeline)
    if tr is None:
        tr = pyproj.Transformer.from_pipeline(pipeline)
        _TRANSFORMER_CACHE[pipeline] = tr
    return tr


# ---------------------------------------------------------------------------
# Class A/B vs Class C + CRS / Vertical Datum Validation (§1.2, §2.2)
# ---------------------------------------------------------------------------

def validate_data_class(data_class: str) -> DataClass:
    if data_class == "C":
        raise GeodesyValidationError(
            "CLASS_C_REJECTED",
            "Class C (non-universal/fictional/simulation) data is forbidden in Layer 1",
        )
    if data_class not in ("A", "B"):
        raise GeodesyValidationError(
            "INVALID_DATA_CLASS",
            f"data_class must be 'A' or 'B', got {data_class!r}",
        )
    return data_class  # type: ignore[return-value]


def validate_crs_and_metadata(
    *,
    source_crs: str,
    vertical_datum: str,
    data_class: str,
    coord_epoch_microyr: int | None,
    horizontal_accuracy_um: int | None = None,
    wkb_has_z_dim: bool | None = None,
) -> tuple[CrsSpec, float]:
    """Validate CRS, vertical datum, data class, epoch, accuracy floor, and Z-dim match.

    Returns (CrsSpec, epoch_yr).
    """
    dc = validate_data_class(data_class)

    if source_crs not in ALLOWED_CRS:
        raise GeodesyValidationError("UNSUPPORTED_CRS", f"CRS {source_crs!r} is not in the 13-code allowlist")
    spec = ALLOWED_CRS[source_crs]

    if vertical_datum not in VERTICAL_DATUM_ALLOWED_CRS:
        raise GeodesyValidationError("INVALID_VERTICAL_DATUM", f"Unknown vertical_datum {vertical_datum!r}")

    if source_crs not in VERTICAL_DATUM_ALLOWED_CRS[vertical_datum]:
        raise GeodesyValidationError(
            "CRS_VERTICAL_MISMATCH",
            f"CRS {source_crs} is incompatible with vertical_datum {vertical_datum}",
        )

    has_vertical = vertical_datum != "NONE_2D"
    if wkb_has_z_dim is not None and wkb_has_z_dim != has_vertical:
        raise GeodesyValidationError(
            "VERTICAL_MISMATCH",
            f"vertical_datum={vertical_datum} (has_vertical={has_vertical}) disagrees with wkb_has_z_dim={wkb_has_z_dim}",
        )

    if spec.class_b_only and dc != "B":
        raise GeodesyValidationError(
            "CRS_CLASS_B_ONLY",
            f"CRS {source_crs} is permitted for Class B 2D only",
        )

    if dc == "A" and coord_epoch_microyr is None:
        raise GeodesyValidationError(
            "CLASS_A_EPOCH_REQUIRED",
            "Class A records require non-null coord_epoch_microyr",
        )

    if coord_epoch_microyr is not None:
        if not (EPOCH_MICROYR_MIN <= coord_epoch_microyr <= EPOCH_MICROYR_MAX):
            raise GeodesyValidationError(
                "INVALID_TIMESTAMP_RANGE",
                f"coord_epoch_microyr {coord_epoch_microyr} outside [{EPOCH_MICROYR_MIN}, {EPOCH_MICROYR_MAX}]",
            )
        epoch_yr = coord_epoch_microyr / 1_000_000.0
    else:
        epoch_yr = CLASS_B_DEFAULT_EPOCH_YR

    if spec.ensemble_floor_um is not None:
        if horizontal_accuracy_um is None or horizontal_accuracy_um < spec.ensemble_floor_um:
            raise GeodesyValidationError(
                "ENSEMBLE_ACCURACY_FLOOR",
                f"{source_crs} requires horizontal_accuracy_um >= {spec.ensemble_floor_um} (2.0 m ensemble floor)",
            )

    return spec, epoch_yr


def transform_point_to_itrf2020(
    x: float,
    y: float,
    z: float | None,
    *,
    source_crs: str,
    vertical_datum: str,
    data_class: str = "B",
    coord_epoch_microyr: int | None = None,
    horizontal_accuracy_um: int | None = None,
) -> tuple[float, float, float | None]:
    """Transform a single coordinate tuple into canonical ITRF2020 (EPSG:9989 3D or EPSG:9990 2D)."""
    spec, epoch_yr = validate_crs_and_metadata(
        source_crs=source_crs,
        vertical_datum=vertical_datum,
        data_class=data_class,
        coord_epoch_microyr=coord_epoch_microyr,
        horizontal_accuracy_um=horizontal_accuracy_um,
        wkb_has_z_dim=(z is not None),
    )

    if vertical_datum in ("NAVD88_GEOID18", "EGM2008"):
        raise GeodesyValidationError(
            "GEOID_GRID_REQUIRED",
            f"vertical_datum={vertical_datum} requires pinned PROJ 9.4.1 offline GeoTIFF grid bundle",
        )

    if spec.pipeline == "+proj=noop":
        lon, lat = float(x), float(y)
        h_out = float(z) if spec.dim == "3d" else None
    elif spec.is_geocentric:
        assert z is not None
        tr = _get_transformer(spec.pipeline)
        lon, lat, h_val = tr.transform(float(x), float(y), float(z))
        h_out = float(h_val)
    elif spec.is_projected:
        tr = _get_transformer(spec.pipeline)
        lon, lat = tr.transform(float(x), float(y))
        h_out = None
    else:
        tr = _get_transformer(spec.pipeline)
        h_in = float(z) if z is not None else 0.0
        lon, lat, h_val, _ = tr.transform(float(x), float(y), h_in, epoch_yr)
        h_out = float(h_val) if spec.dim == "3d" else None

    if not (math.isfinite(lon) and math.isfinite(lat)) or (h_out is not None and not math.isfinite(h_out)):
        raise GeodesyValidationError("NON_FINITE_COORD", "Transformed coordinate is NaN or Inf")

    lon = normalize_lon(lon)
    if abs(lat) > MAX_LAT_DEG:
        raise GeodesyValidationError("POLAR_UNSUPPORTED", f"Latitude {lat} exceeds ±{MAX_LAT_DEG}°")

    return (lon, lat, h_out)


def compute_transform_pipeline_id(
    *,
    oci_image_digest: str,
    proj_version: str,
    proj_db_sha256: str,
    grid_manifest_sha256: str,
    canonical_pipeline: str,
) -> str:
    """§2.2 normative transform_pipeline_id fingerprint."""
    def _lp(s: str) -> bytes:
        b = s.encode("utf-8")
        return struct.pack(">I", len(b)) + b

    preimage = (
        b"TB9-XFORM-V1"
        + _lp(oci_image_digest)
        + _lp(proj_version)
        + _lp(proj_db_sha256)
        + _lp(grid_manifest_sha256)
        + _lp(canonical_pipeline)
    )
    return "tb9-xform-" + hashlib.sha256(preimage).hexdigest()


# ---------------------------------------------------------------------------
# GRS80 Geodetic <-> ECEF & 114-Bit Morton Encoding (§2.1)
# ---------------------------------------------------------------------------

def normalize_lon(lon: float) -> float:
    """Normalize +180.0 to -180.0 and -0.0 to +0.0."""
    if lon == 180.0:
        return -180.0
    if lon == 0.0:
        return 0.0
    return lon


def geodetic_to_ecef(lon_deg: float, lat_deg: float, h_m: float = 0.0) -> tuple[float, float, float]:
    """Convert ITRF2020 geodetic (lon, lat, h) on GRS80 to 3D geocentric Cartesian (X, Y, Z) meters."""
    phi = math.radians(lat_deg)
    lam = math.radians(lon_deg)
    sin_phi = math.sin(phi)
    cos_phi = math.cos(phi)
    n = GRS80_A / math.sqrt(1.0 - GRS80_E2 * sin_phi * sin_phi)
    x = (n + h_m) * cos_phi * math.cos(lam)
    y = (n + h_m) * cos_phi * math.sin(lam)
    z = (n * (1.0 - GRS80_E2) + h_m) * sin_phi
    return (x, y, z)


def _quantize_axis(coord_m: float) -> int:
    if not math.isfinite(coord_m) or coord_m < ECEF_MIN_M or coord_m > ECEF_MAX_M:
        raise GeodesyValidationError(
            "ECEF_OUT_OF_RANGE",
            f"ECEF coordinate {coord_m} outside [{ECEF_MIN_M}, {ECEF_MAX_M}]",
        )
    # Python round() implements IEEE-754 round-half-to-even
    q = int(round((coord_m + 10_000_000.0) * MORTON_SCALE))
    if q < 0 or q > MORTON_MAX_Q:
        raise GeodesyValidationError("ECEF_QUANTIZATION_OVERFLOW", f"Quantized value {q} out of 38-bit range")
    return q


def encode_morton_114(x_m: float, y_m: float, z_m: float, level: int = 38) -> str:
    """Encode ECEF (X, Y, Z) meters into 23-char lowercase RFC 4648 base32hex 114-bit Morton key."""
    if not (1 <= level <= 38):
        raise GeodesyValidationError("INVALID_MORTON_LEVEL", f"Morton level {level} outside [1, 38]")
    qx = _quantize_axis(x_m)
    qy = _quantize_axis(y_m)
    qz = _quantize_axis(z_m)

    m = 0
    for b in range(37, -1, -1):
        m = (m << 3) | (((qx >> b) & 1) << 2) | (((qy >> b) & 1) << 1) | ((qz >> b) & 1)

    if level < 38:
        shift = 3 * (38 - level)
        m = (m >> shift) << shift

    # Left-align 1 bit into 115 bits -> 23 x 5-bit base32hex chars
    val = m << 1
    chars = [BASE32HEX_ALPHABET[(val >> (5 * (22 - i))) & 0x1F] for i in range(23)]
    return "".join(chars)


def decode_morton_114(morton_key: str) -> tuple[int, int, int]:
    """Decode 23-char base32hex Morton key back to quantized (qx, qy, qz) integers."""
    if len(morton_key) != 23:
        raise GeodesyValidationError("INVALID_MORTON_KEY", "Morton key must be 23 characters")
    val = 0
    for ch in morton_key:
        idx = BASE32HEX_ALPHABET.find(ch)
        if idx < 0:
            raise GeodesyValidationError("INVALID_MORTON_KEY", f"Invalid base32hex char {ch!r}")
        val = (val << 5) | idx
    if val & 1:
        raise GeodesyValidationError("INVALID_MORTON_KEY", "Trailing alignment bit must be 0")
    m = val >> 1
    qx = qy = qz = 0
    for b in range(37, -1, -1):
        shift = 3 * b
        qx = (qx << 1) | ((m >> (shift + 2)) & 1)
        qy = (qy << 1) | ((m >> (shift + 1)) & 1)
        qz = (qz << 1) | ((m >> shift) & 1)
    return (qx, qy, qz)


def tile_id(lon_deg: float, lat_deg: float) -> str:
    """Compute antimeridian-safe 0.5-degree tile ID T{ix:03d}_{iy:03d} (§2.2)."""
    if not (math.isfinite(lon_deg) and math.isfinite(lat_deg)):
        raise GeodesyValidationError("NON_FINITE_COORD", "lon/lat must be finite")
    if abs(lat_deg) > MAX_LAT_DEG:
        raise GeodesyValidationError("POLAR_UNSUPPORTED", f"Latitude {lat_deg} exceeds ±{MAX_LAT_DEG}°")
    lon_norm = normalize_lon(lon_deg)
    if lon_norm < -180.0 or lon_norm >= 180.0:
        raise GeodesyValidationError("LON_OUT_OF_RANGE", f"Longitude {lon_deg} outside [-180, 180]")
    ix = max(0, min(719, math.floor((lon_norm + 180.0) * 2.0)))
    iy = max(0, min(359, math.floor((lat_deg + 90.0) * 2.0)))
    return f"T{ix:03d}_{iy:03d}"


# ---------------------------------------------------------------------------
# Bbox-Center Gnomonic Tangent-Plane Green's Theorem Centroid (§2.1)
# ---------------------------------------------------------------------------

def _unit_xyz(lon_deg: float, lat_deg: float) -> tuple[float, float, float]:
    lat = math.radians(lat_deg)
    lon = math.radians(lon_deg)
    clat = math.cos(lat)
    return (clat * math.cos(lon), clat * math.sin(lon), math.sin(lat))


def _dot(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _cross(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float, float]:
    return (
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    )


def _norm(a: tuple[float, float, float]) -> float:
    return math.sqrt(_dot(a, a))


def _normalize_vec(a: tuple[float, float, float]) -> tuple[float, float, float]:
    n = _norm(a)
    if n == 0.0:
        raise GeodesyValidationError("ZERO_NORM_VECTOR", "Cannot normalize zero vector")
    return (a[0] / n, a[1] / n, a[2] / n)


def _xyz_to_lon_lat(v: tuple[float, float, float]) -> tuple[float, float]:
    vx, vy, vz = _normalize_vec(v)
    lat = math.degrees(math.asin(max(-1.0, min(1.0, vz))))
    lon = normalize_lon(math.degrees(math.atan2(vy, vx)))
    return (lon, lat)


def _normalize_ring_vertices(
    ring: Sequence[tuple[float, ...]],
) -> list[tuple[float, ...]]:
    """Strip closing vertex, strip consecutive dupes, validate >= 3 distinct vertices,
    rotate to canonical min (lon, lat) start vertex, and re-append closing vertex.
    """
    if len(ring) < 4:
        raise GeodesyValidationError("INVALID_GEOMETRY", "Polygon ring must have >= 4 coordinates (closed)")
    pts = [tuple(0.0 if c == 0.0 else float(c) for c in p) for p in ring]
    for p in pts:
        if any(not math.isfinite(c) for c in p):
            raise GeodesyValidationError("INVALID_GEOMETRY", "NaN/Inf in ring coordinates")
        if abs(p[1]) > MAX_LAT_DEG:
            raise GeodesyValidationError("POLAR_UNSUPPORTED", f"Ring vertex lat {p[1]} exceeds ±{MAX_LAT_DEG}°")
    if pts[0][:2] != pts[-1][:2]:
        raise GeodesyValidationError("INVALID_GEOMETRY", "Polygon ring is not closed")

    open_ring = pts[:-1]
    deduped: list[tuple[float, ...]] = []
    for p in open_ring:
        if not deduped or p[:2] != deduped[-1][:2]:
            deduped.append(p)
    if len(deduped) > 1 and deduped[0][:2] == deduped[-1][:2]:
        deduped.pop()
    if len(deduped) < 3:
        raise GeodesyValidationError("INVALID_GEOMETRY", "Polygon ring has fewer than 3 distinct vertices")

    # Rotate to canonical min (lon, lat), breaking ties by (h, original_index)
    min_idx = min(
        range(len(deduped)),
        key=lambda i: (
            deduped[i][0],
            deduped[i][1],
            deduped[i][2] if len(deduped[i]) > 2 else 0.0,
            i,
        ),
    )
    rotated = deduped[min_idx:] + deduped[:min_idx]
    rotated.append(rotated[0])
    return rotated


def _ring_v0(outer_ring: Sequence[tuple[float, ...]]) -> tuple[float, float, float]:
    """Compute vertex-independent bbox-center tangent point v_0 on unit sphere (§2.1)."""
    pts = outer_ring[:-1]
    crosses_am = False
    for i in range(len(pts)):
        lon1 = pts[i][0]
        lon2 = pts[(i + 1) % len(pts)][0]
        if abs(lon2 - lon1) > 180.0:
            crosses_am = True
            break

    if crosses_am:
        lons_u = [p[0] + 360.0 if p[0] < 0.0 else p[0] for p in pts]
    else:
        lons_u = [p[0] for p in pts]

    lon_span = max(lons_u) - min(lons_u)
    if lon_span >= 180.0:
        raise GeodesyValidationError(
            "POLYGON_SPAN_TOO_WIDE",
            f"Polygon longitude span {lon_span}° >= 180°",
        )

    lon_mid = (min(lons_u) + max(lons_u)) / 2.0
    if lon_mid >= 180.0:
        lon_mid -= 360.0
    lon_mid = normalize_lon(lon_mid)
    lats = [p[1] for p in pts]
    lat_mid = (min(lats) + max(lats)) / 2.0
    return _unit_xyz(lon_mid, lat_mid)


def _gnomonic_project_ring(
    ring: Sequence[tuple[float, ...]],
    v0: tuple[float, float, float],
    east: tuple[float, float, float],
    north: tuple[float, float, float],
) -> list[tuple[float, float]]:
    proj: list[tuple[float, float]] = []
    for p in ring:
        vi = _unit_xyz(p[0], p[1])
        denom = _dot(vi, v0)
        if denom <= 0.0:
            raise GeodesyValidationError("INVALID_GEOMETRY", "Polygon vertex behind gnomonic tangent plane")
        proj.append((_dot(vi, east) / denom, _dot(vi, north) / denom))
    return proj


def _greens_moments(xy: Sequence[tuple[float, float]]) -> tuple[float, float, float]:
    """Return (A2, cx6, cy6) for a closed 2D ring."""
    a2 = 0.0
    cx6 = 0.0
    cy6 = 0.0
    for i in range(len(xy) - 1):
        x0, y0 = xy[i]
        x1, y1 = xy[i + 1]
        cross = x0 * y1 - x1 * y0
        a2 += cross
        cx6 += (x0 + x1) * cross
        cy6 += (y0 + y1) * cross
    return (a2, cx6, cy6)


def _ensure_ring_orientation(
    ring: list[tuple[float, ...]],
    v0: tuple[float, float, float],
    east: tuple[float, float, float],
    north: tuple[float, float, float],
    want_ccw: bool,
) -> list[tuple[float, ...]]:
    xy = _gnomonic_project_ring(ring, v0, east, north)
    a2, _, _ = _greens_moments(xy)
    if (want_ccw and a2 < 0.0) or (not want_ccw and a2 > 0.0):
        reversed_open = list(reversed(ring[:-1]))
        return _normalize_ring_vertices(reversed_open + [reversed_open[0]])
    return ring


def polygon_gnomonic_centroid(
    exterior: Sequence[tuple[float, ...]],
    holes: Sequence[Sequence[tuple[float, ...]]] = (),
) -> tuple[float, float, float]:
    """Compute §2.1 vertex-invariant gnomonic Green's theorem centroid (lon, lat, mean_z).

    Also validates OGC geometry validity via GEOS (shapely) for non-antimeridian rings
    and gnomonic plane validity for antimeridian rings.
    """
    ext = _normalize_ring_vertices(exterior)
    v0 = _ring_v0(ext)
    z_ref = (0.0, 0.0, 1.0)
    east = _normalize_vec(_cross(z_ref, v0))
    north = _cross(v0, east)

    ext = _ensure_ring_orientation(ext, v0, east, north, want_ccw=True)
    ext_xy = _gnomonic_project_ring(ext, v0, east, north)

    hole_rings: list[list[tuple[float, ...]]] = []
    hole_xys: list[list[tuple[float, float]]] = []
    for h in holes:
        hr = _normalize_ring_vertices(h)
        hr = _ensure_ring_orientation(hr, v0, east, north, want_ccw=False)
        hole_rings.append(hr)
        hole_xys.append(_gnomonic_project_ring(hr, v0, east, north))

    # Validate ring validity in the gnomonic tangent plane via GEOS IsValid
    poly_2d = Polygon(ext_xy, hole_xys)
    if not poly_2d.is_valid:
        raise GeodesyValidationError("INVALID_GEOMETRY", f"GEOS IsValid failed: {explain_validity(poly_2d)}")

    a2_total = 0.0
    a2_abs_sum = 0.0
    cx6_total = 0.0
    cy6_total = 0.0
    for xy in [ext_xy, *hole_xys]:
        a2, cx6, cy6 = _greens_moments(xy)
        a2_total += a2
        a2_abs_sum += abs(a2)
        cx6_total += cx6
        cy6_total += cy6

    if abs(a2_total) < 1e-24 or (a2_abs_sum > 0.0 and abs(a2_total) / a2_abs_sum < 1e-9):
        raise GeodesyValidationError(
            "DEGENERATE_POLYGON_AREA",
            f"Polygon area too small or near-cancelled (|A2|={abs(a2_total)})",
        )

    cx = cx6_total / (3.0 * a2_total)
    cy = cy6_total / (3.0 * a2_total)
    c_vec = _normalize_vec(
        (
            v0[0] + cx * east[0] + cy * north[0],
            v0[1] + cx * east[1] + cy * north[1],
            v0[2] + cx * east[2] + cy * north[2],
        )
    )
    lon, lat = _xyz_to_lon_lat(c_vec)

    # Mean Z across non-closing vertices of canonical exterior ring (excluding holes)
    if len(ext[0]) > 2:
        zs = [p[2] for p in ext[:-1]]
        mean_z = sum(zs) / len(zs)
    else:
        mean_z = 0.0

    return (lon, lat, mean_z)


# ---------------------------------------------------------------------------
# Canonical ISO/OGC 06-103r4 WKB Encoder & Validator (§2.3)
# ---------------------------------------------------------------------------

ISO_WKB_2D_TYPES = frozenset(range(1, 8))
ISO_WKB_3D_TYPES = frozenset(range(1001, 1008))


def _norm_f64(v: float) -> float:
    if not math.isfinite(v):
        raise GeodesyValidationError("INVALID_GEOMETRY", "Non-finite coordinate in WKB")
    return 0.0 if v == 0.0 else float(v)


def encode_point_wkb(lon: float, lat: float, z: float | None = None) -> bytes:
    """Encode canonical ISO 06-103r4 NDR WKB for Point (type 1) or Point Z (type 1001)."""
    if z is None:
        return struct.pack("<BIdd", 1, 1, _norm_f64(lon), _norm_f64(lat))
    return struct.pack("<BIddd", 1, 1001, _norm_f64(lon), _norm_f64(lat), _norm_f64(z))


def encode_polygon_wkb(
    exterior: Sequence[tuple[float, ...]],
    holes: Sequence[Sequence[tuple[float, ...]]] = (),
) -> bytes:
    """Encode canonical ISO 06-103r4 NDR WKB for Polygon (type 3) or Polygon Z (type 1003)."""
    has_z = len(exterior[0]) > 2
    wkb_type = 1003 if has_z else 3
    rings = [exterior, *holes]
    parts = [struct.pack("<BII", 1, wkb_type, len(rings))]
    for ring in rings:
        parts.append(struct.pack("<I", len(ring)))
        for pt in ring:
            if has_z:
                parts.append(struct.pack("<ddd", _norm_f64(pt[0]), _norm_f64(pt[1]), _norm_f64(pt[2])))
            else:
                parts.append(struct.pack("<dd", _norm_f64(pt[0]), _norm_f64(pt[1])))
    out = b"".join(parts)
    if len(out) > MAX_RECORD_WKB_BYTES:
        raise GeodesyValidationError("RECORD_WKB_TOO_LARGE", f"WKB size {len(out)} > {MAX_RECORD_WKB_BYTES}")
    return out


def validate_iso_wkb(wkb: bytes) -> tuple[int, bool]:
    """Validate ISO/OGC 06-103r4 WKB header (NDR 0x01, no EWKB, no M/ZM, <= 4 MiB).

    Returns (wkb_type, has_z).
    """
    if len(wkb) < 5:
        raise GeodesyValidationError("INVALID_WKB", "WKB shorter than 5 bytes")
    if len(wkb) > MAX_RECORD_WKB_BYTES:
        raise GeodesyValidationError("RECORD_WKB_TOO_LARGE", f"WKB size {len(wkb)} > {MAX_RECORD_WKB_BYTES}")
    byte_order = wkb[0]
    if byte_order != 1:
        raise GeodesyValidationError("INVALID_WKB", f"Only NDR byte order 0x01 allowed, got 0x{byte_order:02x}")
    (wkb_type,) = struct.unpack("<I", wkb[1:5])
    if wkb_type & 0xE0000000:
        raise GeodesyValidationError("EWKB_FORBIDDEN", f"PostGIS EWKB flags forbidden (type=0x{wkb_type:08x})")
    if wkb_type in ISO_WKB_2D_TYPES:
        return (wkb_type, False)
    if wkb_type in ISO_WKB_3D_TYPES:
        return (wkb_type, True)
    raise GeodesyValidationError("UNSUPPORTED_WKB_TYPE", f"WKB type {wkb_type} is not ISO 2D (1..7) or 3D Z (1001..1007)")
