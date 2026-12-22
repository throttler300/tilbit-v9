"""Tilbit Stage 1: Versioned Self-Describing N-D Address Kernel (tilbit.addr/v2),
Axis Registry (axis.registry/v1), Frame Registry (frame.manifest/v1),
Deterministic Down-Projection (N-D -> 3D -> 2D), and Overture GERS Aliasing.

Bit-exact parity with workers/tilbit-v9-query/src/frames.js and docs/tilbit_math.js.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any

REGISTRY_AUTHORITY = "tilbit.registry.v1"
ADDR_SCHEMA = "tilbit.addr/v2"
AXIS_REGISTRY_SCHEMA = "axis.registry/v1"
FRAME_MANIFEST_SCHEMA = "frame.manifest/v1"

GRS80_A = 6_378_137.0
GRS80_INV_F = 298.257222101
GRS80_F = 1.0 / GRS80_INV_F
GRS80_E2 = 2.0 * GRS80_F - GRS80_F * GRS80_F
GRS80_B = GRS80_A * (1.0 - GRS80_F)
GRS80_EP2 = (GRS80_A * GRS80_A - GRS80_B * GRS80_B) / (GRS80_B * GRS80_B)

ECEF_MIN_M = -10_000_000.0
ECEF_MAX_M = 10_000_000.0
MORTON_SCALE = 10_000.0
MORTON_MAX_Q = 200_000_000_000
BASE32HEX_ALPHABET = "0123456789abcdefghijklmnopqrstuv"

FRAME_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
FRAME_VER_RE = re.compile(r"^v[1-9][0-9]*$")
AXIS_ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,23}:[a-z0-9_]{1,23}$")
BRANCH_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
BASE32HEX_23_RE = re.compile(r"^[0-9a-v]{23}$")
HEX_29_RE = re.compile(r"^[0-9a-f]{29}$")
GERS_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class TilbitAddressError(ValueError):
    """Base error with HTTP-compatible status code and machine code."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        self.code = code
        self.status = status
        super().__init__(f"{code}: {message}")


class FrameImmutabilityError(TilbitAddressError):
    """Moat 1 invariant: registered frame_id@ver cannot mutate its method_hash."""

    def __init__(self, message: str) -> None:
        super().__init__("IMMUTABLE_FRAME_VERSION", message, status=409)


class FrameReprojectionError(TilbitAddressError):
    """New frame version requires parent_version + transform_link."""

    def __init__(self, message: str) -> None:
        super().__init__("REPROJECTION_LINK_REQUIRED", message, status=422)


class AxisConflictError(TilbitAddressError):
    """Registered axis cannot be mutated once defined."""

    def __init__(self, message: str) -> None:
        super().__init__("IMMUTABLE_AXIS", message, status=409)


def _js_norm(obj: Any) -> Any:
    if isinstance(obj, float) and math.isfinite(obj) and obj.is_integer():
        return int(obj)
    if isinstance(obj, dict):
        return {k: _js_norm(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_js_norm(v) for v in obj]
    return obj


def canonical_json(obj: Any) -> str:
    return json.dumps(_js_norm(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_sha256_hex(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def geodetic_to_ecef(lon_deg: float, lat_deg: float, h_m: float = 0.0) -> tuple[float, float, float]:
    phi = math.radians(lat_deg)
    lam = math.radians(lon_deg)
    s = math.sin(phi)
    c = math.cos(phi)
    n = GRS80_A / math.sqrt(1.0 - GRS80_E2 * s * s)
    x = (n + h_m) * c * math.cos(lam)
    y = (n + h_m) * c * math.sin(lam)
    z = (n * (1.0 - GRS80_E2) + h_m) * s
    return (x, y, z)


def ecef_to_geodetic(x: float, y: float, z: float) -> tuple[float, float, float]:
    p = math.hypot(x, y)
    lon = math.atan2(y, x)
    if p < 1e-12:
        lat = math.pi / 2.0 if z >= 0 else -math.pi / 2.0
        return (math.degrees(lon), math.degrees(lat), abs(z) - GRS80_B)
    theta = math.atan2(z * GRS80_A, p * GRS80_B)
    lat = math.atan2(
        z + GRS80_EP2 * GRS80_B * (math.sin(theta) ** 3),
        p - GRS80_E2 * GRS80_A * (math.cos(theta) ** 3),
    )
    for _ in range(5):
        s = math.sin(lat)
        c = math.cos(lat)
        n = GRS80_A / math.sqrt(1.0 - GRS80_E2 * s * s)
        h = (p / c - n) if abs(c) > 1e-10 else (abs(z) / abs(s) - n * (1.0 - GRS80_E2))
        nxt = math.atan2(z, p * (1.0 - (GRS80_E2 * n) / (n + h)))
        if abs(nxt - lat) < 1e-14:
            lat = nxt
            break
        lat = nxt
    s = math.sin(lat)
    c = math.cos(lat)
    n = GRS80_A / math.sqrt(1.0 - GRS80_E2 * s * s)
    h = (p / c - n) if abs(c) > 1e-10 else (abs(z) / abs(s) - n * (1.0 - GRS80_E2))
    return (math.degrees(lon), math.degrees(lat), h)


def encode_morton_114_base32(x_m: float, y_m: float, z_m: float) -> str:
    qx = int(round((x_m + 10_000_000.0) * MORTON_SCALE))
    qy = int(round((y_m + 10_000_000.0) * MORTON_SCALE))
    qz = int(round((z_m + 10_000_000.0) * MORTON_SCALE))
    if not (0 <= qx <= MORTON_MAX_Q and 0 <= qy <= MORTON_MAX_Q and 0 <= qz <= MORTON_MAX_Q):
        raise TilbitAddressError("ECEF_OUT_OF_RANGE", "ECEF coordinate outside Morton-114 bounds", 422)
    m = 0
    for b in range(37, -1, -1):
        m = (m << 3) | (((qx >> b) & 1) << 2) | (((qy >> b) & 1) << 1) | ((qz >> b) & 1)
    val = m << 1
    return "".join(BASE32HEX_ALPHABET[(val >> (5 * (22 - i))) & 0x1F] for i in range(23))


def decode_morton_114_key(key: str) -> tuple[float, float, float]:
    """Decode either 23-char base32hex or 29-char hex Morton-114 key to ECEF (x, y, z) meters."""
    if BASE32HEX_23_RE.match(key):
        val = 0
        for ch in key:
            val = (val << 5) | BASE32HEX_ALPHABET.index(ch)
        if val & 1:
            raise TilbitAddressError("INVALID_MORTON_KEY", "Trailing alignment bit must be 0", 400)
        m = val >> 1
        qx = qy = qz = 0
        for b in range(37, -1, -1):
            shift = 3 * b
            qx = (qx << 1) | ((m >> (shift + 2)) & 1)
            qy = (qy << 1) | ((m >> (shift + 1)) & 1)
            qz = (qz << 1) | ((m >> shift) & 1)
        return (
            qx / MORTON_SCALE - 10_000_000.0,
            qy / MORTON_SCALE - 10_000_000.0,
            qz / MORTON_SCALE - 10_000_000.0,
        )
    if HEX_29_RE.match(key):
        m = int(key, 16)
        qx = qy = qz = 0
        for b in range(37, -1, -1):
            shift = 3 * b
            qx = (qx << 1) | ((m >> (shift + 2)) & 1)
            qy = (qy << 1) | ((m >> (shift + 1)) & 1)
            qz = (qz << 1) | ((m >> shift) & 1)
        max_u = (1 << 38) - 1
        return (
            (qx / max_u) * 14_000_000.0 - 7_000_000.0,
            (qy / max_u) * 14_000_000.0 - 7_000_000.0,
            (qz / max_u) * 14_000_000.0 - 7_000_000.0,
        )
    raise TilbitAddressError("INVALID_MORTON_KEY", f"Unrecognized xyz:m114 key format: {key!r}", 400)


def _fmt_7dp(val: float) -> str:
    s = f"{val:.7f}"
    return "0.0000000" if s == "-0.0000000" else s


BUILTIN_AXES: tuple[dict[str, Any], ...] = (
    {
        "id": "xyz:m114",
        "kind": "spatial_3d",
        "dims": 3,
        "unit": "0.1mm_ecef_morton114",
        "encoding": "base32hex_23|hex_29",
        "down_project_3d": "keep",
        "down_project_2d": "project_geodetic_2d",
        "builtin": True,
        "description": "Compact Frame-0 114-bit ITRF2020/ECEF Morton key (0.1 mm resolution).",
    },
    {
        "id": "xy:2d",
        "kind": "spatial_2d",
        "dims": 2,
        "unit": "lon_lat_deg_7dp",
        "encoding": "lon7dp_lat7dp",
        "down_project_3d": "keep",
        "down_project_2d": "keep",
        "builtin": True,
        "description": "Canonical 2D down-projected spatial coordinate key (lon_lat at 7 decimals).",
    },
    {
        "id": "t:us",
        "kind": "temporal",
        "dims": 1,
        "unit": "microseconds_unix_utc",
        "encoding": "int64_dec",
        "down_project_3d": "drop",
        "down_project_2d": "drop",
        "builtin": True,
        "description": "UTC timestamp in signed integer microseconds since Unix epoch.",
    },
    {
        "id": "u:mm",
        "kind": "uncertainty",
        "dims": 1,
        "unit": "millimeters_radius",
        "encoding": "uint64_dec",
        "down_project_3d": "drop",
        "down_project_2d": "drop",
        "builtin": True,
        "description": "Spatial positioning uncertainty radius in integer millimeters.",
    },
    {
        "id": "sc:lod",
        "kind": "scale",
        "dims": 1,
        "unit": "lod_level_0_30",
        "encoding": "uint8_dec",
        "down_project_3d": "drop",
        "down_project_2d": "drop",
        "builtin": True,
        "description": "Hierarchical Level-of-Detail scale index (0..30).",
    },
    {
        "id": "sp:nm",
        "kind": "spectral",
        "dims": 1,
        "unit": "nanometers",
        "encoding": "uint32_dec",
        "down_project_3d": "drop",
        "down_project_2d": "drop",
        "builtin": True,
        "description": "Electromagnetic spectral wavelength or band center in nanometers.",
    },
    {
        "id": "p:prob",
        "kind": "probability",
        "dims": 1,
        "unit": "ppm_0_1000000",
        "encoding": "uint32_dec",
        "down_project_3d": "drop",
        "down_project_2d": "drop",
        "builtin": True,
        "description": "Confidence or occupancy probability in parts-per-million (0..1000000).",
    },
)

FRAME0_METHOD_HASH = canonical_sha256_hex({
    "frame_id": "0",
    "frame_ver": "v1",
    "crs": "ITRF2020",
    "ellipsoid": "GRS80",
    "morton_bits": 114,
    "morton_grid_m": 0.0001,
})

BUILTIN_FRAMES: tuple[dict[str, Any], ...] = (
    {
        "schema": FRAME_MANIFEST_SCHEMA,
        "frame_id": "0",
        "frame_ver": "v1",
        "kind": "earth_physical",
        "crs": "ITRF2020",
        "ellipsoid": "GRS80",
        "projection_model_version": "ITRF2020/GRS80/Morton114-v1",
        "method_hash": FRAME0_METHOD_HASH,
        "parent_version": None,
        "transform_link": None,
        "registry_authority": REGISTRY_AUTHORITY,
        "immutable": True,
        "description": "Anchor Frame 0: physically fixed Earth 3D/4D ITRF2020/ECEF coordinate space.",
    },
)

# Curated Overture GERS -> Frame 0 aliases (expandable via registry)
BUILTIN_GERS_ALIASES: dict[str, dict[str, Any]] = {
    "08b2a100d28c5fff0200000000000001": {
        "gers_id": "08b2a100d28c5fff0200000000000001",
        "name": "One World Trade Center (Lower Manhattan)",
        "category": "building",
        "lon_deg": -74.0134,
        "lat_deg": 40.7127,
        "h_m": 541.0,
    },
    "08b2830828000fff0200000000000002": {
        "gers_id": "08b2830828000fff0200000000000002",
        "name": "Hoover Dam Crest",
        "category": "infrastructure",
        "lon_deg": -114.7377,
        "lat_deg": 36.016,
        "h_m": 376.0,
    },
    "08b28d5421000fff0200000000000003": {
        "gers_id": "08b28d5421000fff0200000000000003",
        "name": "Port of Seattle Terminal",
        "category": "port",
        "lon_deg": -122.34,
        "lat_deg": 47.54,
        "h_m": 5.0,
    },
    "08b2651011000fff0200000000000004": {
        "gers_id": "08b2651011000fff0200000000000004",
        "name": "Iowa Reference Field Parcel",
        "category": "parcel",
        "lon_deg": -92.8063,
        "lat_deg": 42.8936,
        "h_m": 295.4,
    },
}


@dataclass
class ParsedTilbitURI:
    frame_id: str
    frame_ver: str
    enc_ver: int
    axes: list[tuple[str, str]]
    branch_id: str | None = None

    @property
    def frame_key(self) -> str:
        return f"{self.frame_id}@{self.frame_ver}"

    def to_uri(self) -> str:
        axis_set = ",".join(a for a, _ in self.axes)
        axis_keys = ",".join(k for _, k in self.axes)
        base = f"tilbit://{self.frame_id}@{self.frame_ver}/e{self.enc_ver}/{axis_set}/{axis_keys}"
        return f"{base}#{self.branch_id}" if self.branch_id else base


class AxisRegistry:
    """axis.registry/v1: immutable built-in + custom axis registry."""

    def __init__(self) -> None:
        self._axes: dict[str, dict[str, Any]] = {a["id"]: dict(a) for a in BUILTIN_AXES}

    def list_axes(self) -> list[dict[str, Any]]:
        return [dict(v) for v in self._axes.values()]

    def get(self, axis_id: str) -> dict[str, Any] | None:
        spec = self._axes.get(axis_id)
        return dict(spec) if spec else None

    def register(self, spec: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        axis_id = str(spec.get("id", "")).strip()
        if not AXIS_ID_RE.match(axis_id):
            raise TilbitAddressError("INVALID_AXIS_ID", f"Invalid axis id {axis_id!r}; expected <ns>:<unit>", 400)
        dp3 = str(spec.get("down_project_3d", "drop"))
        dp2 = str(spec.get("down_project_2d", "drop"))
        if dp3 not in {"keep", "drop", "slice", "aggregate"} or dp2 not in {"keep", "drop", "slice", "aggregate", "project_geodetic_2d"}:
            raise TilbitAddressError("INVALID_DOWN_PROJECT_RULE", "down_project rules must be keep|drop|slice|aggregate", 400)
        record = {
            "id": axis_id,
            "kind": str(spec.get("kind", "custom")),
            "dims": int(spec.get("dims", 1)),
            "unit": str(spec.get("unit", "opaque")),
            "encoding": str(spec.get("encoding", "utf8_token")),
            "down_project_3d": dp3,
            "down_project_2d": dp2,
            "builtin": False,
            "description": str(spec.get("description", "")),
        }
        if axis_id in self._axes:
            existing = self._axes[axis_id]
            cmp_existing = {k: existing[k] for k in ("id", "kind", "dims", "unit", "encoding", "down_project_3d", "down_project_2d")}
            cmp_new = {k: record[k] for k in ("id", "kind", "dims", "unit", "encoding", "down_project_3d", "down_project_2d")}
            if cmp_existing != cmp_new:
                raise AxisConflictError(f"Axis {axis_id!r} is already registered and immutable")
            return dict(existing), False
        self._axes[axis_id] = record
        return dict(record), True


class FrameRegistry:
    """frame.manifest/v1: immutable DNS-style multi-frame registry (Moat 1)."""

    def __init__(self) -> None:
        self._frames: dict[str, dict[str, Any]] = {}
        self._versions_by_id: dict[str, list[str]] = {}
        for f in BUILTIN_FRAMES:
            key = f"{f['frame_id']}@{f['frame_ver']}"
            self._frames[key] = dict(f)
            self._versions_by_id.setdefault(f["frame_id"], []).append(f["frame_ver"])

    def list_frames(self) -> list[dict[str, Any]]:
        return [dict(v) for v in self._frames.values()]

    def get(self, frame_id: str, frame_ver: str) -> dict[str, Any] | None:
        rec = self._frames.get(f"{frame_id}@{frame_ver}")
        return dict(rec) if rec else None

    def register(self, manifest: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        frame_id = str(manifest.get("frame_id", "")).strip()
        frame_ver = str(manifest.get("frame_ver", "")).strip()
        kind = str(manifest.get("kind", "")).strip()
        proj_ver = str(manifest.get("projection_model_version", "")).strip()
        method_hash = str(manifest.get("method_hash", "")).strip()

        if not FRAME_ID_RE.match(frame_id):
            raise TilbitAddressError("INVALID_FRAME_ID", f"Invalid frame_id {frame_id!r}", 400)
        if not FRAME_VER_RE.match(frame_ver):
            raise TilbitAddressError("INVALID_FRAME_VER", f"Invalid frame_ver {frame_ver!r}; expected v<int>", 400)
        if not kind or not proj_ver or not method_hash:
            raise TilbitAddressError(
                "MISSING_MANIFEST_FIELDS",
                "kind, projection_model_version, and method_hash are required",
                400,
            )

        key = f"{frame_id}@{frame_ver}"
        if key in self._frames:
            existing = self._frames[key]
            if (
                existing["method_hash"] != method_hash
                or existing["projection_model_version"] != proj_ver
                or existing["kind"] != kind
            ):
                raise FrameImmutabilityError(
                    f"Frame {key} is already registered with method_hash={existing['method_hash']}; "
                    f"cannot mutate to {method_hash}. Register a new version with parent_version and transform_link."
                )
            return dict(existing), False

        prior_versions = self._versions_by_id.get(frame_id, [])
        parent_version = manifest.get("parent_version")
        transform_link = manifest.get("transform_link")
        if prior_versions:
            if not parent_version or not transform_link:
                raise FrameReprojectionError(
                    f"Frame {frame_id!r} already has version(s) {prior_versions}; "
                    f"re-projection {key} requires both parent_version and transform_link."
                )
            if f"{frame_id}@{parent_version}" not in self._frames:
                raise FrameReprojectionError(
                    f"Declared parent_version {frame_id}@{parent_version} is not registered."
                )

        record = {
            "schema": FRAME_MANIFEST_SCHEMA,
            "frame_id": frame_id,
            "frame_ver": frame_ver,
            "kind": kind,
            "crs": manifest.get("crs"),
            "ellipsoid": manifest.get("ellipsoid"),
            "projection_model_version": proj_ver,
            "method_hash": method_hash,
            "parent_version": parent_version,
            "transform_link": transform_link,
            "registry_authority": REGISTRY_AUTHORITY,
            "immutable": True,
            "description": str(manifest.get("description", "")),
        }
        self._frames[key] = record
        self._versions_by_id.setdefault(frame_id, []).append(frame_ver)
        return dict(record), True


DEFAULT_AXIS_REGISTRY = AxisRegistry()
DEFAULT_FRAME_REGISTRY = FrameRegistry()


def parse_uri(uri: str) -> ParsedTilbitURI:
    if not isinstance(uri, str) or not uri.startswith("tilbit://"):
        raise TilbitAddressError("INVALID_URI", "URI must start with tilbit://", 400)
    rest = uri[len("tilbit://"):]
    branch_id: str | None = None
    if "#" in rest:
        rest, branch_id = rest.split("#", 1)
        if not BRANCH_ID_RE.match(branch_id):
            raise TilbitAddressError("INVALID_BRANCH_ID", f"Invalid branch_id {branch_id!r}", 400)

    parts = rest.split("/")
    if len(parts) != 4:
        raise TilbitAddressError(
            "INVALID_URI",
            "Expected tilbit://<frame_id>@<frame_ver>/e<enc_ver>/<axis_set>/<per_axis_keys>[#<branch_id>]",
            400,
        )
    frame_part, enc_part, axis_set_raw, keys_raw = parts
    if "@" not in frame_part:
        raise TilbitAddressError("INVALID_URI", "Frame authority must be <frame_id>@<frame_ver>", 400)
    frame_id, frame_ver = frame_part.split("@", 1)
    if not FRAME_ID_RE.match(frame_id) or not FRAME_VER_RE.match(frame_ver):
        raise TilbitAddressError("INVALID_FRAME", f"Invalid frame authority {frame_part!r}", 400)
    if not enc_part.startswith("e") or not enc_part[1:].isdigit() or int(enc_part[1:]) < 1:
        raise TilbitAddressError("INVALID_ENC_VER", f"Invalid encoding version {enc_part!r}", 400)
    enc_ver = int(enc_part[1:])

    sep = "+" if ("+" in axis_set_raw and "," not in axis_set_raw) else ","
    axis_ids = [a.strip() for a in axis_set_raw.split(sep) if a.strip()]
    key_sep = "+" if ("+" in keys_raw and "," not in keys_raw) else ","
    axis_keys = [k.strip() for k in keys_raw.split(key_sep) if k.strip()]
    if not axis_ids or len(axis_ids) != len(axis_keys):
        raise TilbitAddressError(
            "AXIS_KEY_MISMATCH",
            f"Axis count ({len(axis_ids)}) must match key count ({len(axis_keys)})",
            400,
        )
    seen: set[str] = set()
    axes: list[tuple[str, str]] = []
    for aid, key in zip(axis_ids, axis_keys):
        if not AXIS_ID_RE.match(aid):
            raise TilbitAddressError("INVALID_AXIS_ID", f"Invalid axis id {aid!r}", 400)
        if aid in seen:
            raise TilbitAddressError("DUPLICATE_AXIS", f"Duplicate axis {aid!r} in URI", 400)
        seen.add(aid)
        axes.append((aid, key))
    return ParsedTilbitURI(frame_id=frame_id, frame_ver=frame_ver, enc_ver=enc_ver, axes=axes, branch_id=branch_id)


def format_uri(
    frame_id: str,
    frame_ver: str,
    axes: list[tuple[str, str]],
    enc_ver: int = 1,
    branch_id: str | None = None,
) -> str:
    parsed = ParsedTilbitURI(frame_id=frame_id, frame_ver=frame_ver, enc_ver=enc_ver, axes=axes, branch_id=branch_id)
    # Validate round-trip
    return parse_uri(parsed.to_uri()).to_uri()


def encode_frame0_uri(
    lon_deg: float,
    lat_deg: float,
    h_m: float = 0.0,
    extra_axes: dict[str, Any] | None = None,
    branch_id: str | None = None,
) -> str:
    x, y, z = geodetic_to_ecef(lon_deg, lat_deg, h_m)
    morton = encode_morton_114_base32(x, y, z)
    axes: list[tuple[str, str]] = [("xyz:m114", morton)]
    if extra_axes:
        for aid, val in extra_axes.items():
            axes.append((aid, str(val)))
    return format_uri("0", "v1", axes, enc_ver=1, branch_id=branch_id)


def project_uri(
    uri: str,
    target: str | list[str] = "3d",
    axis_registry: AxisRegistry | None = None,
) -> dict[str, Any]:
    """Deterministic N-D -> 3D -> 2D down-projection."""
    reg = axis_registry or DEFAULT_AXIS_REGISTRY
    parsed = parse_uri(uri)
    kept: list[tuple[str, str]] = []
    dropped: list[str] = []

    if target == "3d":
        for aid, key in parsed.axes:
            spec = reg.get(aid)
            rule = spec["down_project_3d"] if spec else "drop"
            if rule == "keep":
                kept.append((aid, key))
            else:
                dropped.append(aid)
    elif target == "2d":
        for aid, key in parsed.axes:
            spec = reg.get(aid)
            rule = spec["down_project_2d"] if spec else "drop"
            if rule == "project_geodetic_2d" and aid == "xyz:m114":
                x, y, z = decode_morton_114_key(key)
                lon, lat, _h = ecef_to_geodetic(x, y, z)
                kept.append(("xy:2d", f"{_fmt_7dp(lon)}_{_fmt_7dp(lat)}"))
            elif rule == "keep":
                kept.append((aid, key))
            else:
                dropped.append(aid)
    elif isinstance(target, list):
        wanted = set(target)
        for aid, key in parsed.axes:
            if aid in wanted:
                kept.append((aid, key))
            else:
                dropped.append(aid)
    else:
        raise TilbitAddressError("INVALID_TARGET", f"target must be '3d', '2d', or list of axis IDs (got {target!r})", 400)

    if not kept:
        raise TilbitAddressError("EMPTY_PROJECTION", f"Down-projection to {target!r} left zero axes", 422)

    projected = ParsedTilbitURI(
        frame_id=parsed.frame_id,
        frame_ver=parsed.frame_ver,
        enc_ver=parsed.enc_ver,
        axes=kept,
        branch_id=parsed.branch_id,
    ).to_uri()

    result: dict[str, Any] = {
        "schema": "tilbit.project/v1",
        "source_uri": parsed.to_uri(),
        "target": target,
        "projected_uri": projected,
        "kept_axes": [a for a, _ in kept],
        "dropped_axes": dropped,
        "deterministic": True,
    }
    result["content_sha256"] = canonical_sha256_hex(result)
    return result


def resolve_uri(
    uri: str,
    frame_registry: FrameRegistry | None = None,
    axis_registry: AxisRegistry | None = None,
) -> dict[str, Any]:
    freg = frame_registry or DEFAULT_FRAME_REGISTRY
    areg = axis_registry or DEFAULT_AXIS_REGISTRY
    parsed = parse_uri(uri)
    frame = freg.get(parsed.frame_id, parsed.frame_ver)
    if frame is None:
        raise TilbitAddressError("UNKNOWN_FRAME", f"Frame {parsed.frame_key} is not registered", 404)

    resolved_axes: list[dict[str, Any]] = []
    geodetic: dict[str, float] | None = None
    for aid, key in parsed.axes:
        spec = areg.get(aid)
        if spec is None:
            raise TilbitAddressError("UNKNOWN_AXIS", f"Axis {aid!r} is not registered in axis.registry/v1", 404)
        resolved_axes.append({"id": aid, "key": key, "kind": spec["kind"], "unit": spec["unit"]})
        if parsed.frame_id == "0" and aid == "xyz:m114":
            x, y, z = decode_morton_114_key(key)
            lon, lat, h = ecef_to_geodetic(x, y, z)
            geodetic = {
                "lon_deg": round(lon, 7),
                "lat_deg": round(lat, 7),
                "h_m": round(h, 4),
                "x_ecef_m": round(x, 4),
                "y_ecef_m": round(y, 4),
                "z_ecef_m": round(z, 4),
            }

    payload: dict[str, Any] = {
        "schema": "tilbit.resolve/v1",
        "uri": uri,
        "canonical_uri": parsed.to_uri(),
        "registry_authority": REGISTRY_AUTHORITY,
        "frame_id": parsed.frame_id,
        "frame_ver": parsed.frame_ver,
        "enc_ver": parsed.enc_ver,
        "method_hash": frame["method_hash"],
        "projection_model_version": frame["projection_model_version"],
        "branch_id": parsed.branch_id,
        "axes": resolved_axes,
        "geodetic": geodetic,
    }
    payload["content_sha256"] = canonical_sha256_hex(payload)
    payload["registry_signature"] = canonical_sha256_hex({
        "authority": REGISTRY_AUTHORITY,
        "method_hash": frame["method_hash"],
        "content_sha256": payload["content_sha256"],
    })
    return payload


def resolve_gers_alias(gers_id: str) -> dict[str, Any]:
    gid = gers_id.strip().lower()
    entry = BUILTIN_GERS_ALIASES.get(gid)
    if entry is None:
        raise TilbitAddressError("UNKNOWN_GERS_ALIAS", f"No Frame-0 alias registered for GERS id {gers_id!r}", 404)
    uri = encode_frame0_uri(entry["lon_deg"], entry["lat_deg"], entry["h_m"])
    out: dict[str, Any] = {
        "schema": "tilbit.gers_alias/v1",
        "registry_authority": REGISTRY_AUTHORITY,
        "gers_id": entry["gers_id"],
        "name": entry["name"],
        "category": entry["category"],
        "frame_id": "0",
        "frame_ver": "v1",
        "tilbit_uri": uri,
        "lon_deg": entry["lon_deg"],
        "lat_deg": entry["lat_deg"],
        "h_m": entry["h_m"],
    }
    out["content_sha256"] = canonical_sha256_hex(out)
    return out
