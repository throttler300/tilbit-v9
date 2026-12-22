"""Per-end-user filter profiles, persistent config store, and deterministic execution.

Works with zero PostgreSQL and zero external dependencies. Supports:
  - Strict schema validation keyed by ``user_id``
  - Layer selection (``base_view``, ``include_layers``, ``exclude_layers``)
  - Field projection and redaction (``include_fields``, ``exclude_fields``)
  - Spatial bounding-box clipping (``bbox``)
  - Attribute filtering (``property_equals``, ``property_in``)
  - Elevation bounds (``min_elevation_m``, ``max_elevation_m``)
  - Record caps (``max_records``)
  - Atomic JSON file persistence (``UserFilterStore``) and CLI
    (``python -m tilbit_v9.user_filters ...``)
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

SCHEMA_VERSION = "tilbit.user_filters.v1"

VIEW_PRESET_LAYERS: dict[str, list[str]] = {
    "drone_hazards": ["faa_airspace_obstacles", "public_roads_utilities"],
    "as_applied_audit": ["public_parcels", "usda_ssurgo_soils", "fema_floodplains"],
    "elevation_profile": ["coarse_elevation_ned"],
}

_ALLOWED_PROFILE_KEYS = frozenset(
    {
        "user_id",
        "base_view",
        "include_layers",
        "exclude_layers",
        "include_fields",
        "exclude_fields",
        "bbox",
        "property_equals",
        "property_in",
        "min_elevation_m",
        "max_elevation_m",
        "max_records",
        "description",
    }
)

_USER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_SCALAR_TYPES = (str, int, float, bool, type(None))
_ELEVATION_KEYS = ("h_ellip_m", "h_m", "elevation_m", "amsl_m", "elev_m")
_MISSING = object()


class UserFilterValidationError(ValueError):
    """Raised when a per-end-user filter profile violates the schema."""


class UserFilterNotFoundError(KeyError):
    """Raised when a requested user_id has no saved filter profile."""


def default_filter_config_path() -> Path:
    env = os.environ.get("TILBIT_USER_FILTERS_PATH")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".tilbit-v9" / "user-filters.json"


def _validate_user_id(raw: Any) -> str:
    if not isinstance(raw, str):
        raise UserFilterValidationError("user_id must be a non-empty string")
    uid = raw.strip()
    if not uid or ".." in uid or not _USER_ID_RE.match(uid):
        raise UserFilterValidationError(
            f"invalid user_id {raw!r}: must match ^[A-Za-z0-9][A-Za-z0-9._@-]{{0,127}}$ and not contain '..'"
        )
    return uid


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _validate_str_list(
    raw: Any,
    field_name: str,
    *,
    allow_empty: bool = False,
) -> tuple[str, ...] | None:
    if raw is None:
        return None
    if not isinstance(raw, (list, tuple)):
        raise UserFilterValidationError(f"{field_name} must be a list of non-empty strings")
    items: list[str] = []
    seen: set[str] = set()
    for elem in raw:
        if not isinstance(elem, str) or not elem.strip():
            raise UserFilterValidationError(f"{field_name} entries must be non-empty strings")
        cleaned = elem.strip()
        if cleaned.startswith(".") or cleaned.endswith(".") or ".." in cleaned:
            raise UserFilterValidationError(f"{field_name} contains invalid field path {elem!r}")
        if cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    if not items and not allow_empty:
        raise UserFilterValidationError(f"{field_name} must contain at least one entry when specified")
    return tuple(items) if items else None


def _validate_bbox(raw: Any) -> dict[str, float] | None:
    if raw is None:
        return None
    if isinstance(raw, dict):
        expected = {"west", "south", "east", "north"}
        keys = set(raw.keys())
        if keys != expected:
            raise UserFilterValidationError(
                f"bbox object must have exact keys {sorted(expected)}, got {sorted(keys)}"
            )
        vals = [raw["west"], raw["south"], raw["east"], raw["north"]]
    elif isinstance(raw, (list, tuple)) and len(raw) == 4:
        vals = list(raw)
    else:
        raise UserFilterValidationError(
            "bbox must be a 4-element [west, south, east, north] list or {west, south, east, north} object"
        )
    if not all(_is_finite_number(v) for v in vals):
        raise UserFilterValidationError("bbox coordinates must all be finite numbers")
    west, south, east, north = (float(v) for v in vals)
    if not (-180.0 <= west < east <= 180.0):
        raise UserFilterValidationError(
            f"bbox longitude bounds invalid: require -180 <= west ({west}) < east ({east}) <= 180"
        )
    if not (-90.0 <= south < north <= 90.0):
        raise UserFilterValidationError(
            f"bbox latitude bounds invalid: require -90 <= south ({south}) < north ({north}) <= 90"
        )
    return {"west": west, "south": south, "east": east, "north": north}


def _validate_property_equals(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise UserFilterValidationError("property_equals must be a JSON object")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise UserFilterValidationError("property_equals keys must be non-empty strings")
        if not isinstance(v, _SCALAR_TYPES):
            raise UserFilterValidationError(
                f"property_equals[{k!r}] must be a scalar value (str, int, float, bool, or null)"
            )
        out[k.strip()] = v
    return out or None


def _validate_property_in(raw: Any) -> dict[str, tuple[Any, ...]] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise UserFilterValidationError("property_in must be a JSON object")
    out: dict[str, tuple[Any, ...]] = {}
    for k, vals in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise UserFilterValidationError("property_in keys must be non-empty strings")
        if not isinstance(vals, (list, tuple)) or len(vals) == 0:
            raise UserFilterValidationError(f"property_in[{k!r}] must be a non-empty list of scalar values")
        for elem in vals:
            if not isinstance(elem, _SCALAR_TYPES):
                raise UserFilterValidationError(
                    f"property_in[{k!r}] entries must be scalar values (str, int, float, bool, or null)"
                )
        out[k.strip()] = tuple(vals)
    return out or None


@dataclass(frozen=True)
class UserFilterProfile:
    """Validated per-end-user filter profile."""

    user_id: str
    base_view: str | None = None
    include_layers: tuple[str, ...] | None = None
    exclude_layers: tuple[str, ...] | None = None
    include_fields: tuple[str, ...] | None = None
    exclude_fields: tuple[str, ...] | None = None
    bbox: dict[str, float] | None = None
    property_equals: dict[str, Any] | None = None
    property_in: dict[str, tuple[Any, ...]] | None = None
    min_elevation_m: float | None = None
    max_elevation_m: float | None = None
    max_records: int | None = None
    description: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"user_id": self.user_id}
        if self.description is not None:
            out["description"] = self.description
        if self.base_view is not None:
            out["base_view"] = self.base_view
        if self.include_layers is not None:
            out["include_layers"] = list(self.include_layers)
        if self.exclude_layers is not None:
            out["exclude_layers"] = list(self.exclude_layers)
        if self.include_fields is not None:
            out["include_fields"] = list(self.include_fields)
        if self.exclude_fields is not None:
            out["exclude_fields"] = list(self.exclude_fields)
        if self.bbox is not None:
            out["bbox"] = dict(self.bbox)
        if self.property_equals is not None:
            out["property_equals"] = dict(self.property_equals)
        if self.property_in is not None:
            out["property_in"] = {k: list(v) for k, v in self.property_in.items()}
        if self.min_elevation_m is not None:
            out["min_elevation_m"] = self.min_elevation_m
        if self.max_elevation_m is not None:
            out["max_elevation_m"] = self.max_elevation_m
        if self.max_records is not None:
            out["max_records"] = self.max_records
        return out


def validate_user_filter_profile(
    data: UserFilterProfile | dict[str, Any],
    *,
    user_id: str | None = None,
) -> UserFilterProfile:
    """Validate raw profile data and return a canonical ``UserFilterProfile``."""
    if isinstance(data, UserFilterProfile):
        raw = data.to_dict()
    elif isinstance(data, dict):
        raw = dict(data)
    else:
        raise UserFilterValidationError("filter profile must be a dict or UserFilterProfile")

    unknown = sorted(set(raw.keys()) - _ALLOWED_PROFILE_KEYS)
    if unknown:
        raise UserFilterValidationError(f"unknown filter profile keys: {unknown}")

    if user_id is not None and "user_id" in raw and raw["user_id"] is not None:
        if str(raw["user_id"]).strip() != str(user_id).strip():
            raise UserFilterValidationError(
                f"conflicting user_id: argument {user_id!r} != profile {raw['user_id']!r}"
            )
    uid = _validate_user_id(user_id if user_id is not None else raw.get("user_id"))

    base_view = raw.get("base_view")
    if base_view is not None:
        if not isinstance(base_view, str) or base_view not in VIEW_PRESET_LAYERS:
            raise UserFilterValidationError(
                f"base_view must be one of {sorted(VIEW_PRESET_LAYERS)}, got {base_view!r}"
            )

    include_layers = _validate_str_list(raw.get("include_layers"), "include_layers", allow_empty=False)
    exclude_layers = _validate_str_list(raw.get("exclude_layers"), "exclude_layers", allow_empty=True)
    include_fields = _validate_str_list(raw.get("include_fields"), "include_fields", allow_empty=False)
    exclude_fields = _validate_str_list(raw.get("exclude_fields"), "exclude_fields", allow_empty=True)

    if include_fields and exclude_fields:
        overlap = sorted(set(include_fields) & set(exclude_fields))
        if overlap:
            raise UserFilterValidationError(
                f"include_fields and exclude_fields cannot overlap: {overlap}"
            )

    bbox = _validate_bbox(raw.get("bbox"))
    property_equals = _validate_property_equals(raw.get("property_equals"))
    property_in = _validate_property_in(raw.get("property_in"))

    min_elev_raw = raw.get("min_elevation_m")
    max_elev_raw = raw.get("max_elevation_m")
    min_elevation_m: float | None = None
    max_elevation_m: float | None = None
    if min_elev_raw is not None:
        if not _is_finite_number(min_elev_raw):
            raise UserFilterValidationError("min_elevation_m must be a finite number")
        min_elevation_m = float(min_elev_raw)
    if max_elev_raw is not None:
        if not _is_finite_number(max_elev_raw):
            raise UserFilterValidationError("max_elevation_m must be a finite number")
        max_elevation_m = float(max_elev_raw)
    if min_elevation_m is not None and max_elevation_m is not None and min_elevation_m > max_elevation_m:
        raise UserFilterValidationError(
            f"min_elevation_m ({min_elevation_m}) must be <= max_elevation_m ({max_elevation_m})"
        )

    max_records_raw = raw.get("max_records")
    max_records: int | None = None
    if max_records_raw is not None:
        if isinstance(max_records_raw, bool) or not isinstance(max_records_raw, int) or max_records_raw < 1:
            raise UserFilterValidationError("max_records must be an integer >= 1")
        max_records = max_records_raw

    description = raw.get("description")
    if description is not None and not isinstance(description, str):
        raise UserFilterValidationError("description must be a string")

    return UserFilterProfile(
        user_id=uid,
        base_view=base_view,
        include_layers=include_layers,
        exclude_layers=exclude_layers,
        include_fields=include_fields,
        exclude_fields=exclude_fields,
        bbox=bbox,
        property_equals=property_equals,
        property_in=property_in,
        min_elevation_m=min_elevation_m,
        max_elevation_m=max_elevation_m,
        max_records=max_records,
        description=description,
    )


def _extract_lon_lat(record: dict[str, Any]) -> tuple[float, float] | None:
    lon = record.get("lon_deg", record.get("lon", record.get("longitude")))
    lat = record.get("lat_deg", record.get("lat", record.get("latitude")))
    if _is_finite_number(lon) and _is_finite_number(lat):
        return float(lon), float(lat)
    return None


def _extract_elevation(record: dict[str, Any]) -> float | None:
    for key in _ELEVATION_KEYS:
        val = record.get(key)
        if _is_finite_number(val):
            return float(val)
    props = record.get("properties")
    if isinstance(props, dict):
        for key in _ELEVATION_KEYS:
            val = props.get(key)
            if _is_finite_number(val):
                return float(val)
    return None


def _get_record_attr(record: dict[str, Any], key: str) -> Any:
    if "." in key:
        cur: Any = record
        for part in key.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return _MISSING
        return cur
    props = record.get("properties")
    if isinstance(props, dict) and key in props:
        return props[key]
    if key in record:
        return record[key]
    return _MISSING


def _project_and_redact(record: dict[str, Any], profile: UserFilterProfile) -> dict[str, Any]:
    if profile.include_fields is not None:
        out: dict[str, Any] = {}
        for field in profile.include_fields:
            if "." in field:
                parts = field.split(".")
                cur: Any = record
                found = True
                for part in parts:
                    if isinstance(cur, dict) and part in cur:
                        cur = cur[part]
                    else:
                        found = False
                        break
                if found:
                    target = out
                    for part in parts[:-1]:
                        nxt = target.get(part)
                        if not isinstance(nxt, dict):
                            nxt = {}
                            target[part] = nxt
                        target = nxt
                    target[parts[-1]] = copy.deepcopy(cur)
            elif field in record:
                out[field] = copy.deepcopy(record[field])
            else:
                props = record.get("properties")
                if isinstance(props, dict) and field in props:
                    out.setdefault("properties", {})[field] = copy.deepcopy(props[field])
    else:
        out = copy.deepcopy(record)

    if profile.exclude_fields is not None:
        for field in profile.exclude_fields:
            if "." in field:
                parts = field.split(".")
                cur = out
                for part in parts[:-1]:
                    if isinstance(cur, dict) and part in cur:
                        cur = cur[part]
                    else:
                        cur = None
                        break
                if isinstance(cur, dict):
                    cur.pop(parts[-1], None)
            else:
                out.pop(field, None)
                props = out.get("properties")
                if isinstance(props, dict):
                    props.pop(field, None)
    return out


def filter_record(record: dict[str, Any], profile: UserFilterProfile) -> dict[str, Any] | None:
    """Apply a validated ``UserFilterProfile`` to a single spatial record.

    Returns a tailored copy of the record, or ``None`` if excluded.
    """
    if profile.bbox is not None:
        coords = _extract_lon_lat(record)
        if coords is None:
            return None
        lon, lat = coords
        b = profile.bbox
        if not (b["west"] <= lon <= b["east"] and b["south"] <= lat <= b["north"]):
            return None

    if profile.min_elevation_m is not None or profile.max_elevation_m is not None:
        elev = _extract_elevation(record)
        if elev is None:
            return None
        if profile.min_elevation_m is not None and elev < profile.min_elevation_m:
            return None
        if profile.max_elevation_m is not None and elev > profile.max_elevation_m:
            return None

    if profile.property_equals is not None:
        for key, expected in profile.property_equals.items():
            val = _get_record_attr(record, key)
            if val is _MISSING or val != expected:
                return None

    if profile.property_in is not None:
        for key, allowed in profile.property_in.items():
            val = _get_record_attr(record, key)
            if val is _MISSING or val not in allowed:
                return None

    return _project_and_redact(record, profile)


def apply_user_filter_to_records(
    records: Sequence[dict[str, Any]],
    profile: UserFilterProfile | dict[str, Any],
) -> list[dict[str, Any]]:
    """Deterministically filter and tailor a sequence of spatial records."""
    prof = validate_user_filter_profile(profile)
    kept: list[dict[str, Any]] = []
    for rec in records:
        if prof.max_records is not None and len(kept) >= prof.max_records:
            break
        tailored = filter_record(rec, prof)
        if tailored is not None:
            kept.append(tailored)
    return kept


def _select_layer_names(
    available: Sequence[str],
    profile: UserFilterProfile,
    *,
    apply_base_view: bool,
) -> list[str]:
    names = list(available)
    if apply_base_view and profile.base_view is not None:
        preset = set(VIEW_PRESET_LAYERS[profile.base_view])
        names = [n for n in names if n in preset]
    if profile.include_layers is not None:
        inc = set(profile.include_layers)
        names = [n for n in names if n in inc]
    if profile.exclude_layers is not None:
        exc = set(profile.exclude_layers)
        names = [n for n in names if n not in exc]
    return names


def apply_user_filter_to_query_result(
    result: dict[str, Any],
    profile: UserFilterProfile | dict[str, Any],
) -> dict[str, Any]:
    """Deterministically tailor a ``query_spatial_truth`` response for an end user."""
    prof = validate_user_filter_profile(profile)
    out = copy.deepcopy(result)

    if isinstance(out.get("tier_a_layers"), dict):
        tier_a_in: dict[str, list[dict[str, Any]]] = out["tier_a_layers"]
        selected_tier_a = _select_layer_names(list(tier_a_in.keys()), prof, apply_base_view=True)
        tier_a_out: dict[str, list[dict[str, Any]]] = {}
        remaining = prof.max_records
        for lid in selected_tier_a:
            recs_in = tier_a_in.get(lid) or []
            kept_layer: list[dict[str, Any]] = []
            for rec in recs_in:
                if remaining is not None and remaining <= 0:
                    break
                tailored = filter_record(rec, prof)
                if tailored is not None:
                    kept_layer.append(tailored)
                    if remaining is not None:
                        remaining -= 1
            tier_a_out[lid] = kept_layer
        out["tier_a_layers"] = tier_a_out

    if isinstance(out.get("open_layers"), dict):
        open_in: dict[str, dict[str, Any]] = out["open_layers"]
        selected_open = _select_layer_names(list(open_in.keys()), prof, apply_base_view=False)
        open_out: dict[str, dict[str, Any]] = {}
        remaining_open = prof.max_records
        for lid in selected_open:
            entry = copy.deepcopy(open_in[lid])
            recs_in = entry.get("records") or []
            kept_open: list[dict[str, Any]] = []
            for rec in recs_in:
                if remaining_open is not None and remaining_open <= 0:
                    break
                tailored = filter_record(rec, prof)
                if tailored is not None:
                    kept_open.append(tailored)
                    if remaining_open is not None:
                        remaining_open -= 1
            entry["records"] = kept_open
            open_out[lid] = entry
        out["open_layers"] = open_out

    if isinstance(out.get("contributions"), list):
        out["contributions"] = apply_user_filter_to_records(out["contributions"], prof)

    if prof.base_view is not None and out.get("view") is None:
        out["view"] = prof.base_view

    out["user_filter"] = {
        "user_id": prof.user_id,
        "applied": True,
        "profile": prof.to_dict(),
    }
    return out


class UserFilterStore:
    """Persistent JSON file-backed store for per-end-user filter profiles (no PostgreSQL)."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path).expanduser() if path is not None else default_filter_config_path()

    def _load_raw(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        doc = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise UserFilterValidationError(f"filter config file {self.path} must contain a JSON object")
        profiles_raw = doc.get("profiles")
        if profiles_raw is None:
            return {}
        if not isinstance(profiles_raw, dict):
            raise UserFilterValidationError(f"filter config file {self.path} 'profiles' must be an object")
        out: dict[str, dict[str, Any]] = {}
        for uid, pdata in profiles_raw.items():
            prof = validate_user_filter_profile(pdata, user_id=uid)
            out[prof.user_id] = prof.to_dict()
        return out

    def _save_raw(self, profiles: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": SCHEMA_VERSION,
            "profiles": {k: profiles[k] for k in sorted(profiles)},
        }
        serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".user-filters-", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(serialized)
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def set_profile(
        self,
        user_id: str,
        profile: UserFilterProfile | dict[str, Any],
    ) -> dict[str, Any]:
        prof = validate_user_filter_profile(profile, user_id=user_id)
        profiles = self._load_raw()
        profiles[prof.user_id] = prof.to_dict()
        self._save_raw(profiles)
        return prof.to_dict()

    def get_profile(self, user_id: str) -> UserFilterProfile | None:
        uid = _validate_user_id(user_id)
        profiles = self._load_raw()
        pdata = profiles.get(uid)
        if pdata is None:
            return None
        return validate_user_filter_profile(pdata, user_id=uid)

    def require_profile(self, user_id: str) -> UserFilterProfile:
        prof = self.get_profile(user_id)
        if prof is None:
            raise UserFilterNotFoundError(f"No user filter profile found for user_id={user_id!r} in {self.path}")
        return prof

    def delete_profile(self, user_id: str) -> bool:
        uid = _validate_user_id(user_id)
        profiles = self._load_raw()
        if uid not in profiles:
            return False
        del profiles[uid]
        self._save_raw(profiles)
        return True

    def list_profiles(self) -> list[dict[str, Any]]:
        profiles = self._load_raw()
        return [profiles[k] for k in sorted(profiles)]


# ---------------------------------------------------------------------- CLI
def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m tilbit_v9.user_filters",
        description="Manage and execute per-end-user filter profiles (zero PostgreSQL).",
    )
    p.add_argument(
        "--config",
        default=None,
        help="Path to user-filters JSON file (default: $TILBIT_USER_FILTERS_PATH or ~/.tilbit-v9/user-filters.json).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_set = sub.add_parser("set", help="Create or update a per-end-user filter profile.")
    sp_set.add_argument("--user-id", required=True)
    sp_set.add_argument("--profile-json", required=True, help="JSON object describing the filter profile.")

    sp_get = sub.add_parser("get", help="Get a per-end-user filter profile.")
    sp_get.add_argument("--user-id", required=True)

    sp_del = sub.add_parser("delete", help="Delete a per-end-user filter profile.")
    sp_del.add_argument("--user-id", required=True)

    sub.add_parser("list", help="List all configured per-end-user filter profiles.")

    sp_val = sub.add_parser("validate", help="Validate a filter profile JSON object without saving.")
    sp_val.add_argument("--user-id", default=None)
    sp_val.add_argument("--profile-json", required=True)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    store = UserFilterStore(args.config)
    try:
        if args.cmd == "set":
            raw = json.loads(args.profile_json)
            saved = store.set_profile(args.user_id, raw)
            json.dump({"status": "saved", "config_path": str(store.path), "profile": saved}, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
        if args.cmd == "get":
            prof = store.get_profile(args.user_id)
            if prof is None:
                print(f"error: no profile for user_id={args.user_id!r}", file=sys.stderr)
                return 1
            json.dump(prof.to_dict(), sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
        if args.cmd == "delete":
            deleted = store.delete_profile(args.user_id)
            json.dump({"user_id": args.user_id, "deleted": deleted, "config_path": str(store.path)}, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
        if args.cmd == "list":
            profiles = store.list_profiles()
            json.dump({"config_path": str(store.path), "count": len(profiles), "profiles": profiles}, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
        if args.cmd == "validate":
            raw = json.loads(args.profile_json)
            prof = validate_user_filter_profile(raw, user_id=args.user_id)
            json.dump({"valid": True, "profile": prof.to_dict()}, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
            return 0
    except (json.JSONDecodeError, UserFilterValidationError, UserFilterNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
