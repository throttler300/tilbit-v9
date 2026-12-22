"""Accept a submitted public dataset file and store it as received."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any
from uuid import uuid4


def default_intake_root() -> Path:
    env = os.environ.get("TILBIT_CONTRIBUTION_ROOT")
    if env:
        return Path(env)
    return Path.home() / ".tilbit-v9" / "contributions"


INBOX_DIRNAME = "inbox"


def contribution_inbox(intake_root: str | Path | None = None) -> Path:
    """Directory submissions must be placed in: $TILBIT_CONTRIBUTION_INBOX or <intake root>/inbox."""
    env = os.environ.get("TILBIT_CONTRIBUTION_INBOX")
    if env:
        return Path(env)
    root = Path(intake_root) if intake_root is not None else default_intake_root()
    return root / INBOX_DIRNAME


def _require_inbox_path(path: str | Path, intake_root: str | Path | None) -> Path:
    """Only regular files inside the contribution inbox may be read (no arbitrary local file read)."""
    inbox = contribution_inbox(intake_root)
    try:
        inbox_resolved = inbox.resolve(strict=True)
        candidate = Path(path).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(
            f"REJECTED: submission path must be an existing file inside the contribution inbox {inbox}"
        ) from exc
    if not candidate.is_relative_to(inbox_resolved) or not candidate.is_file():
        raise ValueError(
            f"REJECTED: submission path must be an existing file inside the contribution inbox {inbox}"
        )
    return candidate


def submit_public_dataset(
    path: str | Path,
    *,
    intake_root: str | Path | None = None,
    source: str | None = None,
    license: str | None = None,
    contributor_id: str | None = None,
) -> dict[str, Any]:
    if not str(source or "").strip():
        raise ValueError("REJECTED: submission has no source")
    if not str(license or "").strip():
        raise ValueError("REJECTED: submission has no license")
    source_path = _require_inbox_path(path, intake_root)
    if not source_path.is_file():
        raise FileNotFoundError(str(source_path))
    raw = source_path.read_bytes()
    # Sample must be readable JSON for GeoJSON intake.
    json.loads(raw.decode("utf-8"))

    root = Path(intake_root) if intake_root is not None else default_intake_root()
    submission_id = str(uuid4())
    dest_dir = root / submission_id
    dest_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    os.chmod(dest_dir, 0o700)
    stored_file = dest_dir / source_path.name
    stored_file.write_bytes(raw)
    record = {
        "submission_id": submission_id,
        "status": "received",
        "original_name": source_path.name,
        "stored_file": str(stored_file),
        "source": source,
        "license": license,
        "contributor_id": contributor_id,
    }
    (dest_dir / "submission.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return record


# ---------------------------------------------------------------------------
# Step 58: normalize accepted submissions to ITRF2020 ECEF through the
# Tier 1 geodesy PROJ pipelines (tilbit_v9.tier1.geodesy).
# ---------------------------------------------------------------------------

WGS84_HORIZONTAL_ACCURACY_UM = 2_500_000  # above the 2.0 m WGS84 ensemble floor


def _iter_positions(geom: dict[str, Any]):
    """Yield (lon, lat, h_or_None) positions from a GeoJSON geometry."""
    gtype = geom.get("type")
    coords = geom.get("coordinates")

    def pos(c):
        h = float(c[2]) if len(c) > 2 else None
        return (float(c[0]), float(c[1]), h)

    if gtype == "Point":
        yield pos(coords)
    elif gtype in ("MultiPoint", "LineString"):
        for c in coords:
            yield pos(c)
    elif gtype in ("MultiLineString", "Polygon"):
        for part in coords:
            for c in part:
                yield pos(c)
    elif gtype == "MultiPolygon":
        for poly in coords:
            for ring in poly:
                for c in ring:
                    yield pos(c)
    elif gtype == "GeometryCollection":
        for g in geom.get("geometries", []):
            yield from _iter_positions(g)
    else:
        raise ValueError(f"unsupported geometry type {gtype!r}")


def normalize_submission_to_itrf2020(
    submission_id: str,
    *,
    intake_root: str | Path | None = None,
    source_crs: str | None = None,
    coord_epoch_microyr: int | None = None,
) -> dict[str, Any]:
    """Normalize an accepted (stored) intake submission to ITRF2020 ECEF.

    Positions go through the Tier 1 geodesy CRS pipeline to ITRF2020 and then
    GRS80 geodetic -> ECEF. Default source CRS is WGS84 (EPSG:4326 for 2D
    positions, EPSG:4979 for 3D). Writes normalized.json beside the stored
    submission and returns it.
    """
    import pyproj

    from tilbit_v9.tier1.geodesy import (
        ALLOWED_CRS,
        encode_morton_114,
        geodetic_to_ecef,
        transform_point_to_itrf2020,
    )

    root = Path(intake_root) if intake_root is not None else default_intake_root()
    dest_dir = root / submission_id
    record = json.loads((dest_dir / "submission.json").read_text())
    if record.get("status") != "received" or not record.get("source") or not record.get("license"):
        raise ValueError("REJECTED: submission is not an accepted intake submission")
    doc = json.loads(Path(record["stored_file"]).read_text())
    features = doc["features"] if doc.get("type") == "FeatureCollection" else [doc]

    records: list[dict[str, Any]] = []
    for f_index, feature in enumerate(features):
        geom = feature.get("geometry") if feature.get("type") == "Feature" else feature
        if not geom:
            continue
        for p_index, (lon, lat, h) in enumerate(_iter_positions(geom)):
            if source_crs is not None:
                src_crs = source_crs
            else:
                src_crs = "EPSG:4326" if h is None else "EPSG:4979"
            if h is None:
                lon_t, lat_t, _ = transform_point_to_itrf2020(
                    lon, lat, None, source_crs=src_crs, vertical_datum="NONE_2D",
                    data_class="B", coord_epoch_microyr=coord_epoch_microyr,
                    horizontal_accuracy_um=WGS84_HORIZONTAL_ACCURACY_UM,
                )
                h_t = 0.0
            else:
                lon_t, lat_t, h_out = transform_point_to_itrf2020(
                    lon, lat, h, source_crs=src_crs, vertical_datum="ELLIPSOID_GRS80",
                    data_class="B", coord_epoch_microyr=coord_epoch_microyr,
                    horizontal_accuracy_um=WGS84_HORIZONTAL_ACCURACY_UM,
                )
                h_t = float(h_out) if h_out is not None else 0.0
            x, y, z = geodetic_to_ecef(lon_t, lat_t, h_t)
            records.append({
                "submission_id": submission_id,
                "feature_index": f_index,
                "position_index": p_index,
                "source_lon_deg": lon,
                "source_lat_deg": lat,
                "source_h_m": h,
                "source_crs": src_crs,
                "proj_pipeline": ALLOWED_CRS[src_crs].pipeline,
                "lon_deg": lon_t,
                "lat_deg": lat_t,
                "h_m": h_t if h is not None else None,
                "x_ecef_m": x,
                "y_ecef_m": y,
                "z_ecef_m": z,
                "morton_114": encode_morton_114(x, y, z),
                "crs": "ITRF2020",
            })
    out = {
        "submission_id": submission_id,
        "crs": "ITRF2020",
        "frame": "ECEF",
        "proj_version": pyproj.proj_version_str,
        "pyproj_version": pyproj.__version__,
        "record_count": len(records),
        "records": records,
    }
    (dest_dir / "normalized.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return out


# ---------------------------------------------------------------------------
# Step 59: store accepted intake submissions as vis=pub with the contributor id.
# ---------------------------------------------------------------------------


def store_accepted_contribution(
    submission_id: str,
    *,
    intake_root: str | Path | None = None,
) -> dict[str, Any]:
    """Store the normalized records of an accepted submission as public (vis=pub)
    contributions attributed to the contributor, with source and license.

    If the submission has not been normalized yet, it is normalized first
    (Step 58). Requires a contributor id. Writes contributions.json in the
    submission directory and returns it.
    """
    root = Path(intake_root) if intake_root is not None else default_intake_root()
    dest_dir = root / submission_id
    record = json.loads((dest_dir / "submission.json").read_text())
    if record.get("status") != "received" or not record.get("source") or not record.get("license"):
        raise ValueError("REJECTED: submission is not an accepted intake submission")
    contributor_id = str(record.get("contributor_id") or "").strip()
    if not contributor_id:
        raise ValueError("REJECTED: submission has no contributor id")
    norm_path = dest_dir / "normalized.json"
    if norm_path.is_file():
        normalized = json.loads(norm_path.read_text())
    else:
        normalized = normalize_submission_to_itrf2020(submission_id, intake_root=root)
    # Canonical ECEF + source deduplication against prior stored contributions
    existing_hashes: set[str] = set()
    for prior_path in sorted(root.glob("*/contributions.json")):
        if prior_path.parent.name == submission_id:
            continue
        try:
            prior_doc = json.loads(prior_path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        for prec in prior_doc.get("records", []):
            h = prec.get("dedup_hash")
            if h:
                existing_hashes.add(str(h))
            elif all(isinstance(prec.get(k), (int, float)) for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m")):
                raw_k = f"{round(float(prec['x_ecef_m']), 3)}|{round(float(prec['y_ecef_m']), 3)}|{round(float(prec['z_ecef_m']), 3)}|{prec.get('source', '')}"
                existing_hashes.add(hashlib.sha256(raw_k.encode("utf-8")).hexdigest())

    stored = []
    new_count = 0
    dup_count = 0
    seen_in_submission: set[str] = set()
    for rec in normalized["records"]:
        item = dict(rec)
        raw_k = f"{round(float(rec['x_ecef_m']), 3)}|{round(float(rec['y_ecef_m']), 3)}|{round(float(rec['z_ecef_m']), 3)}|{record['source']}"
        dhash = hashlib.sha256(raw_k.encode("utf-8")).hexdigest()
        is_dup = (dhash in existing_hashes) or (dhash in seen_in_submission)
        seen_in_submission.add(dhash)
        if is_dup:
            dup_count += 1
        else:
            new_count += 1
        item.update({
            "visibility": "pub",
            "vis": "pub",
            "contributor_id": contributor_id,
            "source": record["source"],
            "license": record["license"],
            "dedup_hash": dhash,
            "is_duplicate": is_dup,
        })
        stored.append(item)
    out = {
        "submission_id": submission_id,
        "visibility": "pub",
        "contributor_id": contributor_id,
        "source": record["source"],
        "license": record["license"],
        "crs": "ITRF2020",
        "record_count": len(stored),
        "new_record_count": new_count,
        "duplicate_record_count": dup_count,
        "records": stored,
    }
    (dest_dir / "contributions.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return out


# ---------------------------------------------------------------------------
# Step 60: stored vis=pub contributions are returned by public queries.
# ---------------------------------------------------------------------------


def public_contributions_in_bbox(
    bbox: tuple[float, float, float, float],
    *,
    intake_root: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return stored vis=pub contribution records whose ITRF2020 lon/lat is inside bbox."""
    root = Path(intake_root) if intake_root is not None else default_intake_root()
    if not root.is_dir():
        return []
    bw, bs, be, bn = (float(v) for v in bbox)
    out: list[dict[str, Any]] = []
    for path in sorted(root.glob("*/contributions.json")):
        try:
            doc = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        for rec in doc.get("records", []):
            if rec.get("visibility") != "pub":
                continue
            lon, lat = float(rec["lon_deg"]), float(rec["lat_deg"])
            if bw <= lon <= be and bs <= lat <= bn:
                out.append(dict(rec))
    return out


# ---------------------------------------------------------------------------
# Step 62: Give-to-Get credits for verified contributions, through the existing
# contribution protocol (GiveToGetLedger.record_verified_contribution).
# ---------------------------------------------------------------------------


def contribution_is_verified(
    submission_id: str,
    *,
    intake_root: str | Path | None = None,
) -> bool:
    """A contribution is verified when it was accepted (source and license stated),
    stored as vis=pub with a contributor id, and every stored record is ITRF2020 ECEF."""
    root = Path(intake_root) if intake_root is not None else default_intake_root()
    dest_dir = root / submission_id
    try:
        sub = json.loads((dest_dir / "submission.json").read_text())
        stored = json.loads((dest_dir / "contributions.json").read_text())
    except (OSError, json.JSONDecodeError):
        return False
    if sub.get("status") != "received":
        return False
    if not str(sub.get("source") or "").strip() or not str(sub.get("license") or "").strip():
        return False
    if stored.get("visibility") != "pub" or not str(stored.get("contributor_id") or "").strip():
        return False
    records = stored.get("records") or []
    if not records:
        return False
    return all(
        r.get("visibility") == "pub" and r.get("crs") == "ITRF2020"
        and all(isinstance(r.get(k), (int, float)) for k in ("x_ecef_m", "y_ecef_m", "z_ecef_m"))
        for r in records
    )


def credit_contribution(
    conn: Any,
    submission_id: str,
    *,
    account_id: str,
    intake_root: str | Path | None = None,
) -> dict[str, Any]:
    """Award Give-to-Get credits for a verified stored contribution.

    Verified: record_verified_contribution credits vis=enc storage and raises the
    rate tier. Unverified: nothing is credited. Returns before/after status.
    """
    from dataclasses import asdict

    from tilbit_v9.tier2.contribution_protocol import GiveToGetLedger

    ledger = GiveToGetLedger()
    ledger.ensure_account(conn, account_id=account_id)
    before = ledger.get_status(conn, account_id=account_id)
    verified = contribution_is_verified(submission_id, intake_root=intake_root)
    credited_bytes = 0
    duplicate_only = False
    if verified:
        root = Path(intake_root) if intake_root is not None else default_intake_root()
        sub = json.loads((root / submission_id / "submission.json").read_text())
        stored_doc = json.loads((root / submission_id / "contributions.json").read_text())
        total_recs = max(int(stored_doc.get("record_count", len(stored_doc.get("records", [])))), 1)
        new_recs = int(stored_doc.get("new_record_count", total_recs))
        if new_recs <= 0:
            duplicate_only = True
            after = before
        else:
            size = Path(sub["stored_file"]).stat().st_size
            credited_bytes = max((size * new_recs) // total_recs, 1)
            after = ledger.record_verified_contribution(conn, account_id=account_id, verified_bytes=credited_bytes)
    else:
        after = before
    return {
        "submission_id": submission_id,
        "verified": verified,
        "duplicate_only": duplicate_only,
        "credited_bytes": credited_bytes,
        "before": asdict(before),
        "after": asdict(after),
    }
