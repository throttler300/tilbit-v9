"""Own surface: read public data, contribute it through the intake path, filter, and publish.

The surface is this project's own surface (contributor_id below). It is not an
outside contributor. It reads already published public-domain records, writes
them as a GeoJSON submission, runs the existing intake (submit, normalize to
ITRF2020 ECEF, store as vis=pub), applies a filter (either a legacy country
filter or per-end-user filter profiles), and writes static JSON files that the
existing GitHub Pages site serves by plain HTTP GET.
"""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any, Sequence

from tilbit_v9.contribution_intake import (
    normalize_submission_to_itrf2020,
    store_accepted_contribution,
    submit_public_dataset,
)
from tilbit_v9.user_filters import (
    UserFilterProfile,
    UserFilterStore,
    apply_user_filter_to_records,
)

SURFACE_CONTRIBUTOR_ID = "tilbit-own-surface"


def read_source(path: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text())
    if not doc.get("license") or not doc.get("source_repo"):
        raise ValueError("REJECTED: source file has no source or license")
    return doc


def to_geojson(doc: dict[str, Any]) -> dict[str, Any]:
    feats = []
    for rec in doc["records"]:
        feats.append({
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": [rec["lon_deg"], rec["lat_deg"]]},
            "properties": {"name": rec.get("name"), "country": rec.get("country"), "ne_id": rec.get("ne_id")},
        })
    return {"type": "FeatureCollection", "features": feats}


def apply_filter(records: list[dict[str, Any]], country: str | None) -> list[dict[str, Any]]:
    out = [r for r in records if r.get("visibility") == "pub"]
    if country:
        out = [r for r in out if (r.get("properties") or {}).get("country") == country]
    return out


def _ingest_surface_records(source: Path) -> tuple[dict[str, Any], dict[str, Any], str, list[dict[str, Any]]]:
    doc = read_source(source)
    gj = to_geojson(doc)
    labels = [f["properties"] for f in gj["features"]]
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        intake = tmp_path / "intake"
        inbox = intake / "inbox"
        inbox.mkdir(parents=True, exist_ok=True)
        sub_file = inbox / "surface-submission.geojson"
        sub_file.write_text(json.dumps(gj))
        sub = submit_public_dataset(
            sub_file,
            intake_root=intake,
            source=f"{doc['source_repo']} {doc['source_file']}",
            license=doc["license"],
            contributor_id=SURFACE_CONTRIBUTOR_ID,
        )
        sid = sub["submission_id"]
        normalize_submission_to_itrf2020(sid, intake_root=intake)
        stored = store_accepted_contribution(sid, intake_root=intake)

    records = []
    for rec in stored["records"]:
        item = dict(rec)
        item["properties"] = labels[rec["feature_index"]]
        records.append(item)
    return doc, stored, sid, records


def run(source: Path, out_dir: Path, country: str | None) -> dict[str, Any]:
    doc, stored, sid, records = _ingest_surface_records(source)
    kept = apply_filter(records, country)

    published = {
        "published_by": SURFACE_CONTRIBUTOR_ID,
        "surface": "Tilbit own surface",
        "contributor_id": stored["contributor_id"],
        "outside_contributor": False,
        "note": "Public data contributed and published by Tilbit's own surface through the contribution intake. Not an outside contributor upload.",
        "source": stored["source"],
        "license": stored["license"],
        "license_url": doc.get("license_url"),
        "crs": "ITRF2020",
        "frame": "ECEF",
        "visibility": "pub",
        "filter": {"visibility": "pub", "country": country},
        "record_count": len(kept),
        "records": kept,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    name = "own-surface.json" if not country else f"own-surface-{country.lower().replace(' ', '-')}.json"
    (out_dir / name).write_text(json.dumps(published, indent=1, sort_keys=True) + "\n")
    index = {
        "surface": "Tilbit own surface",
        "files": sorted(p.name for p in out_dir.glob("own-surface*.json")),
    }
    (out_dir / "index.json").write_text(json.dumps(index, indent=1, sort_keys=True) + "\n")
    return {"file": str(out_dir / name), "record_count": len(kept), "submission_id": sid}


def run_user_filters(
    source: Path,
    out_dir: Path,
    filter_config: Path,
    *,
    user_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Ingest source once and publish per-end-user tailored static JSON files + index.json."""
    store = UserFilterStore(filter_config)
    profiles: list[UserFilterProfile]
    if user_ids:
        profiles = [store.require_profile(uid) for uid in user_ids]
    else:
        profiles = [store.require_profile(p["user_id"]) for p in store.list_profiles()]
    if not profiles:
        raise ValueError(f"No user filter profiles configured in {filter_config}")

    doc, stored, sid, records = _ingest_surface_records(source)
    vis_pub = [r for r in records if r.get("visibility") == "pub"]
    out_dir.mkdir(parents=True, exist_ok=True)

    published_users: list[dict[str, Any]] = []
    for prof in profiles:
        tailored = apply_user_filter_to_records(vis_pub, prof)
        filename = f"{prof.user_id}.json"
        payload = {
            "published_by": SURFACE_CONTRIBUTOR_ID,
            "surface": "Tilbit own surface",
            "contributor_id": stored["contributor_id"],
            "outside_contributor": False,
            "note": "Per-end-user tailored public data published by Tilbit's own surface from the shared vis=pub contribution dataset.",
            "source": stored["source"],
            "license": stored["license"],
            "license_url": doc.get("license_url"),
            "crs": "ITRF2020",
            "frame": "ECEF",
            "visibility": "pub",
            "user_id": prof.user_id,
            "user_filter": prof.to_dict(),
            "source_record_count": len(vis_pub),
            "record_count": len(tailored),
            "records": tailored,
        }
        (out_dir / filename).write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n")
        published_users.append({
            "user_id": prof.user_id,
            "file": filename,
            "description": prof.description,
            "record_count": len(tailored),
            "filter": prof.to_dict(),
        })

    index = {
        "surface": "Tilbit own surface",
        "source": stored["source"],
        "license": stored["license"],
        "source_record_count": len(vis_pub),
        "files": sorted(u["file"] for u in published_users),
        "users": sorted(published_users, key=lambda u: u["user_id"]),
    }
    (out_dir / "index.json").write_text(json.dumps(index, indent=1, sort_keys=True) + "\n")
    return {
        "out_dir": str(out_dir),
        "submission_id": sid,
        "source_record_count": len(vis_pub),
        "users": published_users,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Tilbit own surface publish")
    ap.add_argument("--source", default="workers/tilbit-v9-query/assets/natural-earth-places.json")
    ap.add_argument("--out", default="docs/contributions")
    ap.add_argument("--country", default=None)
    ap.add_argument("--publish-users", action="store_true", help="Publish per-end-user tailored static JSON outputs.")
    ap.add_argument("--filter-config", default="docs/filters/config.json", help="Path to user-filters JSON config.")
    ap.add_argument("--user-id", action="append", default=None, help="Limit --publish-users to specific user_id(s).")
    a = ap.parse_args(argv)
    if a.publish_users:
        res = run_user_filters(
            Path(a.source),
            Path(a.out),
            Path(a.filter_config),
            user_ids=a.user_id,
        )
    else:
        res = run(Path(a.source), Path(a.out), a.country)
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
