"""Own surface: read public data, contribute it through the intake path, filter, and publish.

The surface is this project's own surface (contributor_id below). It is not an
outside contributor. It reads already published public-domain records, writes
them as a GeoJSON submission, runs the existing intake (submit, normalize to
ITRF2020 ECEF, store as vis=pub), applies a filter, and writes a static JSON
file that the existing GitHub Pages site serves by plain HTTP GET.
"""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

from tilbit_v9.contribution_intake import (
    normalize_submission_to_itrf2020,
    store_accepted_contribution,
    submit_public_dataset,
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


def run(source: Path, out_dir: Path, country: str | None) -> dict[str, Any]:
    doc = read_source(source)
    gj = to_geojson(doc)
    # Carry labels alongside normalized positions by feature index.
    labels = [f["properties"] for f in gj["features"]]
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        sub_file = tmp_path / "surface-submission.geojson"
        sub_file.write_text(json.dumps(gj))
        intake = tmp_path / "intake"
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Tilbit own surface publish")
    ap.add_argument("--source", default="public/natural-earth-places.json")
    ap.add_argument("--out", default="docs/contributions")
    ap.add_argument("--country", default=None)
    a = ap.parse_args(argv)
    res = run(Path(a.source), Path(a.out), a.country)
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
