#!/usr/bin/env python3
"""Download and SHA-256 verify official NOAA/NGS & NGA PROJ geoid GeoTIFF grids.

Grids required by Draft 31 §2.2 (Pinned PROJ 9.4.1 Transform Bundle):
  - us_noaa_g2018u0.tif (CONUS NAVD88 GEOID18)
  - us_noaa_g2018p0.tif (Puerto Rico / USVI NAVD88 GEOID18)
  - us_nga_egm08_25.tif (Global EGM2008 2.5-arcminute)

Source: https://cdn.proj.org/ (OSGeo/PROJ-data)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

PROJ_CDN_BASE = "https://cdn.proj.org"
REQUIRED_GRIDS: tuple[str, ...] = (
    "us_noaa_g2018u0.tif",
    "us_noaa_g2018p0.tif",
    "us_nga_egm08_25.tif",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(manifest_path: Path) -> dict[str, str]:
    if not manifest_path.exists():
        return {}
    out: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, name = line.split(None, 1)
        out[name.strip()] = digest.strip().lower()
    return out


def download_grid(grid_name: str, dest: Path, timeout: int = 120) -> int:
    url = f"{PROJ_CDN_BASE}/{grid_name}"
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "tilbit-v9-proj-fetcher/1.0"})
    total = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as out:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            total += len(chunk)
    tmp.replace(dest)
    return total


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch & verify official PROJ CDN geoid GeoTIFFs")
    parser.add_argument("--dest", default=str(Path(__file__).resolve().parents[1] / "proj_grids"), help="Grid output directory")
    parser.add_argument("--write-manifest", action="store_true", help="Write/update SHA256SUMS.txt")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing grids without downloading")
    args = parser.parse_args()

    dest_dir = Path(args.dest)
    dest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = dest_dir / "SHA256SUMS.txt"
    expected = load_manifest(manifest_path)

    results: list[dict[str, object]] = []
    for grid in REQUIRED_GRIDS:
        path = dest_dir / grid
        if not path.exists():
            if args.verify_only:
                print(f"MISSING: {path}", file=sys.stderr)
                return 1
            download_grid(grid, path)
        digest = sha256_file(path)
        size = path.stat().st_size
        if expected and grid in expected and expected[grid] != digest:
            print(
                f"SHA256 MISMATCH for {grid}: expected {expected[grid]}, got {digest}",
                file=sys.stderr,
            )
            return 1
        results.append({"grid": grid, "size_bytes": size, "sha256": digest})

    if args.write_manifest or not manifest_path.exists():
        lines = [f"{r['sha256']}  {r['grid']}" for r in results]
        manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    manifest_sha256 = sha256_file(manifest_path)
    print(
        json.dumps(
            {
                "status": "OK",
                "dest": str(dest_dir),
                "manifest_path": str(manifest_path),
                "manifest_sha256": manifest_sha256,
                "grids": results,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
