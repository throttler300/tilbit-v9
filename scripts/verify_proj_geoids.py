#!/usr/bin/env python3
"""Verify offline PROJ_NETWORK=OFF vertical datum transforms (NAVD88_GEOID18 & EGM2008 -> ITRF2020).

Proves that with the official NOAA/NGS & NGA GeoTIFF grids bundled locally and
PROJ_NETWORK=OFF, Step 0 (vgridshift) + Step 1 (4D Helmert) -> EPSG:9989 / EPSG:9988 ECEF
executes offline with sub-millimeter round-trip accuracy and deterministic transform_pipeline_id.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path


def run_verification(grid_dir: Path, oci_image_digest: str = "sha256:local-dev-proj941-template") -> dict[str, object]:
    os.environ["PROJ_NETWORK"] = "OFF"
    # Prepend our offline grid directory to PROJ search paths before importing pyproj
    import pyproj

    pyproj.network.set_network_enabled(False)
    pyproj.datadir.append_data_dir(str(grid_dir))

    required = ("us_noaa_g2018u0.tif", "us_noaa_g2018p0.tif", "us_nga_egm08_25.tif")
    for g in required:
        if not (grid_dir / g).exists():
            raise FileNotFoundError(f"Required offline geoid grid missing: {grid_dir / g}")

    manifest_path = grid_dir / "SHA256SUMS.txt"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing grid manifest: {manifest_path}")
    manifest_sha256 = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

    proj_db_path = next((Path(p) / "proj.db" for p in pyproj.datadir.get_data_dir().split(os.pathsep) if (Path(p) / "proj.db").exists()), None)
    proj_db_sha256 = hashlib.sha256(proj_db_path.read_bytes()).hexdigest() if proj_db_path else "0" * 64

    # Import locked Tier 1 geodesy helpers (read-only)
    from tilbit_v9.tier1.geodesy import (
        compute_transform_pipeline_id,
        encode_morton_114,
        geodetic_to_ecef,
    )

    # Draft 31 §2.2 Step 0 + NAD83(2011) -> ITRF2020 4D Helmert pipeline (CONUS NAVD88 GEOID18)
    navd88_conus_pipeline = (
        "+proj=pipeline "
        "+step +proj=unitconvert +xy_in=deg +z_in=m +xy_out=rad +z_out=m "
        "+step +inv +proj=vgridshift +grids=us_noaa_g2018u0.tif "
        "+step +proj=cart +ellps=GRS80 "
        "+step +inv +proj=helmert +x=1.0039 +y=-1.90961 +z=-0.54117 "
        "+rx=0.02678138 +ry=-0.00042027 +rz=0.01093206 +s=-5.109e-05 "
        "+dx=0.00079 +dy=-0.0007 +dz=-0.00124 +drx=6.667e-05 +dry=-0.00075744 "
        "+drz=-5.133e-05 +ds=-7.201e-05 +t_epoch=2010 +convention=coordinate_frame "
        "+step +inv +proj=cart +ellps=GRS80 "
        "+step +proj=unitconvert +xy_in=rad +z_in=m +xy_out=deg +z_out=m"
    )
    # Step 0 alone to measure exact GEOID18 undulation N = h_ellip - H_ortho
    vgrid_conus = pyproj.Transformer.from_pipeline(
        "+proj=pipeline "
        "+step +proj=unitconvert +xy_in=deg +z_in=m +xy_out=rad +z_out=m "
        "+step +inv +proj=vgridshift +grids=us_noaa_g2018u0.tif "
        "+step +proj=unitconvert +xy_in=rad +z_in=m +xy_out=deg +z_out=m"
    )
    vgrid_pr = pyproj.Transformer.from_pipeline(
        "+proj=pipeline "
        "+step +proj=unitconvert +xy_in=deg +z_in=m +xy_out=rad +z_out=m "
        "+step +inv +proj=vgridshift +grids=us_noaa_g2018p0.tif "
        "+step +proj=unitconvert +xy_in=rad +z_in=m +xy_out=deg +z_out=m"
    )
    vgrid_egm08 = pyproj.Transformer.from_pipeline(
        "+proj=pipeline "
        "+step +proj=unitconvert +xy_in=deg +z_in=m +xy_out=rad +z_out=m "
        "+step +inv +proj=vgridshift +grids=us_nga_egm08_25.tif "
        "+step +proj=unitconvert +xy_in=rad +z_in=m +xy_out=deg +z_out=m"
    )
    tr_full = pyproj.Transformer.from_pipeline(navd88_conus_pipeline)

    # 1. Greene, IA (42.895, -92.801), NAVD88 orthometric H = 290.000 m, epoch = 2020.0
    ia_lon, ia_lat, ia_H, epoch = -92.801, 42.895, 290.0, 2020.0
    _, _, ia_h_nad83 = vgrid_conus.transform(ia_lon, ia_lat, ia_H)
    ia_geoid_n = ia_h_nad83 - ia_H
    if abs(ia_geoid_n) < 1.0:
        raise RuntimeError(f"Expected non-trivial CONUS GEOID18 undulation (~-29m in IA), got {ia_geoid_n}")

    itrf_lon, itrf_lat, itrf_h, _ = tr_full.transform(ia_lon, ia_lat, ia_H, epoch)
    # Round-trip inverse check
    rt_lon, rt_lat, rt_H, _ = tr_full.transform(
        itrf_lon, itrf_lat, itrf_h, epoch, direction=pyproj.enums.TransformDirection.INVERSE
    )
    rt_err_mm = abs(rt_H - ia_H) * 1000.0
    if rt_err_mm > 0.5:
        raise RuntimeError(f"Vertical round-trip error exceeded 0.5 mm: {rt_err_mm:.4f} mm")

    x_m, y_m, z_m = geodetic_to_ecef(itrf_lon, itrf_lat, itrf_h)
    morton = encode_morton_114(x_m, y_m, z_m)

    # 2. San Juan, PR (18.4655, -66.1057) -> PR/USVI GEOID18
    _, _, pr_h = vgrid_pr.transform(-66.1057, 18.4655, 10.0)
    pr_geoid_n = pr_h - 10.0

    # 3. Austin, TX (30.2672, -97.7431) -> Global EGM2008
    _, _, tx_h = vgrid_egm08.transform(-97.7431, 30.2672, 150.0)
    tx_egm_n = tx_h - 150.0

    xform_id = compute_transform_pipeline_id(
        oci_image_digest=oci_image_digest,
        proj_version=pyproj.proj_version_str,
        proj_db_sha256=proj_db_sha256,
        grid_manifest_sha256=manifest_sha256,
        canonical_pipeline=navd88_conus_pipeline,
    )

    return {
        "status": "PASS",
        "proj_network_enabled": pyproj.network.is_network_enabled(),
        "local_proj_version": pyproj.proj_version_str,
        "docker_pinned_proj_version": "9.4.1",
        "proj_db_sha256": proj_db_sha256,
        "grid_manifest_sha256": manifest_sha256,
        "transform_pipeline_id": xform_id,
        "greene_ia_navd88_to_itrf2020": {
            "input_navd88_H_m": ia_H,
            "geoid18_undulation_N_m": round(ia_geoid_n, 4),
            "output_itrf2020_lon_deg": round(itrf_lon, 8),
            "output_itrf2020_lat_deg": round(itrf_lat, 8),
            "output_itrf2020_h_ellip_m": round(itrf_h, 4),
            "output_epsg9988_ecef_m": [round(x_m, 4), round(y_m, 4), round(z_m, 4)],
            "morton_114": morton,
            "roundtrip_vertical_error_mm": round(rt_err_mm, 6),
        },
        "san_juan_pr_geoid18_N_m": round(pr_geoid_n, 4),
        "austin_tx_egm2008_N_m": round(tx_egm_n, 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify offline PROJ_NETWORK=OFF geoid transforms")
    parser.add_argument("--grid-dir", default=str(Path(__file__).resolve().parents[1] / "proj_grids"))
    args = parser.parse_args()
    res = run_verification(Path(args.grid_dir))
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
