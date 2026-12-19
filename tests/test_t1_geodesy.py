"""T1_GEODESY Acceptance Gate & Tier 1 Geodesy/Addressing Verification."""

from __future__ import annotations

import math
import pytest

from tilbit_v9.tier1.geodesy import (
    ALLOWED_CRS,
    GeodesyValidationError,
    compute_transform_pipeline_id,
    decode_morton_114,
    encode_morton_114,
    encode_point_wkb,
    encode_polygon_wkb,
    geodetic_to_ecef,
    polygon_gnomonic_centroid,
    tile_id,
    transform_point_to_itrf2020,
    validate_crs_and_metadata,
    validate_iso_wkb,
)


class TestMorton114Vectors:
    def test_normative_morton_vectors(self) -> None:
        assert encode_morton_114(0.0, 0.0, 0.0) == "3hvse0s00vu7sfv3g000000"
        assert encode_morton_114(-10_000_000.0, -10_000_000.0, -10_000_000.0) == "00000000000000000000000"
        assert encode_morton_114(6_378_137.0, 0.0, 0.0) == "hhvc70c80fm3e7v1g0g1000"

    def test_morton_roundtrip_and_level14_truncation(self) -> None:
        key_full = encode_morton_114(6_378_137.0, 0.0, 0.0, level=38)
        qx, qy, qz = decode_morton_114(key_full)
        assert (qx, qy, qz) == (0x2622216090, 0x174876E800, 0x174876E800)

        key_l14 = encode_morton_114(6_378_137.0, 0.0, 0.0, level=14)
        qx14, qy14, qz14 = decode_morton_114(key_l14)
        # Level 14 zeros lower 24 bits per axis
        assert (qx14 & ((1 << 24) - 1)) == 0
        assert (qy14 & ((1 << 24) - 1)) == 0
        assert (qz14 & ((1 << 24) - 1)) == 0

    def test_ecef_out_of_range_rejected(self) -> None:
        with pytest.raises(GeodesyValidationError, match="ECEF_OUT_OF_RANGE"):
            encode_morton_114(10_000_000.1, 0.0, 0.0)
        with pytest.raises(GeodesyValidationError, match="ECEF_OUT_OF_RANGE"):
            encode_morton_114(0.0, -10_000_000.1, 0.0)


class TestTileIdAndPolarBounds:
    @pytest.mark.parametrize(
        "lon,lat,expected",
        [
            (-180.0, -89.5, "T000_001"),
            (0.0, 0.0, "T360_180"),
            (-180.0, 89.5, "T000_359"),
            (179.999999, 89.5, "T719_359"),
            (180.0, 89.5, "T000_359"),
        ],
    )
    def test_normative_tile_vectors(self, lon: float, lat: float, expected: str) -> None:
        assert tile_id(lon, lat) == expected

    def test_polar_caps_rejected(self) -> None:
        with pytest.raises(GeodesyValidationError, match="POLAR_UNSUPPORTED"):
            tile_id(0.0, 89.51)
        with pytest.raises(GeodesyValidationError, match="POLAR_UNSUPPORTED"):
            tile_id(0.0, -89.51)


class TestGnomonicCentroidVectors:
    def test_20deg_triangle_all_rotations_and_collinear(self) -> None:
        base = [(0.0, 0.0), (20.0, 0.0), (0.0, 20.0)]
        for rot in range(len(base)):
            ring = base[rot:] + base[:rot] + [base[rot]]
            lon, lat, h = polygon_gnomonic_centroid(ring)
            assert h == 0.0
            assert abs(lat - 6.7229315) < 1e-6
            assert abs(lon - 6.7760240) < 1e-6
            x, y, z = geodetic_to_ecef(lon, lat, h)
            assert abs(x - 6290323.5495) < 1e-3
            assert abs(y - 747406.1234) < 1e-3
            assert abs(z - 741712.6589) < 1e-3
            assert encode_morton_114(x, y, z) == "hn0u90j3np5bkg8i7usepna"
            assert tile_id(lon, lat) == "T373_193"

        # With great-circle collinear midpoint (10, 0) on equator
        ring_col = [(0.0, 0.0), (10.0, 0.0), (20.0, 0.0), (0.0, 20.0), (0.0, 0.0)]
        lon_c, lat_c, _ = polygon_gnomonic_centroid(ring_col)
        x_c, y_c, z_c = geodetic_to_ecef(lon_c, lat_c, 0.0)
        assert encode_morton_114(x_c, y_c, z_c) == "hn0u90j3np5bkg8i7usepna"

    def test_antimeridian_box_all_4_rotations(self) -> None:
        base = [(179.0, 0.0), (-179.0, 0.0), (-179.0, 2.0), (179.0, 2.0)]
        for rot in range(len(base)):
            ring = base[rot:] + base[:rot] + [base[rot]]
            lon, lat, h = polygon_gnomonic_centroid(ring)
            assert abs(lat - 1.0000506) < 1e-6
            assert lon == -180.0
            x, y, z = geodetic_to_ecef(lon, lat, h)
            assert abs(x - (-6377171.9827)) < 1e-3
            assert abs(y) < 1e-3
            assert abs(z - 110574.3745) < 1e-3
            assert encode_morton_114(x, y, z) == "1orct0ub0tffusn7bd684ga"
            assert tile_id(lon, lat) == "T000_182"

    def test_small_square_precision_and_invalid_geometries(self) -> None:
        # ~3m x 3m square at 42.875N, -93.125E
        d = 0.00003
        base = [(-93.125, 42.875), (-93.125 + d, 42.875), (-93.125 + d, 42.875 + d), (-93.125, 42.875 + d)]
        c0 = polygon_gnomonic_centroid(base + [base[0]])
        for rot in range(1, 4):
            ring = base[rot:] + base[:rot] + [base[rot]]
            cr = polygon_gnomonic_centroid(ring)
            p0 = geodetic_to_ecef(c0[0], c0[1], 0.0)
            pr = geodetic_to_ecef(cr[0], cr[1], 0.0)
            dist_mm = math.dist(p0, pr) * 1000.0
            assert dist_mm < 0.0001

        # Self-intersecting bowtie must fail GEOS IsValid
        bowtie = [(0.0, 0.0), (1.0, 1.0), (1.0, 0.0), (0.0, 1.0), (0.0, 0.0)]
        with pytest.raises(GeodesyValidationError, match="INVALID_GEOMETRY"):
            polygon_gnomonic_centroid(bowtie)

        # Wide polygon (>= 180 deg) rejected
        wide = [(-100.0, 0.0), (0.0, 0.0), (100.0, 0.0), (100.0, 1.0), (0.0, 1.0), (-100.0, 1.0), (-100.0, 0.0)]
        with pytest.raises(GeodesyValidationError, match="POLYGON_SPAN_TOO_WIDE"):
            polygon_gnomonic_centroid(wide)


class TestCrsMatrixAndClassGuardrails:
    def test_all_13_epsg_codes_present_and_executable(self) -> None:
        assert len(ALLOWED_CRS) == 13
        expected_13 = {
            "EPSG:9988", "EPSG:9989", "EPSG:9990", "EPSG:7912",
            "EPSG:6318", "EPSG:6319", "EPSG:6321", "EPSG:6322",
            "EPSG:6324", "EPSG:6325", "EPSG:4326", "EPSG:4979", "EPSG:3857",
        }
        assert set(ALLOWED_CRS.keys()) == expected_13

        # Execute every single CRS transform
        for code, spec in ALLOWED_CRS.items():
            if code == "EPSG:9988":
                # ECEF for (-93.125, 42.875, 310.5)
                x, y, z = geodetic_to_ecef(-93.125, 42.875, 310.5)
                lon, lat, h = transform_point_to_itrf2020(
                    x, y, z, source_crs=code, vertical_datum="ELLIPSOID_GRS80", data_class="B"
                )
                assert abs(lon - (-93.125)) < 1e-8
                assert abs(lat - 42.875) < 1e-8
                assert h is not None and abs(h - 310.5) < 1e-4
            elif code == "EPSG:3857":
                lon, lat, h = transform_point_to_itrf2020(
                    0.0, 0.0, None, source_crs=code, vertical_datum="NONE_2D", data_class="B"
                )
                assert abs(lon) < 1e-9 and abs(lat) < 1e-9 and h is None
            elif spec.dim == "2d":
                acc = 2_500_000 if spec.ensemble_floor_um else None
                lon, lat, h = transform_point_to_itrf2020(
                    -93.125, 42.875, None,
                    source_crs=code, vertical_datum="NONE_2D", data_class="B",
                    horizontal_accuracy_um=acc,
                )
                assert -180.0 <= lon < 180.0 and abs(lat) <= 89.5 and h is None
            else:
                acc = 2_500_000 if spec.ensemble_floor_um else None
                lon, lat, h = transform_point_to_itrf2020(
                    -93.125, 42.875, 310.5,
                    source_crs=code, vertical_datum="ELLIPSOID_GRS80", data_class="B",
                    horizontal_accuracy_um=acc,
                )
                assert -180.0 <= lon < 180.0 and abs(lat) <= 89.5 and h is not None

    def test_4d_multi_epoch_vectors_6319_to_9989(self) -> None:
        lon_2010, lat_2010, h_2010 = transform_point_to_itrf2020(
            -93.125, 42.875, 310.5,
            source_crs="EPSG:6319",
            vertical_datum="ELLIPSOID_GRS80",
            data_class="A",
            coord_epoch_microyr=2_010_000_000,
        )
        assert abs(lon_2010 - (-93.125010239)) < 1e-8
        assert abs(lat_2010 - 42.875007474) < 1e-8
        assert h_2010 is not None and abs(h_2010 - 309.5085) < 1e-3

        lon_2020, lat_2020, h_2020 = transform_point_to_itrf2020(
            -93.125, 42.875, 310.5,
            source_crs="EPSG:6319",
            vertical_datum="ELLIPSOID_GRS80",
            data_class="A",
            coord_epoch_microyr=2_020_000_000,
        )
        assert abs(lon_2020 - (-93.125012411)) < 1e-8
        assert abs(lat_2020 - 42.875007296) < 1e-8
        assert h_2020 is not None and abs(h_2020 - 309.5166) < 1e-3
        # Rate parameters must visibly shift coordinates between 2010.0 and 2020.0
        assert lon_2020 != lon_2010 and h_2020 != h_2010

    def test_class_c_and_invalid_crs_rejected(self) -> None:
        with pytest.raises(GeodesyValidationError, match="CLASS_C_REJECTED"):
            validate_crs_and_metadata(
                source_crs="EPSG:9989", vertical_datum="ELLIPSOID_GRS80",
                data_class="C", coord_epoch_microyr=2_020_000_000,
            )
        with pytest.raises(GeodesyValidationError, match="UNSUPPORTED_CRS"):
            validate_crs_and_metadata(
                source_crs="EPSG:26915", vertical_datum="NONE_2D",
                data_class="B", coord_epoch_microyr=None,
            )
        with pytest.raises(GeodesyValidationError, match="CLASS_A_EPOCH_REQUIRED"):
            validate_crs_and_metadata(
                source_crs="EPSG:9989", vertical_datum="ELLIPSOID_GRS80",
                data_class="A", coord_epoch_microyr=None,
            )
        with pytest.raises(GeodesyValidationError, match="CRS_CLASS_B_ONLY"):
            validate_crs_and_metadata(
                source_crs="EPSG:3857", vertical_datum="NONE_2D",
                data_class="A", coord_epoch_microyr=2_020_000_000,
            )
        with pytest.raises(GeodesyValidationError, match="ENSEMBLE_ACCURACY_FLOOR"):
            validate_crs_and_metadata(
                source_crs="EPSG:4326", vertical_datum="NONE_2D",
                data_class="B", coord_epoch_microyr=None, horizontal_accuracy_um=500_000,
            )
        with pytest.raises(GeodesyValidationError, match="CRS_VERTICAL_MISMATCH"):
            validate_crs_and_metadata(
                source_crs="EPSG:4326", vertical_datum="ELLIPSOID_GRS80",
                data_class="B", coord_epoch_microyr=None, horizontal_accuracy_um=2_000_000,
            )
        with pytest.raises(GeodesyValidationError, match="VERTICAL_MISMATCH"):
            validate_crs_and_metadata(
                source_crs="EPSG:9989", vertical_datum="ELLIPSOID_GRS80",
                data_class="B", coord_epoch_microyr=None, wkb_has_z_dim=False,
            )


class TestIsoWkbAndPipelineId:
    def test_normative_wkb_vectors(self) -> None:
        pt = encode_point_wkb(-93.125, 42.875, 310.5)
        assert pt.hex() == "01e903000000000000004857c000000000007045400000000000687340"
        assert validate_iso_wkb(pt) == (1001, True)

        poly = encode_polygon_wkb([(0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0), (0.0, 0.0)])
        assert poly.hex() == (
            "0103000000010000000500000000000000000000000000000000000000000000000000f03f"
            "0000000000000000000000000000f03f000000000000f03f0000000000000000000000000000f03f"
            "00000000000000000000000000000000"
        )
        assert validate_iso_wkb(poly) == (3, False)

    def test_ewkb_and_invalid_wkb_rejected(self) -> None:
        # PostGIS EWKB with SRID flag (0x20000001)
        ewkb = b"\x01\x01\x00\x00\x20" + b"\x00" * 20
        with pytest.raises(GeodesyValidationError, match="EWKB_FORBIDDEN"):
            validate_iso_wkb(ewkb)
        # Big-endian XDR rejected
        with pytest.raises(GeodesyValidationError, match="INVALID_WKB"):
            validate_iso_wkb(b"\x00\x00\x00\x00\x01" + b"\x00" * 16)

    def test_transform_pipeline_id_deterministic(self) -> None:
        pid1 = compute_transform_pipeline_id(
            oci_image_digest="sha256:abc",
            proj_version="9.4.1",
            proj_db_sha256="deadbeef",
            grid_manifest_sha256="cafebabe",
            canonical_pipeline="+proj=noop",
        )
        pid2 = compute_transform_pipeline_id(
            oci_image_digest="sha256:abc",
            proj_version="9.4.1",
            proj_db_sha256="deadbeef",
            grid_manifest_sha256="cafebabe",
            canonical_pipeline="+proj=noop",
        )
        assert pid1 == pid2 and pid1.startswith("tb9-xform-") and len(pid1) == len("tb9-xform-") + 64
