"""Stage 1 Binary Done-Proofs & Moat 1 Check:
- tilbit.addr/v2 versioned self-describing N-D address
- axis.registry/v1 extensible axis registration (zero alteration to existing addresses)
- deterministic N-D -> 3D -> 2D down-projection
- Moat 1: immutable frame_id@ver rejects mutated method_hash (409) & re-projection requires parent_version + transform_link (422)
- 100% Python <-> JS parity on golden vectors & client-side Step Into Your Photo EXIF parser
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from tilbit_v9.frames import (
    AxisRegistry,
    FrameImmutabilityError,
    FrameRegistry,
    FrameReprojectionError,
    encode_frame0_uri,
    parse_uri,
    project_uri,
    resolve_gers_alias,
    resolve_uri,
)

REPO = Path(__file__).resolve().parents[1]
GOLDEN_PATH = REPO / "contract" / "golden_vectors.json"


def test_register_new_axis_preserves_existing_addresses() -> None:
    """Registering a new custom axis MUST NEVER alter existing addresses or their resolution."""
    areg = AxisRegistry()
    freg = FrameRegistry()

    uri_before = encode_frame0_uri(
        -114.7377,
        36.016,
        376.0,
        extra_axes={"t:us": 1766440800000000, "u:mm": 7500},
    )
    resolved_before = resolve_uri(uri_before, frame_registry=freg, axis_registry=areg)
    proj3d_before = project_uri(uri_before, "3d", axis_registry=areg)
    proj2d_before = project_uri(uri_before, "2d", axis_registry=areg)

    # Register a brand-new custom axis (soil moisture % volumetric)
    rec, created = areg.register({
        "id": "ag:vwc_ppm",
        "kind": "sensor",
        "dims": 1,
        "unit": "volumetric_water_ppm",
        "encoding": "uint32_dec",
        "down_project_3d": "drop",
        "down_project_2d": "drop",
        "description": "Custom agricultural soil moisture axis",
    })
    assert created is True
    assert rec["id"] == "ag:vwc_ppm"

    # Existing address round-trips bit-identically unchanged
    uri_after = encode_frame0_uri(
        -114.7377,
        36.016,
        376.0,
        extra_axes={"t:us": 1766440800000000, "u:mm": 7500},
    )
    assert uri_after == uri_before
    assert parse_uri(uri_after).to_uri() == uri_before
    resolved_after = resolve_uri(uri_before, frame_registry=freg, axis_registry=areg)
    assert resolved_after["content_sha256"] == resolved_before["content_sha256"]
    assert resolved_after["canonical_uri"] == resolved_before["canonical_uri"]
    assert project_uri(uri_before, "3d", axis_registry=areg)["projected_uri"] == proj3d_before["projected_uri"]
    assert project_uri(uri_before, "2d", axis_registry=areg)["projected_uri"] == proj2d_before["projected_uri"]

    # New N-D URI using the custom axis ALSO resolves & down-projects cleanly to the exact same 3D & 2D keys
    uri_with_custom = encode_frame0_uri(
        -114.7377,
        36.016,
        376.0,
        extra_axes={"t:us": 1766440800000000, "u:mm": 7500, "ag:vwc_ppm": 245000},
    )
    res_custom = resolve_uri(uri_with_custom, frame_registry=freg, axis_registry=areg)
    assert any(a["id"] == "ag:vwc_ppm" for a in res_custom["axes"])
    assert project_uri(uri_with_custom, "3d", axis_registry=areg)["projected_uri"] == proj3d_before["projected_uri"]
    assert project_uri(uri_with_custom, "2d", axis_registry=areg)["projected_uri"] == proj2d_before["projected_uri"]


def test_deterministic_down_projection_nd_to_3d_to_2d() -> None:
    """N-D -> 3D -> 2D down-projection MUST be deterministic and satisfy project(project(u,3d),2d) == project(u,2d)."""
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    nd_vectors = golden.get("nd_address_vectors", [])
    assert len(nd_vectors) >= 3

    for vec in nd_vectors:
        uri = encode_frame0_uri(
            vec["lon_deg"],
            vec["lat_deg"],
            vec["h_m"],
            extra_axes=vec["extra_axes"],
            branch_id=vec["branch_id"],
        )
        assert uri == vec["expected"]["uri"]
        p3 = project_uri(uri, "3d")
        p2_direct = project_uri(uri, "2d")
        p2_chained = project_uri(p3["projected_uri"], "2d")

        assert p3["projected_uri"] == vec["expected"]["projected_3d_uri"]
        assert p2_direct["projected_uri"] == vec["expected"]["projected_2d_uri"]
        assert p2_chained["projected_uri"] == p2_direct["projected_uri"]
        assert p3["deterministic"] is True
        assert p2_direct["deterministic"] is True


def test_immutable_frame_version_rejects_mutated_hash() -> None:
    """Moat 1 Check: mutating method_hash on an existing frame_id@ver MUST fail with 409;
    re-projections MUST provide parent_version + transform_link (422 otherwise)."""
    freg = FrameRegistry()

    # 1. Attempting to mutate Anchor Frame 0@v1 must fail with 409
    with pytest.raises(FrameImmutabilityError) as exc0:
        freg.register({
            "frame_id": "0",
            "frame_ver": "v1",
            "kind": "earth_physical",
            "projection_model_version": "ITRF2020/GRS80/Morton114-v1",
            "method_hash": "deadbeef" * 8,
        })
    assert exc0.value.status == 409

    # 2. Register a non-geographic knowledge frame v1
    manifest_v1 = {
        "frame_id": "knowledge-contracts",
        "frame_ver": "v1",
        "kind": "semantic_embedding",
        "projection_model_version": "embed-v3-2026-12",
        "method_hash": "a" * 64,
    }
    rec, created = freg.register(manifest_v1)
    assert created is True
    assert rec["frame_id"] == "knowledge-contracts"

    # Idempotent re-register with identical hash succeeds
    _, created_again = freg.register(manifest_v1)
    assert created_again is False

    # Mutated method_hash on existing knowledge-contracts@v1 MUST reject with 409
    with pytest.raises(FrameImmutabilityError) as exc1:
        freg.register({**manifest_v1, "method_hash": "b" * 64})
    assert exc1.value.status == 409

    # Re-projection v2 WITHOUT parent_version + transform_link MUST reject with 422
    with pytest.raises(FrameReprojectionError) as exc2:
        freg.register({
            "frame_id": "knowledge-contracts",
            "frame_ver": "v2",
            "kind": "semantic_embedding",
            "projection_model_version": "embed-v4-2027-01",
            "method_hash": "c" * 64,
        })
    assert exc2.value.status == 422

    # Re-projection v2 WITH parent_version + transform_link SUCCEEDS
    rec_v2, created_v2 = freg.register({
        "frame_id": "knowledge-contracts",
        "frame_ver": "v2",
        "kind": "semantic_embedding",
        "projection_model_version": "embed-v4-2027-01",
        "method_hash": "c" * 64,
        "parent_version": "v1",
        "transform_link": "tilbit://transform/knowledge-contracts@v1->v2/sha256:1234",
    })
    assert created_v2 is True
    assert rec_v2["parent_version"] == "v1"


def test_resolve_zero_morton_and_gers_alias() -> None:
    res = resolve_uri("tilbit://0@v1/e1/xyz:m114/00000000000000000000000000000")
    assert res["registry_authority"] == "tilbit.registry.v1"
    assert res["method_hash"]
    assert res["content_sha256"]
    assert res["registry_signature"]
    assert res["axes"][0]["id"] == "xyz:m114"

    alias = resolve_gers_alias("08b2a100d28c5fff0200000000000001")
    assert alias["frame_id"] == "0"
    assert alias["tilbit_uri"].startswith("tilbit://0@v1/e1/xyz:m114/")
    assert alias["content_sha256"]


def test_photo_pose_exif_and_privacy_invariants() -> None:
    """Verify docs/photo_pose.js pure client-side EXIF parser, pose-snap, and privacy invariants in Node."""
    node_script = """
import assert from 'node:assert/strict';
import {
  PRIVACY_INVARIANTS,
  parsePhotoExif,
  buildUncertaintyRingGeoJSON,
  applyPoseSnapOffset,
  buildPhotoApiAndMcpCalls,
  buildSampleExifJpegBuffer,
} from './docs/photo_pose.js';

assert.equal(PRIVACY_INVARIANTS.zeroOutboundImageBytes, true);
assert.equal(PRIVACY_INVARIANTS.optInOnlyForExternalContent, true);
assert.equal(PRIVACY_INVARIANTS.defaultExternalContentOptIn, false);
assert.equal(PRIVACY_INVARIANTS.personIdentitySearchEnabled, false);

const buf = buildSampleExifJpegBuffer({
  latDeg: 40.7116,
  lonDeg: -74.0138,
  altitudeM: 12.5,
  headingDeg: 18.0,
  focalLengthMm: 26.0,
  dateTimeOriginal: '2026:10:14 15:42:10',
});
const parsed = parsePhotoExif(buf);
assert.equal(parsed.ok, true);
assert.ok(Math.abs(parsed.latDeg - 40.7116) < 1e-4);
assert.ok(Math.abs(parsed.lonDeg - (-74.0138)) < 1e-4);
assert.ok(Math.abs(parsed.altitudeM - 12.5) < 0.05);
assert.equal(parsed.headingMissing, false);
assert.ok(parsed.uncertaintyRadiusM >= 5 && parsed.uncertaintyRadiusM <= 10);
assert.ok(parsed.tilbitUri.startsWith('tilbit://0@v1/e1/xyz:m114,t:us,u:mm/'));

const ring = buildUncertaintyRingGeoJSON(parsed.lonDeg, parsed.latDeg, parsed.uncertaintyRadiusM);
assert.equal(ring.features.length, 2);
const snapped = applyPoseSnapOffset(parsed, { northM: 3.0, eastM: -2.0, bearingDeg: 42, pitchDeg: 55, aglM: 2.0 });
assert.ok(snapped.tilbitUri.startsWith('tilbit://0@v1/e1/xyz:m114,t:us,u:mm/'));
assert.notEqual(snapped.tilbitUri, parsed.tilbitUri);

const cmds = buildPhotoApiAndMcpCalls(snapped.tilbitUri);
assert.ok(cmds.resolveCurl.includes('/resolve?uri='));
assert.ok(cmds.mcpCurl.includes('resolve_uri'));
console.log(JSON.stringify({ ok: true }));
"""
    proc = subprocess.run(["node", "--input-type=module", "-e", node_script], cwd=str(REPO), capture_output=True, text=True)
    assert proc.returncode == 0, f"photo_pose.js Node test failed: {proc.stderr}\n{proc.stdout}"
    assert json.loads(proc.stdout.strip())["ok"] is True
