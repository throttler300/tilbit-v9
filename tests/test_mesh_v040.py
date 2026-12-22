"""Unit tests for Tilbit v0.4.0 autonomous machine & cognitive-mesh protocol invariants."""

from __future__ import annotations

import json
from pathlib import Path

from tilbit_v9.envelope import (
    ENVELOPE_SCHEMA,
    canonical_sha256_hex,
    convert_spatial_envelope,
    enrich_spatial_features,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_compact_handoff_has_morton_sha256_and_autonomy() -> None:
    full = convert_spatial_envelope(
        input={"lat": 47.54, "lon": -122.34, "h_m": 60.63},
        target_format="tilbit_envelope",
        detail="full",
    )
    compact = convert_spatial_envelope(
        input={"lat": 47.54, "lon": -122.34, "h_m": 60.63},
        target_format="tilbit_envelope",
        detail="compact",
    )
    assert compact["schema"] == "tilbit.compact_handoff/v1"
    assert compact["detail"] == "compact"
    assert compact["morton_114"] == full["results"][0]["anchor"]["morton_114"]
    sha = compact["content_sha256"]
    assert isinstance(sha, str) and len(sha) == 64
    # Recompute canonical SHA-256 without content_sha256 field to verify determinism
    verify_obj = {k: v for k, v in compact.items() if k != "content_sha256"}
    assert canonical_sha256_hex(verify_obj) == sha
    assert compact["autonomy"]["coverage_status"] == "full"
    assert compact["autonomy"]["advisory_only"] is False
    assert compact["autonomy"]["safe_for_autonomous_action"] is True


def test_autonomy_contract_outside_coverage_is_never_safe_for_autonomous_action() -> None:
    out = convert_spatial_envelope(
        input={"lat": 35.6812, "lon": 139.7671},
        target_format="tilbit_envelope",
        z_policy="synthesize_3dep",
        elevation_lookup=lambda lon, lat: None,
    )
    aut = out["autonomy"]
    assert aut["coverage_status"] == "outside_coverage"
    assert aut["advisory_only"] is True
    assert aut["safe_for_autonomous_action"] is False

    enr = enrich_spatial_features(
        input=[{"lat": 35.6812, "lon": 139.7671}],
        layers=["elevation"],
        detail="compact",
        elevation_lookup=lambda lon, lat: None,
    )
    assert enr["autonomy"]["coverage_status"] == "outside_coverage"
    assert enr["autonomy"]["safe_for_autonomous_action"] is False
    assert len(enr["content_sha256"]) == 64


def test_delegation_hook_preserved_losslessly_across_geojson_roundtrip() -> None:
    deleg = {
        "on_behalf_of": "matt-rottler",
        "issuer_agent_id": "bobby-ceo",
        "scope": "read:spatial:site-check",
        "expires_at": "2026-12-23T00:00:00Z",
        "max_hops": 3,
    }
    env_in = {
        "schema": ENVELOPE_SCHEMA,
        "id": "del-1",
        "anchor": {"datum": "ITRF2020", "lon_deg": -92.801, "lat_deg": 42.895, "h_m": 295.4},
        "delegation": deleg,
    }
    gj = convert_spatial_envelope(input=env_in, target_format="3d_geojson")
    back = convert_spatial_envelope(input=gj["results"][0], target_format="tilbit_envelope")
    assert back["results"][0]["delegation"] == deleg


def test_server_json_v040_remote_http_mcp_and_description_limit() -> None:
    sj = json.loads((REPO_ROOT / "server.json").read_text())
    assert len(sj["description"]) <= 100
    assert sj["version"] == "0.4.0"
    remotes = sj.get("remotes") or []
    assert any(
        r.get("type") == "streamable-http" and r.get("url") == "https://tilbit-v9-query.bfurrow26.workers.dev/mcp"
        for r in remotes
    )
