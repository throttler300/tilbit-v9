"""View presets on the no-PostgreSQL public query."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tilbit_v9.sdk import VIEW_PRESET_LAYERS

SRC = Path(__file__).resolve().parents[1] / "src"
SANDBOX_BBOX = (-92.82, 42.88, -92.78, 42.91)
VIEWS = ("drone_hazards", "as_applied_audit", "elevation_profile")


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update({"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"})
    env["PYTHONPATH"] = str(SRC)
    return subprocess.run(
        [sys.executable, "-m", "tilbit_v9.public_query", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


def test_each_view_returns_only_its_preset_layers_for_sandbox_box() -> None:
    returned: dict[str, set[str]] = {}
    west, south, east, north = SANDBOX_BBOX
    for view in VIEWS:
        proc = _cli(
            "--bbox",
            str(west),
            str(south),
            str(east),
            str(north),
            "--view",
            view,
        )
        assert proc.returncode == 0, proc.stderr
        payload = json.loads(proc.stdout)
        assert payload["bbox"] == list(SANDBOX_BBOX)
        assert payload["backend"] == "no_database_public_fallback"
        assert payload["view"] == view
        layers = set(payload["tier_a_layers"])
        assert layers == set(VIEW_PRESET_LAYERS[view]), (view, sorted(layers))
        returned[view] = layers
    assert len({frozenset(layers) for layers in returned.values()}) > 1


def test_grantee_shared_slice_view_returns_only_that_views_layers(tmp_path: Path) -> None:
    from tilbit_v9.local_store import LocalFileStore

    store = LocalFileStore(tmp_path / "store")
    layers = [
        "faa_airspace_obstacles",
        "public_roads_utilities",
        "public_parcels",
        "usda_ssurgo_soils",
        "fema_floodplains",
        "coarse_elevation_ned",
    ]
    owner_secret = None
    for i, layer in enumerate(layers):
        w_i = store.write_spatial_record(
            dataset_id="slice",
            owner_secret=owner_secret,
            owner_account_id="alice",
            lon=-92.80 + i * 0.001,
            lat=42.89,
            properties={"layer": layer, "marker": layer},
        )
        owner_secret = owner_secret or w_i.get("owner_secret")
    grant = store.share_records(dataset_id="slice", grantee_account_id="bob", owner_secret=owner_secret)
    gid = grant["grant_id"]
    grs = grant["grant_read_secret"]
    full = store.read_with_grant(grant_id=gid, grantee_account_id="bob", grant_read_secret=grs)
    assert {rec["properties"]["layer"] for rec in full["records"]} == set(layers)
    assert len(full["records"]) == len(layers)

    seen = []
    for view in VIEWS:
        got = store.read_with_grant(grant_id=gid, grantee_account_id="bob", view=view, grant_read_secret=grs)
        returned = {rec["properties"]["layer"] for rec in got["records"]}
        assert returned == set(VIEW_PRESET_LAYERS[view]), (view, sorted(returned))
        assert got["view"] == view
        seen.append(frozenset(returned))
    assert len(set(seen)) > 1

    adapter = __import__("tilbit_v9.local_store", fromlist=["LocalFileStoreMCPAdapter"]).LocalFileStoreMCPAdapter(tmp_path / "store")
    via_adapter = adapter.read_shared_slice(grant_id=gid, grantee_account_id="bob", view="elevation_profile",
                                                     grant_read_secret=grs)
    assert {rec["properties"]["layer"] for rec in via_adapter["records"]} == set(VIEW_PRESET_LAYERS["elevation_profile"])
