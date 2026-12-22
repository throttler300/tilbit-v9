"""One plugin command: read, write, encrypt, share, filtered read, revoke, fail-closed check."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from tilbit_v9.local_store import LocalFileStore, LocalStoreError
from tilbit_v9.no_db_public import NoDatabasePublicClient
from tilbit_v9.sdk import VIEW_PRESET_LAYERS

SANDBOX_BBOX = (-92.82, 42.88, -92.78, 42.91)
SLICE_LAYERS = (
    "faa_airspace_obstacles",
    "public_roads_utilities",
    "public_parcels",
    "usda_ssurgo_soils",
    "fema_floodplains",
    "coarse_elevation_ned",
)


def run_demo(view: str, store_root: Path) -> dict[str, Any]:
    operations: list[dict[str, Any]] = []

    public = NoDatabasePublicClient().query_spatial_truth(
        bbox=SANDBOX_BBOX, account_id="plugin-demo"
    )
    operations.append({
        "operation": "read",
        "ok": bool(public.get("tier_a_layers")),
        "layers": list(public.get("tier_a_layers") or []),
        "backend": public.get("backend"),
    })

    store = LocalFileStore(store_root)
    written = []
    demo_owner_secret = None
    for i, layer in enumerate(SLICE_LAYERS):
        w_i = store.write_spatial_record(
            dataset_id="plugin-demo",
            owner_account_id="plugin-owner",
            owner_secret=demo_owner_secret,
            lon=-92.80 + i * 0.001,
            lat=42.89,
            properties={"layer": layer, "secret_value": f"secret-{layer}"},
        )
        written.append(w_i)
        demo_owner_secret = demo_owner_secret or w_i.get("owner_secret")
    operations.append({
        "operation": "write",
        "ok": len(written) == len(SLICE_LAYERS),
        "record_count": len(written),
    })

    encrypted_ok = True
    for item in written:
        raw = Path(item["path"]).read_bytes()
        if b"secret-" in raw or item.get("visibility") != "enc":
            encrypted_ok = False
    operations.append({
        "operation": "encrypt",
        "ok": encrypted_ok,
        "visibility": "enc",
        "plaintext_absent_on_disk": encrypted_ok,
    })

    grant = store.share_records(
        dataset_id="plugin-demo",
        grantee_account_id="plugin-grantee",
        ttl_sec=600,
        owner_secret=demo_owner_secret,
    )
    operations.append({
        "operation": "share",
        "ok": bool(grant.get("grant_id")),
        "grant_id": grant.get("grant_id"),
    })

    demo_read_secret = grant.get("grant_read_secret")
    filtered = store.read_with_grant(
        grant_id=grant["grant_id"],
        grantee_account_id="plugin-grantee",
        view=view,
        grant_read_secret=demo_read_secret,
    )
    filtered_layers = sorted({
        rec["properties"]["layer"]
        for rec in filtered.get("records", [])
        if rec.get("properties", {}).get("layer")
    })
    expected = sorted(VIEW_PRESET_LAYERS.get(view, []))
    operations.append({
        "operation": "filtered_read",
        "ok": bool(expected) and filtered_layers == expected,
        "view": view,
        "layers": filtered_layers,
    })

    revoked = store.revoke_grant(grant_id=grant["grant_id"], dataset_id="plugin-demo",
                                 owner_secret=demo_owner_secret)
    operations.append({
        "operation": "revoke",
        "ok": bool(revoked.get("revoked")) and bool(revoked.get("grant_key_deleted")),
    })

    after = None
    try:
        store.read_with_grant(
            grant_id=grant["grant_id"],
            grantee_account_id="plugin-grantee",
            view=view,
            grant_read_secret=demo_read_secret,
        )
        after = {"operation": "fail_closed", "ok": False, "error": None}
    except LocalStoreError as exc:
        message = str(exc)
        after = {
            "operation": "fail_closed",
            "ok": message.startswith("GRANT_REVOKED"),
            "error": message,
        }
    operations.append(after)

    return {
        "view": view,
        "operations": operations,
        "postgresql_used": False,
        "demo_pass": all(op["ok"] for op in operations),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tilbit_v9.plugin_demo")
    parser.add_argument("--view", required=True, choices=sorted(VIEW_PRESET_LAYERS))
    parser.add_argument("--store", default=None)
    args = parser.parse_args(argv)
    if args.store:
        root = Path(args.store)
        root.mkdir(parents=True, exist_ok=True)
        result = run_demo(args.view, root)
    else:
        with tempfile.TemporaryDirectory(prefix="tilbit-plugin-demo-") as tmp:
            result = run_demo(args.view, Path(tmp))
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if result["demo_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
