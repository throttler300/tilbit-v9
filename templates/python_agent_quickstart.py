#!/usr/bin/env python3
"""Forkable 4-Call Tilbit v9 AI Agent Quickstart (Layers 1-3 Physical Truth).

1. Query vis=pub 3D spatial truth (FAA, SSURGO, FEMA, 3DEP LiDAR lazy-hydration)
2. Encrypt proprietary job data into vis=enc (TB9S AES-256-GCM) + One-Toggle Exhaust
3. Share a revocable 3D slice (tilbit://slice/<opaque_grant_id>)
4. Revoke access fail-closed in <= 5s via DatasetKeyGate
"""

from __future__ import annotations

import json
from uuid import uuid4

from tilbit_v9.sdk import TilbitClient
from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database


def main() -> None:
    recreate_database("tilbit_v9_quickstart")
    conn = connect("tilbit_v9_quickstart", autocommit=True)
    apply_migrations(conn)

    client = TilbitClient(conn)
    client.init_sandbox()

    owner_id = str(uuid4())
    grantee_id = str(uuid4())
    dataset_id = str(uuid4())
    with conn.transaction():
        for aid in (owner_id, grantee_id):
            conn.execute(
                """
                INSERT INTO accounts (account_id, tier, daily_upload_bytes_cap, quota_day_utc, created_at_us)
                VALUES (%s::uuid, 'pro', 1073741824, '2026-12-19', 1766160000000000)
                """,
                (aid,),
            )
        conn.execute(
            """
            INSERT INTO datasets (dataset_id, owner_id, data_class, visibility, privacy_tier, created_at_us)
            VALUES (%s::uuid, %s::uuid, 'A', 'granted', 'COARSE_INDEX', 1766160000000000)
            """,
            (dataset_id, owner_id),
        )
    client.ensure_account_credits(owner_id)

    # 1. Query vis=pub physical truth + lazy-hydrate USGS 3DEP LiDAR
    truth = client.query_spatial_truth(
        bbox=(-92.85, 42.85, -92.75, 42.95),
        account_id=owner_id,
        view="drone_hazards",
        lazy_hydrate_lidar=True,
    )
    print("1. Queried vis=pub layers:", list(truth["tier_a_layers"].keys()))

    # 2. Encrypt proprietary job into vis=enc + publish PII-stripped Class A exhaust
    ing = client.ingest_spatial_file(
        dataset_id=dataset_id,
        owner_account_id=owner_id,
        job_payload={
            "customer_name": "Redacted Farm LLC",
            "feature_type": "GUY_WIRE_OBSTACLE",
            "lon_deg": -92.801,
            "lat_deg": 42.895,
            "h_ellip_m": 291.3,
            "height_agl_m": 38.5,
        },
        publish_physical_exhaust=True,
    )
    print("2. Encrypted vis=enc + exhaust published:", ing["ingest"]["exhaust_published"])

    # 3. Share portable read-only 3D slice (tilbit://slice/<opaque_grant_id>)
    grant = client.share_3d_slice(dataset_id=dataset_id, grantee_account_id=grantee_id)
    print("3. Portable slice URI:", grant["slice_uri"])

    # 4. Revoke access fail-closed
    rev = client.revoke_access(dataset_id=dataset_id, grant_id=grant["grant_id"])
    print("4. Revoked fail-closed:", json.dumps(rev))


if __name__ == "__main__":
    main()
