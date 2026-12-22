# Tilbit — spatial understanding for everyone, people and machines

**Tilbit gives spatial understanding to everyone:** every photo, file, sensor or record gets a permanent address on a living 3D Earth, so people and machines can see what is there, above it, below it, and how it changed. Free to use.

## Try it in 30 seconds: Step Into Your Photo
1. Open the live viewer: **https://throttler300.github.io/tilbit-v9/**
2. Click **"Step Into Your Photo — try a sample"** (or **"Step Into Photo"** in the top bar, then **"Pick Geotagged JPEG…"** to use your own photo).
3. You land at the spot where the photo was taken, inside an honest ±5–10 m GPS uncertainty ring. Drag the Bearing, Pitch and Pose-Snap sliders to line up with the terrain and buildings, then click **"Copy API / MCP Call"**.

Your photos are read only in your browser. 0 bytes are uploaded.

## For machines and AI agents
- Viewer discovery file: https://throttler300.github.io/tilbit-v9/llms.txt
- OpenAPI 3.1: https://tilbit-v9-query.bfurrow26.workers.dev/openapi.json
- Self-discovery: https://tilbit-v9-query.bfurrow26.workers.dev/.well-known/tilbit.json
- Remote MCP (Streamable HTTP): POST https://tilbit-v9-query.bfurrow26.workers.dev/mcp (MCP Registry: `io.github.throttler300/tilbit-v9`)
- N-D address registry: `GET /frames`, `GET /axes`, `GET /resolve?uri=tilbit://...`, `GET /project?uri=...&target=3d|2d`, `GET /aliases?gers=...`

## Start here: get a public result now (v0.4.0)

No install, no auth, plain HTTP GET (CORS `*`, `application/geo+json`, OpenAPI 3.1, `/llms.txt`). Core contract: [`CORE_CONTRACT.md`](CORE_CONTRACT.md).

```bash
# Universal point lookup (elevation m/ft, FEMA flood, USDA soil, open layers + summary)
curl "https://tilbit-v9-query.bfurrow26.workers.dev/point?lat=47.54&lon=-122.34&radius_m=1500"

# Drop-in RFC 7946 GeoJSON for Mapbox, Leaflet, QGIS, and AI agents
curl "https://tilbit-v9-query.bfurrow26.workers.dev/area?bbox=-122.40,47.50,-122.30,47.58&layers=populated_places,airports&format=geojson"

# Bidirectional 2D <-> 3D <-> N-D deterministic conversion (tilbit.envelope/v1)
curl -X POST "https://tilbit-v9-query.bfurrow26.workers.dev/convert" \
  -H "Content-Type: application/json" \
  -d '{"target_format":"tilbit_envelope","z_policy":"synthesize_3dep","input":{"lat":47.54,"lon":-122.34}}'

# Stateless batch enrichment (2D GeoJSON/pins -> 3D + FEMA flood + USDA soil + open layers)
curl -X POST "https://tilbit-v9-query.bfurrow26.workers.dev/enrich" \
  -H "Content-Type: application/json" \
  -d '{"layers":["elevation","flood","soil"],"input":[{"lat":47.54,"lon":-122.34}]}'

# Zero-human self-discovery & Remote Streamable HTTP MCP (zero install)
curl "https://tilbit-v9-query.bfurrow26.workers.dev/.well-known/tilbit.json"
curl -X POST "https://tilbit-v9-query.bfurrow26.workers.dev/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# Compact verifiable agent/device handoff (morton_114 + content_sha256 + autonomy block)
curl "https://tilbit-v9-query.bfurrow26.workers.dev/point?lat=47.54&lon=-122.34&detail=compact"

# Self-discovery for AI agents & tools
curl "https://tilbit-v9-query.bfurrow26.workers.dev/openapi.json"
curl "https://tilbit-v9-query.bfurrow26.workers.dev/llms.txt"
```


No install, plain HTTP GET. The query endpoint returns JSON for any area up to 0.25 degrees on a side:

```
curl "https://tilbit-v9-query.bfurrow26.workers.dev/area?west=-87.66&south=41.86&east=-87.60&north=41.90"
```

One-command plugin. From a clone of this repository, one command runs read, write, encrypt, share, filtered read, revoke, and the fail-closed check, and prints JSON:

```bash
git clone https://github.com/throttler300/tilbit-v9.git && cd tilbit-v9 && python3 -m venv .venv && .venv/bin/pip install -e . && .venv/bin/python -m tilbit_v9.plugin_demo --view drone_hazards
```

## Receive an encrypted share on another machine

A platform that does not have the owner's local store can download a portable encrypted share and decrypt it. No PostgreSQL and no paid host.

Index:

https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/shares/index.json

The active demo is a public Chicago sample. Its demo grantee key is published on purpose so any agent can receive it. That key is not a secret.

```bash
mkdir -p /tmp/tilbit-share && cd /tmp/tilbit-share
curl -fsSL -o bundle.json https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/shares/698a0a54-fdc2-499f-9b76-bb43acf4b18c.json
curl -fsSL -o key.json https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/shares/698a0a54-fdc2-499f-9b76-bb43acf4b18c.demo-grantee-key.json
curl -fsSL -o status.json https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/shares/698a0a54-fdc2-499f-9b76-bb43acf4b18c.status.json
python -m tilbit_v9.portable_share open --bundle bundle.json --grantee-private key.json
```

Status is read only from the `status_url` fixed in the bundle; a `--status` value that differs from it is refused (`STATUS_SOURCE_MISMATCH`). The status must be signed by the owner's status key pinned in the bundle, and `revoked` must be boolean `false` to open. Plain `http://` status or bundle URLs are refused. The demo shares published at 6abbbdf predate signed status, so with this tree they fail closed with `STATUS_UNTRUSTED` until they are re-exported and republished.

The bundle holds Tier 1 AES-256-GCM ciphertext and the grant key wrapped to the grantee's X25519 public key. It does not hold the owner's master key or the raw grant key. Opening checks the current published status and fails closed with `GRANT_REVOKED` if the grant was revoked, or `STATUS_UNAVAILABLE` if that status cannot be read.

A revoked demo, which must fail:

https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/shares/eb8f0267-c9a3-4e0f-bd37-1fa889c61ca7.status.json

Limit: revocation stops a later open that reads the current status. It cannot erase plaintext a grantee already decrypted and copied, and it cannot stop a grantee who cached the unwrapped key and skips the status check.

## Query an area with no install

A client that runs JavaScript can ask for an area by bounding box:

https://throttler300.github.io/tilbit-v9/?west=-87.66&south=41.86&east=-87.60&north=41.90

That Chicago area is outside the Greene, Iowa sandbox and is not one of the published Des Moines or Ames points. The page returns live USGS elevation samples, FEMA flood zones, and USDA soil map units for the box, with ITRF2020 ECEF coordinates. The box must be at most 0.25 degrees on a side.

A client that does not run JavaScript can download published area results as JSON:

https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/areas/index.json

https://throttler300.github.io/tilbit-v9/areas/chicago.json

Those files answer only the published boxes (Chicago, Denver, Seattle).

A client that does not run JavaScript can ask for any other area (at most 0.25 degrees on a side) with a plain HTTP GET to the query endpoint, which computes the answer server-side and returns JSON:

```
curl "https://tilbit-v9-query.bfurrow26.workers.dev/area?west=-122.40&south=47.50&east=-122.30&north=47.58"
```

The endpoint runs on Cloudflare Workers (free plan, $0). Its source is in workers/tilbit-v9-query/. It queries live USGS elevation, FEMA NFHL flood, and USDA SSURGO soil and returns ITRF2020 ECEF coordinates. If an upstream source still fails after retries, it returns HTTP 502 with that source's real status instead of inventing values.

## Query any point with no install

Open this page and set longitude and latitude:

https://throttler300.github.io/tilbit-v9/?lon=-87.6298&lat=41.8781

The page asks live USGS elevation, FEMA flood, and USDA soil sources for that point and shows ITRF2020 ECEF coordinates. It needs a client that runs JavaScript. A plain download of the page does not run the query. There is no paid host.

## Get the public result with one URL (no install)

The default Greene, Iowa sandbox query is published as JSON:

https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/spatial-truth.json

That URL returns the 6 public sandbox layers in ITRF2020/ECEF. It is the fixed default bounding box, not a hosted query service for arbitrary areas.

Live public records for Des Moines and Ames, outside that sandbox, are published here:

https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/beyond-sandbox.json

## Per-end-user filters (tailor returned data)

Save per-end-user filter profiles (layers, field projection/redaction, bounding box, attributes, elevation bounds, max records) with zero PostgreSQL:

```bash
.venv/bin/python -m tilbit_v9.user_filters --config /tmp/filters.json set --user-id drone-ops --profile-json '{"base_view":"drone_hazards","exclude_fields":["morton_114"],"max_records":2}'
.venv/bin/python -m tilbit_v9.public_query --user-id drone-ops --filter-config /tmp/filters.json
```

Published per-end-user tailored static JSON outputs (generated from the same 243-record public-domain dataset via `python -m tilbit_v9.own_surface --publish-users --out docs/filters --filter-config docs/filters/config.json`):

- Index: https://throttler300.github.io/tilbit-v9/filters/index.json
- `us-west-aviation` (Western US bbox, ECEF + place labels projected, max 5): https://throttler300.github.io/tilbit-v9/filters/us-west-aviation.json
- `us-east-ops` (Eastern US bbox, internal intake fields redacted): https://throttler300.github.io/tilbit-v9/filters/us-east-ops.json
- `europe-capitals` (Europe bbox, country list, Morton index only, max 4): https://throttler300.github.io/tilbit-v9/filters/europe-capitals.json

# Tilbit v9 — MCP Server + Python SDK for 3D Spatial Truth

## Try it in one command (free, no PostgreSQL, no MCP client)

```bash
git clone https://github.com/throttler300/tilbit-v9.git && cd tilbit-v9 && python3 -m venv .venv && .venv/bin/pip install -e . && .venv/bin/python -m tilbit_v9.public_query
```

If the repo is already cloned and installed, the one command is:

```bash
.venv/bin/python -m tilbit_v9.public_query
```

It prints JSON with the 6 public sandbox layers for the Greene, Iowa sandbox box (`-92.82 42.88 -92.78 42.91`): FAA airspace obstacles, USDA SSURGO soils, FEMA floodplains, public parcels, public roads and utilities, and coarse elevation. Each record carries latitude, longitude, ellipsoidal height, and open **ITRF2020 / ECEF** `x_ecef_m`, `y_ecef_m`, `z_ecef_m` coordinates. The records are the same deterministic Iowa sandbox fixtures the MCP server returns, not invented data.

Pick your own area or account label:

```bash
.venv/bin/python -m tilbit_v9.public_query --bbox -92.82 42.88 -92.78 42.91 --account my-agent
```

This command never connects to PostgreSQL, so it works even when PostgreSQL is not installed.

From Python, the same public result needs no database connection:

```python
from tilbit_v9.sdk import query_public_spatial_truth
print(query_public_spatial_truth())
```

Without PostgreSQL, a platform or agent can still **write, encrypt, share, decrypt and revoke** spatial point records in a local file store (no paid host). It uses the existing Tier 1 row-envelope crypto (AES-256-GCM `encrypt_row_envelope`, `wrap_dek_local`). Records are Class A or B; Class C stays an overlay and is rejected.

```bash
export TILBIT_LOCAL_STORE=$HOME/.tilbit-v9/local-store   # optional; this is the default
.venv/bin/python -m tilbit_v9.local_store read-public
.venv/bin/python -m tilbit_v9.local_store write --dataset farm --owner alice --lon -93.65 --lat 42.03 --h 300 --props '{"crop":"corn"}'
.venv/bin/python -m tilbit_v9.local_store share --dataset farm --grantee bob     # prints grant_id
.venv/bin/python -m tilbit_v9.local_store decrypt --grant <grant_id> --grantee bob
.venv/bin/python -m tilbit_v9.local_store revoke --grant <grant_id> --dataset farm
.venv/bin/python -m tilbit_v9.local_store decrypt --grant <grant_id> --grantee bob   # fails: GRANT_REVOKED
.venv/bin/python -m tilbit_v9.local_store roundtrip    # runs all of the above and prints roundtrip_pass
```

The same store is available in Python as `tilbit_v9.sdk.LocalFileStore` (`write_spatial_record`, `share_records`, `read_with_grant`, `revoke_grant`, `read_own_record`). When the MCP server starts and PostgreSQL is not reachable, `ingest_spatial_file` (job_payload with `lon`, `lat`, optional `h_m`, `properties`, `data_class`), `share_3d_slice`, `read_shared_slice` (grant_id) and `revoke_access` use this local file store instead of failing with `DATABASE_REQUIRED`. The `grant_id` alone is not enough: the grantee must also present the `grant_read_secret` returned once when the grant was issued. Sharing and revoking require the dataset `owner_secret` returned once by the first write. Only SHA-256 hashes of these secrets are stored. The per-grant key stays in the store, and revocation deletes it, so a later decrypt with that grant fails. Limits: revocation is enforced by this store and cannot erase plaintext a grantee already decrypted and copied before revocation; anyone holding the store's `master.kek` (the owner) can always decrypt. The full PostgreSQL path (multi-record file ingest, credits, bounties, exhaust publishing, LiDAR hydration) is unchanged and is still used whenever PostgreSQL is reachable.

Private ingest and encryption, sharing, and revocation still need a local PostgreSQL 17 + PostGIS 3 database.

Tilbit gives AI agents and developers accurate, queryable **3D physical truth** about real places — elevation, obstacles, airspace, soils, floodplains, parcels, roads and utilities — addressed in open **ITRF2020 / ECEF (X, Y, Z)** coordinates instead of flat map tiles. It runs locally as a **Model Context Protocol (MCP)** server over stdio, plus a minimal **Python SDK**, backed by a local PostgreSQL 17 + PostGIS database.

Private job data stays encrypted at rest (**TB9S** chunked AES-256-GCM). Access grants are enforced by the **DatasetKeyGate** key broker, so `revoke_access` fails closed immediately. A **One-Toggle Exhaust** option strips names, contact details and business metadata and publishes only pure physical facts to the public (`vis=pub`) layers.

> Status: Phase 1 public preview (`0.1.0`). Local, single-node, self-hosted. No hosted cloud endpoint is required or provided.

## What you get

| MCP tool | Purpose |
|---|---|
| `query_spatial_truth` | Query public 3D layers in a bounding box; optionally lazy-hydrate USGS 3DEP LiDAR into ECEF 3D Parquet |
| `ingest_spatial_file` | Encrypt a proprietary job into `vis=enc`; optionally publish PII-stripped `Class A` physical truth |
| `share_3d_slice` | Issue a spatially scoped, time-bounded, revocable read grant (`tilbit://slice/<opaque_grant_id>`) |
| `revoke_access` | Revoke a grant immediately (fail-closed via `DatasetKeyGate`) |
| `get_credit_status` | Read Give-to-Get query usage, caps and earned credits |
| `get_coverage_bounties` | List privacy-preserving (`TILE_ONLY`) unmet-demand coverage signals |
| `publish_exhaust` | One-Toggle Exhaust: encrypt job privately and emit PII-stripped public physical truth |

Pre-loaded public layers (Iowa sandbox fixtures, plus optional **live** US federal feeds — FAA airspace, USDA SSURGO soils, FEMA flood zones, USGS elevation / 3DEP):

1. `faa_airspace_obstacles` (advisory only)
2. `usda_ssurgo_soils`
3. `fema_floodplains` (advisory only)
4. `public_parcels`
5. `public_roads_utilities` (advisory only)
6. `coarse_elevation_ned`

Heavy USGS 3DEP LiDAR is lazy-hydrated on first query and cached.

## Requirements

- Python **3.12+**
- **Optional for public queries:** an AI agent can start the MCP server and call `query_spatial_truth` on the 6 public sandbox layers **without installing PostgreSQL**. If PostgreSQL 17 is not installed or not reachable, the server automatically starts a no-database public read fallback.
- **PostgreSQL 17 with PostGIS 3** is still required for private ingest and encryption, sharing and revocation, credits, bounties, exhaust publishing, and LiDAR lazy-hydration. It must be reachable by the local OS user (peer/trust auth or `PG*` environment variables). On Debian/Ubuntu: `sudo apt-get install postgresql-17 postgresql-17-postgis-3`.

## 1-command local install

```bash
git clone https://github.com/throttler300/tilbit-v9.git && cd tilbit-v9 && python3 -m venv .venv && .venv/bin/pip install -e .
```

Start the MCP server (creates and seeds the local `tilbit_v9_sandbox` database, then speaks MCP JSON-RPC over stdio):

```bash
.venv/bin/python -m tilbit_v9.mcp_server --sandbox
```

Call `query_spatial_truth` with just a `bbox` (optionally any `account_id`, UUID or plain label). A brand-new account is created automatically on its first public query as a free-tier account inside the free public query cap; it gets no private storage or paid quota until it contributes verified data.

**No PostgreSQL installed?** Run the same command. If PostgreSQL is not reachable, the server prints a notice to stderr and serves `query_spatial_truth` from the same deterministic public Iowa sandbox fixtures, normalized to the same ITRF2020 ECEF coordinates and 114-bit Morton keys as the seeded database. In that fallback, `ingest_spatial_file`, `share_3d_slice`, `read_shared_slice` and `revoke_access` use the local file store described above, while `publish_exhaust`, `get_credit_status`, `get_coverage_bounties`, and `query_spatial_truth` with `lazy_hydrate_lidar=true` fail closed with a `DATABASE_REQUIRED` error saying the full local PostgreSQL 17 + PostGIS database is required. Fallback results carry `"backend": "no_database_public_fallback"`, and fallback query counts are kept in memory for that process only. When PostgreSQL is reachable, behavior is unchanged. If PostgreSQL is reachable but the requested database does not exist, the server still reports that error instead of falling back.

Note: `--sandbox` recreates the `tilbit_v9_sandbox` database on every start. Omit `--sandbox` (optionally pass `--dbname NAME`) to attach to an existing, already-migrated database without dropping it.

## MCPB bundle (GitHub release)

Each GitHub release attaches `tilbit-v9-mcp.mcpb`, an MCP Bundle of this server (listed in the official MCP Registry as `io.github.throttler300/tilbit-v9`). The bundle uses the MCPB `uv` runtime, which installs the Python dependencies from `pyproject.toml`.

The bundle is **not** zero-dependency: it still requires **Python 3.12+** (provided by `uv`). A **public query can run without PostgreSQL**: if PostgreSQL 17 is not installed or not reachable, the bundled server starts the no-database public read fallback and `query_spatial_truth` returns the 6 public sandbox layers. Private ingest, sharing, revocation, credits, bounties, exhaust publishing, and lazy LiDAR hydration still need a **local PostgreSQL 17 + PostGIS 3** database reachable by the local OS user; without it those tools fail closed with `DATABASE_REQUIRED`. PostgreSQL/PostGIS cannot be bundled and must be installed separately for those features. When PostgreSQL is reachable, on start `--sandbox` creates and seeds the local `tilbit_v9_sandbox` database.

## MCP client config (Claude Desktop / Cursor)

Use an absolute path to the cloned repo's virtualenv Python. Ready-made files are in `templates/`.

**Claude Desktop** (`claude_desktop_config.json`) and **Cursor** (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "tilbit-v9": {
      "command": "/absolute/path/to/tilbit-v9/.venv/bin/python",
      "args": ["-m", "tilbit_v9.mcp_server", "--sandbox"],
      "env": {
        "PROJ_NETWORK": "OFF",
        "TILBIT_PUBLIC_FEED_MODE": "live"
      }
    }
  }
}
```

## 4-call Python SDK quickstart

See `templates/python_agent_quickstart.py` for a runnable end-to-end version.

```python
from uuid import uuid4
from tilbit_v9.sdk import TilbitClient
from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database

recreate_database("tilbit_v9_quickstart")
conn = connect("tilbit_v9_quickstart", autocommit=True)
apply_migrations(conn)
client = TilbitClient(conn)
client.init_sandbox()

# Brand-new account ids (UUIDs or plain labels like "my-agent") are auto-provisioned
# as free tier on first use, within the free public query cap. No manual account rows.
owner_id, grantee_id, dataset_id = str(uuid4()), "partner-agent", str(uuid4())

# 1. Query public 3D spatial truth (+ lazy-hydrate USGS 3DEP LiDAR on demand)
truth = client.query_spatial_truth(bbox=(-92.82, 42.88, -92.78, 42.91),
                                   account_id=owner_id, view="drone_hazards",
                                   lazy_hydrate_lidar=True)

# 2. Ingest a proprietary job -> encrypted vis=enc; One-Toggle Exhaust publishes PII-stripped Class A truth
ingested = client.ingest_spatial_file(
    dataset_id=dataset_id, owner_account_id=owner_id,
    job_payload={"feature_type": "guy_wire", "lon_deg": -92.8005, "lat_deg": 42.8931,
                 "h_ellip_m": 308.4, "height_agl_m": 44.0,
                 "owner_name": "Redacted Farm LLC"},   # stripped before vis=pub
    publish_physical_exhaust=True)

# 3. Share an exact 3D slice with a partner
owner_secret = ingested["owner_secret"]   # returned once by the first write; keep it
grant = client.share_3d_slice(dataset_id=dataset_id, grantee_account_id=grantee_id,
                             bbox=(-92.82, 42.88, -92.78, 42.91), ttl_sec=3600,
                             owner_secret=owner_secret)
# grant["grant_read_secret"] is returned once; the grantee passes it with grant_id to read_shared_slice

# 4. Revoke access instantly (fail-closed)
client.revoke_access(dataset_id=dataset_id, grant_id=grant["grant_id"], owner_secret=owner_secret)
```

## Optional: offline vertical-datum grids (PROJ 9.4.1)

For offline `NAVD88 -> ITRF2020` height transforms, download and SHA-256 verify the official NOAA/NGS and NGA geoid grids (about 97 MB, not committed):

```bash
.venv/bin/python scripts/fetch_proj_geoids.py && .venv/bin/python scripts/verify_proj_geoids.py
```

`docker/Dockerfile.proj941` builds a pinned PROJ 9.4.1 image that bundles these grids.

## Tests

```bash
.venv/bin/pip install -e ".[test]" && .venv/bin/python -m pytest -v
```

Some tests query live US federal endpoints and need internet access. The offline geoid test needs the grids from the step above.

## Repository layout

- `src/tilbit_v9/mcp_server.py` — stdio MCP server
- `src/tilbit_v9/sdk.py` — minimal Python SDK (`TilbitClient`)
- `src/tilbit_v9/tier1/`, `src/tilbit_v9/tier2/` — kernel and structural runtime
- `migrations/` — SQL migrations applied automatically by `--sandbox`
- `templates/` — Claude Desktop, Cursor and Python agent starters
- `server.json` — MCP Registry metadata

## License

No license file is included yet. Until a license is added, all rights are reserved by the copyright holder; please open an issue before redistributing.


Public-domain Natural Earth populated places, ingested from [nvkelso/natural-earth-vector](https://github.com/nvkelso/natural-earth-vector):

https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/natural-earth-places.json

Additional openly published spatial data copied into Tilbit. Source repo and license are recorded in each file and in the catalog. This is our ingest, not an outside contributor upload.

Catalog: https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/ingested-sources.json

Natural Earth ports, public domain, from nvkelso/natural-earth-vector: https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/natural-earth-ports.json

Natural Earth airports, public domain, from nvkelso/natural-earth-vector: https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/natural-earth-airports.json

OurAirports large airports, Unlicense, from davidmegginson/ourairports-data. IATA/ICAO code fields are omitted because datasets/airport-codes flags those code-list reuse terms as unclear: https://raw.githubusercontent.com/throttler300/tilbit-v9/main/public/ourairports-large-airports.json

## Plugin command, view filters, and MCP store tools

These commands run from the repository root. `PYTHONPATH=src` makes Python load this checkout, not another installed copy.

Plugin command. It runs read, write, encrypt, share, filtered read, revoke, and the fail-closed check, and prints JSON:

```bash
PYTHONPATH=src /workspace/tilbit-v9/.venv/bin/python -m tilbit_v9.plugin_demo --view drone_hazards
```

View filters on the no-PostgreSQL public query. Each `--view` returns only that preset's layers: `drone_hazards` is `faa_airspace_obstacles` and `public_roads_utilities`; `as_applied_audit` is `public_parcels`, `usda_ssurgo_soils`, and `fema_floodplains`; `elevation_profile` is `coarse_elevation_ned`. A Chicago box also returns the copied Natural Earth and OurAirports records under `open_layers`, with each record's source file and license.

```bash
PGHOST=/nonexistent-tilbit-pg-socket PYTHONPATH=src /workspace/tilbit-v9/.venv/bin/python -m tilbit_v9.public_query --bbox -92.82 42.88 -92.78 42.91 --view drone_hazards --compact
PGHOST=/nonexistent-tilbit-pg-socket PYTHONPATH=src /workspace/tilbit-v9/.venv/bin/python -m tilbit_v9.public_query --bbox -92.82 42.88 -92.78 42.91 --view as_applied_audit --compact
PGHOST=/nonexistent-tilbit-pg-socket PYTHONPATH=src /workspace/tilbit-v9/.venv/bin/python -m tilbit_v9.public_query --bbox -92.82 42.88 -92.78 42.91 --view elevation_profile --compact
PGHOST=/nonexistent-tilbit-pg-socket PYTHONPATH=src /workspace/tilbit-v9/.venv/bin/python -m tilbit_v9.public_query --bbox -87.92 41.78 -87.55 42.00 --compact
```

MCP store tools when PostgreSQL is unreachable. This starts the stdio server and calls `ingest_spatial_file`:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ingest_spatial_file","arguments":{"dataset_id":"readme-demo","owner_account_id":"owner","job_payload":{"lon":-87.6298,"lat":41.8781,"properties":{"layer":"faa_airspace_obstacles"}}}}}' | PGHOST=/nonexistent-tilbit-pg-socket TILBIT_LOCAL_STORE=/tmp/tilbit-readme-store PYTHONPATH=src /workspace/tilbit-v9/.venv/bin/python -m tilbit_v9.mcp_server
```

The same server accepts `share_3d_slice`, `read_shared_slice`, `revoke_access`, and `query_spatial_truth` with a `view`. With PostgreSQL unreachable, credits, bounties, exhaust, and lazy LiDAR still return `DATABASE_REQUIRED`.
