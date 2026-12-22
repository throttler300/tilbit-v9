# Tilbit Core Contract (v0.2.0 — Locked)

## Purpose & Dual-Leveraged Usefulness Mandate
Tilbit is a brand-neutral, self-describing 3D spatial storage gateway and portable encrypted share kernel. Its top-level objective is to maximize **broadest real-world usefulness to the most people AND to the high-reach platforms, apps, AI assistants/agents, GIS/mapping clients, and everyday services used by most people** — via zero-SDK-lock-in drop-in standards (`application/geo+json`, OGC-style `bbox=`, OpenAPI 3.1, `/llms.txt`, MCP, CORS, `Cache-Control`, predictable JSON error contracts, and `/point` + `summary`).

Tilbit does **not** build, bundle, or promote owned vertical applications (no domain-locked SaaS, no industry-specific vertical offers). Every vertical, app, or agent plugs into the same universal core.

## The 7 Core Primitives
1. **Place in Canonical 3D Space:** Store and index spatial entities in ITRF2020 / ECEF coordinates with deterministic Morton-114 spatial keys.
2. **Read & Filter by Point or Area:** Serve unauthenticated, zero-install public reads over `GET /point` and `GET /area` with dynamic edge filtering (`layers`, `user_id`, `include_fields`, `exclude_fields`, `max_records`, `include_ecef`, `format=json|geojson`).
3. **Write:** Accept verified local, SDK, CLI, and MCP writes without requiring a share, an organization account, or a vertical workflow.
4. **Encrypt (`vis=enc`):** Encrypt private spatial records at rest and in transit with caller-controlled keys; `vis=enc` data never appears in public queries by default.
5. **Portable Share:** Mint self-contained, cryptographically verifiable encrypted slices transferable across machines and platforms without central lock-in.
6. **Off-Host Revoke (<5s):** Enforce sticky, replay-resistant, rollback-resistant revocation via an off-host Ed25519-signed witness (`RevocationWitness` Durable Object) with <5,000 ms global propagation.
7. **Record Source & License:** Preserve verifiable `source` and `license` provenance on every public layer, contributed record, and GeoJSON/JSON response.

## Piecewise Adoption Guarantee
Users and agents can adopt each layer independently without adopting the rest:
- **L1 (Read):** Public `/point` and `/area` reads require zero auth, zero install, and zero payment.
- **L2 (Write):** Local/SDK/MCP writes work without sharing or encrypting.
- **L3 (Encrypt / Share / Revoke):** Encryption, portable sharing, and off-host revocation operate independently and compose cleanly.

## Contribution Integrity & Anti-Gaming
- New verified public records earn contribution credit and become queryable with `source` and `license`.
- Duplicate or recopied public records (matched by canonical spatial/source hash) earn `0` credit.
- Private `vis=enc` records never leak into public query surfaces.

## Free-Public / Metered-Live Separation
- Public `/point` and `/area` reads are permanently `$0` with no authentication or payment wall.
- Metered live tiers, contributor royalty accounting, and x402/Stripe 402 metadata run in dry-run mode (`CHARGES_ENABLED=false`) until explicit owner authorization.


## Stage 1 N-D Address Kernel (`tilbit.addr/v2`), Axis Registry (`axis.registry/v1`) & Frame Registry (`frame.manifest/v1`)
- **Versioned Self-Describing URI:** `tilbit://<frame_id>@<frame_ver>/e<enc_ver>/<axis_set>/<per_axis_keys>[#<branch_id>]`
- **Frame 0 (Earth Anchor):** `tilbit://0@v1/e1/xyz:m114/<morton114>` preserves Morton-114 (0.1 mm ITRF2020/ECEF) inside the versioned N-D envelope.
- **Extensible Axis Registry (`axis.registry/v1`):** Built-in axes `xyz:m114`, `xy:2d`, `t:us`, `u:mm`, `sc:lod`, `sp:nm`, `p:prob` plus custom axes. Registering a new axis NEVER alters existing addresses.
- **Deterministic Down-Projection (`N-D -> 3D -> 2D`):** Every registered axis declares deterministic `down_project_3d` and `down_project_2d` rules so legacy 3D/2D clients never break.
- **Immutable Frame Versions (Moat 1):** Mutating `method_hash` on an existing `frame_id@ver` is rejected with HTTP 409; re-projections require a new version with `parent_version` and `transform_link` (HTTP 422 otherwise).
