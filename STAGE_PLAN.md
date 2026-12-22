# Tilbit Locked Stage Execution Plan (v2 — Amended Dec 22, 2026 4:33 PM CT)

**Date:** December 22, 2026 (America/Chicago, UTC-6)
**Approved:** Matt Rottler, 2026-12-22 3:59 PM CT (pre-approval, "Create the plan, execute the build"; final scope locked 4:17 PM CT)
**Target v1 End State:** **FREE PUBLIC LAUNCH** building a real user base of humans, developers, robots, and AI agents with `CHARGES_ENABLED = "false"` until moat is confirmed. Individual outreach messages still go through Matt.
**Enforcement:** Zero-AI `scripts/rail_check.py` + `PLAN.lock` (SHA-256) + CI merge blocker.

---

## Global Rules (Active Across Every Stage)
1. **Never deviate mid-stage.** New ideas go strictly into `PARKING_LOT.md` and are reviewed ONLY between stages.
2. **One builder per stage, one complete instruction.**
3. **Binary done-proofs only.** Exit `0` = PASS, non-zero = FAIL. Never fake or substitute test passes.
4. **Mandatory binary moat check in every stage.**
   - **Usage Sensor Gate (v2, Stages 2–7):** `python3 scripts/usage_sensor.py --require-nonzero` MUST exit `0` (non-zero outside visits, files dropped/resolves, or repeat use on `/metrics/summary`; counts only, zero PII).
5. **Hard MATT Gates (never crossed without explicit written sign-off & PLAN.lock v2+ bump):** `CHARGES_ENABLED = "true"`, any `> $0` spend, `.com`/brand purchase, individual/external outreach, or third-party code sharing.

---

## Stage 0 — Deviation Rail & Lock Bootstrap
- **Goal:** Install `PLAN.lock`, `STAGE.current`, `scripts/rail_check.py`, `.github/workflows/rail-check.yml`, and `PARKING_LOT.md` in repo root so every subsequent stage runs on enforced rails.
- **Capabilities:** Governance prerequisite.
- **File/Dir Allowlist:** `PLAN.lock`, `STAGE.current`, `PARKING_LOT.md`, `CEILING_AND_ARCHITECTURE.md`, `STAGE_PLAN.md`, `scripts/rail_check.py`, `.github/workflows/rail-check.yml`, `tests/test_rail_check.py`.
- **Binary Done-Proofs:** `python3 scripts/rail_check.py --verify-lock` exits `0`; `pytest -q` exits `0`.
- **Binary Moat Check:** `scripts/sync_contract.py --check` exits `0` and confirms `CHARGES_ENABLED = "false"` with zero private secrets in public paths.
- **Out of Scope:** Any Worker, viewer, converter, or store changes.
- **Effort:** 1 hour.

---

## Stage 1 — Future-Proof N-D Address Kernel, Axis & Frame Registry v1 + "Step Into Your Photo" Reference Lens (STARTABLE IMMEDIATELY — SHIPS LIVE)
- **Goal:** Ship `tilbit.addr/v2` (versioned self-describing N-D address with Morton-114 compact Frame-0 encoding inside), `axis.registry/v1` (time, uncertainty, scale, spectral, probability + custom axes), deterministic `N-D->3D->2D` down-projection, live DNS-style `/frames`, `/axes`, `/resolve`, `/project`, and `/aliases` (GERS) endpoints on `tilbit-v9-query`, plus "Step Into Your Photo" v1 (100% client-side EXIF + `±5–10 m` uncertainty ring + interactive terrain/building silhouette snap + local folder scanner + 1:1 API/MCP copy-button) on GitHub Pages.
- **Capabilities Delivered:** `C1, C2, C3, C4, C18, C25, C31 (v1 EXIF/snap + privacy gate), C32 (N-D addr, axis registry, down-projection)`.
- **File/Dir Allowlist:** `contract/**`, `CORE_CONTRACT.md`, `src/tilbit_v9/tier1/**`, `src/tilbit_v9/frames.py`, `scripts/sync_contract.py`, `workers/tilbit-v9-query/src/frames.js`, `workers/tilbit-v9-query/src/router.js`, `workers/tilbit-v9-query/src/constants.js`, `workers/tilbit-v9-query/src/discovery.js`, `workers/tilbit-v9-query/src/mesh.js`, `workers/tilbit-v9-query/test/**`, `docs/index.html`, `docs/styles.css`, `docs/app.js`, `docs/tilbit_math.js`, `docs/local_scanner.js`, `docs/photo_pose.js`, `docs/selection_engine.js`, `docs/live_twin.js`, `docs/openapi.json`, `docs/llms.txt`, `tests/test_contract_and_parity.py`, `tests/test_frames_v1.py`, `tests/test_viewer_docs.py`.
- **Binary Done-Proofs:**
  1. `python3 scripts/sync_contract.py --check` exits `0`.
  2. `pytest -q tests/test_contract_and_parity.py tests/test_frames_v1.py tests/test_viewer_docs.py` exits `0` — MUST include: (a) **register a new custom axis while existing addresses round-trip bit-identically unchanged**, and (b) **project `N-D -> 3D -> 2D` deterministically**.
  3. `node --test workers/tilbit-v9-query/test/parity.test.mjs` exits `0` (Py<->JS bit-exact parity across Frame 0 + Frame N + N-D down-projection).
  4. Live checks: `GET /frames` & `GET /axes` return HTTP 200; `GET /resolve?uri=tilbit://0@v1/e1/xyz:m114/...` returns HTTP 200; live viewer returns HTTP 200 containing `photo_pose.js` and `local_scanner.js` with `0` outbound photo upload calls by default.
  5. `CHARGES_ENABLED = "false"` in `wrangler.toml`.
- **Binary Moat Check (Moat 1 — DNS-Style Registry Immutability):** `POST /frames` with a mutated `method_hash` on an existing `frame_id@ver` returns HTTP 409/422; `GET /resolve` returns signed `registry_authority`, `method_hash`, and `content_sha256`.
- **Out of Scope:** Scenario branches & link graph writes (Stage 2), LAS/LAZ/3DGS binary conversion (Stage 3), automated VPS & live WS sync (Stage 4), charges/outreach (Stage 8).
- **Effort:** 1–2 days.

---

## Stage 1L — Free Public Launch & Zero-AI Usage Sensor (ADDED IN PLAN.lock v2)
- **Goal:** Ship a public landing/README pointing to the live viewer, the <30-second try-it flow for "Step Into Your Photo", and keep machine discovery (`llms.txt`, `openapi.json`, `/.well-known/tilbit.json`, `/mcp`) current. Operate the zero-AI usage sensor (`scripts/usage_sensor.py`) reading Worker `/metrics/summary` (outside visits, files dropped/resolves, repeat use — counts only, zero PII, users' data stays private). No outreach, no spend, `CHARGES_ENABLED = "false"`.
- **Capabilities Delivered:** Free public launch readiness + privacy-preserving usage telemetry sensor gating Stages 2–7.
- **File/Dir Allowlist:** `README.md`, `docs/index.html`, `docs/styles.css`, `docs/app.js`, `docs/llms.txt`, `docs/openapi.json`, `scripts/usage_sensor.py`, `tests/test_viewer_docs.py`, `tests/test_rail_check.py`.
- **Binary Done-Proofs:**
  1. `python3 scripts/usage_sensor.py --json` exits `0` (reports real counts from `/metrics/summary`, `pii_logged == false`).
  2. Live viewer (`https://throttler300.github.io/tilbit-v9/`), `/llms.txt`, `/openapi.json`, `/.well-known/tilbit.json`, and `/mcp` return HTTP 200.
  3. `CHARGES_ENABLED = "false"` in `wrangler.toml`.
- **Out of Scope:** Individual outreach, any spending, charges, or Stage 2+ engine writes.
- **Effort:** 0.5 day.

---

## Stage 2 — Cross-Frame Link Graph & Scenario Branches (Fork / Diff / Merge)
- **Goal:** Launch the persistent Cross-Frame Link Graph (`/links`) and Git-style Scenario Branches (`/branches` fork, diff, merge, discard) on `K3` + `K4` so unrelated sources attach to Frame 0 volumes and users/agents can fork, compare, and merge future/what-if states without mutating `main`.
- **Capabilities Delivered:** `C5, C13, C14, C19, C32 (scenario branches)`.
- **File/Dir Allowlist:** `workers/tilbit-v9-query/src/links.js`, `workers/tilbit-v9-query/src/branches.js`, `workers/tilbit-v9-query/src/router.js`, `workers/tilbit-v9-query/src/mesh.js`, `workers/tilbit-v9-query/wrangler.toml`, `src/tilbit_v9/links.py`, `src/tilbit_v9/branches.py`, `docs/app.js`, `docs/index.html`, `docs/styles.css`, `tests/test_links_and_branches_v1.py`, `contract/**`.
- **Binary Done-Proofs:**
  1. `pytest -q tests/test_links_and_branches_v1.py` exits `0`.
  2. **Hard Binary Test:** `branch` -> mutate observation on branch -> `diff` against `main` (confirm `main` untouched) -> `merge` into `main` (or `discard`) deterministically.
  3. Live `POST /links` + `GET /links?uri=...&depth=2` traverses `Frame N <-> Frame 0` bidirectionally (HTTP 200).
- **Binary Moat Check (Moat 2 — Compounding Link Graph):** Persisted cross-frame edge count increments across requests and rejects dangling/unregistered frame URIs (HTTP 422).
- **Out of Scope:** Point-cloud/3DGS conversion (Stage 3), live robot WS/VPS (Stage 4), simulations (Stage 7).
- **Effort:** 2–3 days.

---

## Stage 3 — Universal 2D<->3D<->N-D Deterministic Converter & Open-Standards Bridge
- **Goal:** Deliver bit-exact, round-trip deterministic conversion across GeoJSON, GeoParquet 1.1, LAS/LAZ, 3D Tiles 1.1 / 3DGS tile metadata, glTF/IFC, OGC MUDDI, Overture GERS, and CSV/GPX/KML via `POST /convert` and CLI/SDK.
- **Capabilities Delivered:** `C6, C7, C28`.
- **File/Dir Allowlist:** `src/tilbit_v9/converters/**`, `workers/tilbit-v9-query/src/envelope.js`, `workers/tilbit-v9-query/src/converters/**`, `workers/tilbit-v9-query/src/router.js`, `contract/golden_conversions/**`, `tests/test_converters_v1.py`.
- **Binary Done-Proofs:** `pytest -q tests/test_converters_v1.py` exits `0`; round-trip parity (A->Tilbit->B->Tilbit) achieves `<= 0.1 mm` ECEF drift and 100% N-D attribute preservation.
- **Binary Moat Check (Moat 1 + Moat 5):** Every converted output embeds canonical `tilbit://` URIs and signed `transform_link` referencing Tilbit's registry.
- **Out of Scope:** Live WS streams & VPS (Stage 4), volumetric rights (Stage 5), `/ask` compiler (Stage 6).
- **Effort:** 2–3 days.

---

## Stage 4 — Live Sync, Watch/Alerts, Positioning Service (VPS), 4D History & Trust-Weighted Fusion
- **Goal:** Ship authenticated machine/human write-in (`POST /observe`), WebSocket/SSE/ROS 2 delta streams + webhook spatial alerts (`POST /watch`), automated Positioning Service (`POST /vps/refine` collapsing ±5–10 m photo EXIF to exact 6-DoF pose), immutable 4D history + RFC 6962 Merkle proofs, and trust-weighted multi-observer fusion.
- **Capabilities Delivered:** `C8, C9, C10, C15, C27, C31 (v2 automated VPS)`.
- **File/Dir Allowlist:** `workers/tilbit-v9-query/src/observe.js`, `workers/tilbit-v9-query/src/fusion.js`, `workers/tilbit-v9-query/src/vps.js`, `workers/tilbit-v9-query/src/watch.js`, `workers/tilbit-v9-query/src/merkle.js`, `workers/tilbit-v9-query/src/router.js`, `src/tilbit_v9/observe.py`, `src/tilbit_v9/ros2_bridge.py`, `docs/live_twin.js`, `docs/photo_pose.js`, `docs/app.js`, `docs/index.html`, `tests/test_observe_fusion_v1.py`.
- **Binary Done-Proofs:** `pytest -q tests/test_observe_fusion_v1.py` exits `0`; live `POST /observe` + `GET /history` returns valid RFC 6962 Merkle proof; conflict fixture (phone GPS vs RTK LiDAR) deterministically fuses RTK; watch subscriber receives live delta.
- **Binary Moat Check (Moat 3 + Moat 4):** Bit-flipping any stored observation fails RFC 6962 Merkle verification; multi-observer fusion weights higher-provenance sensors deterministically.
- **Out of Scope:** Volumetric airspace claims (Stage 5), NL `/ask` (Stage 6), simulations (Stage 7).
- **Effort:** 3–4 days.

---

## Stage 5 — Volumetric Rights, Anti-Stalking Enforcement, Forget/Revocation & Security Hardening
- **Goal:** Enforce distinct volumetric claims (surface/subsurface/structure/ASTM F3548 4D airspace), structural anti-stalking guards (no person-identity queries, EXIF PII strip, opt-in jitter), `vis=enc` portable shares, forget/crypto-erasure, and `<5,000 ms` global `RevocationWitness` checks across all endpoints.
- **Capabilities Delivered:** `C11, C12, C20, C31 (full anti-stalking & revocation)`.
- **File/Dir Allowlist:** `workers/tilbit-v9-query/src/claims.js`, `workers/tilbit-v9-query/src/revocation_witness.js`, `workers/tilbit-v9-query/src/security.js`, `workers/tilbit-v9-query/src/router.js`, `src/tilbit_v9/tier1/crypto.py`, `src/tilbit_v9/claims.py`, `tests/test_volumetric_rights_v1.py`.
- **Binary Done-Proofs:** `pytest -q tests/test_volumetric_rights_v1.py` exits `0`; surface claim attempting FAA airspace fails (403); person-tracking query fails (403/422); public queries return `0` `vis=enc` or non-opted-in photos.
- **Binary Moat Check (Moat 4):** Live automated test revokes a share/corridor via `POST /witness/revoke` and proves global rejection across all endpoints in `<5,000 ms`.
- **Out of Scope:** NL `/ask` (Stage 6), simulations & plug-ins (Stage 7), billing activation (Stage 8).
- **Effort:** 2–3 days.

---

## Stage 6 — Deterministic NL Spatial Compiler (`/ask`), Full Agent MCP/A2A Surface & Free-Tier Metering
- **Goal:** Ship `POST /ask` (plain-English -> deterministic API/MCP call + 3D selection), complete 1:1 read-write Remote MCP (`/mcp`), A2A card, webhooks, idempotent free-tier usage metering (`K11`, `CHARGES_ENABLED = "false"`), and abuse/rate limits (`K12`).
- **Capabilities Delivered:** `C16, C17, C21, C29, C30`.
- **File/Dir Allowlist:** `workers/tilbit-v9-query/src/ask.js`, `workers/tilbit-v9-query/src/mesh.js`, `workers/tilbit-v9-query/src/metering.js`, `workers/tilbit-v9-query/src/discovery.js`, `workers/tilbit-v9-query/src/router.js`, `docs/app.js`, `docs/index.html`, `docs/openapi.json`, `docs/llms.txt`, `server.json`, `tests/test_ask_and_mcp_v1.py`.
- **Binary Done-Proofs:** `pytest -q tests/test_ask_and_mcp_v1.py` exits `0`; 5 canonical `/ask` queries emit replayable API calls whose direct execution yields byte-identical feature IDs; metering records usage idempotently with `$0` billed.
- **Binary Moat Check (Moat 5):** 100% of `/ask` and `/mcp` outputs emit resolvable `tilbit://` URIs pinned to Tilbit's authoritative registry; zero ungrounded coordinates.
- **Out of Scope:** Simulation plug-in host (Stage 7), paid billing/outreach (Stage 8).
- **Effort:** 2–3 days.

---

## Stage 7 — Simulation Engine (Plug-In Host), Reference Navigation Plug-In, Offline PWA & Free Public Launch Readiness
- **Goal:** Ship `K13` Simulation Engine as a sandboxed plug-in host (flood, line-of-sight, shadow, MUDDI dig-conflict, what-if on scenario branches), ship the **Navigation / Routing reference plug-in** on top of `K6` Query + `K5` Claims + `K10` Plugin Manifest, ship offline-first PWA cache, and complete **v1 FREE PUBLIC LAUNCH** readiness (all live endpoints green, docs/SDKs/MCP published, `CHARGES_ENABLED = "false"`).
- **Capabilities Delivered:** `C22, C23, C24, C26`.
- **File/Dir Allowlist:** `workers/tilbit-v9-query/src/simulate.js`, `workers/tilbit-v9-query/src/plugins.js`, `workers/tilbit-v9-query/src/router.js`, `src/tilbit_v9/plugin_sdk/**`, `plugins/nav_reference/**`, `docs/sw.js`, `docs/manifest.webmanifest`, `docs/app.js`, `docs/index.html`, `tests/test_simulate_and_plugins_v1.py`.
- **Binary Done-Proofs:** `pytest -q tests/test_simulate_and_plugins_v1.py` exits `0`; dig-conflict/flood/LOS fixtures return deterministic `conflict=true` on a scenario branch without mutating `main`; Navigation reference plug-in computes route using only `K6`+`K5`; offline PWA caches & syncs cleanly; live Free Public Launch smoke suite exits `0` with `CHARGES_ENABLED = "false"`.
- **Binary Moat Check (Moat 1 + Moat 4):** Third-party/reference plug-ins resolve frames & links exclusively via Tilbit's registry and fail closed when attempting unauthorized `vis=enc` key access.
- **Out of Scope:** Flipping `CHARGES_ENABLED = "true"`, spending `> $0`, `.com` purchase, or individual outreach (Stage 8 — MATT-Gated).
- **Effort:** 3–4 days.

---

## Stage 8 — MATT-GATED Commercialization, Billing Switch & Outreach (Post-Moat Confirmation)
- **Goal:** Flip billing switch and activate paid/brand/outreach gates ONLY after the free public launch confirms moat traction AND Matt Rottler signs off in writing on each individual gate (bumping `PLAN.lock` to `v2+`).
- **Explicit MATT Gates (ALL LOCKED OFF BY DEFAULT):**
  - `GATE-CHARGES`: Flip `CHARGES_ENABLED = "true"` after moat confirmation.
  - `GATE-BRAND`: Domain (`.com`) purchase & brand activation.
  - `GATE-OUTREACH`: Any individual outreach message, PR, or partner email (all individual outreach messages go through Matt).
  - `GATE-SPEND`: Any expenditure `> $0`.
  - `GATE-SHARE`: Any third-party sharing of `tilbit-core` code or audit packets.
