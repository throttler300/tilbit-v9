# Tilbit Ceiling, Multi-Frame N-D Architecture & Moat Specification (v1 — LOCKED)

**Date:** December 22, 2026 (America/Chicago, UTC-6)
**Owner:** Matt Rottler
**Status:** LOCKED (Pre-approved 2026-12-22 3:59 PM CT — "Create the plan, execute the build"; final positioning & architecture locked 4:17 PM CT)
**Binding Guardrails:** $0 spend · `CHARGES_ENABLED = "false"` (free public launch; billing switch stays OFF until moat is confirmed) · Individual outreach goes through Matt · Zero third-party code sharing · Never fake test passes · Binary done-proofs · Zero-AI drift rail enforced in CI.

---

## 1. The North Star & Positioning (Top of the Ceiling)

**Tilbit is the spatial BACKBONE for other systems — AR makers, humanoid robots, drones, apps, and AI agents — not a consumer AR app.**

It is a new way of seeing reality: a neutral, primitive-driven spatial substrate that gives spatial understanding to everyone. Any data tied to a real-world point (or registered frame) can be **viewed, stored, read, written, shared, edited, compared, and visualized** next to unrelated sources. Every participant (human or machine) both adds their opt-in view and receives back the combined, provenance-verified reality. Because Tilbit is built from neutral primitives rather than locked vertical apps, the user base decides the direction.

### Core Architectural Pillars
1. **ONE Engine, Many Frames:**
   - **Frame 0 = Earth (Anchor Frame):** Physically fixed 3D/4D space in ITRF2020/ECEF.
   - **Frame N = Registered Spaces:** Knowledge graphs, semantic embeddings, CAD/BIM schematics, robot SLAM local maps, indoor grids, and arbitrary N-D datasets. Each frame is pinned to its exact `projection_model_version` + `method_hash` so addresses stay deterministic within a frame. Re-projections mint a new frame version (`frame_id@v2`) with a signed `transform_link`, never silent moves.
   - **Explicit Ruling on Non-Geographic Spaces:** **INCLUDED** as isolated, version-pinned registered frames linked to Frame 0 via the Cross-Frame Link Graph (never mixed into Frame 0 coordinates).
2. **Future-Proof Versioned N-D Address & Axis Registry (Hard Requirement):**
   - Morton-114 has a fixed 114-bit budget and therefore **cannot** be the universal address.
   - Universal self-describing address grammar (`tilbit.addr/v2`):
     `tilbit://<frame_id>@<frame_ver>/e<enc_ver>/<axis_set>/<per_axis_keys>[#<branch_id>]`
   - **Morton-114 stays inside as the compact Frame-0 3D encoding:** e.g. `tilbit://0@v1/e1/xyz:m114/<morton114_hex>`.
   - **Axis Registry (`axis.registry/v1`):** Built-in axes (`xyz:m114`, `t:us` time, `u:mm` uncertainty, `sc:lod` scale, `sp:nm` spectral, `p:prob` probability) plus custom registered axes. **Adding a new axis NEVER changes existing addresses.**
   - **Deterministic Down-Projection (`N-D -> 3D -> 2D`):** Every registered axis declares a canonical drop/slice/aggregate rule so 2D and 3D clients NEVER break when reading N-D addresses.
3. **Scenario Branches (`#<branch_id>`):**
   - Git-style forked world states (`main` = reality; `branch/<id>` = futures, dig plans, what-if simulations) that are comparable (`diff`) against reality, mergeable, or discardable without mutating `main`.

---

## 2. Late-2026 State-of-the-Art Grounding (First Principles)

| Domain (Late 2026 SOTA) | What Exists Today | Structural Gap Tilbit Exploits as the Backbone |
|---|---|---|
| **3D Tiles & Radiance Fields** | Cesium 3D Tiles 1.1 + hierarchical 3D Gaussian Splatting (3DGS), Google Photorealistic 3D Tiles, Esri ArcGIS 3DGS/I3S | Static/read-only visual silos with no universal N-D address, no scenario branches, no cross-frame link graph, and no shared writable provenance layer. |
| **Visual Positioning & Spatial Models** | Niantic Spatial VPS 2.0 & LGM (30B+ AR frames); World Labs (Atlas/Martel) | Proprietary closed consumer/AR silos. No neutral open backbone for robots, drones, subsurface, or knowledge frames; no user-controlled `vis=enc` or `<5s` off-host revocation. |
| **Global Entity & Open Standards** | Overture Maps GERS, OGC 3D GeoVolumes, OGC MUDDI (underground), GeoParquet 1.1, DGGS (H3/S2) | H3/S2 are 2D surface grids; GERS is 2D-centric surface features. None provide an extensible N-D axis registry + 3D volumetric addressing + scenario branching. Tilbit aliases GERS/OGC into Frame 0. |
| **AI Agent Spatial Protocols** | Google Maps Grounding Lite MCP, Esri ArcGIS MCP, Sparkgeo geo-MCP, Google Earth AI | Read-only wrappers over commercial 2D maps. Agents lack a read-write 4D/N-D shared world backbone with deterministic citations, cross-frame links, and scenario branches. |
| **Multi-Robot SLAM & Drone UTM** | ROS 2 collaborative SLAM (HAMMER, SGM-SLAM, Swarm-SLAM, OpenVDB), FAA UTM (2.2M+ flights, ASTM F3548, Part 108 BVLOS) | Robots and drones lack a vendor-neutral, trust-weighted 4D world backbone with deterministic local-SLAM-to-Frame-0 transforms and revocable volumetric corridor leases. |

---

## 3. Where This Departs From Prior Thinking and Why

1. **From "3D GIS Viewer / Consumer App" -> "Neutral Spatial Backbone for Humans, Robots, AR & Agents":** Prior work centered on a standalone browser viewer over public federal datasets. Public data wrappers have zero moat. Tilbit is now positioned as the neutral infrastructure backbone (TCP/IP + DNS + Git of physical and conceptual space) whose v1 culminates in a **FREE PUBLIC LAUNCH** with charges OFF until the moat is confirmed.
2. **From "Morton-114 as Universal Address" -> "Versioned Self-Describing N-D Address + Axis Registry + Scenario Branches":** Fixed 114-bit keys cannot absorb future dimensions (time, uncertainty, spectral, probability, custom axes). Morton-114 remains the ultra-compact Frame-0 3D encoding inside `tilbit.addr/v2`, with deterministic `N-D -> 3D -> 2D` down-projection so legacy clients never break.
3. **From "Earth-Only" -> "ONE Engine, Many Frames":** Frame 0 (Earth) anchors reality; Frame N (knowledge, embeddings, CAD, robot SLAM) attaches via version-pinned manifests and typed cross-frame links.
4. **Lead User Entry Point Evaluation — "Step Into Your Photo" WINS as Reference Demo #1 on the Backbone:**
   - *Why it wins:* Almost nobody has `.las` or `.geojson` files handy; everyone has geotagged photos. Dropping a photo to land at its 3D viewpoint — then inspecting subsurface, ownership, time history, and linked frames — proves the backbone in <10 seconds.
   - *Honest technical constraint:* Phone EXIF GPS is ±5–10 m and heading is often missing. Stage 1 ships 100% client-side EXIF + uncertainty ring + interactive terrain/building silhouette snap (zero upload); Stage 4 adds automated Positioning Service (`K9`) VPS pose refinement.
   - *Anti-stalking & privacy invariants:* Private photos stay 100% on-device by default (`0` outbound bytes); other people's content is opt-in only; no person-identity indexing or reverse-tracking; EXIF PII stripped on opt-in publish; `<5s` off-host revocation.
5. **Existing Asset Triage:**
   - **KEEP:** `Morton-114`/`ITRF2020 ECEF` (`geodesy.py`, `tilbit_math.js`), `golden_vectors.json`, `tilbit.envelope/v1`, `RevocationWitness` DO (`<5s` Ed25519), `vis=enc` crypto, modular `tilbit-v9-query` Worker, Remote MCP `/mcp`, `/llms.txt`, OpenAPI 3.1, `docs/local_scanner.js`, public (`tilbit-v9`) vs private (`tilbit-core`) split.
   - **REPURPOSE:** `docs/` viewer (`viewer3d.js`, `xray_engine.js`, `selection_engine.js`, `live_twin.js`) -> Reference Render SDK demo ("Reality Lens") proving the backbone APIs.
   - **DISCARD:** Hardcoded demo-only state as product core, Sky Ag vertical coupling, orphaned custom binary codecs (purged in `3a321ee`), unversioned static filter JSONs.

---

## 4. Systematic Ceiling Derivation & Stop Rule Proof

### 4.1 Five-Axis Cross-Product & Standards Analogy
- **Inputs (9):** Photos/EXIF/video; 2D vectors (GeoJSON/Shapefile/GERS); 3D/4D point clouds & splats (LAS/LAZ/3DGS/NeRF); 3D meshes/CAD/BIM (glTF/3D Tiles 1.1/I3S/IFC/OpenUSD); rasters/fields (COG/DEM/OpenVDB); live robot/drone streams (ROS 2/LiDAR/Remote ID); subsurface (MUDDI/boreholes); knowledge/docs/embeddings; rights/corridors (parcels/ASTM F3548).
- **Actors (6):** Non-technical human; app/AR developer; autonomous robot/humanoid; drone/UTM operator; AI agent/foundation model; institution/regulator.
- **Operations (17 Verbs):** view, store, read, write, share, edit, compare, visualize, locate (pose), find/discover, link, watch/subscribe & alert, claim/reserve, verify/attest, simulate/predict, navigate/route (reference plug-in), forget (deletion & revocation).
- **Time & Branch Scales (4):** Historical; Live; Predictive; Scenario Branches (fork/diff/merge).
- **Space Layers (7):** Subsurface; Surface/Parcel; Structures/Indoor; Water/Bathymetry; Airspace; Orbit; Registered Non-Geographic Frames.
- **Standards Analogy:** TCP/IP (tiny open waist: `tilbit.addr/v2` + `frame.manifest/v1` + `tilbit.envelope/v1`), DNS (authoritative frame/axis/URI registry), Git (content-addressed immutable history + scenario branches + transform links), HTTP (stateless, self-describing, zero-lock-in).

### 4.2 Stop Rule Execution
- **Pass 1 (Cross-Product + Standards Analogy):** 24 capability classes (`C1`–`C24`).
- **Pass 2 (6 Adversarial Passes — Copycat, Google/Niantic/Esri, AI Agent, Farmer, City Engineer, Drone UTM + Photo Entry + Extensible N-D/Branching):** Added 8 capability classes (`C25`–`C32`).
- **Pass 3 (Independent Audit — Copycat + Regulator + Embodied AI):** Added **0** new capability classes.
- **Pass 4 (Independent Audit — Multi-Frame Knowledge & Backbone Economics):** Added **0** new capability classes.
- **Result:** Stop rule met. **Ceiling LOCKED at 32 capabilities (`C1`–`C32`).**

### 4.3 The 32 Ceiling Capabilities (`C1`–`C32`)

| ID | Capability Class | What Becomes Possible |
|---|---|---|
| **C1** | Frame 0 3D Compact Addressing (ITRF2020/ECEF + Morton-114) | Any physical point/volume from Earth's core to orbit gets a compact 0.1 mm integer key inside the universal address. |
| **C2** | Multi-Frame Registration (`frame.manifest/v1`) | Any knowledge graph, embedding space, CAD schematic, or robot SLAM map gets a version-pinned frame on the same engine. |
| **C3** | Immutable Re-Projection & Signed `transform_link` Chains | Upgrading a datum, embedding model, or SLAM calibration never breaks old addresses; history resolves cleanly across versions. |
| **C4** | DNS-Style Authoritative `tilbit://` URI Resolution | Apps, robots, and agents resolve any `tilbit://` URI globally with cryptographic verification. |
| **C5** | Typed Cross-Frame Link Graph | Contracts, yield logs, maintenance tickets, and sensor feeds link directly to physical parcels, pipes, rooms, or volumes. |
| **C6** | Lossless Deterministic 2D<->3D<->N-D Conversion | Drop in GeoJSON, Shapefile, GeoParquet 1.1, LAS/LAZ, glTF, IFC, CSV, GPX, KML, or JSON and convert any-to-any deterministically. |
| **C7** | Zero-Loss N-D Attribute & Sensor Passthrough | Arbitrary domain attributes, spectra, embeddings, and telemetry ride inside `tilbit.envelope/v1` without schema lock-in. |
| **C8** | Authenticated Live Machine & Human Write-In | Drones, humanoids, phones, and AI agents push live observations directly to `tilbit://` addresses and see the twin update live. |
| **C9** | Immutable 4D Time-Versioning & History Scrubbing | Every address keeps its complete temporal history so any user can scrub backward/forward to see what changed, when, and by whom. |
| **C10** | Tamper-Evident Provenance & RFC 6962 Merkle Proofs | Every observation and link carries `content_sha256`, sensor grade, accuracy, license, and an independently verifiable Merkle proof. |
| **C11** | Volumetric Rights & Layer Separation (Surface/Subsurface/Airspace) | Dirt + gravity-held structures, subsurface utilities, and FAA airspace are distinct claimable volumes with independent permissions. |
| **C12** | Caller-Controlled Encryption (`vis=enc`), Portable Shares, Forget & `<5s` Revocation | Share sensitive slices anywhere without central lock-in and delete/revoke access globally in under 5 seconds via Ed25519 `RevocationWitness`. |
| **C13** | Spatial-Relational Graph Traversal | Query across physical proximity AND logical links in one hop across unrelated data sources. |
| **C14** | Multi-Frame Knowledge & Document Indexing | Drop contracts, logs, or records onto a place or concept and visually understand how everything connects in space. |
| **C15** | Live Delta Sync, Watch/Subscribe & Spatial Alerts (WS/SSE/ROS 2/Webhooks) | Sub-second twin updates and threshold/geofence alerts stream to browsers, apps, webhooks, and robot fleets simultaneously. |
| **C16** | Unified Spatial, Temporal & Semantic Query Engine | Filter any frame, branch, or volume by point, bbox, 3D polyhedron, time window, axis range, or semantic link via zero-install HTTP. |
| **C17** | Developer & Agent Protocol Surface (API, SDKs, Remote MCP, A2A, Webhooks, Plugin Manifest) | Developers and AI agents discover Tilbit automatically and execute every verb with zero custom glue. |
| **C18** | Streaming Tiles & Render SDK (Web, Phone, AR, Robots) | Any third-party app, AR headset, robot console, or reference web viewer renders 3D Tiles 1.1/3DGS + volumetric parcels over the same backbone. |
| **C19** | Multi-Participant Shared Sessions, Compare & Edit | Multiple humans and AI agents view, compare unrelated sources side-by-side, edit, and annotate the exact same 4D scene together. |
| **C20** | 4D Drone/UTM Airspace Corridor Claims (ASTM F3548 / Part 108) | Autonomous drones claim, verify, and revoke 4D volumetric flight corridors with live obstacle/terrain awareness. |
| **C21** | Zero-Hallucination Agent Spatial Memory | Agents store and recall grounded observations pinned to `tilbit://` URIs so spatial claims are always auditable against reality. |
| **C22** | Subsurface & Dig-Conflict Simulation (Plug-In Host) | Simulate any excavation volume against MUDDI underground utilities, drainage tiles, geology, and easements on a scenario branch. |
| **C23** | Physical Environment Simulation (Flood, Line-of-Sight, Shadow, RF, What-If) | Run deterministic simulations as sandboxed plug-ins directly over live or branched twin state. |
| **C24** | Navigation & Routing (Reference Plug-In on Query + Claims) | Compute 3D/4D paths for robots, drones, or humans as a reference plug-in over `K6` Query and `K5` Claims without bloating the core. |
| **C25** | 100% Client-Side Local Folder Discovery (Zero-Upload Privacy Gate) | Explore local folders of photos/farm/CAD/GIS files in 3D with zero bytes leaving the device unless explicitly opted in. |
| **C26** | Offline-First Field Sync & Edge Cache | Field operators and robots operate offline in zero-signal areas and sync deterministic deltas on reconnect. |
| **C27** | Trust-Weighted Multi-Observer Fusion & Conflict Resolution | Conflicting scans from phones, RTK drones, LiDAR robots, and satellites merge deterministically by sensor grade and provenance. |
| **C28** | Interop Bridge (3D Tiles 1.1/3DGS, Overture GERS, GeoParquet 1.1, OGC GeoVolumes/MUDDI) | Import and export winning open standards without vendor lock-in. |
| **C29** | Plain-English Deterministic Spatial Compiler (`/ask`) | Ask natural-language questions and receive a 3D selection PLUS the exact replayable API/MCP call. |
| **C30** | Accounts, Metering (Free Launch, Billing Switch OFF) & Abuse Limits | Free public launch builds a user base with zero friction while idempotent metering and abuse limits protect the backbone; billing flips only on Matt approval. |
| **C31** | Positioning Service & "Step Into Your Photo" (EXIF + Visual Pose + Anti-Stalking) | Drop a photo or sensor feed to resolve exact 6-DoF pose in the twin, scrub time, and inspect linked frames — private on-device by default, opt-in only, structurally anti-stalking. |
| **C32** | Versioned Self-Describing N-D Address, Axis Registry, Deterministic Down-Projection & Scenario Branches | Add future dimensions (time, uncertainty, scale, spectral, probability, custom) without breaking existing addresses; project N-D->3D->2D deterministically; fork/diff/merge scenario branches. |

---

## 5. Five-Layer Structural Moat Architecture

1. **Moat 1 — Master DNS-Style Frame, Axis & Address Registry (`tilbit://` Authority):** Open MIT protocol (`tilbit-v9`) drives universal adoption while authoritative frame/axis registration, version resolution, and GERS/OGC alias resolution anchor on Tilbit's private registry (`tilbit-core`).
2. **Moat 2 — Cross-Frame Link Graph (Network Effect):** Every link between unrelated sources (`contract <-> parcel`, `photo <-> underground pipe`, `robot SLAM <-> Frame 0`) compounds utility; a copier starts with zero links.
3. **Moat 3 — Contributed Multi-Observer Fusion Graph:** Opt-in human, photo, drone, and robot observations fuse into an ever-sharper reality; every contributor improves the twin for every consumer.
4. **Moat 4 — Cryptographic Trust, Rights, Anti-Stalking & Off-Host Revocation:** Ed25519 attestations, volumetric claims, `vis=enc` shares, `<5s` `RevocationWitness` DO, and RFC 6962 tamper-evident history.
5. **Moat 5 — Deterministic Transform Continuity & Agent/Developer Default Distribution:** Signed `transform_link` chains + default MCP/A2A/OpenAPI backbone make Tilbit the permanent citation & memory layer for AI agents and autonomous machines.

---

## 6. Minimal Complete 13-Component Architecture (`K1`–`K13`)

| ID | Component | Repo | Purpose | Interfaces (In -> Out) | Unbreakable Invariants | Binary Acceptance Test | Deps |
|---|---|---|---|---|---|---|---|
| **K1** | **Address Kernel, Axis Registry & Frame Registry** | `tilbit-v9` (MIT Kernel) + `tilbit-core` (Registry) | Versioned self-describing N-D address (`tilbit.addr/v2` with Morton-114 inside for Frame 0), Axis Registry, DNS-style Frame Registry, deterministic `N-D->3D->2D` down-projection | `(frame,ver,axes,keys,branch)` <-> `tilbit:// URI`; `POST /frames`, `POST /axes`, `GET /resolve`, `GET /project` | Adding a new axis NEVER alters old addresses; `N-D->3D->2D` down-projection is deterministic; registered `frame@ver` is immutable; Py<->JS bit-exact parity | Register new axis while old addresses round-trip unchanged; N-D->3D->2D deterministic parity exits 0; mutated frame hash returns 409/422 | None |
| **K2** | **Universal Import / Export & Converter** | `tilbit-v9` (SDK) + `tilbit-core` (API) | Lossless 2D<->3D<->N-D conversion (EXIF, GeoJSON, GeoParquet 1.1, LAS/LAZ, 3D Tiles 1.1/3DGS, glTF/IFC, MUDDI, GERS, ROS 2, CSV/GPX/KML) | `POST /convert` / CLI -> `tilbit.envelope/v1` or target format | Identical input bytes produce identical `content_sha256` & <=0.1 mm geometric drift; N-D attributes preserved | Round-trip test matrix exits 0 with identical `content_sha256` | K1 |
| **K3** | **Observation Store, Versioning, Scenario Branches & Provenance** | `tilbit-core` (Private) | Append-only 4D observation store, Git-style scenario branches (`fork`/`diff`/`merge`/`discard`), `content_sha256`, RFC 6962 Merkle ledger | `put`, `history(uri,t0,t1)`, `branch`, `diff`, `merge`, `proof` | Append-only `main`; scenario branches never mutate `main` until explicit merge; every record carries `content_sha256`, `source`, `license` | Branch -> mutate -> diff -> merge test exits 0; bit-flip tamper test fails Merkle root verification | K1 |
| **K4** | **Cross-Frame Link Graph** | `tilbit-core` (Private) | Typed, bidirectional, provenance-signed edges between any two `tilbit://` URIs across any frames | `POST /links`, `GET /links?uri=&depth=&rel=` -> subgraph JSON | Both endpoints must resolve to registered frames; immutable signed edges; deterministic traversal | Create `Frame N <-> Frame 0` link, traverse both ways, verify persisted count & signature | K1, K3 |
| **K5** | **Rights, Sharing, Volumetric Claims & Off-Host Revocation** | `tilbit-core` (Private) + `tilbit-v9` (Verify) | Surface/subsurface/structure/airspace claim separation, `vis=enc` AES-256-GCM shares, ASTM F3548 4D corridors, forget/crypto-erasure, `<5s` Ed25519 `RevocationWitness` DO | `POST /claims`, `POST /shares`, `POST /witness/revoke`, `DELETE /forget` | `vis=enc` never leaks publicly; surface claim never grants airspace; revocation propagates globally `<5,000 ms` | Revocation test blocks revoked share/corridor globally in `<5,000 ms`; public query returns 0 `vis=enc` rows | K1, K3 |
| **K6** | **Spatial, Temporal & Semantic Query + NL Compiler (`/ask`)** | `tilbit-core` (Private) | Unified N-D/4D/graph query (`GET /point`, `GET /area`, `POST /query`) + plain-English `POST /ask` -> deterministic API/MCP call + 3D selection | Query/NL -> GeoJSON/Envelope + replayable API call | `/ask` NEVER invents coordinates; re-executing emitted API call yields byte-identical feature IDs & URIs | Replay parity test on 5 canonical `/ask` queries exits 0 | K1, K3, K4, K5 |
| **K7** | **Streaming Tiles & Render SDK (Web, Phone, AR, Robots)** | `tilbit-v9` (Public MIT) | 3D Tiles 1.1/3DGS streaming SDK, Reality Lens reference viewer ("Step Into Your Photo", volumetric parcel pull-out, side-by-side compare, time scrubber), 100%-local zero-upload scanner, offline PWA | Browser/AR/Mobile/Robot SDK -> 3D/4D scene + 1:1 API/MCP copy | Zero outbound image/file bytes in local mode; works without signup; renders cleanly on web/mobile/AR | Automated viewer check: photo drop & local scan trigger 0 outbound POSTs; renders pose + uncertainty ring | K1, K2, K6, K10 |
| **K8** | **Live Sync, Write-In & Watch/Alert Streams** | `tilbit-core` (Private) | Authenticated machine/human write-in (`POST /observe`), WebSocket/SSE/ROS 2 live delta streams, trust-weighted multi-observer fusion, watch/subscribe & spatial alerts | `POST /observe`, `WS /stream`, `POST /watch` -> live fused deltas & alerts | Deterministic trust-weighted fusion; raw provenance preserved; watch alerts fire deterministically on spatial/branch events | Conflict test (phone GPS vs RTK LiDAR) selects RTK deterministically; watch subscriber receives live delta | K3, K4, K5, K12 |
| **K9** | **Positioning Service (Image / Sensor -> Exact 6-DoF Pose)** | `tilbit-v9` (Client EXIF/Snap) + `tilbit-core` (VPS Engine) | Resolves photo EXIF + terrain/building silhouette snap (Stage 1) and automated VPS/SLAM image-or-sensor-to-Frame-0 6-DoF pose refinement (Stage 4) | Image/EXIF/LiDAR/IMU -> `{ tilbit_uri, pose_6dof, uncertainty_m, method }` | Always reports honest uncertainty (`±5–10 m` EXIF vs `<0.5 m` VPS); private photos stay on-device unless explicitly opted in | EXIF fixture resolves valid Frame 0 URI + uncertainty ring with 0 uploads; VPS fixture reduces error below EXIF baseline | K1, K3, K7 |
| **K10** | **Developer Surface (API, SDKs, MCP, A2A, Webhooks, Plugin Manifest)** | `tilbit-v9` (Spec/SDK) + `tilbit-core` (Hosted) | 1:1 REST/OpenAPI 3.1, Python/JS SDKs, Remote MCP `/mcp`, A2A card, `/llms.txt`, webhooks, `tilbit.plugin/v1` manifest (Navigation ships here as a reference plug-in on `K6`+`K5`) | REST / JSON-RPC MCP / Webhooks / Plugin hooks | Every UI action has a 1:1 API/MCP call; zero contract drift (`sync_contract.py --check`); plugins sandboxed with no `vis=enc` key access | `sync_contract.py --check` exits 0; live `/mcp` `tools/list` matches contract; reference nav plug-in runs in sandbox | K1–K9, K13 |
| **K11** | **Accounts & Usage Metering (Free Launch, Billing Switch OFF)** | `tilbit-core` (Private) | Optional developer keys, idempotent usage metering/quotas, free public launch tier, dormant `CHARGES_ENABLED` billing switch | `GET /usage`, API key auth, quota middleware | `CHARGES_ENABLED = "false"` enforced by `rail_check.py`; zero-signup public reads & local discovery always work | `grep -q 'CHARGES_ENABLED = "false"'` passes; idempotent metering counter test passes with $0 billed | K10, K12 |
| **K12** | **Trust & Security (Attestation, Audit, Abuse Limits, Anti-Stalking)** | `tilbit-core` (Private) | Ed25519 attestations, RFC 6962 audit proofs, rate/body/circuit-breaker abuse limits, structural anti-stalking & EXIF PII strip | Security middleware, `POST /attest`, `GET /audit/{id}` | No person-identity indexing or tracking queries; EXIF device/owner PII stripped on opt-in publish; rate/body guards on all POSTs | Anti-stalking & rate-limit test suite returns HTTP 403/422/429 on forbidden queries/payloads | K1, K3, K5 |
| **K13** | **Simulation Engine (Plug-In Host)** | `tilbit-core` (Private Host) + `tilbit-v9` (Plug-In SDK) | Sandboxed plug-in host running deterministic flood, line-of-sight, shadow, dig-conflict (MUDDI), and what-if simulations on scenario branches (`K3`). *Note: Navigation is a reference plug-in on `K6`+`K5`, NOT core.* | `POST /simulate/{plugin_id}` on `(branch_id, merkle_root)` -> conflict/result volumes | Runs on pinned snapshot/branch; never mutates `main` truth; plug-ins cannot access `vis=enc` keys | Known-collision dig/flood/LOS fixture returns deterministic `conflict=true` + exact intersection `tilbit://` URI | K1, K3, K5, K6, K10 |

---

## 7. Complete 17-Verb -> Component Coverage Table

| # | Verb | Primary Components | Supporting Components | Notes |
|---|---|---|---|---|
| 1 | **View** | K7 | K6, K1 | Web, phone, AR, robot render SDK over Frame 0 & Frame N |
| 2 | **Store** | K3 | K1, K2, K12 | Immutable 4D observation store with provenance |
| 3 | **Read** | K6, K3 | K1, K5 | Zero-install point/area/branch/frame reads |
| 4 | **Write** | K8, K3 | K1, K12 | Authenticated machine, agent, & opt-in human write-in |
| 5 | **Share** | K5 | K10, K12 | `vis=enc` portable shares & opt-in public/scoped sharing |
| 6 | **Edit** | K3, K8 | K1, K5 | Versioned edits & scenario branch forks (never silent overwrites) |
| 7 | **Compare** | K3, K6, K7 | K1, K4 | Diff scenario branches, time slices, or unrelated sources side-by-side |
| 8 | **Visualize** | K7 | K2, K4, K13 | 3D Tiles 1.1/3DGS, volumetric pull-out, cross-frame overlays |
| 9 | **Locate (Pose)** | K9, K1 | K7, K3 | Photo EXIF + silhouette snap (Stage 1) -> automated VPS/SLAM 6-DoF (Stage 4) |
| 10 | **Find / Discover** | K6, K7 | K4, K10 | Spatial/semantic search, `/ask`, local-only folder discovery |
| 11 | **Link** | K4 | K1, K3, K12 | Typed cross-frame edges (`knowledge <-> parcel <-> sensor`) |
| 12 | **Watch / Subscribe & Alert** | K8, K10 | K6, K3 | Live WebSocket/SSE/ROS 2 streams & webhook spatial alerts |
| 13 | **Claim / Reserve (Space & Time)** | K5 | K1, K12 | Volumetric surface/subsurface/structure/ASTM F3548 4D airspace leases |
| 14 | **Verify / Attest** | K12, K3 | K1, K5 | Ed25519 attestations, `content_sha256`, RFC 6962 Merkle proofs |
| 15 | **Simulate / Predict** | K13, K3 | K6, K10 | Sandboxed plug-in host (flood, LOS, shadow, dig, what-if) on scenario branches |
| 16 | **Navigate / Route** | *Reference Plug-In* | K6 (Query), K5 (Claims), K10 (Plugin Manifest) | Explicitly a reference plug-in on top of `K6` + `K5`, NOT a core component |
| 17 | **Forget (Deletion & Revocation)** | K5, K3, K12 | K10 | WORM crypto-erasure (`vis=enc` key destruction) + `<5s` off-host `RevocationWitness` |

---

## 8. Capability (`C1`–`C32`) -> Component (`K1`–`K13`) Coverage Matrix

| Cap | Primary | Support | Status | Cap | Primary | Support | Status |
|---|---|---|---|---|---|---|---|
| **C1** | K1 | K2 | PASS | **C17** | K10 | K6, K11 | PASS |
| **C2** | K1 | K10 | PASS | **C18** | K7 | K1, K6, K10 | PASS |
| **C3** | K1, K3 | K12 | PASS | **C19** | K7, K8 | K3, K4 | PASS |
| **C4** | K1 | K10, K12 | PASS | **C20** | K5, K13 | K8, K10 | PASS |
| **C5** | K4 | K1, K3 | PASS | **C21** | K3, K4, K10 | K1, K6 | PASS |
| **C6** | K2 | K1 | PASS | **C22** | K13 | K2, K3, K5 | PASS |
| **C7** | K1, K2 | K3 | PASS | **C23** | K13 | K3, K6, K7 | PASS |
| **C8** | K8, K3 | K5, K10 | PASS | **C24** | K10 (Plug-In) | K6, K5 | PASS |
| **C9** | K3 | K6, K7 | PASS | **C25** | K7 | K1, K2, K12 | PASS |
| **C10** | K3, K12 | K1 | PASS | **C26** | K7, K8 | K3, K5 | PASS |
| **C11** | K5 | K1, K6 | PASS | **C27** | K8 | K3, K12 | PASS |
| **C12** | K5, K12 | K3, K10 | PASS | **C28** | K2, K1 | K7 | PASS |
| **C13** | K4, K6 | K3 | PASS | **C29** | K6, K10 | K4, K7 | PASS |
| **C14** | K1, K2, K4 | K7 | PASS | **C30** | K11, K12 | K10 | PASS |
| **C15** | K8, K10 | K3, K7 | PASS | **C31** | K9, K7, K12 | K1, K4, K5 | PASS |
| **C16** | K6 | K3, K4, K5 | PASS | **C32** | K1, K3 | K2, K6, K7 | PASS |

**Audit Result:** 32 / 32 capabilities mapped · 17 / 17 verbs mapped · 13 / 13 components active · 0 orphans.
