# Tilbit Parking Lot (Between-Stage Review Only)

**Rule:** No new feature, refactor, or idea — whether from Matt, Bobby, or a builder — may enter an active stage mid-flight. Append it here with date, proposer, and target stage. Items are triaged ONLY when `STAGE.current` passes all binary done-proofs and before the next stage opens.

| ID | Date (CT) | Proposed By | Idea / Scope Addition | Target Stage | Triage Status |
|---|---|---|---|---|---|
| PL-001 | 2026-12-22 | Architecture Audit | WebGPU / WebXR native Gaussian Splat streaming shader for Reality Lens | Post-Stage 7 | Parked |
| PL-002 | 2026-12-22 | Architecture Audit | Hardware RTK-GNSS Bluetooth direct web-serial ingest for field PWA | Post-Stage 7 | Parked |
| PL-003 | 2026-12-22 | Architecture Audit | Federated witness federation (multi-region Ed25519 witness quorum) | Post-Stage 7 | Parked |
| PL-004 | 2026-12-22 | Stage 1L builder | Durable usage counters: Worker telemetry is per-isolate in memory (`telemetry.js`), so `/metrics/summary` cannot give global totals, and internal checks cannot be separated from outside visits (needs an internal tag or durable counter). Needs Worker files outside the Stage 1L allowlist | Stage 2 (Worker allowlist) | Closed (stage-1l-patch) |
| PL-005 | 2026-12-22 | Stage 1L builder | Stage 1 routes (`/frames`, `/axes`, `/resolve`, `/project`, `/aliases`) are bucketed as `/other` in `telemetry.js` `normalizeRoute` | Stage 2 (Worker allowlist) | Closed (stage-1l-patch) |
| PL-006 | 2026-12-22 | Stage 1L builder | Worker-served `/llms.txt` (`discovery.js`) does not list the Stage 1 registry endpoints; the GitHub Pages `docs/llms.txt` does | Stage 2 (Worker allowlist) | Closed (stage-1l-patch) |
| PL-007 | 2026-12-22 | Stage 1L builder | MCP `tools/list` returns a `null` entry (double comma `},` + `,` in `mesh.js` REMOTE_MCP_TOOLS introduced in Stage 1), which can break strict MCP clients | Stage 2 (mesh.js in Stage 2 allowlist) | Closed (stage-1l-patch) |
