import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { geodeticToEcef, ecefToGeodetic, encodeMorton114Hex, encodeMorton114Base32, handleConvert } from "../src/envelope.js";
import { checkRateLimit, resetRateLimiter, guardPostBody } from "../src/security.js";
import { fetchJsonRetry, resetCircuits, getCircuitStates } from "../src/feeds.js";
import { recordTelemetry, getTelemetrySummary, resetTelemetry, classifyCaller } from "../src/telemetry.js";
import { json, errJson } from "../src/http.js";
import worker, { RevocationWitness } from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const GOLDEN_PATH = path.resolve(__dirname, "../../../contract/golden_vectors.json");
const GOLDEN = JSON.parse(fs.readFileSync(GOLDEN_PATH, "utf-8"));

test("Immutable DO export: RevocationWitness is exported from index.js", () => {
  assert.equal(typeof RevocationWitness, "function");
  assert.equal(RevocationWitness.name, "RevocationWitness");
  assert.equal(typeof worker.fetch, "function");
});

test("Golden vector 100% Python <-> JS parity (ECEF, roundtrip, Morton-114)", () => {
  assert.ok(GOLDEN.vectors.length >= 10, "expected >= 10 golden vectors");
  for (const v of GOLDEN.vectors) {
    const [x, y, z] = geodeticToEcef(v.lon_deg, v.lat_deg, v.h_m);
    assert.ok(Math.abs(x - v.expected.x_ecef_m) <= GOLDEN.ecef_tolerance_m, `${v.id}: x mismatch ${x} vs ${v.expected.x_ecef_m}`);
    assert.ok(Math.abs(y - v.expected.y_ecef_m) <= GOLDEN.ecef_tolerance_m, `${v.id}: y mismatch ${y} vs ${v.expected.y_ecef_m}`);
    assert.ok(Math.abs(z - v.expected.z_ecef_m) <= GOLDEN.ecef_tolerance_m, `${v.id}: z mismatch ${z} vs ${v.expected.z_ecef_m}`);

    const mortonBase32 = encodeMorton114Base32(x, y, z);
    assert.equal(mortonBase32, v.expected.morton_114, `${v.id}: canonical Morton-114 base32 mismatch`);
    const mortonHex = encodeMorton114Hex(x, y, z);
    assert.ok(/^0x[0-9a-f]{29}$/.test(mortonHex), `${v.id}: edge Morton-114 hex format`);

    const [rtLon, rtLat, rtH] = ecefToGeodetic(x, y, z);
    assert.ok(Math.abs(rtLon - v.lon_deg) <= GOLDEN.geodetic_roundtrip_deg_tol, `${v.id}: lon roundtrip`);
    assert.ok(Math.abs(rtLat - v.lat_deg) <= GOLDEN.geodetic_roundtrip_deg_tol, `${v.id}: lat roundtrip`);
    assert.ok(Math.abs(rtH - v.h_m) <= GOLDEN.geodetic_roundtrip_m_tol, `${v.id}: h roundtrip`);
  }
});

test("N-D arbitrary attribute passthrough via handleConvert", async () => {
  const nd = GOLDEN.nd_passthrough_vector;
  const req = new Request("https://tilbit.test/convert", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target_format: "tilbit_envelope",
      z_policy: "preserve",
      preserve_dimensions: true,
      input: {
        type: "Feature",
        geometry: { type: "Point", coordinates: [nd.lon_deg, nd.lat_deg, nd.h_m] },
        properties: { ...nd.extra_dimensions },
      },
    }),
  });
  const resp = await handleConvert(req, { json, errJson, fetchJsonRetry, version: "0.4.0" });
  assert.equal(resp.status, 200);
  const body = await resp.json();
  const env0 = body.envelopes?.[0] || body.envelope || body.output?.[0] || body;
  const serialized = JSON.stringify(env0);
  assert.ok(serialized.includes("autonomous-rover-v3"), "N-D sensor_vendor preserved");
  assert.ok(serialized.includes("24.7"), "N-D soil_moisture_pct preserved");
});

test("Security guard: 413 Payload Too Large on >256 KB body", async () => {
  const big = JSON.stringify({ pad: "x".repeat(270000) });
  const req = new Request("https://tilbit.test/convert", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: big,
  });
  const res = await guardPostBody(req);
  assert.equal(res.ok, false);
  assert.equal(res.response.status, 413);
  const body = await res.response.json();
  assert.equal(body.code, "PAYLOAD_TOO_LARGE");
  assert.equal(res.response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(res.response.headers.get("Referrer-Policy"), "no-referrer");
});

test("Security guard: per-IP sliding-window rate limiter returns 429 + Retry-After", async () => {
  resetRateLimiter();
  const req = new Request("https://tilbit.test/health", {
    headers: { "cf-connecting-ip": "203.0.113.42" },
  });
  const t0 = 1_700_000_000_000;
  for (let i = 0; i < 3; i++) {
    const r = checkRateLimit(req, { now: t0 + i * 10, maxRequests: 3, windowMs: 60000 });
    assert.equal(r.allowed, true);
  }
  const blocked = checkRateLimit(req, { now: t0 + 100, maxRequests: 3, windowMs: 60000 });
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.response.status, 429);
  assert.ok(Number(blocked.response.headers.get("Retry-After")) >= 1);
  resetRateLimiter();
});

test("Shared upstream circuit breaker opens after 3 failures and fails fast", async () => {
  resetCircuits();
  let calls = 0;
  const failingFetch = async () => {
    calls += 1;
    return new Response("upstream down", { status: 502 });
  };
  const r1 = await fetchJsonRetry("https://epqs.example.test/v1/json?x=1", {}, 3, failingFetch);
  assert.equal(r1.status, 502);
  assert.equal(calls, 3);
  const states = getCircuitStates();
  assert.equal(states["epqs.example.test"].open, true);

  // Next call must short-circuit without invoking failingFetch
  const r2 = await fetchJsonRetry("https://epqs.example.test/v1/json?x=2", {}, 3, failingFetch);
  assert.equal(r2.status, 503);
  assert.equal(r2.circuit_open, true);
  assert.equal(calls, 3);
  resetCircuits();
});

test("Zero-PII telemetry never logs IPs/coords and /metrics/summary works", async () => {
  resetTelemetry();
  resetRateLimiter();
  const ev = recordTelemetry({
    route: "/point",
    status: 200,
    callerClass: classifyCaller(new Request("https://tilbit.test/point", { headers: { "User-Agent": "python-httpx/0.27" } }), "/point"),
    coverageStatus: "outside_coverage",
    latencyMs: 42,
    emitLog: false,
  });
  const s = JSON.stringify(ev);
  assert.equal(ev.caller_class, "agent");
  assert.equal(ev.coverage_status, "none");
  assert.equal(ev.latency_bucket, "<50ms");
  const keys = Object.keys(ev);
  for (const forbidden of ["ip", "client_ip", "lat", "lon", "lat_deg", "lon_deg", "query", "body", "payload"]) {
    assert.ok(!keys.includes(forbidden), `forbidden PII key: ${forbidden}`);
  }

  const resp = await worker.fetch(new Request("https://tilbit.test/metrics/summary"), {});
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(resp.headers.get("Referrer-Policy"), "no-referrer");
  const summary = await resp.json();
  assert.equal(summary.pii_logged, false);
  assert.ok(summary.total_requests >= 1);
});


import { readFileSync as _readFileSync } from "node:fs";
import { handleFetch as _handleFetch } from "../src/router.js";
import {
  encodeFrame0Uri,
  projectUri,
  resolveUri,
} from "../src/frames.js";

test("Stage 1 N-D address parity: Python <-> JS bit-exact URIs, down-projection & hashes", async () => {
  const golden = JSON.parse(_readFileSync(new URL("../../../contract/golden_vectors.json", import.meta.url), "utf8"));
  assert.ok(Array.isArray(golden.nd_address_vectors) && golden.nd_address_vectors.length >= 3);
  for (const vec of golden.nd_address_vectors) {
    const uri = encodeFrame0Uri(vec.lon_deg, vec.lat_deg, vec.h_m, vec.extra_axes, vec.branch_id);
    assert.equal(uri, vec.expected.uri, "URI parity mismatch on " + vec.id);
    const p3 = await projectUri(uri, "3d");
    const p2 = await projectUri(uri, "2d");
    const p2Chained = await projectUri(p3.projected_uri, "2d");
    assert.equal(p3.projected_uri, vec.expected.projected_3d_uri);
    assert.equal(p2.projected_uri, vec.expected.projected_2d_uri);
    assert.equal(p2Chained.projected_uri, p2.projected_uri);
    const res = await resolveUri(uri);
    assert.equal(res.method_hash, vec.expected.method_hash);
    assert.equal(res.content_sha256, vec.expected.content_sha256);
  }
});

test("Stage 1 Worker DNS-style endpoints (/frames, /axes, /resolve, /project, /aliases) & Moat 1 409/422", async () => {
  const rFrames = await _handleFetch(new Request("https://tilbit.test/frames"), {});
  assert.equal(rFrames.status, 200);
  const dFrames = await rFrames.json();
  assert.ok(dFrames.frames.some((f) => f.frame_id === "0"));

  // Moat 1: mutating Frame 0@v1 returns 409
  const rMut = await _handleFetch(new Request("https://tilbit.test/frames", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      frame_id: "0",
      frame_ver: "v1",
      kind: "earth_physical",
      projection_model_version: "ITRF2020/GRS80/Morton114-v1",
      method_hash: "0".repeat(64),
    }),
  }), {});
  assert.equal(rMut.status, 409);

  // Re-projection without parent_version + transform_link returns 422
  const rReproj = await _handleFetch(new Request("https://tilbit.test/frames", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      frame_id: "0",
      frame_ver: "v2",
      kind: "earth_physical",
      projection_model_version: "ITRF2025/GRS80/Morton114-v2",
      method_hash: "1".repeat(64),
    }),
  }), {});
  assert.equal(rReproj.status, 422);

  // GET /axes + POST /axes custom axis
  const rAxes = await _handleFetch(new Request("https://tilbit.test/axes"), {});
  assert.equal(rAxes.status, 200);
  const dAxes = await rAxes.json();
  assert.ok(dAxes.axes.some((a) => a.id === "xyz:m114"));

  const rCustomAxis = await _handleFetch(new Request("https://tilbit.test/axes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id: "drone:agl_mm", kind: "altitude", dims: 1, unit: "mm", down_project_3d: "drop", down_project_2d: "drop" }),
  }), {});
  assert.ok(rCustomAxis.status === 201 || rCustomAxis.status === 200);

  // GET /resolve on exact done-proof URI
  const rRes = await _handleFetch(new Request("https://tilbit.test/resolve?uri=tilbit://0@v1/e1/xyz:m114/00000000000000000000000000000"), {});
  assert.equal(rRes.status, 200);
  const dRes = await rRes.json();
  assert.ok(dRes.registry_authority && dRes.method_hash && dRes.content_sha256);

  // GET /project
  const rProj = await _handleFetch(new Request("https://tilbit.test/project?uri=tilbit://0@v1/e1/xyz:m114,t:us/2mt4ub9i98p4j758nqejsf0,1766440800000000&target=2d"), {});
  assert.equal(rProj.status, 200);
  const dProj = await rProj.json();
  assert.ok(dProj.projected_uri.startsWith("tilbit://0@v1/e1/xy:2d/"));

  // GET /aliases?gers=...
  const rAlias = await _handleFetch(new Request("https://tilbit.test/aliases?gers=08b2a100d28c5fff0200000000000001"), {});
  assert.equal(rAlias.status, 200);
  const dAlias = await rAlias.json();
  assert.ok(dAlias.tilbit_uri.startsWith("tilbit://0@v1/e1/xyz:m114/"));
});


test("Stage 1L-patch regressions: MCP tools/list has zero null entries, Stage 1 routes named, X-Tilbit-Internal isolated, llms.txt current", async () => {
  // PL-007: MCP tools/list has zero null entries
  const rMcp = await _handleFetch(new Request("https://tilbit.test/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Tilbit-Internal": "1" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  }), {});
  assert.equal(rMcp.status, 200);
  const dMcp = await rMcp.json();
  assert.ok(Array.isArray(dMcp.result.tools) && dMcp.result.tools.length === 9);
  for (const t of dMcp.result.tools) {
    assert.ok(t && typeof t === "object" && typeof t.name === "string" && t.name.length > 0, "Null or invalid MCP tool entry found");
  }

  // PL-006: Worker /llms.txt lists Stage 1 endpoints
  const rLlms = await _handleFetch(new Request("https://tilbit.test/llms.txt", { headers: { "X-Tilbit-Internal": "1" } }), {});
  assert.equal(rLlms.status, 200);
  const txtLlms = await rLlms.text();
  for (const ep of ["/frames", "/axes", "/resolve?uri=", "/project?uri=", "/aliases?gers="]) {
    assert.ok(txtLlms.includes(ep), "Worker /llms.txt missing " + ep);
  }

  // PL-004/005: Durable KV telemetry separates X-Tilbit-Internal from outside_visits and names Stage 1 routes
  const kvMap = new Map();
  const mockEnv = {
    TILBIT_KV: {
      async get(k, type) {
        const v = kvMap.get(k);
        if (v === undefined) return null;
        return type === "json" ? JSON.parse(v) : v;
      },
      async put(k, v) { kvMap.set(k, String(v)); },
    },
  };
  await _handleFetch(new Request("https://tilbit.test/frames", { headers: { "X-Tilbit-Internal": "1" } }), mockEnv);
  let rSum = await _handleFetch(new Request("https://tilbit.test/metrics/summary", { headers: { "X-Tilbit-Internal": "1" } }), mockEnv);
  let dSum = await rSum.json();
  assert.equal(dSum.durable, true);
  assert.equal(dSum.pii_logged, false);
  assert.equal(dSum.total_requests, 1);
  assert.equal(dSum.internal_requests, 1);
  assert.equal(dSum.outside_visits, 0);
  assert.equal(dSum.by_route["/frames"], 1);
  assert.equal(dSum.by_route["/other"] || 0, 0);

  // Outside request increments outside_visits
  await _handleFetch(new Request("https://tilbit.test/axes"), mockEnv);
  rSum = await _handleFetch(new Request("https://tilbit.test/metrics/summary", { headers: { "X-Tilbit-Internal": "1" } }), mockEnv);
  dSum = await rSum.json();
  assert.equal(dSum.total_requests, 2);
  assert.equal(dSum.internal_requests, 1);
  assert.equal(dSum.outside_visits, 1);
  assert.equal(dSum.by_route["/axes"], 1);
});
