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
