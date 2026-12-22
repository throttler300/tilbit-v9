// Zero-PII structured edge telemetry with free-tier Cloudflare KV durability.
// NEVER logs IP addresses, raw coordinates, query strings, or user payloads.

const KV_METRICS_KEY = "tilbit:telemetry:v2";
const ACTION_ROUTES = new Set([
  "/resolve", "/project", "/convert", "/enrich", "/aliases",
  "/frames", "/axes", "/mcp", "/point", "/area", "/links", "/branches",
]);

function freshState() {
  return {
    started_utc: new Date().toISOString(),
    total_requests: 0,
    internal_requests: 0,
    outside_visits: 0,
    files_dropped_or_resolves: 0,
    by_route: {},
    internal_by_route: {},
    outside_by_route: {},
    by_status: {},
    by_error_code: {},
    by_caller_class: { human: 0, agent: 0, mcp: 0, unknown: 0 },
    by_coverage_status: { full: 0, partial: 0, none: 0 },
    by_latency_bucket: { "<50ms": 0, "<250ms": 0, "<1000ms": 0, ">=1000ms": 0 },
  };
}

let _state = freshState();

export function resetTelemetry() {
  _state = freshState();
}

export function isInternalRequest(request) {
  if (!request || !request.headers) return false;
  const h = (request.headers.get("x-tilbit-internal") || "").trim().toLowerCase();
  return h === "1" || h === "true" || h === "yes";
}

export function classifyCaller(request, pathname) {
  if (pathname === "/mcp") return "mcp";
  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  if (!ua) return "unknown";
  if (/(mcp|agent|bot|python|curl|httpx|axios|fetch|node|claude|cursor|openai|grok|tilbit|verifier)/.test(ua)) {
    return "agent";
  }
  if (/(mozilla\/|safari\/|chrome\/|firefox\/|edg\/)/.test(ua)) {
    return "human";
  }
  return "unknown";
}

export function latencyBucket(ms) {
  if (ms < 50) return "<50ms";
  if (ms < 250) return "<250ms";
  if (ms < 1000) return "<1000ms";
  return ">=1000ms";
}

export function normalizeRoute(pathname) {
  if (pathname.startsWith("/v1/witness/")) return "/v1/witness/*";
  const known = new Set([
    "/", "/health", "/.well-known/tilbit.json", "/metrics/summary",
    "/openapi.json", "/llms.txt", "/point", "/area", "/convert",
    "/enrich", "/mcp", "/v1/revocation",
    "/frames", "/axes", "/resolve", "/project", "/aliases",
    "/links", "/branches",
  ]);
  return known.has(pathname) ? pathname : "/other";
}

function applyIncrement(target, { route, status, errorCode, callerClass, coverageStatus, latencyMs, internal }) {
  const bucket = latencyBucket(latencyMs);
  const statusKey = String(status);
  const cClass = target.by_caller_class[callerClass] !== undefined ? callerClass : "unknown";

  target.total_requests = (target.total_requests || 0) + 1;
  target.by_route[route] = (target.by_route[route] || 0) + 1;
  target.by_status[statusKey] = (target.by_status[statusKey] || 0) + 1;
  target.by_caller_class[cClass] = (target.by_caller_class[cClass] || 0) + 1;
  target.by_latency_bucket[bucket] = (target.by_latency_bucket[bucket] || 0) + 1;

  if (internal) {
    target.internal_requests = (target.internal_requests || 0) + 1;
    target.internal_by_route[route] = (target.internal_by_route[route] || 0) + 1;
  } else if (route !== "/health" && route !== "/metrics/summary") {
    target.outside_visits = (target.outside_visits || 0) + 1;
    target.outside_by_route[route] = (target.outside_by_route[route] || 0) + 1;
    if (ACTION_ROUTES.has(route)) {
      target.files_dropped_or_resolves = (target.files_dropped_or_resolves || 0) + 1;
    }
  }

  if (errorCode) {
    target.by_error_code[errorCode] = (target.by_error_code[errorCode] || 0) + 1;
  }

  let covNorm = null;
  if (coverageStatus) {
    covNorm = coverageStatus === "outside_coverage" ? "none" : (coverageStatus === "full" || coverageStatus === "partial" || coverageStatus === "none" ? coverageStatus : "none");
    target.by_coverage_status[covNorm] = (target.by_coverage_status[covNorm] || 0) + 1;
  }
  return { bucket, cClass, covNorm };
}

export function recordTelemetry({ route, status, errorCode = null, callerClass = "unknown", coverageStatus = null, latencyMs = 0, internal = false, emitLog = true }) {
  const { bucket, cClass, covNorm } = applyIncrement(_state, {
    route, status, errorCode, callerClass, coverageStatus, latencyMs, internal,
  });

  const event = {
    kind: "tilbit_edge_telemetry",
    ts_utc: new Date().toISOString(),
    route,
    status,
    error_code: errorCode,
    caller_class: cClass,
    internal: Boolean(internal),
    coverage_status: covNorm,
    latency_bucket: bucket,
  };
  if (emitLog) {
    console.log(JSON.stringify(event));
  }
  return event;
}

export async function recordDurableTelemetry(env, params) {
  const ev = recordTelemetry(params);
  if (!env || !env.TILBIT_KV || params.route === "/metrics/summary") {
    return ev;
  }
  try {
    const raw = await env.TILBIT_KV.get(KV_METRICS_KEY, "json");
    const store = raw && typeof raw === "object" ? { ...freshState(), ...raw } : freshState();
    store.by_route = { ...(store.by_route || {}) };
    store.internal_by_route = { ...(store.internal_by_route || {}) };
    store.outside_by_route = { ...(store.outside_by_route || {}) };
    store.by_status = { ...(store.by_status || {}) };
    store.by_error_code = { ...(store.by_error_code || {}) };
    store.by_caller_class = { human: 0, agent: 0, mcp: 0, unknown: 0, ...(store.by_caller_class || {}) };
    store.by_coverage_status = { full: 0, partial: 0, none: 0, ...(store.by_coverage_status || {}) };
    store.by_latency_bucket = { "<50ms": 0, "<250ms": 0, "<1000ms": 0, ">=1000ms": 0, ...(store.by_latency_bucket || {}) };
    applyIncrement(store, params);
    await env.TILBIT_KV.put(KV_METRICS_KEY, JSON.stringify(store));
  } catch (_) {
    // Non-fatal: in-memory telemetry still recorded
  }
  return ev;
}

export function getTelemetrySummary() {
  return {
    schema: "tilbit.edge_telemetry_summary/v2",
    pii_logged: false,
    durable: false,
    started_utc: _state.started_utc,
    total_requests: _state.total_requests,
    internal_requests: _state.internal_requests,
    outside_visits: _state.outside_visits,
    files_dropped_or_resolves: _state.files_dropped_or_resolves,
    by_route: { ..._state.by_route },
    internal_by_route: { ..._state.internal_by_route },
    outside_by_route: { ..._state.outside_by_route },
    by_status: { ..._state.by_status },
    by_error_code: { ..._state.by_error_code },
    by_caller_class: { ..._state.by_caller_class },
    by_coverage_status: { ..._state.by_coverage_status },
    by_latency_bucket: { ..._state.by_latency_bucket },
  };
}

export async function getDurableTelemetrySummary(env) {
  if (!env || !env.TILBIT_KV) {
    return getTelemetrySummary();
  }
  try {
    const raw = await env.TILBIT_KV.get(KV_METRICS_KEY, "json");
    const store = raw && typeof raw === "object" ? { ...freshState(), ...raw } : freshState();
    return {
      schema: "tilbit.edge_telemetry_summary/v2",
      pii_logged: false,
      durable: true,
      storage: "cloudflare_kv_free_tier",
      started_utc: store.started_utc,
      total_requests: store.total_requests || 0,
      internal_requests: store.internal_requests || 0,
      outside_visits: store.outside_visits || 0,
      files_dropped_or_resolves: store.files_dropped_or_resolves || 0,
      by_route: { ...(store.by_route || {}) },
      internal_by_route: { ...(store.internal_by_route || {}) },
      outside_by_route: { ...(store.outside_by_route || {}) },
      by_status: { ...(store.by_status || {}) },
      by_error_code: { ...(store.by_error_code || {}) },
      by_caller_class: { human: 0, agent: 0, mcp: 0, unknown: 0, ...(store.by_caller_class || {}) },
      by_coverage_status: { full: 0, partial: 0, none: 0, ...(store.by_coverage_status || {}) },
      by_latency_bucket: { "<50ms": 0, "<250ms": 0, "<1000ms": 0, ">=1000ms": 0, ...(store.by_latency_bucket || {}) },
    };
  } catch (_) {
    return getTelemetrySummary();
  }
}
