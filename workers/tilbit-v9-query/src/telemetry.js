// Zero-PII structured edge telemetry.
// NEVER logs IP addresses, raw coordinates, query strings, or user payloads.

const _state = {
  started_utc: new Date().toISOString(),
  total_requests: 0,
  by_route: {},
  by_status: {},
  by_error_code: {},
  by_caller_class: { human: 0, agent: 0, mcp: 0, unknown: 0 },
  by_coverage_status: { full: 0, partial: 0, none: 0 },
  by_latency_bucket: { "<50ms": 0, "<250ms": 0, "<1000ms": 0, ">=1000ms": 0 },
};

export function resetTelemetry() {
  _state.started_utc = new Date().toISOString();
  _state.total_requests = 0;
  _state.by_route = {};
  _state.by_status = {};
  _state.by_error_code = {};
  _state.by_caller_class = { human: 0, agent: 0, mcp: 0, unknown: 0 };
  _state.by_coverage_status = { full: 0, partial: 0, none: 0 };
  _state.by_latency_bucket = { "<50ms": 0, "<250ms": 0, "<1000ms": 0, ">=1000ms": 0 };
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
  ]);
  return known.has(pathname) ? pathname : "/other";
}

export function recordTelemetry({ route, status, errorCode = null, callerClass = "unknown", coverageStatus = null, latencyMs = 0, emitLog = true }) {
  const bucket = latencyBucket(latencyMs);
  const statusKey = String(status);
  const cClass = _state.by_caller_class[callerClass] !== undefined ? callerClass : "unknown";

  _state.total_requests += 1;
  _state.by_route[route] = (_state.by_route[route] || 0) + 1;
  _state.by_status[statusKey] = (_state.by_status[statusKey] || 0) + 1;
  _state.by_caller_class[cClass] += 1;
  _state.by_latency_bucket[bucket] += 1;

  if (errorCode) {
    _state.by_error_code[errorCode] = (_state.by_error_code[errorCode] || 0) + 1;
  }

  let covNorm = null;
  if (coverageStatus) {
    covNorm = coverageStatus === "outside_coverage" ? "none" : (coverageStatus === "full" || coverageStatus === "partial" || coverageStatus === "none" ? coverageStatus : "none");
    _state.by_coverage_status[covNorm] += 1;
  }

  const event = {
    kind: "tilbit_edge_telemetry",
    ts_utc: new Date().toISOString(),
    route,
    status,
    error_code: errorCode,
    caller_class: cClass,
    coverage_status: covNorm,
    latency_bucket: bucket,
  };
  if (emitLog) {
    console.log(JSON.stringify(event));
  }
  return event;
}

export function getTelemetrySummary() {
  return {
    schema: "tilbit.edge_telemetry_summary/v1",
    pii_logged: false,
    started_utc: _state.started_utc,
    total_requests: _state.total_requests,
    by_route: { ..._state.by_route },
    by_status: { ..._state.by_status },
    by_error_code: { ..._state.by_error_code },
    by_caller_class: { ..._state.by_caller_class },
    by_coverage_status: { ..._state.by_coverage_status },
    by_latency_bucket: { ..._state.by_latency_bucket },
  };
}
