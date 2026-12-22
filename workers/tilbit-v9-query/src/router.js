import {
  VERSION, ALL_LAYERS, USER_PROFILES, ALLOWED_AREA_PARAMS, ALLOWED_POINT_PARAMS,
  CORS_HEADERS, SECURITY_HEADERS, USAGE,
} from "./constants.js";
import { json, errJson, textResp, attachStandardHeaders } from "./http.js";
import { checkRateLimit, guardPostBody, validateCoords } from "./security.js";
import { classifyCaller, isInternalRequest, normalizeRoute, recordDurableTelemetry, getDurableTelemetrySummary } from "./telemetry.js";
import { fetchJsonRetry, getCircuitStates } from "./feeds.js";
import { parseFilterParams } from "./filters.js";
import { openLayers, pointToBbox, runSpatialQuery } from "./layers.js";
import { openApiDoc, llmsTxt } from "./discovery.js";
import { isWitnessPath, forwardToWitness } from "./revocation_witness.js";
import { handleConvert, handleEnrich } from "./envelope.js";
import { wellKnownTilbit, handleRemoteMcp } from "./mesh.js";
import {
  handleGetFrames, handlePostFrames, handleGetAxes, handlePostAxes,
  handleResolve, handleProject, handleAliases,
} from "./frames.js";
import { handleGetLinks, handlePostLinks } from "./links.js";
import { handleGetBranches, handlePostBranches } from "./branches.js";

async function dispatch(request, env) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: { ...CORS_HEADERS, ...SECURITY_HEADERS, "Cache-Control": "no-store" } });
  }

  const rl = checkRateLimit(request);
  if (!rl.allowed) return rl.response;

  const url = new URL(request.url);

  if (request.method === "POST") {
    const guarded = await guardPostBody(request);
    if (!guarded.ok) return guarded.response;
    request = guarded.request;
  }

  if (isWitnessPath(url.pathname)) {
    const resp = await forwardToWitness(request, env);
    return attachStandardHeaders(resp, { "Cache-Control": "no-store" });
  }

  if (request.method === "POST" && url.pathname === "/frames") {
    const resp = await handlePostFrames(request, json, errJson);
    if ((resp.status === 201 || resp.status === 200) && env && env.TILBIT_KV) {
      try {
        const body = await resp.clone().json();
        if (body && body.frame && body.frame.frame_id && body.frame.frame_ver) {
          const cur = (await env.TILBIT_KV.get("tilbit:frames:v1", "json")) || {};
          cur[body.frame.frame_id + "@" + body.frame.frame_ver] = body.frame;
          await env.TILBIT_KV.put("tilbit:frames:v1", JSON.stringify(cur));
        }
      } catch (_) {}
    }
    return resp;
  }
  if (request.method === "POST" && url.pathname === "/axes") {
    return handlePostAxes(request, json, errJson);
  }
  if (request.method === "POST" && url.pathname === "/links") {
    return handlePostLinks(request, env, json, errJson);
  }
  if (request.method === "POST" && url.pathname === "/branches") {
    return handlePostBranches(request, env, json, errJson);
  }
  if (request.method === "POST" && url.pathname === "/convert") {
    return handleConvert(request, { json, errJson, fetchJsonRetry, version: VERSION });
  }

  if (request.method === "POST" && url.pathname === "/enrich") {
    return handleEnrich(request, env, { json, errJson, fetchJsonRetry, pointToBbox, openLayers, version: VERSION });
  }

  if (request.method === "POST" && url.pathname === "/mcp") {
    const resp = await handleRemoteMcp(request, env, {
      json,
      corsHeaders: { ...CORS_HEADERS, ...SECURITY_HEADERS },
      version: VERSION,
      execPoint: async (args, e) => {
        const lat = Number(args.lat), lon = Number(args.lon);
        const radiusM = args.radius_m != null ? Number(args.radius_m) : 1000;
        if (!validateCoords(lat, lon)) {
          return errJson("INVALID_COORDS", "lat must be in [-90,90] and lon in [-180,180]", 400);
        }
        if (!Number.isFinite(radiusM) || radiusM < 50 || radiusM > 10000) {
          return errJson("INVALID_RADIUS", "radius_m must be between 50 and 10000", 400);
        }
        const qs = new URLSearchParams();
        if (Array.isArray(args.layers) && args.layers.length) qs.set("layers", args.layers.join(","));
        if (args.detail) qs.set("detail", String(args.detail));
        const parsed = parseFilterParams(qs, ALLOWED_POINT_PARAMS);
        if (parsed.error) return parsed.error;
        const [w, s, ea, n] = pointToBbox(lat, lon, radiusM);
        return runSpatialQuery(w, s, ea, n, e, parsed.filter, { query_kind: "point", point: { lat_deg: lat, lon_deg: lon, radius_m: radiusM } });
      },
      execArea: async (args, e) => {
        if (!Array.isArray(args.bbox) || args.bbox.length !== 4) return errJson("INVALID_BBOX", "bbox must be [west,south,east,north]", 400);
        const [w, s, ea, n] = args.bbox.map(Number);
        if (![w, s, ea, n].every(Number.isFinite) || !(w < ea && s < n) || ea - w > 0.25 + 1e-12 || n - s > 0.25 + 1e-12) {
          return errJson("INVALID_BBOX", "bbox must be valid and <= 0.25 deg per side", 400);
        }
        const qs = new URLSearchParams();
        if (Array.isArray(args.layers) && args.layers.length) qs.set("layers", args.layers.join(","));
        if (args.max_records != null) qs.set("max_records", String(args.max_records));
        if (args.format) qs.set("format", String(args.format));
        if (args.detail) qs.set("detail", String(args.detail));
        const parsed = parseFilterParams(qs, ALLOWED_AREA_PARAMS);
        if (parsed.error) return parsed.error;
        return runSpatialQuery(w, s, ea, n, e, parsed.filter, { query_kind: "area" });
      },
      execConvert: async (args) => {
        const fakeReq = new Request(url.origin + "/convert", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(args) });
        return handleConvert(fakeReq, { json, errJson, fetchJsonRetry, version: VERSION });
      },
      execFrames: async () => handleGetFrames(json),
      execAxes: async () => handleGetAxes(json),
      execResolve: async (args) => {
        const u = new URL(url.origin + "/resolve");
        if (args.uri) u.searchParams.set("uri", String(args.uri));
        return handleResolve(u, json, errJson);
      },
      execProject: async (args) => {
        const u = new URL(url.origin + "/project");
        if (args.uri) u.searchParams.set("uri", String(args.uri));
        if (args.target) u.searchParams.set("target", String(args.target));
        return handleProject(u, json, errJson);
      },
      execAliases: async (args) => {
        const u = new URL(url.origin + "/aliases");
        if (args.gers) u.searchParams.set("gers", String(args.gers));
        return handleAliases(u, json, errJson);
      },
      execEnrich: async (args, e) => {
        const fakeReq = new Request(url.origin + "/enrich", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(args) });
        return handleEnrich(fakeReq, e, { json, errJson, fetchJsonRetry, pointToBbox, openLayers, version: VERSION });
      },
    });
    return attachStandardHeaders(resp);
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return errJson("METHOD_NOT_ALLOWED", "Only GET, HEAD, POST (/convert, /enrich, /mcp, /v1/witness/*), and OPTIONS are supported", 405);
  }

  if (url.pathname === "/.well-known/tilbit.json") return json(wellKnownTilbit(url.origin, VERSION, ALL_LAYERS, Object.keys(USER_PROFILES)), 200);
  if (url.pathname === "/metrics/summary") {
    const summary = await getDurableTelemetrySummary(env);
    return json({ ...summary, upstream_circuits: getCircuitStates() }, 200, { "Cache-Control": "no-store" });
  }
  if (url.pathname === "/health") {
    return json({
      status: "ok",
      service: "tilbit-v9-gateway",
      version: VERSION,
      crs: "ITRF2020",
      revocation_witness_bound: Boolean(env && env.REVOCATION_WITNESS),
      capabilities: [
        "point", "area", "convert", "enrich", "universal_envelope_v1",
        "remote_mcp_http", "well_known_discovery", "compact_handoff",
        "autonomy_contract", "delegation_hook", "dynamic_filtering",
        "geojson", "openapi_3_1", "llms_txt", "cors", "off_host_revocation_witness",
        "edge_rate_limiting", "zero_pii_telemetry", "upstream_circuit_breaker", "tilbit_addr_v2", "axis_registry_v1", "frame_registry_v1", "deterministic_down_projection", "gers_aliases", "cross_frame_link_graph_v1", "scenario_branches_v1",
      ],
      valid_layers: ALL_LAYERS,
      valid_profiles: Object.keys(USER_PROFILES),
    }, 200, { "Cache-Control": "no-store" });
  }
  if (url.pathname === "/openapi.json") return json(openApiDoc(url.origin), 200);
  if (url.pathname === "/llms.txt") return textResp(llmsTxt(url.origin), 200);
  if (url.pathname === "/frames") return handleGetFrames(json);
  if (url.pathname === "/axes") return handleGetAxes(json);
  if (url.pathname === "/resolve") return handleResolve(url, json, errJson);
  if (url.pathname === "/project") return handleProject(url, json, errJson);
  if (url.pathname === "/aliases") return handleAliases(url, json, errJson);
  if (url.pathname === "/links") return handleGetLinks(url, env, json, errJson);
  if (url.pathname === "/branches") return handleGetBranches(url, env, json, errJson);

  const p = url.searchParams;

  if (url.pathname === "/point") {
    const parsed = parseFilterParams(p, ALLOWED_POINT_PARAMS);
    if (parsed.error) return parsed.error;
    if (!p.has("lat") || !p.has("lon")) {
      return errJson("MISSING_COORDS", "lat and lon query parameters are required for /point", 400, { example: "/point?lat=47.54&lon=-122.34&radius_m=1500" });
    }
    const lat = p.get("lat").trim() === "" ? NaN : Number(p.get("lat"));
    const lon = p.get("lon").trim() === "" ? NaN : Number(p.get("lon"));
    const radius_m = p.has("radius_m") && p.get("radius_m").trim() !== "" ? Number(p.get("radius_m")) : 1000;
    if (!validateCoords(lat, lon)) {
      return errJson("INVALID_COORDS", "lat must be in [-90,90] and lon in [-180,180]", 400);
    }
    if (!Number.isFinite(radius_m) || radius_m < 50 || radius_m > 10000) {
      return errJson("INVALID_RADIUS", "radius_m must be a number between 50 and 10000 meters", 400);
    }
    const [west, south, east, north] = pointToBbox(lat, lon, radius_m);
    if (!(west < east && south < north)) {
      return errJson("DEGENERATE_BBOX", "Point + radius produced a degenerate bounding box at coordinate boundary", 400);
    }
    return runSpatialQuery(west, south, east, north, env, parsed.filter, {
      query_kind: "point",
      point: { lat_deg: lat, lon_deg: lon, radius_m },
    });
  }

  if (url.pathname !== "/" && url.pathname !== "/area") {
    return errJson("NOT_FOUND", "Endpoint not found: " + url.pathname, 404, { endpoints: USAGE.endpoints });
  }

  if ([...p.keys()].length === 0) return json(USAGE, 200);

  const parsed = parseFilterParams(p, ALLOWED_AREA_PARAMS);
  if (parsed.error) return parsed.error;

  let west, south, east, north;
  if (p.has("bbox") && p.get("bbox").trim() !== "") {
    const parts = p.get("bbox").split(",").map((s) => s.trim() === "" ? NaN : Number(s.trim()));
    if (parts.length !== 4 || !parts.every(Number.isFinite)) {
      return errJson("INVALID_BBOX", "bbox must be four finite numbers: west,south,east,north", 400);
    }
    [west, south, east, north] = parts;
  } else {
    const keys = ["west", "south", "east", "north"];
    if (!keys.every((k) => p.has(k))) {
      return errJson("MISSING_BBOX", "Provide either bbox=west,south,east,north or all four of west, south, east, north", 400, { example: "/area?bbox=-122.40,47.50,-122.30,47.58" });
    }
    [west, south, east, north] = keys.map((k) => (p.get(k).trim() === "" ? NaN : Number(p.get(k))));
  }

  if (![west, south, east, north].every(Number.isFinite)) {
    return errJson("INVALID_BBOX", "west, south, east, and north must be finite numbers", 400);
  }
  if (!(west < east && south < north)) {
    return errJson("INVALID_BBOX_ORDER", "area must satisfy west < east and south < north", 400);
  }
  if (west < -180 || east > 180 || south < -90 || north > 90) {
    return errJson("BBOX_OUT_OF_RANGE", "area is outside longitude/latitude range", 400);
  }
  if (east - west > 0.25 + 1e-12 || north - south > 0.25 + 1e-12) {
    return errJson("BBOX_TOO_LARGE", "area is larger than 0.25 degrees on a side; ask for a smaller bounding box", 400);
  }

  return runSpatialQuery(west, south, east, north, env, parsed.filter, { query_kind: "area" });
}

export async function handleFetch(request, env) {
  const t0 = Date.now();
  const url = new URL(request.url);
  const route = normalizeRoute(url.pathname);
  const callerClass = classifyCaller(request, url.pathname);
  const resp = await dispatch(request, env);
  const latencyMs = Date.now() - t0;

  let errorCode = null;
  if (resp.status >= 400) {
    try {
      const cloned = resp.clone();
      const body = await cloned.json();
      if (body && typeof body.code === "string") errorCode = body.code;
    } catch (_) {}
  }
  const coverageStatus = resp.headers.get("X-Tilbit-Coverage") || null;
  if (request.method !== "OPTIONS") {
    const internal = isInternalRequest(request);
    await recordDurableTelemetry(env, { route, status: resp.status, errorCode, callerClass, coverageStatus, latencyMs, internal });
  }
  return resp;
}
