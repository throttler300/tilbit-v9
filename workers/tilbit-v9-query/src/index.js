import { RevocationWitness, isWitnessPath, forwardToWitness } from "./revocation_witness.js";
import { handleConvert, handleEnrich, encodeMorton114Hex } from "./envelope.js";
import { wellKnownTilbit, handleRemoteMcp, buildAutonomy, canonicalSha256Hex } from "./mesh.js";
// Tilbit v9 Gateway Worker (v0.2.0): Universal /point & /area spatial query + dynamic edge filtering
// + GeoJSON (RFC 7946) + OpenAPI 3.1 / llms.txt discovery + off-host SQLite DO RevocationWitness.
// Zero install, zero SDK lock-in, CORS-enabled for everyday users, GIS tools, web apps, and AI agents.

const VERSION = "0.4.0";
const A = 6378137.0;
const F = 1 / 298.257222101;
const E2 = 2 * F - F * F;
const UA = { "User-Agent": "tilbit-v9-gateway/0.4.0 (+https://github.com/throttler300/tilbit-v9)" };

const ALL_LAYERS = [
  "elevation",
  "flood",
  "soil",
  "populated_places",
  "airports",
  "ports",
  "faa_obstacles",
  "census_roads",
];

const USER_PROFILES = {
  "us-west-aviation": {
    user_id: "us-west-aviation",
    description: "Western US aviation slice projected to lat/lon + ITRF2020 ECEF coordinates and place/airport/obstacle labels.",
    layers: ["elevation", "populated_places", "airports", "faa_obstacles"],
    include_fields: ["lat_deg", "lon_deg", "x_ecef_m", "y_ecef_m", "z_ecef_m", "name", "country", "ident", "oas", "amsl_ft", "h_msl_m", "source_file", "license"],
    exclude_fields: [],
    include_ecef: true,
    max_records: 5,
  },
  "us-east-ops": {
    user_id: "us-east-ops",
    description: "Eastern US operations slice with internal intake fields redacted.",
    layers: ["elevation", "flood", "soil", "populated_places", "airports", "census_roads"],
    include_fields: [],
    exclude_fields: ["submission_id", "source_lon_deg", "source_lat_deg", "source_h_m", "proj_pipeline", "position_index"],
    include_ecef: true,
    max_records: 10,
  },
  "europe-capitals": {
    user_id: "europe-capitals",
    description: "Western/Central Europe places with compact 2D coordinates (ECEF omitted), capped at 4 records.",
    layers: ["populated_places", "airports", "ports"],
    include_fields: ["lat_deg", "lon_deg", "morton_114", "name", "country", "source_file", "license"],
    exclude_fields: [],
    include_ecef: false,
    max_records: 4,
  },
};

const ALLOWED_AREA_PARAMS = new Set([
  "west", "south", "east", "north", "bbox",
  "layers", "sources", "user_id", "include_fields", "exclude_fields",
  "max_records", "include_ecef", "format", "detail",
]);

const ALLOWED_POINT_PARAMS = new Set([
  "lat", "lon", "radius_m",
  "layers", "sources", "user_id", "include_fields", "exclude_fields",
  "max_records", "include_ecef", "format", "detail",
]);

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id",
};

function ecef(lon, lat, h) {
  const phi = lat * Math.PI / 180, lam = lon * Math.PI / 180;
  const s = Math.sin(phi), c = Math.cos(phi);
  const n = A / Math.sqrt(1 - E2 * s * s);
  return [(n + h) * c * Math.cos(lam), (n + h) * c * Math.sin(lam), (n * (1 - E2) + h) * s];
}
const r4 = (n) => Math.round(n * 1e4) / 1e4;
const r6 = (n) => Math.round(n * 1e6) / 1e6;

function json(obj, status = 200, extraHeaders = {}) {
  const cache = status === 200 ? "public, max-age=300" : "no-store";
  return new Response(JSON.stringify(obj, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cache,
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function errJson(code, error, status = 400, context = {}) {
  return json({ error, code, ...context }, status, { "Cache-Control": "no-store" });
}

function textResp(body, status = 200, contentType = "text/plain; charset=utf-8") {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": contentType,
      "Cache-Control": status === 200 ? "public, max-age=300" : "no-store",
      ...CORS_HEADERS,
    },
  });
}

const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

async function fetchJsonRetry(url, init, attempts = 3) {
  let last;
  for (let a = 0; a < attempts; a++) {
    last = await fetchJson(url, init);
    const transient = last.status === null || last.status >= 500 || last.status === 429 || (last.status === 200 && last.body === null);
    if (!transient) return last;
    if (a < attempts - 1) await sleep(350 * (a + 1));
  }
  return last;
}

async function fetchJson(url, init) {
  try {
    const signal = (init && init.signal) || AbortSignal.timeout(8000);
    const r = await fetch(url, { ...init, signal, headers: { ...UA, ...(init && init.headers) } });
    const text = await r.text();
    let body = null;
    try { body = JSON.parse(text); } catch (_) {}
    return { status: r.status, body, text: body === null ? text.slice(0, 500) : undefined };
  } catch (e) {
    return { status: null, body: null, text: String(e) };
  }
}

function corner(lon, lat) {
  const p = ecef(lon, lat, 0);
  return { lon_deg: lon, lat_deg: lat, h_ellip_m: 0, x_ecef_m: r4(p[0]), y_ecef_m: r4(p[1]), z_ecef_m: r4(p[2]) };
}

async function gunzipBytes(buf) {
  const stream = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function assetBytes(env, name) {
  const res = await env.ASSETS.fetch(new URL("https://assets.local/" + name));
  if (!res.ok) throw new Error("asset " + name + " HTTP " + res.status);
  return new Uint8Array(await res.arrayBuffer());
}

async function assetJson(env, name) {
  const bytes = await assetBytes(env, name);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function inBox(lon, lat, west, south, east, north) {
  return west <= lon && lon <= east && south <= lat && lat <= north;
}

async function streamObstacleRecords(env, west, south, east, north) {
  const res = await env.ASSETS.fetch(new URL("https://assets.local/faa-dof-obstacles.json.gz"));
  if (!res.ok) throw new Error("asset faa-dof-obstacles.json.gz HTTP " + res.status);
  const reader = res.body.getReader();
  const first = await reader.read();
  const head = first.value || new Uint8Array();
  const gzipped = head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b;
  const replay = new ReadableStream({
    start(controller) {
      if (head.length) controller.enqueue(head);
      if (first.done) controller.close();
    },
    async pull(controller) {
      const next = await reader.read();
      if (next.done) controller.close();
      else controller.enqueue(next.value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
  const bytes = gzipped ? replay.pipeThrough(new DecompressionStream("gzip")) : replay;
  const textStream = bytes.pipeThrough(new TextDecoderStream());
  const records = [];
  let buf = "";
  let depth = 0;
  let start = -1;
  let inString = false;
  let escape = false;
  let scanned = 0;
  for await (const chunk of textStream) {
    buf += chunk;
    for (let i = scanned; i < buf.length; i++) {
      const ch = buf[i];
      if (inString) {
        if (escape) escape = false;
        else if (ch === "\\") escape = true;
        else if (ch === '"') inString = false;
        continue;
      }
      if (ch === '"') { inString = true; continue; }
      if (ch === "{") { depth += 1; if (depth === 2) start = i; continue; }
      if (ch === "}") {
        if (depth === 2 && start >= 0) {
          const rec = JSON.parse(buf.slice(start, i + 1));
          const lon = Number(rec.lon_deg);
          const lat = Number(rec.lat_deg);
          if (inBox(lon, lat, west, south, east, north)) records.push(rec);
          start = -1;
        }
        depth -= 1;
      }
    }
    if (start >= 0) { buf = buf.slice(start); scanned = buf.length; start = 0; }
    else { buf = ""; scanned = 0; }
  }
  return records;
}

function splitCsv(val) {
  if (!val) return [];
  return val.split(",").map((s) => s.trim()).filter(Boolean);
}

function parseFilterParams(p, allowedSet) {
  const unknown = [];
  for (const k of p.keys()) {
    if (!allowedSet.has(k)) unknown.push(k);
  }
  if (unknown.length) {
    return {
      error: errJson("UNKNOWN_QUERY_PARAM", "Unrecognized query parameter(s): " + unknown.join(", "), 400, {
        unknown_params: unknown,
        allowed_params: [...allowedSet],
      }),
    };
  }

  let profile = null;
  if (p.has("user_id") && p.get("user_id").trim() !== "") {
    const uid = p.get("user_id").trim();
    if (!USER_PROFILES[uid]) {
      return {
        error: errJson("INVALID_USER_ID", "Unknown user_id profile: " + uid, 400, {
          valid_profiles: Object.keys(USER_PROFILES),
        }),
      };
    }
    profile = USER_PROFILES[uid];
  }

  const rawLayers = p.has("layers") ? p.get("layers") : (p.has("sources") ? p.get("sources") : null);
  let layers = profile ? [...profile.layers] : [...ALL_LAYERS];
  if (rawLayers !== null && rawLayers.trim() !== "") {
    const reqLayers = splitCsv(rawLayers);
    const bad = reqLayers.filter((l) => !ALL_LAYERS.includes(l));
    if (bad.length) {
      return {
        error: errJson("INVALID_LAYERS", "Unknown layer(s): " + bad.join(", "), 400, {
          invalid_layers: bad,
          valid_layers: ALL_LAYERS,
        }),
      };
    }
    layers = [...new Set(reqLayers)];
  }

  let include_fields = profile ? [...profile.include_fields] : [];
  if (p.has("include_fields")) include_fields = splitCsv(p.get("include_fields"));

  let exclude_fields = profile ? [...profile.exclude_fields] : [];
  if (p.has("exclude_fields")) exclude_fields = splitCsv(p.get("exclude_fields"));

  let include_ecef = profile ? profile.include_ecef : true;
  if (p.has("include_ecef") && p.get("include_ecef").trim() !== "") {
    const v = p.get("include_ecef").trim().toLowerCase();
    if (v === "true" || v === "1") include_ecef = true;
    else if (v === "false" || v === "0") include_ecef = false;
    else return { error: errJson("INVALID_INCLUDE_ECEF", "include_ecef must be true or false", 400) };
  }

  let max_records = profile ? profile.max_records : null;
  if (p.has("max_records") && p.get("max_records").trim() !== "") {
    const n = Number(p.get("max_records"));
    if (!Number.isInteger(n) || n < 1 || n > 500) {
      return { error: errJson("INVALID_MAX_RECORDS", "max_records must be an integer between 1 and 500", 400) };
    }
    max_records = n;
  }

  let detail = "full";
  if (p.has("detail") && p.get("detail").trim() !== "") {
    const d = p.get("detail").trim().toLowerCase();
    if (d !== "full" && d !== "compact") {
      return { error: errJson("INVALID_DETAIL", "detail must be full or compact", 400, { valid_values: ["full", "compact"] }) };
    }
    detail = d;
  }

  let format = "json";
  if (p.has("format") && p.get("format").trim() !== "") {
    const f = p.get("format").trim().toLowerCase();
    if (f !== "json" && f !== "geojson") {
      return { error: errJson("INVALID_FORMAT", "format must be json or geojson", 400, { valid_formats: ["json", "geojson"] }) };
    }
    format = f;
  }

  return {
    filter: {
      user_id: profile ? profile.user_id : null,
      layers,
      include_fields,
      exclude_fields,
      max_records,
      include_ecef,
      format,
      detail,
    },
  };
}

function projectRecord(rec, filter) {
  let out = { ...rec };
  if (!filter.include_ecef) {
    delete out.x_ecef_m;
    delete out.y_ecef_m;
    delete out.z_ecef_m;
  }
  if (filter.include_fields && filter.include_fields.length > 0) {
    const keep = {};
    for (const f of filter.include_fields) {
      const k = f.startsWith("properties.") ? f.slice("properties.".length) : f;
      if (k in out) keep[k] = out[k];
    }
    // Preserve coordinates when format=geojson needs them internally
    if ("lon_deg" in out && !("lon_deg" in keep)) keep.lon_deg = out.lon_deg;
    if ("lat_deg" in out && !("lat_deg" in keep)) keep.lat_deg = out.lat_deg;
    out = keep;
  }
  if (filter.exclude_fields && filter.exclude_fields.length > 0) {
    for (const f of filter.exclude_fields) {
      const k = f.startsWith("properties.") ? f.slice("properties.".length) : f;
      delete out[k];
    }
  }
  return out;
}

function applyRecordFilter(records, filter) {
  const sliced = filter.max_records ? records.slice(0, filter.max_records) : records;
  return sliced.map((r) => projectRecord(r, filter));
}

async function openLayers(env, west, south, east, north, layerSet, filter) {
  const sources = await assetJson(env, "ingested-sources.json");
  const byFile = {};
  for (const item of sources.datasets || []) byFile[item.file] = item;
  const out = {};

  const pointSets = [
    ["populated_places", "natural_earth_places", "natural-earth-places.json", "public/natural-earth-places.json"],
    ["ports", "natural_earth_ports", "natural-earth-ports.json", "public/natural-earth-ports.json"],
    ["airports", "natural_earth_airports", "natural-earth-airports.json", "public/natural-earth-airports.json"],
    ["airports", "ourairports_large_airports", "ourairports-large-airports.json", "public/ourairports-large-airports.json"],
  ];

  for (const [filterKey, layer, name, rel] of pointSets) {
    if (!layerSet.has(filterKey)) continue;
    const doc = await assetJson(env, name);
    const meta = byFile[rel] || {};
    const records = [];
    for (const rec of doc.records || []) {
      const lon = Number(rec.lon_deg);
      const lat = Number(rec.lat_deg);
      if (!inBox(lon, lat, west, south, east, north)) continue;
      records.push({
        ...rec,
        source_file: meta.source_file || doc.source_file || rel,
        license: meta.license || doc.license,
        source_repo: meta.source_repo || doc.source_repo,
      });
    }
    out[layer] = {
      records: applyRecordFilter(records, filter),
      total_matched: records.length,
      source_file: meta.source_file || doc.source_file || rel,
      license: meta.license || doc.license,
      copied_file: rel,
    };
  }

  if (layerSet.has("faa_obstacles")) {
    const dofMeta = byFile["public/faa-dof-obstacles.json.gz"] || {};
    const obstacles = [];
    for (const rec of await streamObstacleRecords(env, west, south, east, north)) {
      const lon = Number(rec.lon_deg);
      const lat = Number(rec.lat_deg);
      if (!inBox(lon, lat, west, south, east, north)) continue;
      const h = Number(rec.amsl_ft) * 0.3048;
      const p = ecef(lon, lat, h);
      obstacles.push({
        ...rec,
        h_msl_m: r4(h),
        height_note: "FAA AMSL height in feet, converted to meters. Not geoid-corrected to ellipsoidal height.",
        crs: "ITRF2020",
        x_ecef_m: r4(p[0]),
        y_ecef_m: r4(p[1]),
        z_ecef_m: r4(p[2]),
        advisory_only: true,
        source_file: dofMeta.source_file || "public/faa-dof-obstacles.json.gz",
        license: dofMeta.license || "public domain",
        source_repo: dofMeta.source_repo,
      });
    }
    out.faa_digital_obstacle_file = {
      records: applyRecordFilter(obstacles, filter),
      total_matched: obstacles.length,
      source_file: dofMeta.source_file || "public/faa-dof-obstacles.json.gz",
      license: dofMeta.license || "public domain",
      copied_file: "public/faa-dof-obstacles.json.gz",
      advisory_only: true,
    };
  }

  if (layerSet.has("census_roads")) {
    const roadBytes = await gunzipBytes(await assetBytes(env, "census-tiger-primary-roads.bin.gz"));
    const roadMeta = byFile["public/census-tiger-primary-roads.bin.gz"] || {};
    const view = new DataView(roadBytes.buffer, roadBytes.byteOffset, roadBytes.byteLength);
    const count = view.getUint32(0, true);
    let pos = 4;
    const roads = [];
    const dec = new TextDecoder();
    for (let i = 0; i < count; i++) {
      const lidLen = view.getUint16(pos, true); pos += 2;
      const linearid = dec.decode(roadBytes.subarray(pos, pos + lidLen)); pos += lidLen;
      const nameLen = view.getUint16(pos, true); pos += 2;
      const name = dec.decode(roadBytes.subarray(pos, pos + nameLen)); pos += nameLen;
      const rttyp = String.fromCharCode(roadBytes[pos]).trim(); pos += 1;
      const mtfccLen = roadBytes[pos]; pos += 1;
      const mtfcc = dec.decode(roadBytes.subarray(pos, pos + mtfccLen)); pos += mtfccLen;
      const npoints = view.getUint32(pos, true); pos += 4;
      let inside = false;
      let firstLon = null, firstLat = null;
      for (let k = 0; k < npoints; k++) {
        const lon = view.getInt32(pos, true) / 1e5; pos += 4;
        const lat = view.getInt32(pos, true) / 1e5; pos += 4;
        if (k === 0) { firstLon = lon; firstLat = lat; }
        if (inBox(lon, lat, west, south, east, north)) inside = true;
      }
      if (!inside) continue;
      roads.push({
        linearid, name, rttyp, mtfcc,
        lon_deg: firstLon, lat_deg: firstLat, vertex_count: npoints,
        source_crs: "NAD83",
        source_file: roadMeta.source_file || "public/census-tiger-primary-roads.bin.gz",
        license: roadMeta.license,
        source_repo: roadMeta.source_repo,
      });
    }
    out.census_tiger_primary_roads = {
      records: applyRecordFilter(roads, filter),
      total_matched: roads.length,
      source_file: roadMeta.source_file || "public/census-tiger-primary-roads.bin.gz",
      license: roadMeta.license,
      copied_file: "public/census-tiger-primary-roads.bin.gz",
    };
  }
  return out;
}

function buildSummary(layersOut, openOut) {
  const elev = layersOut.coarse_elevation_ned;
  const elevMin = elev && elev.elevation_m_min !== null ? elev.elevation_m_min : null;
  const elevMax = elev && elev.elevation_m_max !== null ? elev.elevation_m_max : null;
  const elevMid = elevMin !== null && elevMax !== null ? r4((elevMin + elevMax) / 2) : null;
  const elevFt = elevMid !== null ? r4(elevMid * 3.28084) : null;

  const floodZones = layersOut.fema_floodplains && Array.isArray(layersOut.fema_floodplains.records)
    ? [...new Set(layersOut.fema_floodplains.records.map((r) => r.fld_zone).filter(Boolean))]
    : [];
  const soilUnits = layersOut.usda_ssurgo_soils && Array.isArray(layersOut.usda_ssurgo_soils.records)
    ? [...new Set(layersOut.usda_ssurgo_soils.records.map((r) => r.muname).filter(Boolean))].slice(0, 5)
    : [];

  const counts = {};
  if (openOut) {
    for (const [k, v] of Object.entries(openOut)) {
      counts[k] = v.total_matched ?? (v.records ? v.records.length : 0);
    }
  }
  const parts = [];
  if (elevMid !== null) parts.push(`Elevation ~${elevMid} m (${elevFt} ft)`);
  if (floodZones.length) parts.push(`FEMA flood zones: ${floodZones.join(", ")}`);
  if (soilUnits.length) parts.push(`Soils: ${soilUnits.slice(0, 2).join("; ")}`);
  const totalOpen = Object.values(counts).reduce((a, b) => a + b, 0);
  if (totalOpen > 0) parts.push(`${totalOpen} nearby open-layer features`);

  return {
    elevation_m: elevMid,
    elevation_ft: elevFt,
    flood_zones: floodZones,
    soil_units: soilUnits,
    open_layer_counts: counts,
    one_line_summary: parts.length ? parts.join(" | ") : "Query completed; see layer details.",
  };
}

function toGeoJson(body) {
  const features = [];
  const pushPoint = (lon, lat, h, layer, props, source, license) => {
    if (!Number.isFinite(lon) || !Number.isFinite(lat)) return;
    const coords = Number.isFinite(h) ? [lon, lat, h] : [lon, lat];
    features.push({
      type: "Feature",
      geometry: { type: "Point", coordinates: coords },
      properties: { tilbit_layer: layer, source: source || null, license: license || "public domain", ...props },
    });
  };
  if (body.layers && body.layers.coarse_elevation_ned) {
    for (const s of body.layers.coarse_elevation_ned.samples || []) {
      pushPoint(s.lon_deg, s.lat_deg, s.elevation_m, "elevation", s, "USGS Elevation Point Query Service", "public domain");
    }
  }
  if (body.open_layers) {
    for (const [layerName, layerObj] of Object.entries(body.open_layers)) {
      for (const rec of layerObj.records || []) {
        pushPoint(Number(rec.lon_deg), Number(rec.lat_deg), Number(rec.h_msl_m), layerName, rec, layerObj.source_file, layerObj.license);
      }
    }
  }
  return {
    type: "FeatureCollection",
    tilbit_meta: {
      service: "tilbit-v9-gateway",
      version: VERSION,
      crs: "ITRF2020",
      query_kind: body.query_kind,
      bbox: body.bbox,
      point: body.point || null,
      computed_utc: body.computed_utc,
      all_upstream_sources_ok: body.all_upstream_sources_ok,
      applied_filter: body.applied_filter,
      summary: body.summary,
    },
    features,
  };
}

async function runSpatialQuery(west, south, east, north, env, filter, extraMeta = {}) {
  const layerSet = new Set(filter.layers);
  const wantElev = layerSet.has("elevation");
  const wantFlood = layerSet.has("flood");
  const wantSoil = layerSet.has("soil");

  const femaUrl = "https://hazards.fema.gov/arcgis/rest/services/public/NFHL/MapServer/28/query?geometry=" +
    encodeURIComponent(`${west},${south},${east},${north}`) +
    "&geometryType=esriGeometryEnvelope&inSR=4326&spatialRel=esriSpatialRelIntersects&outFields=FLD_ZONE%2CZONE_SUBTY%2CSFHA_TF%2CDFIRM_ID&returnGeometry=false&f=json";
  const sda = "https://sdmdataaccess.sc.egov.usda.gov/Tabular/post.rest";
  const wkt = `polygon((${west} ${south}, ${east} ${south}, ${east} ${north}, ${west} ${north}, ${west} ${south}))`;
  const sql = "SELECT mu.mukey, mu.musym, mu.muname, c.compname, c.comppct_r, c.drainagecl, c.hydgrp FROM mapunit mu INNER JOIN component c ON c.mukey = mu.mukey AND c.majcompflag = 'Yes' WHERE mu.mukey IN (SELECT * FROM SDA_Get_Mukey_from_intersection_with_WktWgs84('" + wkt + "')) ORDER BY mu.mukey, c.comppct_r DESC";

  const elevPromise = wantElev ? (async () => {
    const jobs = [];
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) {
      const lon = west + (east - west) * (i + 0.5) / 3;
      const lat = south + (north - south) * (j + 0.5) / 3;
      const u = `https://epqs.nationalmap.gov/v1/json?x=${lon.toFixed(6)}&y=${lat.toFixed(6)}&units=Meters&wkid=4326&includeDate=True`;
      jobs.push(fetchJsonRetry(u).then((res) => {
        const h = res.body ? Number(res.body.value) : NaN;
        const ok = res.status === 200 && Number.isFinite(h) && h > -1000000;
        const s = { lon_deg: r6(lon), lat_deg: r6(lat), elevation_m: ok ? h : null, http_status: res.status, source_url: u };
        if (ok && filter.include_ecef) { const p = ecef(lon, lat, h); s.x_ecef_m = r4(p[0]); s.y_ecef_m = r4(p[1]); s.z_ecef_m = r4(p[2]); }
        else if (!ok) { s.ecef_note = "No elevation returned; ECEF omitted rather than inventing height."; if (res.text) s.upstream_body = res.text; }
        return s;
      }));
    }
    return Promise.all(jobs);
  })() : Promise.resolve(null);

  const [fema, soil, samples, openOut] = await Promise.all([
    wantFlood ? fetchJsonRetry(femaUrl) : Promise.resolve(null),
    wantSoil ? fetchJsonRetry(sda, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query: sql, format: "JSON+COLUMNNAME" }) }) : Promise.resolve(null),
    elevPromise,
    env ? openLayers(env, west, south, east, north, layerSet, filter) : Promise.resolve(null),
  ]);

  const layersOut = {};
  let liveOkCount = 0;
  let liveReqCount = 0;

  if (wantElev && samples) {
    liveReqCount++;
    const elevs = samples.map((s) => s.elevation_m).filter((v) => v !== null);
    if (elevs.length === samples.length) liveOkCount++;
    layersOut.coarse_elevation_ned = {
      source: "USGS Elevation Point Query Service",
      license: "public domain",
      sample_grid: "3x3 cell centers inside the bbox",
      sample_count: samples.length,
      elevation_m_min: elevs.length ? Math.min(...elevs) : null,
      elevation_m_max: elevs.length ? Math.max(...elevs) : null,
      samples: applyRecordFilter(samples, filter),
    };
  }

  if (wantFlood && fema) {
    liveReqCount++;
    const femaOk = fema.status === 200 && fema.body && Array.isArray(fema.body.features);
    if (femaOk) liveOkCount++;
    const floodRecords = femaOk ? fema.body.features.map((f) => {
      const a = f.attributes || {};
      return { fld_zone: a.FLD_ZONE ?? null, zone_subty: a.ZONE_SUBTY ?? null, sfha_tf: a.SFHA_TF ?? null, dfirm_id: a.DFIRM_ID ?? null };
    }) : [];
    layersOut.fema_floodplains = {
      source_url: femaUrl, license: "public domain", http_status: fema.status, advisory_only: true,
      feature_count: femaOk ? floodRecords.length : null,
      records: applyRecordFilter(floodRecords, filter),
      ...(femaOk ? {} : { upstream_error: fema.body ?? fema.text ?? null }),
    };
  }

  if (wantSoil && soil) {
    liveReqCount++;
    const soilRows = [];
    const soilOk = soil.status === 200 && soil.body && Array.isArray(soil.body.Table);
    if (soilOk) liveOkCount++;
    if (soilOk && soil.body.Table.length >= 2) {
      const cols = soil.body.Table[0];
      for (let k = 1; k < soil.body.Table.length; k++) {
        const row = {};
        cols.forEach((c, i) => { row[String(c).toLowerCase()] = soil.body.Table[k][i]; });
        soilRows.push(row);
      }
    }
    layersOut.usda_ssurgo_soils = {
      source_url: sda, license: "public domain", http_status: soil.status, query_wkt: wkt,
      record_count: soilOk ? soilRows.length : null,
      position_note: "SSURGO tabular rows are map units intersecting the area; no per-row coordinate is returned.",
      records: applyRecordFilter(soilRows, filter),
      ...(soilOk ? {} : { upstream_error: soil.body ?? soil.text ?? null }),
    };
  }

  const allUpstreamOk = liveReqCount === 0 ? true : (liveOkCount === liveReqCount);
  const hasStaticRequested = openOut && Object.keys(openOut).length > 0;
  const httpStatus = (liveReqCount > 0 && liveOkCount === 0 && !hasStaticRequested) ? 502 : 200;

  const body = {
    backend: "plain_get_live_public_area_query",
    version: VERSION,
    query_kind: extraMeta.query_kind || "area",
    ...(extraMeta.point ? { point: extraMeta.point } : {}),
    bbox: [west, south, east, north],
    bbox_order: "west, south, east, north (degrees)",
    crs: "ITRF2020",
    computed_by: "Tilbit v9 Edge Gateway (Cloudflare Worker); plain HTTP GET, zero install, zero SDK lock-in",
    computed_utc: new Date().toISOString(),
    all_upstream_sources_ok: allUpstreamOk,
    applied_filter: filter,
    summary: buildSummary(layersOut, openOut),
    area_corners_ecef_h0: filter.include_ecef
      ? { southwest: corner(west, south), southeast: corner(east, south), northeast: corner(east, north), northwest: corner(west, north) }
      : undefined,
    open_layers: openOut,
    layers: layersOut,
  };

  const elevOk = body.summary && body.summary.elevation_m !== null && body.summary.elevation_m !== undefined;
  const covStatus = !body.all_upstream_sources_ok
    ? (elevOk ? "partial" : "outside_coverage")
    : (body.query_kind === "point" && body.layers && body.layers.coarse_elevation_ned && !elevOk ? "outside_coverage" : "full");
  body.autonomy = buildAutonomy({
    coverageStatus: covStatus,
    advisoryOnly: true,
    verticalAccuracyNote: elevOk
      ? "USGS 3DEP orthometric elevation (NAVD88, ~1.5 m accuracy); federal flood/soil/open layers are advisory only."
      : "No 3DEP elevation returned for this coordinate (outside US coverage or layer not requested).",
    horizontalAccuracyM: null,
    safeForAutonomousAction: false,
  });

  if (filter.detail === "compact") {
    const cLon = body.point ? body.point.lon_deg : (west + east) / 2;
    const cLat = body.point ? body.point.lat_deg : (south + north) / 2;
    const cH = elevOk ? Number(body.summary.elevation_m) : 0;
    const [ex, ey, ez] = ecef(cLon, cLat, cH);
    const compact = {
      schema: "tilbit.compact_handoff/v1",
      query_kind: body.query_kind,
      version: VERSION,
      detail: "compact",
      morton_114: elevOk ? encodeMorton114Hex(ex, ey, ez) : null,
      center: { lon_deg: r6(cLon), lat_deg: r6(cLat), elevation_m: elevOk ? body.summary.elevation_m : null },
      summary: body.summary,
      autonomy: body.autonomy,
    };
    compact.content_sha256 = await canonicalSha256Hex(compact);
    return json(compact, httpStatus);
  }
  if (filter.format === "geojson") {
    return json(toGeoJson(body), httpStatus, { "Content-Type": "application/geo+json; charset=utf-8" });
  }
  return json(body, httpStatus);
}

function pointToBbox(lat, lon, radius_m) {
  const latRad = lat * Math.PI / 180;
  const cosLat = Math.max(Math.cos(latRad), 0.05);
  const dLat = Math.min(radius_m / 111320.0, 0.125);
  const dLon = Math.min(radius_m / (111320.0 * cosLat), 0.125);
  const south = r6(Math.max(-90, lat - dLat));
  const north = r6(Math.min(90, lat + dLat));
  const west = r6(Math.max(-180, lon - dLon));
  const east = r6(Math.min(180, lon + dLon));
  return [west, south, east, north];
}

function openApiDoc(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "Tilbit v9 Universal 3D Spatial Gateway",
      version: VERSION,
      description: "Brand-neutral 3D spatial truth (ITRF2020/ECEF) + GeoJSON + off-host cryptographic revocation witness. Zero install, zero auth for public reads.",
    },
    servers: [{ url: origin }],
    paths: {
      "/.well-known/tilbit.json": { get: { summary: "Zero-human machine self-discovery manifest (transports, schemas, autonomy contract, limits)", responses: { "200": { description: "Discovery manifest JSON" } } } },
      "/mcp": { post: { summary: "Zero-install Remote Streamable HTTP MCP (JSON-RPC 2.0: initialize, ping, tools/list, tools/call)", responses: { "200": { description: "JSON-RPC 2.0 MCP response" }, "202": { description: "Notification accepted" } } } },
      "/health": { get: { summary: "Gateway health & capability check", responses: { "200": { description: "OK" } } } },
      "/point": {
        get: {
          summary: "Universal point + radius lookup with plain summary (elevation, flood, soil, nearby infrastructure)",
          parameters: [
            { name: "lat", in: "query", required: true, schema: { type: "number", minimum: -90, maximum: 90 } },
            { name: "lon", in: "query", required: true, schema: { type: "number", minimum: -180, maximum: 180 } },
            { name: "radius_m", in: "query", required: false, schema: { type: "number", minimum: 50, maximum: 10000, default: 1000 } },
            { name: "layers", in: "query", required: false, schema: { type: "string" } },
            { name: "user_id", in: "query", required: false, schema: { type: "string", enum: Object.keys(USER_PROFILES) } },
            { name: "format", in: "query", required: false, schema: { type: "string", enum: ["json", "geojson"], default: "json" } },
            { name: "max_records", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 500 } },
            { name: "include_ecef", in: "query", required: false, schema: { type: "boolean", default: true } },
          ],
          responses: { "200": { description: "Spatial summary and filtered layers (JSON or RFC 7946 GeoJSON)" }, "400": { description: "Validation error" } },
        },
      },
      "/area": {
        get: {
          summary: "Bounding-box spatial query (west,south,east,north or OGC bbox=w,s,e,n)",
          parameters: [
            { name: "bbox", in: "query", required: false, schema: { type: "string", example: "-122.40,47.50,-122.30,47.58" } },
            { name: "west", in: "query", required: false, schema: { type: "number" } },
            { name: "south", in: "query", required: false, schema: { type: "number" } },
            { name: "east", in: "query", required: false, schema: { type: "number" } },
            { name: "north", in: "query", required: false, schema: { type: "number" } },
            { name: "layers", in: "query", required: false, schema: { type: "string" } },
            { name: "user_id", in: "query", required: false, schema: { type: "string", enum: Object.keys(USER_PROFILES) } },
            { name: "include_fields", in: "query", required: false, schema: { type: "string" } },
            { name: "exclude_fields", in: "query", required: false, schema: { type: "string" } },
            { name: "max_records", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 500 } },
            { name: "include_ecef", in: "query", required: false, schema: { type: "boolean", default: true } },
            { name: "format", in: "query", required: false, schema: { type: "string", enum: ["json", "geojson"], default: "json" } },
          ],
          responses: { "200": { description: "Filtered spatial response (JSON or application/geo+json)" }, "400": { description: "Validation error" } },
        },
      },
      "/convert": {
        post: {
          summary: "Stateless bidirectional 2D <-> 3D <-> N-D deterministic conversion (tilbit.envelope/v1)",
          responses: { "200": { description: "Converted spatial envelopes/GeoJSON/ECEF with explicit provenance" }, "400": { description: "Validation error" }, "413": { description: "Payload exceeds 256 KB" } },
        },
      },
      "/enrich": {
        post: {
          summary: "Stateless batch 2D/3D/N-D enrichment with 3DEP elevation, FEMA flood, USDA soil, and open layers",
          responses: { "200": { description: "Enriched tilbit.envelope/v1 or GeoJSON FeatureCollection" }, "400": { description: "Validation error or feature cap exceeded" }, "413": { description: "Payload exceeds 256 KB" } },
        },
      },
      "/v1/revocation": { get: { summary: "Off-host signed revocation status check (no-store)", responses: { "200": { description: "Signed revocation witness response" } } } },
      "/v1/witness/key": { post: { summary: "Deposit immutable owner Ed25519 key", responses: { "200": { description: "Key deposited" } } } },
      "/v1/witness/register": { post: { summary: "Register portable share channel (Ed25519 signed)", responses: { "200": { description: "Channel registered" } } } },
      "/v1/witness/revoke": { post: { summary: "Permanently revoke portable share channel (sticky)", responses: { "200": { description: "Channel revoked" } } } },
    },
  };
}

function llmsTxt(origin) {
  return `# Tilbit v9 Universal 3D Spatial Gateway (v${VERSION})
> Free, zero-install, zero-SDK-lock-in 3D spatial truth (ITRF2020/ECEF), GeoJSON, and off-host cryptographic revocation witness.

## Quick Examples (Plain HTTP GET, CORS Enabled)
- Point lookup (everyday/agent summary — elevation, flood zone, soil, nearby infrastructure):
  GET ${origin}/point?lat=47.54&lon=-122.34&radius_m=1500
- Area lookup (OGC bbox + RFC 7946 GeoJSON for QGIS/Leaflet/Mapbox):
  GET ${origin}/area?bbox=-122.40,47.50,-122.30,47.58&format=geojson
- Fast static-layer filtered query (skips upstream calls, <100ms):
  GET ${origin}/area?bbox=-122.40,47.50,-122.30,47.58&layers=populated_places,airports&max_records=5
- Bidirectional 2D <-> 3D <-> N-D conversion (lossless ECEF, synthesized 3DEP, lossy 2D disclosure):
  POST ${origin}/convert  {"target_format":"tilbit_envelope","z_policy":"synthesize_3dep","input":{"lat":47.54,"lon":-122.34}}
- Stateless batch 3D + federal context enrichment (up to 15 live / 50 static features):
  POST ${origin}/enrich   {"layers":["elevation","flood","soil"],"input":[{"lat":47.54,"lon":-122.34}]}
- Named profile filter:
  GET ${origin}/area?west=-122.40&south=47.50&east=-122.30&north=47.58&user_id=us-west-aviation

## Discovery & Standards
- Zero-Human Self-Discovery: ${origin}/.well-known/tilbit.json
- Zero-Install Remote Streamable HTTP MCP: POST ${origin}/mcp
- Compact Verifiable Handoff: add detail=compact on /point, /area, POST /convert, POST /enrich (returns morton_114 + content_sha256 + autonomy block)
- OpenAPI 3.1: ${origin}/openapi.json
- Health: ${origin}/health
- Valid layers: ${ALL_LAYERS.join(", ")}
- Named profiles: ${Object.keys(USER_PROFILES).join(", ")}
- Off-host Revocation Witness: GET ${origin}/v1/revocation | POST ${origin}/v1/witness/{key,register,revoke}
- Source & MCP Server: https://github.com/throttler300/tilbit-v9 (MCP Registry: io.github.throttler300/tilbit-v9)
- License: Public reads return source & license per layer (public domain / open datasets). Static public reads are free ($0).
`;
}

const USAGE = {
  service: "Tilbit v9 Universal 3D Spatial Gateway",
  version: VERSION,
  endpoints: {
    point: "GET /point?lat=<deg>&lon=<deg>&radius_m=<50..10000>",
    area: "GET /area?bbox=<w,s,e,n>  OR  GET /area?west=&south=&east=&north=",
    convert: "POST /convert (2D <-> 3D <-> N-D deterministic conversion)",
    enrich: "POST /enrich (batch 3D + federal context enrichment)",
    discovery: "GET /.well-known/tilbit.json",
    mcp_http: "POST /mcp (Remote Streamable HTTP MCP)",
    health: "GET /health",
    openapi: "GET /openapi.json",
    llms: "GET /llms.txt",
    revocation: "GET /v1/revocation | POST /v1/witness/{key,register,revoke}",
  },
  filter_params: ["layers", "sources", "user_id", "include_fields", "exclude_fields", "max_records", "include_ecef", "format=json|geojson"],
  valid_layers: ALL_LAYERS,
  valid_profiles: Object.keys(USER_PROFILES),
  limits: "bbox side <= 0.25 degrees; point radius_m 50..10000",
  client_requirements: "plain HTTP GET, CORS enabled, zero install, zero SDK lock-in",
};

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...CORS_HEADERS, "Cache-Control": "no-store" } });
    }
    const url = new URL(request.url);
    if (isWitnessPath(url.pathname)) {
      const resp = await forwardToWitness(request, env);
      const headers = new Headers(resp.headers);
      for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
      headers.set("Cache-Control", "no-store");
      return new Response(resp.body, { status: resp.status, headers });
    }
    if (request.method === "POST" && url.pathname === "/convert") {
      return handleConvert(request, { json, errJson, fetchJsonRetry, version: VERSION });
    }
    if (request.method === "POST" && url.pathname === "/enrich") {
      return handleEnrich(request, env, { json, errJson, fetchJsonRetry, pointToBbox, openLayers, version: VERSION });
    }
    if (request.method === "POST" && url.pathname === "/mcp") {
      return handleRemoteMcp(request, env, {
        json,
        corsHeaders: CORS_HEADERS,
        version: VERSION,
        execPoint: async (args, e) => {
          const lat = Number(args.lat), lon = Number(args.lon);
          const radiusM = args.radius_m != null ? Number(args.radius_m) : 1000;
          if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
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
        execEnrich: async (args, e) => {
          const fakeReq = new Request(url.origin + "/enrich", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(args) });
          return handleEnrich(fakeReq, e, { json, errJson, fetchJsonRetry, pointToBbox, openLayers, version: VERSION });
        },
      });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return errJson("METHOD_NOT_ALLOWED", "Only GET, HEAD, POST (/convert, /enrich, /v1/witness/*), and OPTIONS are supported", 405);
    }

    if (url.pathname === "/.well-known/tilbit.json") return json(wellKnownTilbit(url.origin, VERSION, ALL_LAYERS, Object.keys(USER_PROFILES)), 200);
    if (url.pathname === "/health") {
      return json({
        status: "ok",
        service: "tilbit-v9-gateway",
        version: VERSION,
        crs: "ITRF2020",
        revocation_witness_bound: Boolean(env && env.REVOCATION_WITNESS),
        capabilities: ["point", "area", "convert", "enrich", "universal_envelope_v1", "remote_mcp_http", "well_known_discovery", "compact_handoff", "autonomy_contract", "delegation_hook", "dynamic_filtering", "geojson", "openapi_3_1", "llms_txt", "cors", "off_host_revocation_witness"],
        valid_layers: ALL_LAYERS,
        valid_profiles: Object.keys(USER_PROFILES),
      }, 200, { "Cache-Control": "no-store" });
    }
    if (url.pathname === "/openapi.json") return json(openApiDoc(url.origin), 200);
    if (url.pathname === "/llms.txt") return textResp(llmsTxt(url.origin), 200);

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
      if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
        return errJson("INVALID_COORDS", "lat must be in [-90,90] and lon must be in [-180,180]", 400);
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
  },
};

export { RevocationWitness };
