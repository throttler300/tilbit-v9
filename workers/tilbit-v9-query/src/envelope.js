import { buildAutonomy, canonicalSha256Hex } from "./mesh.js";
// Tilbit Universal Spatial Envelope (tilbit.envelope/v1) & Bidirectional Deterministic Conversion
// Stateless POST /convert (2D <-> 3D <-> N-D) and POST /enrich for Cloudflare Workers.

const ENVELOPE_SCHEMA = "tilbit.envelope/v1";
const CONVERT_RESPONSE_SCHEMA = "tilbit.convert_response/v1";
const ENRICH_RESPONSE_SCHEMA = "tilbit.enrich_response/v1";
const A = 6378137.0;
const F = 1 / 298.257222101;
const E2 = 2 * F - F * F;
const B = A * (1 - F);
const EP2 = (A * A - B * B) / (B * B);

const VALID_TARGET_FORMATS = ["tilbit_envelope", "2d_geojson", "3d_geojson", "ecef_itrf2020"];
const VALID_Z_POLICIES = ["preserve", "synthesize_3dep", "caller_default", "drop_to_2d"];
const VALID_ENRICH_LAYERS = ["elevation", "flood", "soil", "populated_places", "airports", "ports", "faa_obstacles", "census_roads"];
const LIVE_UPSTREAM_LAYERS = new Set(["elevation", "flood", "soil"]);

const ALLOWED_CONVERT_KEYS = new Set(["target_format", "z_policy", "default_h_m", "preserve_dimensions", "detail", "input"]);
const ALLOWED_ENRICH_KEYS = new Set(["layers", "radius_m", "output_format", "detail", "input"]);

const MAX_BODY_BYTES = 262144; // 256 KB
const MAX_CONVERT_FEATURES = 50;
const MAX_ENRICH_LIVE_FEATURES = 15;
const MAX_ENRICH_STATIC_FEATURES = 50;

const GEOID_NOTE_EDGE =
  "Edge synthesized Z uses USGS 3DEP orthometric meters (NAVD88); exact ellipsoidal-orthometric geoid shift is available in the Python PROJ_NETWORK=OFF core.";

const r4 = (v) => Math.round(v * 1e4) / 1e4;
const r7 = (v) => Math.round(v * 1e7) / 1e7;

export function geodeticToEcef(lonDeg, latDeg, hM) {
  const phi = (latDeg * Math.PI) / 180;
  const lam = (lonDeg * Math.PI) / 180;
  const s = Math.sin(phi);
  const c = Math.cos(phi);
  const n = A / Math.sqrt(1 - E2 * s * s);
  return [
    (n + hM) * c * Math.cos(lam),
    (n + hM) * c * Math.sin(lam),
    (n * (1 - E2) + hM) * s,
  ];
}

export function ecefToGeodetic(x, y, z) {
  const p = Math.hypot(x, y);
  const lon = Math.atan2(y, x);
  if (p < 1e-12) {
    const lat = z >= 0 ? Math.PI / 2 : -Math.PI / 2;
    return [(lon * 180) / Math.PI, (lat * 180) / Math.PI, Math.abs(z) - B];
  }
  const theta = Math.atan2(z * A, p * B);
  let lat = Math.atan2(
    z + EP2 * B * Math.pow(Math.sin(theta), 3),
    p - E2 * A * Math.pow(Math.cos(theta), 3)
  );
  for (let i = 0; i < 5; i++) {
    const s = Math.sin(lat);
    const c = Math.cos(lat);
    const n = A / Math.sqrt(1 - E2 * s * s);
    const h = Math.abs(c) > 1e-10 ? p / c - n : Math.abs(z) / Math.abs(s) - n * (1 - E2);
    const next = Math.atan2(z, p * (1 - (E2 * n) / (n + h)));
    if (Math.abs(next - lat) < 1e-14) {
      lat = next;
      break;
    }
    lat = next;
  }
  const s = Math.sin(lat);
  const c = Math.cos(lat);
  const n = A / Math.sqrt(1 - E2 * s * s);
  const h = Math.abs(c) > 1e-10 ? p / c - n : Math.abs(z) / Math.abs(s) - n * (1 - E2);
  return [(lon * 180) / Math.PI, (lat * 180) / Math.PI, h];
}

function quantizeAxis(coordM) {
  // Matches tilbit_v9.tier1.geodesy._quantize_axis: [-7_000_000, +7_000_000] m -> 38-bit unsigned integer
  const minM = -7000000.0;
  const spanM = 14000000.0;
  const norm = Math.max(0, Math.min(1, (coordM - minM) / spanM));
  return BigInt(Math.round(norm * ((1n << 38n) - 1n).toString()));
}

export function encodeMorton114Hex(x, y, z) {
  const qx = quantizeAxis(x);
  const qy = quantizeAxis(y);
  const qz = quantizeAxis(z);
  let code = 0n;
  for (let bit = 37n; bit >= 0n; bit--) {
    code = (code << 3n) | (((qx >> bit) & 1n) << 2n) | (((qy >> bit) & 1n) << 1n) | ((qz >> bit) & 1n);
  }
  return "0x" + code.toString(16).padStart(29, "0");
}

const BASE32HEX_ALPHABET = "0123456789abcdefghijklmnopqrstuv";

function roundHalfToEven(val) {
  const f = Math.floor(val);
  const diff = val - f;
  if (diff > 0.5) return f + 1;
  if (diff < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

export function encodeMorton114Base32(x, y, z) {
  // Exact 100% bit-for-bit parity with src/tilbit_v9/tier1/geodesy.py:encode_morton_114
  const qx = BigInt(roundHalfToEven((x + 10000000.0) * 10000.0));
  const qy = BigInt(roundHalfToEven((y + 10000000.0) * 10000.0));
  const qz = BigInt(roundHalfToEven((z + 10000000.0) * 10000.0));
  let m = 0n;
  for (let b = 37n; b >= 0n; b--) {
    m = (m << 3n) | (((qx >> b) & 1n) << 2n) | (((qy >> b) & 1n) << 1n) | ((qz >> b) & 1n);
  }
  const val = m << 1n;
  let out = "";
  for (let i = 0; i < 23; i++) {
    out += BASE32HEX_ALPHABET[Number((val >> BigInt(5 * (22 - i))) & 0x1fn)];
  }
  return out;
}



function normalizeDelegation(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  return {
    on_behalf_of: raw.on_behalf_of ?? null,
    issuer_agent_id: raw.issuer_agent_id ?? null,
    scope: raw.scope ?? null,
    expires_at: raw.expires_at ?? null,
    max_hops: raw.max_hops != null ? Number(raw.max_hops) : null,
  };
}

function firstCoordFromGeom(geom) {
  if (!geom || typeof geom !== "object") return { error: "Missing geometry object" };
  const t = geom.type;
  const c = geom.coordinates;
  if (t === "Point" && Array.isArray(c) && c.length >= 2) return { coord: c };
  if (t === "LineString" && Array.isArray(c) && c.length && Array.isArray(c[0])) return { coord: c[0] };
  if (t === "Polygon" && Array.isArray(c) && c.length && Array.isArray(c[0]) && Array.isArray(c[0][0])) return { coord: c[0][0] };
  return { error: "Unsupported or malformed GeoJSON geometry type: " + String(t) };
}

function validateLonLat(lonRaw, latRaw) {
  const lon = Number(lonRaw);
  const lat = Number(latRaw);
  if (!Number.isFinite(lon) || !Number.isFinite(lat)) return { error: "lon and lat must be finite numbers" };
  if (lon < -180 || lon > 180 || lat < -90 || lat > 90) return { error: "lon must be in [-180,180] and lat in [-90,90]" };
  return { lon, lat };
}

function parseSingleItem(item) {
  if (Array.isArray(item) && item.length === 3 && item.every((v) => typeof v === "number" && Number.isFinite(v))) {
    const [lon, lat, h] = ecefToGeodetic(item[0], item[1], item[2]);
    return {
      ok: true,
      item: {
        id: null, lon, lat, h_m: h, from_ecef: true, ecef: [item[0], item[1], item[2]],
        geometry: { type: "Point", coordinates: [r7(lon), r7(lat), r4(h)] },
        dimensions: {}, temporal: { observed_at: null, valid_from: null, valid_to: null, epoch_id: null },
        delegation: null, properties: {}, source_meta: {},
      },
    };
  }
  if (!item || typeof item !== "object" || Array.isArray(item)) {
    return { ok: false, code: "INVALID_INPUT", error: "Each item must be a JSON object or [x,y,z] ECEF array" };
  }

  // tilbit.envelope/v1
  if (item.schema === ENVELOPE_SCHEMA && item.anchor && typeof item.anchor === "object") {
    const anc = item.anchor;
    let lon, lat, h = null, fromEcef = false, ecefArr = null;
    if (anc.x_ecef_m != null && anc.y_ecef_m != null && anc.z_ecef_m != null) {
      const ex = Number(anc.x_ecef_m), ey = Number(anc.y_ecef_m), ez = Number(anc.z_ecef_m);
      if (![ex, ey, ez].every(Number.isFinite)) return { ok: false, code: "INVALID_COORDINATES", error: "ECEF coordinates must be finite" };
      ecefArr = [ex, ey, ez];
      if (anc.lon_deg == null || anc.lat_deg == null) {
        [lon, lat, h] = ecefToGeodetic(ex, ey, ez);
        fromEcef = true;
      }
    }
    if (!fromEcef) {
      const ll = validateLonLat(anc.lon_deg, anc.lat_deg);
      if (ll.error) return { ok: false, code: "INVALID_COORDINATES", error: ll.error };
      lon = ll.lon; lat = ll.lat;
      h = anc.h_m != null ? Number(anc.h_m) : null;
      if (h !== null && !Number.isFinite(h)) return { ok: false, code: "INVALID_COORDINATES", error: "h_m must be finite" };
    }
    const t = item.temporal || {};
    return {
      ok: true,
      item: {
        id: item.id ?? null, lon, lat, h_m: h, from_ecef: fromEcef, ecef: ecefArr,
        geometry: item.geometry || { type: "Point", coordinates: h === null ? [lon, lat] : [lon, lat, h] },
        dimensions: { ...(item.dimensions || {}) },
        temporal: { observed_at: t.observed_at ?? null, valid_from: t.valid_from ?? null, valid_to: t.valid_to ?? null, epoch_id: t.epoch_id ?? null },
        delegation: normalizeDelegation(item.delegation),
        properties: { ...(item.properties || {}) },
        source_meta: { ...(item.provenance || {}) },
      },
    };
  }

  // GeoJSON Feature
  if (item.type === "Feature" && item.geometry) {
    const fc = firstCoordFromGeom(item.geometry);
    if (fc.error) return { ok: false, code: "INVALID_GEOMETRY", error: fc.error };
    const ll = validateLonLat(fc.coord[0], fc.coord[1]);
    if (ll.error) return { ok: false, code: "INVALID_COORDINATES", error: ll.error };
    const h = fc.coord.length >= 3 && fc.coord[2] != null ? Number(fc.coord[2]) : null;
    if (h !== null && !Number.isFinite(h)) return { ok: false, code: "INVALID_COORDINATES", error: "Z coordinate must be finite" };
    const props = { ...(item.properties || {}) };
    const dims = props._tilbit_dimensions && typeof props._tilbit_dimensions === "object" ? { ...props._tilbit_dimensions } : {};
    const t = props._tilbit_temporal && typeof props._tilbit_temporal === "object" ? props._tilbit_temporal : {};
    const deleg = normalizeDelegation(props._tilbit_delegation);
    delete props._tilbit_dimensions;
    delete props._tilbit_temporal;
    delete props._tilbit_delegation;
    return {
      ok: true,
      item: {
        id: item.id ?? null, lon: ll.lon, lat: ll.lat, h_m: h, from_ecef: false, ecef: null,
        geometry: item.geometry, dimensions: dims,
        temporal: { observed_at: t.observed_at ?? null, valid_from: t.valid_from ?? null, valid_to: t.valid_to ?? null, epoch_id: t.epoch_id ?? null },
        delegation: deleg, properties: props, source_meta: {},
      },
    };
  }

  // Raw GeoJSON Geometry
  if (item.type === "Point" || item.type === "LineString" || item.type === "Polygon") {
    const fc = firstCoordFromGeom(item);
    if (fc.error) return { ok: false, code: "INVALID_GEOMETRY", error: fc.error };
    const ll = validateLonLat(fc.coord[0], fc.coord[1]);
    if (ll.error) return { ok: false, code: "INVALID_COORDINATES", error: ll.error };
    const h = fc.coord.length >= 3 && fc.coord[2] != null ? Number(fc.coord[2]) : null;
    return {
      ok: true,
      item: {
        id: null, lon: ll.lon, lat: ll.lat, h_m: h, from_ecef: false, ecef: null,
        geometry: item, dimensions: {},
        temporal: { observed_at: null, valid_from: null, valid_to: null, epoch_id: null },
        delegation: null, properties: {}, source_meta: {},
      },
    };
  }

  // ECEF object
  if ("x_ecef_m" in item && "y_ecef_m" in item && "z_ecef_m" in item) {
    const x = Number(item.x_ecef_m), y = Number(item.y_ecef_m), z = Number(item.z_ecef_m);
    if (![x, y, z].every(Number.isFinite)) return { ok: false, code: "INVALID_COORDINATES", error: "ECEF coordinates must be finite" };
    const [lon, lat, h] = ecefToGeodetic(x, y, z);
    const t = item.temporal || {};
    return {
      ok: true,
      item: {
        id: item.id ?? null, lon, lat, h_m: h, from_ecef: true, ecef: [x, y, z],
        geometry: { type: "Point", coordinates: [r7(lon), r7(lat), r4(h)] },
        dimensions: { ...(item.dimensions || {}) },
        temporal: { observed_at: t.observed_at ?? null, valid_from: t.valid_from ?? null, valid_to: t.valid_to ?? null, epoch_id: t.epoch_id ?? null },
        delegation: normalizeDelegation(item.delegation), properties: { ...(item.properties || {}) }, source_meta: {},
      },
    };
  }

  // Pin object {lat, lon, h_m?}
  if (("lat" in item || "lat_deg" in item) && ("lon" in item || "lon_deg" in item)) {
    const ll = validateLonLat(item.lon ?? item.lon_deg, item.lat ?? item.lat_deg);
    if (ll.error) return { ok: false, code: "INVALID_COORDINATES", error: ll.error };
    const hRaw = item.h_m ?? item.elevation_m;
    const h = hRaw != null ? Number(hRaw) : null;
    if (h !== null && !Number.isFinite(h)) return { ok: false, code: "INVALID_COORDINATES", error: "h_m must be finite" };
    const t = item.temporal || {};
    return {
      ok: true,
      item: {
        id: item.id ?? null, lon: ll.lon, lat: ll.lat, h_m: h, from_ecef: false, ecef: null,
        geometry: { type: "Point", coordinates: h === null ? [ll.lon, ll.lat] : [ll.lon, ll.lat, h] },
        dimensions: { ...(item.dimensions || {}) },
        temporal: { observed_at: t.observed_at ?? null, valid_from: t.valid_from ?? null, valid_to: t.valid_to ?? null, epoch_id: t.epoch_id ?? null },
        delegation: normalizeDelegation(item.delegation), properties: { ...(item.properties || {}) }, source_meta: {},
      },
    };
  }

  return { ok: false, code: "INVALID_INPUT", error: "Unrecognized spatial input object; provide GeoJSON, ECEF, pin, or tilbit.envelope/v1" };
}

function extractItems(input) {
  let rawList;
  if (input && typeof input === "object" && !Array.isArray(input) && input.type === "FeatureCollection") {
    if (!Array.isArray(input.features) || input.features.length === 0) {
      return { ok: false, code: "INVALID_INPUT", error: "FeatureCollection.features must be a non-empty array" };
    }
    rawList = input.features;
  } else if (Array.isArray(input)) {
    if (input.length === 0) return { ok: false, code: "INVALID_INPUT", error: "Input array must not be empty" };
    // Distinguish single [x,y,z] ECEF tuple vs array of items
    if (input.length === 3 && input.every((v) => typeof v === "number")) rawList = [input];
    else rawList = input;
  } else if (input && typeof input === "object") {
    rawList = [input];
  } else {
    return { ok: false, code: "INVALID_INPUT", error: "input must be a JSON object or non-empty array" };
  }

  const parsed = [];
  for (const r of rawList) {
    const p = parseSingleItem(r);
    if (!p.ok) return p;
    parsed.push(p.item);
  }
  return { ok: true, items: parsed };
}

async function readJsonBody(request, errJson) {
  const cl = request.headers.get("content-length");
  if (cl && Number(cl) > MAX_BODY_BYTES) {
    return { error: errJson("PAYLOAD_TOO_LARGE", "Request body exceeds 256 KB limit", 413, { max_bytes: MAX_BODY_BYTES }) };
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_BODY_BYTES) {
    return { error: errJson("PAYLOAD_TOO_LARGE", "Request body exceeds 256 KB limit", 413, { max_bytes: MAX_BODY_BYTES }) };
  }
  try {
    const body = JSON.parse(text);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return { error: errJson("INVALID_JSON", "Request body must be a JSON object", 400) };
    }
    return { body };
  } catch {
    return { error: errJson("INVALID_JSON", "Malformed JSON request body", 400) };
  }
}

async function fetch3depElevation(lon, lat, fetchJsonRetry) {
  const url = `https://epqs.nationalmap.gov/v1/json?x=${lon.toFixed(6)}&y=${lat.toFixed(6)}&units=Meters&wkid=4326&includeDate=True`;
  const res = await fetchJsonRetry(url, {}, 2);
  const val = res.body ? Number(res.body.value) : NaN;
  if (res.status === 200 && Number.isFinite(val) && val > -1000000) return { ok: true, h_m: val, url };
  return { ok: false, h_m: null, url };
}

async function convertItems(items, opts, fetchJsonRetry, version) {
  const { targetFormat, zPolicy, defaultHM, preserveDimensions } = opts;
  const elevCache = new Map();
  const results = [];
  const summary = { lossless_count: 0, synthesized_count: 0, lossy_count: 0, unavailable_count: 0 };

  // Deduplicate 3DEP lookups in parallel if synthesize_3dep is active
  if (zPolicy === "synthesize_3dep" && targetFormat !== "2d_geojson") {
    const uniq = new Map();
    for (const it of items) {
      if (it.h_m === null) {
        const key = `${it.lon.toFixed(5)},${it.lat.toFixed(5)}`;
        if (!uniq.has(key)) uniq.set(key, [it.lon, it.lat]);
      }
    }
    await Promise.all(
      [...uniq.entries()].map(async ([k, [lon, lat]]) => {
        elevCache.set(k, await fetch3depElevation(lon, lat, fetchJsonRetry));
      })
    );
  }

  for (const it of items) {
    const origH = it.h_m;
    let hM = origH;
    let convMode = "lossless";
    let transformId = "GRS80_ECEF_EXACT_V1";
    let verticalDatum = origH !== null ? "ITRF2020_ELLIPSOIDAL" : null;
    let verticalAcc = null;
    let geoidNote = null;
    let source = it.source_meta.source || "caller_input";
    let license = it.source_meta.license || "caller_supplied";
    const dropped = [];
    const dims = { ...it.dimensions };

    if (targetFormat === "2d_geojson" || zPolicy === "drop_to_2d") {
      convMode = "lossy_projection";
      transformId = "PROJECT_2D_WGS84_V1";
      if (origH !== null) dropped.push("h_m");
      if (it.ecef !== null || origH !== null) dropped.push("x_ecef_m", "y_ecef_m", "z_ecef_m");
      if (!preserveDimensions && Object.keys(dims).length > 0) {
        for (const k of Object.keys(dims).sort()) dropped.push("dimensions." + k);
      }
      hM = null;
      verticalDatum = null;
    } else if (hM === null) {
      if (zPolicy === "synthesize_3dep") {
        const key = `${it.lon.toFixed(5)},${it.lat.toFixed(5)}`;
        const hit = elevCache.get(key);
        if (!hit || !hit.ok) {
          convMode = "unavailable_outside_coverage";
          transformId = "USGS_3DEP_EPQS_V1";
          source = "USGS 3DEP EPQS";
          license = "Public Domain (US Federal)";
          geoidNote = "Coordinate outside USGS 3DEP coverage; h_m kept null rather than fabricating 0.0 m.";
        } else {
          hM = hit.h_m;
          convMode = "synthesized";
          transformId = "USGS_3DEP_EPQS_V1+GRS80_ECEF_EXACT_V1";
          verticalDatum = "NAVD88_ORTHOMETRIC_3DEP";
          verticalAcc = 1.5;
          source = "USGS 3DEP EPQS";
          license = "Public Domain (US Federal)";
          geoidNote = GEOID_NOTE_EDGE;
        }
      } else if (zPolicy === "caller_default") {
        hM = defaultHM;
        convMode = "caller_supplied";
        transformId = "CALLER_H_M+GRS80_ECEF_EXACT_V1";
        verticalDatum = "CALLER_SUPPLIED";
        source = "caller_supplied";
      } else {
        if (targetFormat === "3d_geojson" || targetFormat === "ecef_itrf2020") {
          convMode = "unavailable_outside_coverage";
          transformId = "NONE_MISSING_Z";
        } else {
          convMode = "lossless";
          transformId = "ENVELOPE_ND_PASSTHROUGH_V1";
        }
      }
    }

    let xM = null, yM = null, zM = null, morton = null;
    if (hM !== null) {
      if (it.from_ecef && it.ecef && hM === origH) {
        [xM, yM, zM] = it.ecef;
      } else {
        [xM, yM, zM] = geodeticToEcef(it.lon, it.lat, hM);
      }
      morton = encodeMorton114Hex(xM, yM, zM);
    }

    const provenance = {
      transform_id: transformId,
      datum: "ITRF2020",
      vertical_datum: verticalDatum,
      vertical_accuracy_m: verticalAcc,
      conversion_mode: convMode,
      deterministic: true,
      dropped_dimensions: dropped,
      geoid_note: geoidNote,
      source,
      license,
      content_sha256: it.source_meta.content_sha256 ?? null,
      signature: it.source_meta.signature ?? null,
    };

    if (convMode === "lossless") summary.lossless_count++;
    else if (convMode === "synthesized" || convMode === "caller_supplied") summary.synthesized_count++;
    else if (convMode === "lossy_projection") summary.lossy_count++;
    else summary.unavailable_count++;

    if (targetFormat === "tilbit_envelope") {
      const geom = it.geometry.type === "Point"
        ? { type: "Point", coordinates: hM === null ? [r7(it.lon), r7(it.lat)] : [r7(it.lon), r7(it.lat), r4(hM)] }
        : it.geometry;
      results.push({
        schema: ENVELOPE_SCHEMA,
        id: it.id,
        anchor: {
          datum: "ITRF2020",
          lon_deg: r7(it.lon),
          lat_deg: r7(it.lat),
          h_m: hM !== null ? r4(hM) : null,
          x_ecef_m: xM !== null ? r4(xM) : null,
          y_ecef_m: yM !== null ? r4(yM) : null,
          z_ecef_m: zM !== null ? r4(zM) : null,
          morton_114: morton,
        },
        geometry: geom,
        dimensions: preserveDimensions ? dims : {},
        temporal: it.temporal,
        delegation: it.delegation,
        properties: it.properties,
        provenance,
      });
    } else if (targetFormat === "ecef_itrf2020") {
      results.push({
        id: it.id,
        datum: "ITRF2020",
        x_ecef_m: xM !== null ? r4(xM) : null,
        y_ecef_m: yM !== null ? r4(yM) : null,
        z_ecef_m: zM !== null ? r4(zM) : null,
        morton_114: morton,
        dimensions: preserveDimensions ? dims : {},
        provenance,
      });
    } else {
      const props = { ...it.properties, _tilbit_provenance: provenance };
      if (preserveDimensions && Object.keys(dims).length > 0) props._tilbit_dimensions = dims;
      if (Object.values(it.temporal).some((v) => v !== null)) props._tilbit_temporal = it.temporal;
      if (it.delegation) props._tilbit_delegation = it.delegation;
      const coords = targetFormat === "2d_geojson" || hM === null
        ? [r7(it.lon), r7(it.lat)]
        : [r7(it.lon), r7(it.lat), r4(hM)];
      results.push({
        type: "Feature",
        id: it.id,
        geometry: it.geometry.type === "Point" ? { type: "Point", coordinates: coords } : it.geometry,
        properties: props,
      });
    }
  }

  let coverageStatus = "full";
  if (summary.unavailable_count > 0) {
    coverageStatus = summary.unavailable_count === results.length ? "outside_coverage" : "partial";
  }
  const pureLossless =
    coverageStatus === "full" &&
    summary.lossless_count === results.length &&
    summary.synthesized_count === 0 &&
    summary.lossy_count === 0;
  const autonomy = buildAutonomy({
    coverageStatus,
    advisoryOnly: !pureLossless,
    verticalAccuracyNote: pureLossless
      ? "Lossless closed-form GRS80/ITRF2020 deterministic transform (<0.001 m round-trip)."
      : summary.unavailable_count > 0
        ? "One or more coordinates outside USGS 3DEP coverage (h_m kept null); verify coverage before acting."
        : summary.lossy_count > 0
          ? "Lossy 2D projection dropped vertical/N-D dimensions (see dropped_dimensions)."
          : "Edge synthesized Z uses USGS 3DEP orthometric meters (NAVD88, ~1.5 m accuracy); advisory only.",
    horizontalAccuracyM: pureLossless ? 0.001 : null,
    safeForAutonomousAction: pureLossless,
  });

  return {
    schema: CONVERT_RESPONSE_SCHEMA,
    version,
    target_format: targetFormat,
    count: results.length,
    autonomy,
    results,
    summary,
  };
}

export async function handleConvert(request, deps) {
  const { json, errJson, fetchJsonRetry, version } = deps;
  const parsedBody = await readJsonBody(request, errJson);
  if (parsedBody.error) return parsedBody.error;
  const body = parsedBody.body;

  const unknown = Object.keys(body).filter((k) => !ALLOWED_CONVERT_KEYS.has(k));
  if (unknown.length > 0) {
    return errJson("UNKNOWN_BODY_PARAM", "Unrecognized body parameter(s): " + unknown.join(", "), 400, {
      unknown_keys: unknown,
      allowed_keys: [...ALLOWED_CONVERT_KEYS],
    });
  }
  if (!("input" in body)) {
    return errJson("MISSING_INPUT", "input is required for POST /convert", 400);
  }
  const targetFormat = body.target_format ?? "tilbit_envelope";
  const zPolicy = body.z_policy ?? "preserve";
  const defaultHM = body.default_h_m ?? null;
  const preserveDimensions = body.preserve_dimensions !== false;
  const detail = body.detail ?? "full";
  if (detail !== "full" && detail !== "compact") {
    return errJson("INVALID_DETAIL", "detail must be 'full' or 'compact'", 400, { valid_values: ["full", "compact"] });
  }

  if (!VALID_TARGET_FORMATS.includes(targetFormat)) {
    return errJson("INVALID_CONVERSION_OPTION", "Unsupported target_format: " + String(targetFormat), 400, { valid_values: VALID_TARGET_FORMATS });
  }
  if (!VALID_Z_POLICIES.includes(zPolicy)) {
    return errJson("INVALID_CONVERSION_OPTION", "Unsupported z_policy: " + String(zPolicy), 400, { valid_values: VALID_Z_POLICIES });
  }
  if (zPolicy === "caller_default" && (typeof defaultHM !== "number" || !Number.isFinite(defaultHM))) {
    return errJson("INVALID_CONVERSION_OPTION", "default_h_m must be a finite number when z_policy is caller_default", 400);
  }

  const extracted = extractItems(body.input);
  if (!extracted.ok) return errJson(extracted.code, extracted.error, 400);
  if (extracted.items.length > MAX_CONVERT_FEATURES) {
    return errJson("FEATURE_LIMIT_EXCEEDED", `Maximum ${MAX_CONVERT_FEATURES} items per /convert request (got ${extracted.items.length})`, 400, { max_features: MAX_CONVERT_FEATURES });
  }

  const out = await convertItems(extracted.items, { targetFormat, zPolicy, defaultHM, preserveDimensions }, fetchJsonRetry, version);
  if (detail === "compact") {
    const compactItems = out.results.map((r) => {
      const anc = r.anchor || r;
      const prov = r.provenance || (r.properties && r.properties._tilbit_provenance) || {};
      return {
        id: r.id ?? null,
        morton_114: anc.morton_114 ?? null,
        lon_deg: anc.lon_deg ?? null,
        lat_deg: anc.lat_deg ?? null,
        h_m: anc.h_m ?? null,
        conversion_mode: prov.conversion_mode ?? null,
        delegation: r.delegation ?? null,
      };
    });
    const payload = {
      schema: "tilbit.compact_handoff/v1",
      source_schema: out.schema,
      version,
      detail: "compact",
      count: out.count,
      morton_114: compactItems[0]?.morton_114 ?? null,
      summary: out.summary,
      autonomy: out.autonomy,
      items: compactItems,
    };
    payload.content_sha256 = await canonicalSha256Hex(payload);
    return json(payload, 200, { "Cache-Control": "no-store" });
  }
  const accept = request.headers.get("accept") || "";
  if ((targetFormat === "2d_geojson" || targetFormat === "3d_geojson") && accept.includes("application/geo+json")) {
    return json({ type: "FeatureCollection", tilbit_meta: { schema: out.schema, version, count: out.count, summary: out.summary }, features: out.results }, 200, {
      "Content-Type": "application/geo+json; charset=utf-8",
      "Cache-Control": "no-store",
    });
  }
  return json(out, 200, { "Cache-Control": "no-store" });
}

export async function handleEnrich(request, env, deps) {
  const { json, errJson, fetchJsonRetry, pointToBbox, openLayers, version } = deps;
  const parsedBody = await readJsonBody(request, errJson);
  if (parsedBody.error) return parsedBody.error;
  const body = parsedBody.body;

  const unknown = Object.keys(body).filter((k) => !ALLOWED_ENRICH_KEYS.has(k));
  if (unknown.length > 0) {
    return errJson("UNKNOWN_BODY_PARAM", "Unrecognized body parameter(s): " + unknown.join(", "), 400, {
      unknown_keys: unknown,
      allowed_keys: [...ALLOWED_ENRICH_KEYS],
    });
  }
  if (!("input" in body)) {
    return errJson("MISSING_INPUT", "input is required for POST /enrich", 400);
  }

  const layers = Array.isArray(body.layers) ? body.layers : ["elevation", "flood", "soil", "populated_places", "airports"];
  const badLayers = layers.filter((l) => !VALID_ENRICH_LAYERS.includes(l));
  if (badLayers.length > 0 || layers.length === 0) {
    return errJson("INVALID_LAYERS", "Invalid layer(s): " + badLayers.join(", "), 400, { valid_layers: VALID_ENRICH_LAYERS });
  }
  const radiusM = body.radius_m ?? 1000;
  if (typeof radiusM !== "number" || !Number.isFinite(radiusM) || radiusM < 50 || radiusM > 10000) {
    return errJson("INVALID_RADIUS", "radius_m must be between 50 and 10000 meters", 400);
  }
  const outputFormat = body.output_format ?? "tilbit_envelope";
  const detail = body.detail ?? "full";
  if (detail !== "full" && detail !== "compact") {
    return errJson("INVALID_DETAIL", "detail must be 'full' or 'compact'", 400, { valid_values: ["full", "compact"] });
  }
  if (outputFormat !== "tilbit_envelope" && outputFormat !== "geojson") {
    return errJson("INVALID_CONVERSION_OPTION", "output_format must be tilbit_envelope or geojson", 400, { valid_values: ["tilbit_envelope", "geojson"] });
  }

  const extracted = extractItems(body.input);
  if (!extracted.ok) return errJson(extracted.code, extracted.error, 400);

  const layerSet = new Set(layers);
  const usesLive = layers.some((l) => LIVE_UPSTREAM_LAYERS.has(l));
  const cap = usesLive ? MAX_ENRICH_LIVE_FEATURES : MAX_ENRICH_STATIC_FEATURES;
  if (extracted.items.length > cap) {
    return errJson(
      "FEATURE_LIMIT_EXCEEDED",
      `Maximum ${cap} features per /enrich request for selected layers (got ${extracted.items.length})`,
      400,
      { max_features: cap, live_upstream_requested: usesLive }
    );
  }

  // Convert + synthesize 3DEP elevation (deduplicated inside convertItems)
  const converted = await convertItems(
    extracted.items,
    { targetFormat: "tilbit_envelope", zPolicy: layerSet.has("elevation") ? "synthesize_3dep" : "preserve", defaultHM: null, preserveDimensions: true },
    fetchJsonRetry,
    version
  );

  // Deduplicate coordinate-level enrichment for flood, soil, and open layers
  const wantFlood = layerSet.has("flood");
  const wantSoil = layerSet.has("soil");
  const wantOpen = ["populated_places", "airports", "ports", "faa_obstacles", "census_roads"].some((l) => layerSet.has(l));

  const uniqCoords = new Map();
  for (const envItem of converted.results) {
    const key = `${envItem.anchor.lon_deg.toFixed(5)},${envItem.anchor.lat_deg.toFixed(5)}`;
    if (!uniqCoords.has(key)) uniqCoords.set(key, [envItem.anchor.lon_deg, envItem.anchor.lat_deg]);
  }

  const ctxCache = new Map();
  let allUpstreamOk = true;

  await Promise.all(
    [...uniqCoords.entries()].map(async ([key, [lon, lat]]) => {
      const [west, south, east, north] = pointToBbox(lat, lon, radiusM);
      const ctx = {};
      const jobs = [];
      if (wantFlood) {
        const femaUrl =
          "https://hazards.fema.gov/arcgis/rest/services/public/NFHL/MapServer/28/query?geometry=" +
          encodeURIComponent(`${west},${south},${east},${north}`) +
          "&geometryType=esriGeometryEnvelope&inSR=4326&spatialRel=esriSpatialRelIntersects&outFields=FLD_ZONE%2CZONE_SUBTY%2CSFHA_TF%2CDFIRM_ID&returnGeometry=false&f=json";
        jobs.push(
          fetchJsonRetry(femaUrl, {}, 2).then((res) => {
            if (res.status === 200 && res.body && Array.isArray(res.body.features)) {
              const zones = [...new Set(res.body.features.map((f) => f.attributes && f.attributes.FLD_ZONE).filter(Boolean))];
              ctx.flood_zones = { value: zones, unit: "fema_zone", kind: "list", source: "FEMA NFHL" };
            } else {
              allUpstreamOk = false;
              ctx.flood_zones = { value: null, unit: "fema_zone", kind: "error", source: "FEMA NFHL", error: "upstream_unavailable" };
            }
          })
        );
      }
      if (wantSoil) {
        const sda = "https://sdmdataaccess.sc.egov.usda.gov/Tabular/post.rest";
        const wkt = `polygon((${west} ${south}, ${east} ${south}, ${east} ${north}, ${west} ${north}, ${west} ${south}))`;
        const sql =
          "SELECT TOP 5 mu.mukey, mu.musym, mu.muname FROM mapunit mu WHERE mu.mukey IN (SELECT * FROM SDA_Get_Mukey_from_intersection_with_WktWgs84('" +
          wkt +
          "'))";
        jobs.push(
          fetchJsonRetry(sda, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query: sql, format: "JSON+COLUMNNAME" }) }, 2).then((res) => {
            if (res.status === 200 && res.body && Array.isArray(res.body.Table) && res.body.Table.length > 1) {
              const units = res.body.Table.slice(1).map((row) => row[2]).filter(Boolean);
              ctx.soil_units = { value: units, unit: "ssurgo_muname", kind: "list", source: "USDA SSURGO" };
            } else if (res.status === 200) {
              ctx.soil_units = { value: [], unit: "ssurgo_muname", kind: "list", source: "USDA SSURGO" };
            } else {
              allUpstreamOk = false;
              ctx.soil_units = { value: null, unit: "ssurgo_muname", kind: "error", source: "USDA SSURGO", error: "upstream_unavailable" };
            }
          })
        );
      }
      if (wantOpen && env) {
        const fakeFilter = { layers, include_fields: [], exclude_fields: [], include_ecef: false, max_records: 5 };
        jobs.push(
          openLayers(env, west, south, east, north, layerSet, fakeFilter).then((openOut) => {
            if (openOut && openOut.layers) {
              const counts = {};
              for (const [k, v] of Object.entries(openOut.layers)) {
                counts[k] = typeof v.returned_records === "number" ? v.returned_records : (v.records ? v.records.length : 0);
              }
              ctx.open_layer_counts = { value: counts, unit: "count", kind: "map", source: "Tilbit Edge Open Layers" };
            }
          })
        );
      }
      await Promise.all(jobs);
      ctxCache.set(key, ctx);
    })
  );

  for (const envItem of converted.results) {
    if (envItem.anchor.h_m !== null) {
      envItem.dimensions.elevation_ft = envItem.dimensions.elevation_ft || {
        value: r4(envItem.anchor.h_m * 3.280839895),
        unit: "ft",
        kind: "scalar",
        source: envItem.provenance.source,
      };
    }
    const key = `${envItem.anchor.lon_deg.toFixed(5)},${envItem.anchor.lat_deg.toFixed(5)}`;
    const ctx = ctxCache.get(key) || {};
    for (const [k, v] of Object.entries(ctx)) envItem.dimensions[k] = v;
  }

  let enrichCov = "full";
  if (converted.summary.unavailable_count === converted.results.length) enrichCov = "outside_coverage";
  else if (converted.summary.unavailable_count > 0 || !allUpstreamOk) enrichCov = "partial";
  const enrichAutonomy = buildAutonomy({
    coverageStatus: enrichCov,
    advisoryOnly: true,
    verticalAccuracyNote:
      enrichCov === "outside_coverage"
        ? "All coordinates outside US 3DEP elevation coverage (h_m kept null)."
        : "Enriched federal layers (USGS 3DEP NAVD88 ~1.5 m, FEMA NFHL, USDA SSURGO) are advisory only.",
    horizontalAccuracyM: null,
    safeForAutonomousAction: false,
  });

  if (detail === "compact") {
    const compactItems = converted.results.map((e) => ({
      id: e.id ?? null,
      morton_114: e.anchor.morton_114,
      lon_deg: e.anchor.lon_deg,
      lat_deg: e.anchor.lat_deg,
      h_m: e.anchor.h_m,
      flood_zones: e.dimensions.flood_zones ? e.dimensions.flood_zones.value : null,
      conversion_mode: e.provenance.conversion_mode,
      delegation: e.delegation ?? null,
    }));
    const payload = {
      schema: "tilbit.compact_handoff/v1",
      source_schema: ENRICH_RESPONSE_SCHEMA,
      version,
      detail: "compact",
      count: converted.results.length,
      unique_coordinates_queried: uniqCoords.size,
      morton_114: compactItems[0]?.morton_114 ?? null,
      summary: converted.summary,
      autonomy: enrichAutonomy,
      items: compactItems,
    };
    payload.content_sha256 = await canonicalSha256Hex(payload);
    return json(payload, 200, { "Cache-Control": "no-store" });
  }

  if (outputFormat === "geojson") {
    const fc = {
      type: "FeatureCollection",
      tilbit_meta: {
        schema: ENRICH_RESPONSE_SCHEMA,
        version,
        layers,
        radius_m: radiusM,
        count: converted.results.length,
        unique_coordinates_queried: uniqCoords.size,
        all_upstream_sources_ok: allUpstreamOk,
        summary: converted.summary,
      },
      features: converted.results.map((e) => ({
        type: "Feature",
        id: e.id,
        geometry: e.geometry,
        properties: { ...e.properties, _tilbit_anchor: e.anchor, _tilbit_dimensions: e.dimensions, _tilbit_provenance: e.provenance },
      })),
    };
    return json(fc, 200, { "Content-Type": "application/geo+json; charset=utf-8", "Cache-Control": "no-store" });
  }

  return json(
    {
      schema: ENRICH_RESPONSE_SCHEMA,
      version,
      layers,
      radius_m: radiusM,
      count: converted.results.length,
      unique_coordinates_queried: uniqCoords.size,
      all_upstream_sources_ok: allUpstreamOk,
      autonomy: enrichAutonomy,
      results: converted.results,
      summary: converted.summary,
    },
    200,
    { "Cache-Control": "no-store" }
  );
}
