// Tilbit v9 Deterministic 3D Addressing Math (ITRF2020 ECEF + 114-bit Morton Index)
// Bit-for-bit parity with workers/tilbit-v9-query/src/envelope.js and src/tilbit_v9/tier1/geodesy.py.
// Pure ES module, zero DOM dependencies, safe in both browser and Node.

export const GRS80_A = 6378137.0;
export const GRS80_F = 1 / 298.257222101;
export const GRS80_E2 = 2 * GRS80_F - GRS80_F * GRS80_F;
export const GRS80_B = GRS80_A * (1 - GRS80_F);
export const GRS80_EP2 = (GRS80_A * GRS80_A - GRS80_B * GRS80_B) / (GRS80_B * GRS80_B);

const R_EARTH_M = 6371008.8;
const r4 = (v) => Math.round(v * 1e4) / 1e4;
const r6 = (v) => Math.round(v * 1e6) / 1e6;

/**
 * Convert geodetic (lonDeg, latDeg, hM) to ITRF2020/GRS80 ECEF [X, Y, Z] in meters.
 * Exact parity with workers/tilbit-v9-query/src/envelope.js.
 */
export function geodeticToEcef(lonDeg, latDeg, hM = 0) {
  const phi = (latDeg * Math.PI) / 180;
  const lam = (lonDeg * Math.PI) / 180;
  const s = Math.sin(phi);
  const c = Math.cos(phi);
  const n = GRS80_A / Math.sqrt(1 - GRS80_E2 * s * s);
  return [
    (n + hM) * c * Math.cos(lam),
    (n + hM) * c * Math.sin(lam),
    (n * (1 - GRS80_E2) + hM) * s,
  ];
}

/**
 * Convert ITRF2020/GRS80 ECEF (x, y, z) in meters to [lonDeg, latDeg, hM].
 */
export function ecefToGeodetic(x, y, z) {
  const p = Math.hypot(x, y);
  const lon = Math.atan2(y, x);
  if (p < 1e-12) {
    const lat = z >= 0 ? Math.PI / 2 : -Math.PI / 2;
    return [(lon * 180) / Math.PI, (lat * 180) / Math.PI, Math.abs(z) - GRS80_B];
  }
  const theta = Math.atan2(z * GRS80_A, p * GRS80_B);
  let lat = Math.atan2(
    z + GRS80_EP2 * GRS80_B * Math.pow(Math.sin(theta), 3),
    p - GRS80_E2 * GRS80_A * Math.pow(Math.cos(theta), 3)
  );
  for (let i = 0; i < 5; i++) {
    const s = Math.sin(lat);
    const c = Math.cos(lat);
    const n = GRS80_A / Math.sqrt(1 - GRS80_E2 * s * s);
    const h = Math.abs(c) > 1e-10 ? p / c - n : Math.abs(z) / Math.abs(s) - n * (1 - GRS80_E2);
    const next = Math.atan2(z, p * (1 - (GRS80_E2 * n) / (n + h)));
    if (Math.abs(next - lat) < 1e-14) {
      lat = next;
      break;
    }
    lat = next;
  }
  const s = Math.sin(lat);
  const c = Math.cos(lat);
  const n = GRS80_A / Math.sqrt(1 - GRS80_E2 * s * s);
  const h = Math.abs(c) > 1e-10 ? p / c - n : Math.abs(z) / Math.abs(s) - n * (1 - GRS80_E2);
  return [(lon * 180) / Math.PI, (lat * 180) / Math.PI, h];
}

function quantizeAxis(coordM) {
  const minM = -7000000.0;
  const spanM = 14000000.0;
  const norm = Math.max(0, Math.min(1, (coordM - minM) / spanM));
  return BigInt(Math.round(norm * ((1n << 38n) - 1n).toString()));
}

/**
 * Compute Tilbit 114-bit Morton spatial index hex string ("0x" + 29 hex chars).
 * Exact bit-for-bit parity with workers/tilbit-v9-query/src/envelope.js.
 */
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

/**
 * Build a complete Tilbit 3D address object for a coordinate + ground elevation + AGL offset.
 */
export function buildTilbitAddress(lon, lat, groundM = 0, aglM = 0) {
  const safeGround = Number.isFinite(groundM) ? groundM : 0;
  const safeAgl = Number.isFinite(aglM) ? aglM : 0;
  const absElevationM = safeGround + safeAgl;
  const [x, y, z] = geodeticToEcef(lon, lat, absElevationM);
  const morton114 = encodeMorton114Hex(x, y, z);
  const mortonShort = morton114.slice(0, 10) + "…" + morton114.slice(-6);
  let verticalBand = "Ground surface";
  if (safeAgl <= -1) verticalBand = "Underground / Subsurface";
  else if (safeAgl >= 1 && safeAgl < 45) verticalBand = "Structure / Rooftop";
  else if (safeAgl >= 45) verticalBand = "Low-Altitude / Drone Airspace";
  return {
    lon: r6(lon),
    lat: r6(lat),
    groundM: r4(safeGround),
    aglM: r4(safeAgl),
    absElevationM: r4(absElevationM),
    ecef: [r4(x), r4(y), r4(z)],
    morton114,
    mortonShort,
    verticalBand,
  };
}

/**
 * Great-circle (2D surface) distance in meters between two lon/lat points.
 */
export function haversineDistanceM(lon1, lat1, lon2, lat2) {
  const toRad = Math.PI / 180;
  const dLat = (lat2 - lat1) * toRad;
  const dLon = (lon2 - lon1) * toRad;
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * toRad) * Math.cos(lat2 * toRad) * Math.sin(dLon / 2) ** 2;
  return 2 * R_EARTH_M * Math.asin(Math.min(1, Math.sqrt(a)));
}

/**
 * Compare two Tilbit 3D addresses: true 3D ECEF Euclidean distance vs flat 2D distance,
 * elevation delta, slope/grade, and whether 2D lat/lon collides.
 */
export function compareTwo3DSpots(addrA, addrB) {
  const dx = addrB.ecef[0] - addrA.ecef[0];
  const dy = addrB.ecef[1] - addrA.ecef[1];
  const dz = addrB.ecef[2] - addrA.ecef[2];
  const distance3DM = Math.hypot(dx, dy, dz);
  const distance2DM = haversineDistanceM(addrA.lon, addrA.lat, addrB.lon, addrB.lat);
  const deltaHM = addrB.absElevationM - addrA.absElevationM;
  const same2DPin = distance2DM < 1.0;
  const slopePct = distance2DM > 0.1 ? (Math.abs(deltaHM) / distance2DM) * 100 : (Math.abs(deltaHM) > 0.01 ? Infinity : 0);
  const slopeDeg = distance2DM > 0.1 ? (Math.atan2(Math.abs(deltaHM), distance2DM) * 180) / Math.PI : (Math.abs(deltaHM) > 0.01 ? 90 : 0);
  return {
    distance3DM,
    distance2DM,
    deltaHM,
    same2DPin,
    slopePct,
    slopeDeg,
    mortonDiffers: addrA.morton114 !== addrB.morton114,
  };
}

/**
 * Approximate polygon area in square meters using spherical excess / equirectangular projection.
 */
export function polygonAreaSqM(ringLonLat) {
  if (!Array.isArray(ringLonLat) || ringLonLat.length < 3) return 0;
  const meanLatRad = (ringLonLat.reduce((s, p) => s + p[1], 0) / ringLonLat.length) * (Math.PI / 180);
  const mPerDegLat = 111132.954;
  const mPerDegLon = 111132.954 * Math.cos(meanLatRad);
  let sum = 0;
  for (let i = 0; i < ringLonLat.length; i++) {
    const [x1, y1] = ringLonLat[i];
    const [x2, y2] = ringLonLat[(i + 1) % ringLonLat.length];
    sum += (x1 * mPerDegLon) * (y2 * mPerDegLat) - (x2 * mPerDegLon) * (y1 * mPerDegLat);
  }
  return Math.abs(sum) * 0.5;
}

/**
 * Compute everyday spatial metrics for a set of features (and optional polygon ring).
 */
export function computeDatasetMetrics(features, polygonRing = null) {
  const count = features.length;
  let minZ = Infinity;
  let maxZ = -Infinity;
  let elevGainM = 0;
  let dist2DM = 0;
  let dist3DM = 0;
  const profile = [];

  for (let i = 0; i < count; i++) {
    const f = features[i];
    const z = typeof f.z === "number" && Number.isFinite(f.z) ? f.z : null;
    if (z !== null) {
      if (z < minZ) minZ = z;
      if (z > maxZ) maxZ = z;
    }
    if (i > 0) {
      const prev = features[i - 1];
      const seg2d = haversineDistanceM(prev.lon, prev.lat, f.lon, f.lat);
      dist2DM += seg2d;
      const prevZ = typeof prev.z === "number" && Number.isFinite(prev.z) ? prev.z : 0;
      const curZ = z !== null ? z : prevZ;
      const dZ = curZ - prevZ;
      if (dZ > 0) elevGainM += dZ;
      dist3DM += Math.hypot(seg2d, dZ);
    }
    profile.push({ distM: dist2DM, z });
  }

  let areaSqM = 0;
  if (polygonRing && polygonRing.length >= 3) {
    areaSqM = polygonAreaSqM(polygonRing);
  } else if (count >= 4) {
    const first = features[0];
    const last = features[count - 1];
    if (haversineDistanceM(first.lon, first.lat, last.lon, last.lat) < 5) {
      areaSqM = polygonAreaSqM(features.map((f) => [f.lon, f.lat]));
    }
  }

  return {
    count,
    minZ: minZ === Infinity ? null : r4(minZ),
    maxZ: maxZ === -Infinity ? null : r4(maxZ),
    elevGainM: r4(elevGainM),
    dist2DM: r4(dist2DM),
    dist3DM: r4(dist3DM),
    areaSqM: r4(areaSqM),
    areaAcres: r4(areaSqM / 4046.8564224),
    areaHa: r4(areaSqM / 10000),
    profile,
  };
}

function canonicalSort(val) {
  if (val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) return val.map(canonicalSort);
  const out = {};
  for (const k of Object.keys(val).sort()) {
    out[k] = canonicalSort(val[k]);
  }
  return out;
}

export async function canonicalSha256Hex(obj) {
  const canon = JSON.stringify(canonicalSort(obj));
  const bytes = new TextEncoder().encode(canon);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Build a compact tilbit.envelope/v1 preview object for "What Machines See".
 */
export function buildClientEnvelope(addr, workerVerification = null, name = "Pinned 3D Spot") {
  return {
    schema: "tilbit.envelope/v1",
    anchor: {
      datum: "ITRF2020",
      lon_deg: addr.lon,
      lat_deg: addr.lat,
      h_m: addr.absElevationM,
      x_ecef_m: addr.ecef[0],
      y_ecef_m: addr.ecef[1],
      z_ecef_m: addr.ecef[2],
      morton_114: addr.morton114,
    },
    geometry: {
      type: "Point",
      coordinates: [addr.lon, addr.lat, addr.absElevationM],
    },
    dimensions: {
      ground_elevation_m: addr.groundM,
      height_above_ground_m: addr.aglM,
      vertical_band: addr.verticalBand,
    },
    properties: { name },
    provenance: {
      transform_id: "GRS80_ECEF_EXACT_V1",
      datum: "ITRF2020",
      vertical_datum: workerVerification?.verified ? "NAVD88_3DEP_PLUS_AGL" : "AWS_TERRARIUM_DEM_PLUS_AGL",
      conversion_mode: "lossless",
      deterministic: true,
      source: workerVerification?.verified ? "tilbit_v040_worker_3dep" : "client_terrarium_tiles",
      content_sha256: workerVerification?.content_sha256 || null,
    },
  };
}

export function encodeShareHash({
  lat, lon, agl = 0, pitch = 58, bearing = -25, zoom = 15.2,
  world = null, demo = null, slice = null, select = false,
  subdepth = null, twin = false, tab = null, basemap = null,
}) {
  const parts = [
    Number(lat).toFixed(6),
    Number(lon).toFixed(6),
    Number(agl).toFixed(1),
    Number(pitch).toFixed(0),
    Number(bearing).toFixed(0),
    Number(zoom).toFixed(2),
  ];
  const extra = new URLSearchParams();
  if (world) extra.set("world", String(world));
  if (demo) extra.set("demo", String(demo));
  if (slice && slice !== "all") extra.set("slice", String(slice));
  if (select) extra.set("select", "1");
  if (Number.isFinite(subdepth) && subdepth !== 30) extra.set("subdepth", String(Math.round(subdepth)));
  if (twin) extra.set("twin", "demo");
  if (tab && tab !== "human") extra.set("tab", String(tab));
  if (basemap && basemap !== "sat") extra.set("basemap", String(basemap));
  const qs = extra.toString();
  return "#tilbit=" + parts.join(",") + (qs ? "&" + qs : "");
}

export function decodeShareHash(hashStr) {
  if (!hashStr || !hashStr.includes("tilbit=")) return null;
  const after = hashStr.split("tilbit=")[1];
  const ampIdx = after.indexOf("&");
  const raw = ampIdx >= 0 ? after.slice(0, ampIdx) : after;
  const extra = new URLSearchParams(ampIdx >= 0 ? after.slice(ampIdx + 1) : "");
  const nums = raw.split(",").map(Number);
  if (nums.length < 2 || !Number.isFinite(nums[0]) || !Number.isFinite(nums[1])) return null;
  const [lat, lon, agl = 0, pitch = 58, bearing = -25, zoom = 15.2] = nums;
  if (lat < -85 || lat > 85 || lon < -180 || lon > 180) return null;
  const subdepthNum = extra.has("subdepth") ? Number(extra.get("subdepth")) : 30;
  return {
    lat,
    lon,
    agl: Number.isFinite(agl) ? Math.max(-50, Math.min(550, agl)) : 0,
    pitch: Number.isFinite(pitch) ? Math.max(0, Math.min(80, pitch)) : 58,
    bearing: Number.isFinite(bearing) ? bearing : -25,
    zoom: Number.isFinite(zoom) ? Math.max(2, Math.min(19, zoom)) : 15.2,
    world: extra.get("world") || null,
    demo: extra.get("demo") || null,
    slice: extra.get("slice") || "all",
    select: extra.get("select") === "1",
    subdepth: Number.isFinite(subdepthNum) ? Math.max(5, Math.min(200, subdepthNum)) : 30,
    twin: extra.get("twin") === "demo",
    tab: extra.get("tab") || "human",
    basemap: extra.get("basemap") || "sat",
  };
}


const BASE32HEX_ALPHABET = "0123456789abcdefghijklmnopqrstuv";

function roundHalfToEven(val) {
  const f = Math.floor(val);
  const diff = val - f;
  if (diff > 0.5) return f + 1;
  if (diff < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

/**
 * Encode ITRF2020/ECEF (x, y, z) meters into canonical 23-char base32hex Morton-114 key.
 * Exact bit-for-bit parity with src/tilbit_v9/frames.py and workers/tilbit-v9-query/src/frames.js.
 */
export function encodeMorton114Base32(x, y, z) {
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

/**
 * Build a versioned tilbit.addr/v2 Frame-0 N-D URI:
 * tilbit://0@v1/e1/<axis_set>/<per_axis_keys>[#<branch_id>]
 */
export function encodeFrame0Uri(lonDeg, latDeg, hM = 0, extraAxes = null, branchId = null) {
  const [x, y, z] = geodeticToEcef(lonDeg, latDeg, hM);
  const morton = encodeMorton114Base32(x, y, z);
  const axes = [["xyz:m114", morton]];
  if (extraAxes) {
    for (const [k, v] of Object.entries(extraAxes)) {
      if (v !== null && v !== undefined) axes.push([k, String(v)]);
    }
  }
  const axisSet = axes.map(([a]) => a).join(",");
  const axisKeys = axes.map(([, k]) => k).join(",");
  const base = "tilbit://0@v1/e1/" + axisSet + "/" + axisKeys;
  return branchId ? base + "#" + branchId : base;
}
