// Tilbit Stage 1: Versioned Self-Describing N-D Address Kernel (tilbit.addr/v2),
// Axis Registry (axis.registry/v1), Frame Registry (frame.manifest/v1),
// Deterministic Down-Projection (N-D -> 3D -> 2D), and Overture GERS Aliasing.
// 100% bit-exact parity with src/tilbit_v9/frames.py and docs/tilbit_math.js.

import { canonicalSha256Hex } from "./mesh.js";

export const REGISTRY_AUTHORITY = "tilbit.registry.v1";
export const ADDR_SCHEMA = "tilbit.addr/v2";
export const AXIS_REGISTRY_SCHEMA = "axis.registry/v1";
export const FRAME_MANIFEST_SCHEMA = "frame.manifest/v1";

const GRS80_A = 6378137.0;
const GRS80_F = 1 / 298.257222101;
const GRS80_E2 = 2 * GRS80_F - GRS80_F * GRS80_F;
const GRS80_B = GRS80_A * (1 - GRS80_F);
const GRS80_EP2 = (GRS80_A * GRS80_A - GRS80_B * GRS80_B) / (GRS80_B * GRS80_B);

const MORTON_SCALE = 10000.0;
const MORTON_MAX_Q = 200000000000n;
const BASE32HEX_ALPHABET = "0123456789abcdefghijklmnopqrstuv";

const FRAME_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const FRAME_VER_RE = /^v[1-9][0-9]*$/;
const AXIS_ID_RE = /^[a-z][a-z0-9_]{0,23}:[a-z0-9_]{1,23}$/;
const BRANCH_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const BASE32HEX_23_RE = /^[0-9a-v]{23}$/;
const HEX_29_RE = /^[0-9a-f]{29}$/;

export class TilbitAddressError extends Error {
  constructor(code, message, status = 400) {
    super(code + ": " + message);
    this.code = code;
    this.status = status;
  }
}

function roundHalfToEven(val) {
  const f = Math.floor(val);
  const diff = val - f;
  if (diff > 0.5) return f + 1;
  if (diff < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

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

export function encodeMorton114Base32(x, y, z) {
  const qx = BigInt(roundHalfToEven((x + 10000000.0) * MORTON_SCALE));
  const qy = BigInt(roundHalfToEven((y + 10000000.0) * MORTON_SCALE));
  const qz = BigInt(roundHalfToEven((z + 10000000.0) * MORTON_SCALE));
  if (qx < 0n || qx > MORTON_MAX_Q || qy < 0n || qy > MORTON_MAX_Q || qz < 0n || qz > MORTON_MAX_Q) {
    throw new TilbitAddressError("ECEF_OUT_OF_RANGE", "ECEF coordinate outside Morton-114 bounds", 422);
  }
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

export function decodeMorton114Key(key) {
  if (BASE32HEX_23_RE.test(key)) {
    let val = 0n;
    for (const ch of key) {
      val = (val << 5n) | BigInt(BASE32HEX_ALPHABET.indexOf(ch));
    }
    if ((val & 1n) !== 0n) {
      throw new TilbitAddressError("INVALID_MORTON_KEY", "Trailing alignment bit must be 0", 400);
    }
    const m = val >> 1n;
    let qx = 0n, qy = 0n, qz = 0n;
    for (let b = 37n; b >= 0n; b--) {
      const shift = 3n * b;
      qx = (qx << 1n) | ((m >> (shift + 2n)) & 1n);
      qy = (qy << 1n) | ((m >> (shift + 1n)) & 1n);
      qz = (qz << 1n) | ((m >> shift) & 1n);
    }
    return [
      Number(qx) / MORTON_SCALE - 10000000.0,
      Number(qy) / MORTON_SCALE - 10000000.0,
      Number(qz) / MORTON_SCALE - 10000000.0,
    ];
  }
  if (HEX_29_RE.test(key)) {
    const m = BigInt("0x" + key);
    let qx = 0n, qy = 0n, qz = 0n;
    for (let b = 37n; b >= 0n; b--) {
      const shift = 3n * b;
      qx = (qx << 1n) | ((m >> (shift + 2n)) & 1n);
      qy = (qy << 1n) | ((m >> (shift + 1n)) & 1n);
      qz = (qz << 1n) | ((m >> shift) & 1n);
    }
    const maxU = Number((1n << 38n) - 1n);
    return [
      (Number(qx) / maxU) * 14000000.0 - 7000000.0,
      (Number(qy) / maxU) * 14000000.0 - 7000000.0,
      (Number(qz) / maxU) * 14000000.0 - 7000000.0,
    ];
  }
  throw new TilbitAddressError("INVALID_MORTON_KEY", "Unrecognized xyz:m114 key format: " + key, 400);
}

function fmt7dp(v) {
  const s = v.toFixed(7);
  return s === "-0.0000000" ? "0.0000000" : s;
}

const r4 = (v) => Math.round(v * 1e4) / 1e4;
const r7 = (v) => Math.round(v * 1e7) / 1e7;

export const BUILTIN_AXES = [
  {
    id: "xyz:m114",
    kind: "spatial_3d",
    dims: 3,
    unit: "0.1mm_ecef_morton114",
    encoding: "base32hex_23|hex_29",
    down_project_3d: "keep",
    down_project_2d: "project_geodetic_2d",
    builtin: true,
    description: "Compact Frame-0 114-bit ITRF2020/ECEF Morton key (0.1 mm resolution).",
  },
  {
    id: "xy:2d",
    kind: "spatial_2d",
    dims: 2,
    unit: "lon_lat_deg_7dp",
    encoding: "lon7dp_lat7dp",
    down_project_3d: "keep",
    down_project_2d: "keep",
    builtin: true,
    description: "Canonical 2D down-projected spatial coordinate key (lon_lat at 7 decimals).",
  },
  {
    id: "t:us",
    kind: "temporal",
    dims: 1,
    unit: "microseconds_unix_utc",
    encoding: "int64_dec",
    down_project_3d: "drop",
    down_project_2d: "drop",
    builtin: true,
    description: "UTC timestamp in signed integer microseconds since Unix epoch.",
  },
  {
    id: "u:mm",
    kind: "uncertainty",
    dims: 1,
    unit: "millimeters_radius",
    encoding: "uint64_dec",
    down_project_3d: "drop",
    down_project_2d: "drop",
    builtin: true,
    description: "Spatial positioning uncertainty radius in integer millimeters.",
  },
  {
    id: "sc:lod",
    kind: "scale",
    dims: 1,
    unit: "lod_level_0_30",
    encoding: "uint8_dec",
    down_project_3d: "drop",
    down_project_2d: "drop",
    builtin: true,
    description: "Hierarchical Level-of-Detail scale index (0..30).",
  },
  {
    id: "sp:nm",
    kind: "spectral",
    dims: 1,
    unit: "nanometers",
    encoding: "uint32_dec",
    down_project_3d: "drop",
    down_project_2d: "drop",
    builtin: true,
    description: "Electromagnetic spectral wavelength or band center in nanometers.",
  },
  {
    id: "p:prob",
    kind: "probability",
    dims: 1,
    unit: "ppm_0_1000000",
    encoding: "uint32_dec",
    down_project_3d: "drop",
    down_project_2d: "drop",
    builtin: true,
    description: "Confidence or occupancy probability in parts-per-million (0..1000000).",
  },
];

export const BUILTIN_GERS_ALIASES = {
  "08b2a100d28c5fff0200000000000001": {
    gers_id: "08b2a100d28c5fff0200000000000001",
    name: "One World Trade Center (Lower Manhattan)",
    category: "building",
    lon_deg: -74.0134,
    lat_deg: 40.7127,
    h_m: 541.0,
  },
  "08b2830828000fff0200000000000002": {
    gers_id: "08b2830828000fff0200000000000002",
    name: "Hoover Dam Crest",
    category: "infrastructure",
    lon_deg: -114.7377,
    lat_deg: 36.016,
    h_m: 376.0,
  },
  "08b28d5421000fff0200000000000003": {
    gers_id: "08b28d5421000fff0200000000000003",
    name: "Port of Seattle Terminal",
    category: "port",
    lon_deg: -122.34,
    lat_deg: 47.54,
    h_m: 5.0,
  },
  "08b2651011000fff0200000000000004": {
    gers_id: "08b2651011000fff0200000000000004",
    name: "Iowa Reference Field Parcel",
    category: "parcel",
    lon_deg: -92.8063,
    lat_deg: 42.8936,
    h_m: 295.4,
  },
};

let cachedFrame0MethodHash = null;
async function getFrame0MethodHash() {
  if (!cachedFrame0MethodHash) {
    cachedFrame0MethodHash = await canonicalSha256Hex({
      frame_id: "0",
      frame_ver: "v1",
      crs: "ITRF2020",
      ellipsoid: "GRS80",
      morton_bits: 114,
      morton_grid_m: 0.0001,
    });
  }
  return cachedFrame0MethodHash;
}

export class AxisRegistry {
  constructor() {
    this._axes = new Map();
    for (const a of BUILTIN_AXES) this._axes.set(a.id, { ...a });
  }
  listAxes() {
    return [...this._axes.values()].map((a) => ({ ...a }));
  }
  get(id) {
    const a = this._axes.get(id);
    return a ? { ...a } : null;
  }
  register(spec) {
    const id = String(spec?.id || "").trim();
    if (!AXIS_ID_RE.test(id)) {
      throw new TilbitAddressError("INVALID_AXIS_ID", "Invalid axis id '" + id + "'; expected <ns>:<unit>", 400);
    }
    const dp3 = String(spec?.down_project_3d || "drop");
    const dp2 = String(spec?.down_project_2d || "drop");
    if (!["keep", "drop", "slice", "aggregate"].includes(dp3) || !["keep", "drop", "slice", "aggregate", "project_geodetic_2d"].includes(dp2)) {
      throw new TilbitAddressError("INVALID_DOWN_PROJECT_RULE", "down_project rules must be keep|drop|slice|aggregate", 400);
    }
    const record = {
      id,
      kind: String(spec?.kind || "custom"),
      dims: Number.isFinite(Number(spec?.dims)) ? Number(spec.dims) : 1,
      unit: String(spec?.unit || "opaque"),
      encoding: String(spec?.encoding || "utf8_token"),
      down_project_3d: dp3,
      down_project_2d: dp2,
      builtin: false,
      description: String(spec?.description || ""),
    };
    if (this._axes.has(id)) {
      const existing = this._axes.get(id);
      const keys = ["id", "kind", "dims", "unit", "encoding", "down_project_3d", "down_project_2d"];
      if (keys.some((k) => existing[k] !== record[k])) {
        throw new TilbitAddressError("IMMUTABLE_AXIS", "Axis '" + id + "' is already registered and immutable", 409);
      }
      return { record: { ...existing }, created: false };
    }
    this._axes.set(id, record);
    return { record: { ...record }, created: true };
  }
}

export class FrameRegistry {
  constructor() {
    this._frames = new Map();
    this._versionsById = new Map();
    this._initPromise = null;
  }
  async ensureInit() {
    if (!this._initPromise) {
      this._initPromise = (async () => {
        const methodHash = await getFrame0MethodHash();
        const f0 = {
          schema: FRAME_MANIFEST_SCHEMA,
          frame_id: "0",
          frame_ver: "v1",
          kind: "earth_physical",
          crs: "ITRF2020",
          ellipsoid: "GRS80",
          projection_model_version: "ITRF2020/GRS80/Morton114-v1",
          method_hash: methodHash,
          parent_version: null,
          transform_link: null,
          registry_authority: REGISTRY_AUTHORITY,
          immutable: true,
          description: "Anchor Frame 0: physically fixed Earth 3D/4D ITRF2020/ECEF coordinate space.",
        };
        this._frames.set("0@v1", f0);
        this._versionsById.set("0", ["v1"]);
      })();
    }
    await this._initPromise;
  }
  async listFrames() {
    await this.ensureInit();
    return [...this._frames.values()].map((f) => ({ ...f }));
  }
  async get(frameId, frameVer) {
    await this.ensureInit();
    const rec = this._frames.get(frameId + "@" + frameVer);
    return rec ? { ...rec } : null;
  }
  async register(manifest) {
    await this.ensureInit();
    const frame_id = String(manifest?.frame_id || "").trim();
    const frame_ver = String(manifest?.frame_ver || "").trim();
    const kind = String(manifest?.kind || "").trim();
    const projection_model_version = String(manifest?.projection_model_version || "").trim();
    const method_hash = String(manifest?.method_hash || "").trim();
    if (!FRAME_ID_RE.test(frame_id)) {
      throw new TilbitAddressError("INVALID_FRAME_ID", "Invalid frame_id '" + frame_id + "'", 400);
    }
    if (!FRAME_VER_RE.test(frame_ver)) {
      throw new TilbitAddressError("INVALID_FRAME_VER", "Invalid frame_ver '" + frame_ver + "'; expected v<int>", 400);
    }
    if (!kind || !projection_model_version || !method_hash) {
      throw new TilbitAddressError("MISSING_MANIFEST_FIELDS", "kind, projection_model_version, and method_hash are required", 400);
    }
    const key = frame_id + "@" + frame_ver;
    if (this._frames.has(key)) {
      const existing = this._frames.get(key);
      if (
        existing.method_hash !== method_hash ||
        existing.projection_model_version !== projection_model_version ||
        existing.kind !== kind
      ) {
        throw new TilbitAddressError(
          "IMMUTABLE_FRAME_VERSION",
          "Frame " + key + " is already registered with method_hash=" + existing.method_hash + "; cannot mutate to " + method_hash + ". Register a new version with parent_version and transform_link.",
          409
        );
      }
      return { record: { ...existing }, created: false };
    }
    const prior = this._versionsById.get(frame_id) || [];
    const parent_version = manifest?.parent_version ?? null;
    const transform_link = manifest?.transform_link ?? null;
    if (prior.length > 0) {
      if (!parent_version || !transform_link) {
        throw new TilbitAddressError(
          "REPROJECTION_LINK_REQUIRED",
          "Frame '" + frame_id + "' already has version(s) [" + prior.join(", ") + "]; re-projection " + key + " requires parent_version and transform_link.",
          422
        );
      }
      if (!this._frames.has(frame_id + "@" + parent_version)) {
        throw new TilbitAddressError(
          "REPROJECTION_LINK_REQUIRED",
          "Declared parent_version " + frame_id + "@" + parent_version + " is not registered.",
          422
        );
      }
    }
    const record = {
      schema: FRAME_MANIFEST_SCHEMA,
      frame_id,
      frame_ver,
      kind,
      crs: manifest?.crs ?? null,
      ellipsoid: manifest?.ellipsoid ?? null,
      projection_model_version,
      method_hash,
      parent_version,
      transform_link,
      registry_authority: REGISTRY_AUTHORITY,
      immutable: true,
      description: String(manifest?.description || ""),
    };
    this._frames.set(key, record);
    this._versionsById.set(frame_id, [...prior, frame_ver]);
    return { record: { ...record }, created: true };
  }
}

export const defaultAxisRegistry = new AxisRegistry();
export const defaultFrameRegistry = new FrameRegistry();

export function parseUri(uri) {
  if (typeof uri !== "string" || !uri.startsWith("tilbit://")) {
    throw new TilbitAddressError("INVALID_URI", "URI must start with tilbit://", 400);
  }
  let rest = uri.slice("tilbit://".length);
  let branch_id = null;
  const hashIdx = rest.indexOf("#");
  if (hashIdx >= 0) {
    branch_id = rest.slice(hashIdx + 1);
    rest = rest.slice(0, hashIdx);
    if (!BRANCH_ID_RE.test(branch_id)) {
      throw new TilbitAddressError("INVALID_BRANCH_ID", "Invalid branch_id '" + branch_id + "'", 400);
    }
  }
  const parts = rest.split("/");
  if (parts.length !== 4) {
    throw new TilbitAddressError(
      "INVALID_URI",
      "Expected tilbit://<frame_id>@<frame_ver>/e<enc_ver>/<axis_set>/<per_axis_keys>[#<branch_id>]",
      400
    );
  }
  const [framePart, encPart, axisSetRaw, keysRaw] = parts;
  const atIdx = framePart.indexOf("@");
  if (atIdx < 1) {
    throw new TilbitAddressError("INVALID_URI", "Frame authority must be <frame_id>@<frame_ver>", 400);
  }
  const frame_id = framePart.slice(0, atIdx);
  const frame_ver = framePart.slice(atIdx + 1);
  if (!FRAME_ID_RE.test(frame_id) || !FRAME_VER_RE.test(frame_ver)) {
    throw new TilbitAddressError("INVALID_FRAME", "Invalid frame authority '" + framePart + "'", 400);
  }
  if (!encPart.startsWith("e") || !/^[1-9][0-9]*$/.test(encPart.slice(1))) {
    throw new TilbitAddressError("INVALID_ENC_VER", "Invalid encoding version '" + encPart + "'", 400);
  }
  const enc_ver = Number(encPart.slice(1));
  const sep = axisSetRaw.includes("+") && !axisSetRaw.includes(",") ? "+" : ",";
  const axisIds = axisSetRaw.split(sep).map((s) => s.trim()).filter(Boolean);
  const keySep = keysRaw.includes("+") && !keysRaw.includes(",") ? "+" : ",";
  const axisKeys = keysRaw.split(keySep).map((s) => s.trim()).filter(Boolean);
  if (!axisIds.length || axisIds.length !== axisKeys.length) {
    throw new TilbitAddressError("AXIS_KEY_MISMATCH", "Axis count (" + axisIds.length + ") must match key count (" + axisKeys.length + ")", 400);
  }
  const seen = new Set();
  const axes = [];
  for (let i = 0; i < axisIds.length; i++) {
    const aid = axisIds[i];
    if (!AXIS_ID_RE.test(aid)) {
      throw new TilbitAddressError("INVALID_AXIS_ID", "Invalid axis id '" + aid + "'", 400);
    }
    if (seen.has(aid)) {
      throw new TilbitAddressError("DUPLICATE_AXIS", "Duplicate axis '" + aid + "' in URI", 400);
    }
    seen.add(aid);
    axes.push([aid, axisKeys[i]]);
  }
  return { frame_id, frame_ver, enc_ver, axes, branch_id };
}

export function formatUri({ frame_id, frame_ver, enc_ver = 1, axes, branch_id = null }) {
  const axisSet = axes.map(([a]) => a).join(",");
  const axisKeys = axes.map(([, k]) => k).join(",");
  const base = "tilbit://" + frame_id + "@" + frame_ver + "/e" + enc_ver + "/" + axisSet + "/" + axisKeys;
  return branch_id ? base + "#" + branch_id : base;
}

export function encodeFrame0Uri(lonDeg, latDeg, hM = 0, extraAxes = null, branchId = null) {
  const [x, y, z] = geodeticToEcef(lonDeg, latDeg, hM);
  const morton = encodeMorton114Base32(x, y, z);
  const axes = [["xyz:m114", morton]];
  if (extraAxes) {
    for (const [k, v] of Object.entries(extraAxes)) {
      axes.push([k, String(v)]);
    }
  }
  return formatUri({ frame_id: "0", frame_ver: "v1", enc_ver: 1, axes, branch_id: branchId });
}

export async function projectUri(uri, target = "3d", axisRegistry = defaultAxisRegistry) {
  const parsed = parseUri(uri);
  const kept = [];
  const dropped = [];
  if (target === "3d") {
    for (const [aid, key] of parsed.axes) {
      const spec = axisRegistry.get(aid);
      const rule = spec ? spec.down_project_3d : "drop";
      if (rule === "keep") kept.push([aid, key]);
      else dropped.push(aid);
    }
  } else if (target === "2d") {
    for (const [aid, key] of parsed.axes) {
      const spec = axisRegistry.get(aid);
      const rule = spec ? spec.down_project_2d : "drop";
      if (rule === "project_geodetic_2d" && aid === "xyz:m114") {
        const [x, y, z] = decodeMorton114Key(key);
        const [lon, lat] = ecefToGeodetic(x, y, z);
        kept.push(["xy:2d", fmt7dp(lon) + "_" + fmt7dp(lat)]);
      } else if (rule === "keep") {
        kept.push([aid, key]);
      } else {
        dropped.push(aid);
      }
    }
  } else if (Array.isArray(target)) {
    const wanted = new Set(target);
    for (const [aid, key] of parsed.axes) {
      if (wanted.has(aid)) kept.push([aid, key]);
      else dropped.push(aid);
    }
  } else {
    throw new TilbitAddressError("INVALID_TARGET", "target must be '3d', '2d', or array of axis IDs", 400);
  }
  if (!kept.length) {
    throw new TilbitAddressError("EMPTY_PROJECTION", "Down-projection to '" + target + "' left zero axes", 422);
  }
  const projected_uri = formatUri({
    frame_id: parsed.frame_id,
    frame_ver: parsed.frame_ver,
    enc_ver: parsed.enc_ver,
    axes: kept,
    branch_id: parsed.branch_id,
  });
  const result = {
    schema: "tilbit.project/v1",
    source_uri: formatUri(parsed),
    target,
    projected_uri,
    kept_axes: kept.map(([a]) => a),
    dropped_axes: dropped,
    deterministic: true,
  };
  result.content_sha256 = await canonicalSha256Hex(result);
  return result;
}

export async function resolveUri(uri, frameRegistry = defaultFrameRegistry, axisRegistry = defaultAxisRegistry) {
  const parsed = parseUri(uri);
  const frame = await frameRegistry.get(parsed.frame_id, parsed.frame_ver);
  if (!frame) {
    throw new TilbitAddressError("UNKNOWN_FRAME", "Frame " + parsed.frame_id + "@" + parsed.frame_ver + " is not registered", 404);
  }
  const resolvedAxes = [];
  let geodetic = null;
  for (const [aid, key] of parsed.axes) {
    const spec = axisRegistry.get(aid);
    if (!spec) {
      throw new TilbitAddressError("UNKNOWN_AXIS", "Axis '" + aid + "' is not registered in axis.registry/v1", 404);
    }
    resolvedAxes.push({ id: aid, key, kind: spec.kind, unit: spec.unit });
    if (parsed.frame_id === "0" && aid === "xyz:m114") {
      const [x, y, z] = decodeMorton114Key(key);
      const [lon, lat, h] = ecefToGeodetic(x, y, z);
      geodetic = {
        lon_deg: r7(lon),
        lat_deg: r7(lat),
        h_m: r4(h),
        x_ecef_m: r4(x),
        y_ecef_m: r4(y),
        z_ecef_m: r4(z),
      };
    }
  }
  const payload = {
    schema: "tilbit.resolve/v1",
    uri,
    canonical_uri: formatUri(parsed),
    registry_authority: REGISTRY_AUTHORITY,
    frame_id: parsed.frame_id,
    frame_ver: parsed.frame_ver,
    enc_ver: parsed.enc_ver,
    method_hash: frame.method_hash,
    projection_model_version: frame.projection_model_version,
    branch_id: parsed.branch_id,
    axes: resolvedAxes,
    geodetic,
  };
  payload.content_sha256 = await canonicalSha256Hex(payload);
  payload.registry_signature = await canonicalSha256Hex({
    authority: REGISTRY_AUTHORITY,
    method_hash: frame.method_hash,
    content_sha256: payload.content_sha256,
  });
  return payload;
}

export async function resolveGersAlias(gersId) {
  const gid = String(gersId || "").trim().toLowerCase();
  const entry = BUILTIN_GERS_ALIASES[gid];
  if (!entry) {
    throw new TilbitAddressError("UNKNOWN_GERS_ALIAS", "No Frame-0 alias registered for GERS id '" + gersId + "'", 404);
  }
  const tilbit_uri = encodeFrame0Uri(entry.lon_deg, entry.lat_deg, entry.h_m);
  const out = {
    schema: "tilbit.gers_alias/v1",
    registry_authority: REGISTRY_AUTHORITY,
    gers_id: entry.gers_id,
    name: entry.name,
    category: entry.category,
    frame_id: "0",
    frame_ver: "v1",
    tilbit_uri,
    lon_deg: entry.lon_deg,
    lat_deg: entry.lat_deg,
    h_m: entry.h_m,
  };
  out.content_sha256 = await canonicalSha256Hex(out);
  return out;
}

// --- HTTP Handlers for Cloudflare Worker ---

export async function handleGetFrames(json) {
  const frames = await defaultFrameRegistry.listFrames();
  const payload = {
    schema: "tilbit.frames_list/v1",
    registry_authority: REGISTRY_AUTHORITY,
    count: frames.length,
    frames,
  };
  payload.content_sha256 = await canonicalSha256Hex(payload);
  return json(payload, 200, { "Cache-Control": "no-store" });
}

export async function handlePostFrames(request, json, errJson) {
  let body;
  try {
    body = await request.json();
  } catch {
    return errJson("INVALID_JSON", "Request body must be valid JSON", 400);
  }
  try {
    const { record, created } = await defaultFrameRegistry.register(body);
    const out = {
      schema: FRAME_MANIFEST_SCHEMA,
      created,
      registry_authority: REGISTRY_AUTHORITY,
      frame: record,
    };
    out.content_sha256 = await canonicalSha256Hex(out);
    return json(out, created ? 201 : 200, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("FRAME_REGISTER_ERROR", String(err?.message || err), 400);
  }
}

export async function handleGetAxes(json) {
  const axes = defaultAxisRegistry.listAxes();
  const payload = {
    schema: "tilbit.axes_list/v1",
    registry_authority: REGISTRY_AUTHORITY,
    count: axes.length,
    axes,
  };
  payload.content_sha256 = await canonicalSha256Hex(payload);
  return json(payload, 200, { "Cache-Control": "no-store" });
}

export async function handlePostAxes(request, json, errJson) {
  let body;
  try {
    body = await request.json();
  } catch {
    return errJson("INVALID_JSON", "Request body must be valid JSON", 400);
  }
  try {
    const { record, created } = defaultAxisRegistry.register(body);
    const out = {
      schema: AXIS_REGISTRY_SCHEMA,
      created,
      registry_authority: REGISTRY_AUTHORITY,
      axis: record,
    };
    out.content_sha256 = await canonicalSha256Hex(out);
    return json(out, created ? 201 : 200, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("AXIS_REGISTER_ERROR", String(err?.message || err), 400);
  }
}

export async function handleResolve(url, json, errJson) {
  const uri = url.searchParams.get("uri");
  if (!uri) {
    return errJson("MISSING_URI", "Query parameter 'uri' is required (e.g. ?uri=tilbit://0@v1/e1/xyz:m114/00000000000000000000000000000)", 400);
  }
  try {
    const out = await resolveUri(uri);
    return json(out, 200, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("RESOLVE_ERROR", String(err?.message || err), 400);
  }
}

export async function handleProject(url, json, errJson) {
  const uri = url.searchParams.get("uri");
  const target = url.searchParams.get("target") || "3d";
  if (!uri) {
    return errJson("MISSING_URI", "Query parameter 'uri' is required for /project", 400);
  }
  try {
    const out = await projectUri(uri, target);
    return json(out, 200, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("PROJECT_ERROR", String(err?.message || err), 400);
  }
}

export async function handleAliases(url, json, errJson) {
  const gers = url.searchParams.get("gers");
  if (!gers) {
    const items = await Promise.all(Object.keys(BUILTIN_GERS_ALIASES).map((id) => resolveGersAlias(id)));
    return json({ schema: "tilbit.gers_aliases_list/v1", registry_authority: REGISTRY_AUTHORITY, count: items.length, aliases: items }, 200, { "Cache-Control": "no-store" });
  }
  try {
    const out = await resolveGersAlias(gers);
    return json(out, 200, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("ALIAS_ERROR", String(err?.message || err), 400);
  }
}
