import { ALL_LAYERS, USER_PROFILES } from "./constants.js";
import { errJson } from "./http.js";

export function splitCsv(val) {
  if (!val) return [];
  return val.split(",").map((s) => s.trim()).filter(Boolean);
}

export function parseFilterParams(p, allowedSet) {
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

export function projectRecord(rec, filter) {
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

export function applyRecordFilter(records, filter) {
  const sliced = filter.max_records ? records.slice(0, filter.max_records) : records;
  return sliced.map((r) => projectRecord(r, filter));
}
