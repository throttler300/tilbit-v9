import { VERSION, r4, r6 } from "./constants.js";
import { json } from "./http.js";
import { fetchJsonRetry } from "./feeds.js";
import { applyRecordFilter } from "./filters.js";
import { geodeticToEcef, encodeMorton114Hex } from "./envelope.js";
import { buildAutonomy, canonicalSha256Hex } from "./mesh.js";

function corner(lon, lat) {
  const p = geodeticToEcef(lon, lat, 0);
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

export async function openLayers(env, west, south, east, north, layerSet, filter) {
  const sources = await assetJson(env, "ingested-sources.json");
  const byFile = {};
  for (const item of sources.datasets || []) byFile[item.file] = item;
  const out = {};

  const staticLayers = [
    ["populated_places", "natural_earth_places", "natural-earth-places.json", "public/natural-earth-places.json"],
    ["ports", "natural_earth_ports", "natural-earth-ports.json", "public/natural-earth-ports.json"],
    ["airports", "natural_earth_airports", "natural-earth-airports.json", "public/natural-earth-airports.json"],
    ["airports", "ourairports_large_airports", "ourairports-large-airports.json", "public/ourairports-large-airports.json"],
  ];

  for (const [reqKey, layer, file, rel] of staticLayers) {
    if (!layerSet.has(reqKey)) continue;
    const doc = await assetJson(env, file);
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
      const p = geodeticToEcef(lon, lat, h);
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

export function buildSummary(layersOut, openOut) {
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

export function toGeoJson(body) {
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

export function pointToBbox(lat, lon, radius_m) {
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

export async function runSpatialQuery(west, south, east, north, env, filter, extraMeta = {}) {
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
        if (ok && filter.include_ecef) { const p = geodeticToEcef(lon, lat, h); s.x_ecef_m = r4(p[0]); s.y_ecef_m = r4(p[1]); s.z_ecef_m = r4(p[2]); }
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
    const [ex, ey, ez] = geodeticToEcef(cLon, cLat, cH);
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
    return json(compact, httpStatus, { "X-Tilbit-Coverage": covStatus });
  }
  if (filter.format === "geojson") {
    return json(toGeoJson(body), httpStatus, { "Content-Type": "application/geo+json; charset=utf-8", "X-Tilbit-Coverage": covStatus });
  }
  return json(body, httpStatus, { "X-Tilbit-Coverage": covStatus });
}
