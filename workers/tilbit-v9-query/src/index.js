// Tilbit v9 plain-GET arbitrary-area query. Runs server-side on Cloudflare Workers.
// A client needs only HTTP GET; no JavaScript, no install.
const A = 6378137.0;
const F = 1 / 298.257222101;
const E2 = 2 * F - F * F;
const UA = { "User-Agent": "tilbit-v9-query/1.0 (+https://github.com/throttler300/tilbit-v9)" };

function ecef(lon, lat, h) {
  const phi = lat * Math.PI / 180, lam = lon * Math.PI / 180;
  const s = Math.sin(phi), c = Math.cos(phi);
  const n = A / Math.sqrt(1 - E2 * s * s);
  return [(n + h) * c * Math.cos(lam), (n + h) * c * Math.sin(lam), (n * (1 - E2) + h) * s];
}
const r4 = (n) => Math.round(n * 1e4) / 1e4;
const r6 = (n) => Math.round(n * 1e6) / 1e6;

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store",
    },
  });
}

const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

// Retry transient upstream failures (timeouts / 5xx / 429). Never substitutes a value.
async function fetchJsonRetry(url, init, attempts = 4) {
  let last;
  for (let a = 0; a < attempts; a++) {
    last = await fetchJson(url, init);
    const transient = last.status === null || last.status >= 500 || last.status === 429 || (last.status === 200 && last.body === null);
    if (!transient) return last;
    if (a < attempts - 1) await sleep(400 * (a + 1));
  }
  return last;
}

async function fetchJson(url, init) {
  try {
    const r = await fetch(url, { ...init, headers: { ...UA, ...(init && init.headers) } });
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


// Read the copied FAA obstacle file one record at a time.
// Loading the decompressed file and JSON.parse of every record exceeded the Worker memory limit.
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
      if (ch === '"') {
        inString = true;
        continue;
      }
      if (ch === "{") {
        depth += 1;
        if (depth === 2) start = i;
        continue;
      }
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
    if (start >= 0) {
      buf = buf.slice(start);
      scanned = buf.length;
      start = 0;
    } else {
      buf = "";
      scanned = 0;
    }
  }
  return records;
}

async function openLayers(env, west, south, east, north) {
  const sources = await assetJson(env, "ingested-sources.json");
  const byFile = {};
  for (const item of sources.datasets || []) byFile[item.file] = item;
  const out = {};
  const pointSets = [
    ["natural_earth_places", "natural-earth-places.json", "public/natural-earth-places.json"],
    ["natural_earth_ports", "natural-earth-ports.json", "public/natural-earth-ports.json"],
    ["natural_earth_airports", "natural-earth-airports.json", "public/natural-earth-airports.json"],
    ["ourairports_large_airports", "ourairports-large-airports.json", "public/ourairports-large-airports.json"],
  ];
  for (const [layer, name, rel] of pointSets) {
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
      records,
      source_file: meta.source_file || doc.source_file || rel,
      license: meta.license || doc.license,
      copied_file: rel,
    };
  }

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
    records: obstacles,
    source_file: dofMeta.source_file || "public/faa-dof-obstacles.json.gz",
    license: dofMeta.license || "public domain",
    copied_file: "public/faa-dof-obstacles.json.gz",
    advisory_only: true,
  };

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
      linearid,
      name,
      rttyp,
      mtfcc,
      lon_deg: firstLon,
      lat_deg: firstLat,
      vertex_count: npoints,
      source_crs: "NAD83",
      source_file: roadMeta.source_file || "public/census-tiger-primary-roads.bin.gz",
      license: roadMeta.license,
      source_repo: roadMeta.source_repo,
    });
  }
  out.census_tiger_primary_roads = {
    records: roads,
    source_file: roadMeta.source_file || "public/census-tiger-primary-roads.bin.gz",
    license: roadMeta.license,
    copied_file: "public/census-tiger-primary-roads.bin.gz",
  };
  return out;
}

async function area(west, south, east, north, env) {
  const femaUrl = "https://hazards.fema.gov/arcgis/rest/services/public/NFHL/MapServer/28/query?geometry=" +
    encodeURIComponent(`${west},${south},${east},${north}`) +
    "&geometryType=esriGeometryEnvelope&inSR=4326&spatialRel=esriSpatialRelIntersects&outFields=FLD_ZONE%2CZONE_SUBTY%2CSFHA_TF%2CDFIRM_ID&returnGeometry=false&f=json";
  const sda = "https://sdmdataaccess.sc.egov.usda.gov/Tabular/post.rest";
  const wkt = `polygon((${west} ${south}, ${east} ${south}, ${east} ${north}, ${west} ${north}, ${west} ${south}))`;
  const sql = "SELECT mu.mukey, mu.musym, mu.muname, c.compname, c.comppct_r, c.drainagecl, c.hydgrp FROM mapunit mu INNER JOIN component c ON c.mukey = mu.mukey AND c.majcompflag = 'Yes' WHERE mu.mukey IN (SELECT * FROM SDA_Get_Mukey_from_intersection_with_WktWgs84('" + wkt + "')) ORDER BY mu.mukey, c.comppct_r DESC";

  const elevJobs = [];
  for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) {
    const lon = west + (east - west) * (i + 0.5) / 3;
    const lat = south + (north - south) * (j + 0.5) / 3;
    const u = `https://epqs.nationalmap.gov/v1/json?x=${lon.toFixed(6)}&y=${lat.toFixed(6)}&units=Meters&wkid=4326&includeDate=True`;
    elevJobs.push(fetchJsonRetry(u).then((res) => {
      const h = res.body ? Number(res.body.value) : NaN;
      const ok = res.status === 200 && Number.isFinite(h) && h > -1000000;
      const s = { lon_deg: r6(lon), lat_deg: r6(lat), elevation_m: ok ? h : null, http_status: res.status, source_url: u };
      if (ok) { const p = ecef(lon, lat, h); s.x_ecef_m = r4(p[0]); s.y_ecef_m = r4(p[1]); s.z_ecef_m = r4(p[2]); }
      else { s.ecef_note = "No elevation returned; ECEF omitted rather than inventing height."; if (!ok && res.text) s.upstream_body = res.text; }
      return s;
    }));
  }
  const [fema, soil, samples] = await Promise.all([
    fetchJsonRetry(femaUrl),
    fetchJsonRetry(sda, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query: sql, format: "JSON+COLUMNNAME" }) }),
    Promise.all(elevJobs),
  ]);

  const femaOk = fema.status === 200 && fema.body && Array.isArray(fema.body.features);
  const floodRecords = femaOk ? fema.body.features.map((f) => {
    const a = f.attributes || {};
    return { fld_zone: a.FLD_ZONE ?? null, zone_subty: a.ZONE_SUBTY ?? null, sfha_tf: a.SFHA_TF ?? null, dfirm_id: a.DFIRM_ID ?? null };
  }) : [];

  const soilRows = [];
  const soilOk = soil.status === 200 && soil.body && Array.isArray(soil.body.Table);
  if (soilOk && soil.body.Table.length >= 2) {
    const cols = soil.body.Table[0];
    for (let k = 1; k < soil.body.Table.length; k++) {
      const row = {};
      cols.forEach((c, i) => { row[String(c).toLowerCase()] = soil.body.Table[k][i]; });
      soilRows.push(row);
    }
  }
  const elevs = samples.map((s) => s.elevation_m).filter((v) => v !== null);
  const upstreamOk = femaOk && soilOk && elevs.length === samples.length;

  return {
    status: upstreamOk ? 200 : 502,
    body: {
      backend: "plain_get_live_public_area_query",
      query_kind: "area",
      bbox: [west, south, east, north],
      bbox_order: "west, south, east, north (degrees)",
      crs: "ITRF2020",
      computed_by: "server-side query endpoint (Cloudflare Worker); client needs only HTTP GET, no JavaScript",
      computed_utc: new Date().toISOString(),
      all_upstream_sources_ok: upstreamOk,
      area_corners_ecef_h0: { southwest: corner(west, south), southeast: corner(east, south), northeast: corner(east, north), northwest: corner(west, north) },
      open_layers: env ? await openLayers(env, west, south, east, north) : null,
      layers: {
        coarse_elevation_ned: {
          source: "USGS Elevation Point Query Service",
          sample_grid: "3x3 cell centers inside the bbox",
          sample_count: samples.length,
          elevation_m_min: elevs.length ? Math.min(...elevs) : null,
          elevation_m_max: elevs.length ? Math.max(...elevs) : null,
          samples,
        },
        fema_floodplains: {
          source_url: femaUrl, http_status: fema.status, advisory_only: true,
          feature_count: femaOk ? floodRecords.length : null,
          records: floodRecords,
          ...(femaOk ? {} : { upstream_error: fema.body ?? fema.text ?? null }),
        },
        usda_ssurgo_soils: {
          source_url: sda, http_status: soil.status, query_wkt: wkt,
          record_count: soilOk ? soilRows.length : null,
          position_note: "SSURGO tabular rows are map units intersecting the area; no per-row coordinate is returned.",
          records: soilRows,
          ...(soilOk ? {} : { upstream_error: soil.body ?? soil.text ?? null }),
        },
      },
    },
  };
}

const USAGE = {
  service: "Tilbit v9 plain-GET area query",
  usage: "GET /area?west=<deg>&south=<deg>&east=<deg>&north=<deg>  (also accepted at /)",
  limits: "west < east, south < north, each side at most 0.25 degrees",
  returns: "JSON computed live from USGS elevation, FEMA NFHL flood, and USDA SSURGO soil, with ITRF2020 ECEF coordinates",
  example: "/area?west=-122.40&south=47.50&east=-122.30&north=47.58",
  client_requirements: "plain HTTP GET only; no JavaScript, no install",
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "only GET is supported" }, 405);
    const p = url.searchParams;
    const keys = ["west", "south", "east", "north"];
    if (url.pathname !== "/" && url.pathname !== "/area") return json({ error: "not found", ...USAGE }, 404);
    if (!keys.every((k) => p.has(k))) return json(USAGE, 200);
    const [west, south, east, north] = keys.map((k) => (p.get(k).trim() === "" ? NaN : Number(p.get(k))));
    if (![west, south, east, north].every(Number.isFinite)) return json({ error: "west, south, east, and north must be numbers" }, 400);
    if (!(west < east && south < north)) return json({ error: "area must satisfy west < east and south < north" }, 400);
    if (west < -180 || east > 180 || south < -90 || north > 90) return json({ error: "area is outside longitude/latitude range" }, 400);
    if (east - west > 0.25 + 1e-12 || north - south > 0.25 + 1e-12) return json({ error: "area is larger than 0.25 degrees on a side; ask for a smaller bounding box" }, 400);
    const res = await area(west, south, east, north, env);
    return json(res.body, res.status);
  },
};
