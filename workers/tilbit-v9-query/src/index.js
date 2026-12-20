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

async function area(west, south, east, north) {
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
  async fetch(request) {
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
    const res = await area(west, south, east, north);
    return json(res.body, res.status);
  },
};
