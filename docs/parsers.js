// Pure ES module: client-side spatial file parsers & exporters (GeoJSON, CSV, GPX, KML)
// Zero external dependencies; runs identically in modern browsers and Node.js unit tests.

export const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB
export const MAX_PARSED_FEATURES = 500;
export const WORKER_ENRICH_BATCH_CAP = 15;

export function isValidLonLat(lon, lat) {
  return (
    typeof lon === 'number' &&
    typeof lat === 'number' &&
    Number.isFinite(lon) &&
    Number.isFinite(lat) &&
    lon >= -180 &&
    lon <= 180 &&
    lat >= -90 &&
    lat <= 90
  );
}

export function normalizeZ(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

export function sanitizePropValue(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
    return String(v).slice(0, 200);
  }
  try { return JSON.stringify(v).slice(0, 200); } catch { return ''; }
}

function makeFeature(id, name, lon, lat, z, props = {}, sourceFormat = 'unknown') {
  const cleanProps = {};
  for (const [k, v] of Object.entries(props || {})) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    cleanProps[String(k).slice(0, 64)] = sanitizePropValue(v);
  }
  const nz = normalizeZ(z);
  return {
    id: String(id),
    name: String(name || id).slice(0, 120),
    lon: Math.round(lon * 1e6) / 1e6,
    lat: Math.round(lat * 1e6) / 1e6,
    z: nz,
    z_source: nz !== null ? 'input' : 'none',
    source_format: sourceFormat,
    properties: cleanProps,
  };
}

// --- RFC-4180 CSV parser ---
export function parseCsvRows(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  const s = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQuotes) {
      if (ch === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; } else { inQuotes = false; }
      } else { field += ch; }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field); field = '';
    } else if (ch === '\n') {
      row.push(field);
      if (row.some((c) => c.trim() !== '')) rows.push(row);
      row = []; field = '';
    } else { field += ch; }
  }
  row.push(field);
  if (row.some((c) => c.trim() !== '')) rows.push(row);
  return rows;
}

export function parseCsv(text) {
  const rows = parseCsvRows(text);
  if (rows.length < 2) throw new Error('CSV needs a header row and at least one data row.');
  const headers = rows[0].map((h) => h.trim());
  const lower = headers.map((h) => h.toLowerCase());
  const latIdx = lower.findIndex((h) => ['lat', 'latitude', 'lat_deg', 'y'].includes(h));
  const lonIdx = lower.findIndex((h) => ['lon', 'lng', 'long', 'longitude', 'lon_deg', 'x'].includes(h));
  if (latIdx === -1 || lonIdx === -1) {
    throw new Error('Could not find latitude/longitude columns (expected e.g. lat, lon).');
  }
  const zIdx = lower.findIndex((h) => ['z', 'elev', 'elevation', 'elevation_m', 'h_m', 'alt', 'altitude', 'height_m'].includes(h));
  const nameIdx = lower.findIndex((h) => ['name', 'label', 'title', 'id', 'site', 'location'].includes(h));
  const features = [];
  let truncated = false;
  for (let r = 1; r < rows.length; r++) {
    if (features.length >= MAX_PARSED_FEATURES) { truncated = true; break; }
    const cols = rows[r];
    const lat = Number((cols[latIdx] || '').trim());
    const lon = Number((cols[lonIdx] || '').trim());
    if (!isValidLonLat(lon, lat)) continue;
    const z = zIdx !== -1 ? normalizeZ((cols[zIdx] || '').trim()) : null;
    const props = {};
    headers.forEach((h, i) => {
      if (i !== latIdx && i !== lonIdx && cols[i] !== undefined && cols[i] !== '') props[h] = cols[i].trim();
    });
    const label = nameIdx !== -1 && cols[nameIdx] ? cols[nameIdx].trim() : 'Row ' + r;
    features.push(makeFeature('csv-' + r, label, lon, lat, z, props, 'csv'));
  }
  if (!features.length) throw new Error('No valid lat/lon rows found in CSV.');
  return { format: 'csv', features, truncated };
}

// --- GeoJSON parser ---
export function parseGeoJson(text) {
  let obj;
  try { obj = JSON.parse(text); } catch { throw new Error('Invalid JSON syntax in GeoJSON file.'); }
  if (!obj || typeof obj !== 'object') throw new Error('GeoJSON must be a JSON object.');
  const rawList =
    obj.type === 'FeatureCollection' && Array.isArray(obj.features) ? obj.features :
    obj.type === 'Feature' ? [obj] :
    obj.type && obj.coordinates ? [{ type: 'Feature', geometry: obj, properties: {} }] : null;
  if (!rawList) throw new Error('Expected a GeoJSON FeatureCollection, Feature, or Geometry.');
  const features = [];
  let truncated = false;
  const pushCoord = (coord, baseId, baseName, props) => {
    if (features.length >= MAX_PARSED_FEATURES) { truncated = true; return; }
    if (!Array.isArray(coord) || coord.length < 2) return;
    const lon = Number(coord[0]);
    const lat = Number(coord[1]);
    const z = coord.length >= 3 ? normalizeZ(coord[2]) : null;
    if (!isValidLonLat(lon, lat)) return;
    features.push(makeFeature(baseId, baseName, lon, lat, z, props, 'geojson'));
  };
  for (let i = 0; i < rawList.length; i++) {
    const f = rawList[i];
    if (!f || !f.geometry) continue;
    const g = f.geometry;
    const props = f.properties && typeof f.properties === 'object' ? f.properties : {};
    const baseName = props.name || props.title || props.label || f.id || ('Feature ' + (i + 1));
    if (g.type === 'Point') pushCoord(g.coordinates, 'gj-' + (i + 1), baseName, props);
    else if (g.type === 'MultiPoint' && Array.isArray(g.coordinates)) g.coordinates.forEach((c, j) => pushCoord(c, 'gj-' + (i + 1) + '-' + (j + 1), baseName + ' #' + (j + 1), props));
    else if (g.type === 'LineString' && Array.isArray(g.coordinates)) g.coordinates.forEach((c, j) => pushCoord(c, 'gj-' + (i + 1) + '-pt' + (j + 1), baseName + ' (' + (j + 1) + ')', props));
    else if (g.type === 'Polygon' && Array.isArray(g.coordinates) && Array.isArray(g.coordinates[0])) g.coordinates[0].forEach((c, j) => pushCoord(c, 'gj-' + (i + 1) + '-v' + (j + 1), baseName + ' v' + (j + 1), props));
  }
  if (!features.length) throw new Error('No valid Point/LineString/Polygon coordinates found in GeoJSON.');
  return { format: 'geojson', features, truncated };
}

function unescapeXml(s) {
  return String(s || '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&').trim();
}

// --- GPX parser (DOM-free safe XML extraction) ---
export function parseGpx(text) {
  const features = [];
  let truncated = false;
  const tagRe = new RegExp('<(wpt|trkpt|rtept)\\b([^>]*)>([\\s\\S]*?)<\\/\\1>|<(wpt|trkpt|rtept)\\b([^>]*)\\/>', 'gi');
  let m;
  let idx = 0;
  while ((m = tagRe.exec(text)) !== null) {
    if (features.length >= MAX_PARSED_FEATURES) { truncated = true; break; }
    const attrs = m[2] || m[5] || '';
    const inner = m[3] || '';
    const latM = /\blat\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const lonM = /\blon\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (!latM || !lonM) continue;
    const lat = Number(latM[1]);
    const lon = Number(lonM[1]);
    if (!isValidLonLat(lon, lat)) continue;
    const eleM = /<ele>([^<]+)<\/ele>/i.exec(inner);
    const nameM = /<name>([^<]+)<\/name>/i.exec(inner);
    const z = eleM ? normalizeZ(eleM[1].trim()) : null;
    idx++;
    const kind = (m[1] || m[4] || 'pt').toLowerCase();
    const name = nameM ? unescapeXml(nameM[1]) : ('GPX ' + kind + ' ' + idx);
    features.push(makeFeature('gpx-' + idx, name, lon, lat, z, { gpx_type: kind }, 'gpx'));
  }
  if (!features.length) throw new Error('No valid <wpt>, <trkpt>, or <rtept> coordinates found in GPX.');
  return { format: 'gpx', features, truncated };
}

// --- KML parser (DOM-free safe XML extraction) ---
export function parseKml(text) {
  const features = [];
  let truncated = false;
  const pmRe = /<Placemark\b[^>]*>([\s\S]*?)<\/Placemark>/gi;
  const coordRe = /<coordinates\b[^>]*>([\s\S]*?)<\/coordinates>/gi;
  let pm;
  let pIdx = 0;
  const extractCoords = (block, labelPrefix) => {
    coordRe.lastIndex = 0;
    let cm;
    let cIdx = 0;
    while ((cm = coordRe.exec(block)) !== null) {
      const tokens = cm[1].trim().split(/\s+/);
      for (const tok of tokens) {
        if (features.length >= MAX_PARSED_FEATURES) { truncated = true; return; }
        const parts = tok.split(',');
        if (parts.length < 2) continue;
        const lon = Number(parts[0]);
        const lat = Number(parts[1]);
        const z = parts.length >= 3 ? normalizeZ(parts[2]) : null;
        if (!isValidLonLat(lon, lat)) continue;
        cIdx++;
        const name = tokens.length === 1 ? labelPrefix : (labelPrefix + ' (' + cIdx + ')');
        features.push(makeFeature('kml-' + pIdx + '-' + cIdx, name, lon, lat, z, {}, 'kml'));
      }
    }
  };
  while ((pm = pmRe.exec(text)) !== null) {
    pIdx++;
    const body = pm[1];
    const nameM = /<name>([^<]+)<\/name>/i.exec(body);
    const label = nameM ? unescapeXml(nameM[1]) : ('Placemark ' + pIdx);
    extractCoords(body, label);
  }
  if (!features.length) { pIdx = 1; extractCoords(text, 'KML Point'); }
  if (!features.length) throw new Error('No valid <coordinates> found in KML.');
  return { format: 'kml', features, truncated };
}

export function detectAndParseSpatialFile(filename, text, byteLength = null) {
  const bytes = byteLength !== null ? byteLength : new TextEncoder().encode(text).length;
  if (bytes > MAX_FILE_BYTES) {
    throw new Error('File is too large (' + (bytes / (1024 * 1024)).toFixed(1) + ' MB). Maximum supported size is 5 MB.');
  }
  const lower = String(filename || '').toLowerCase();
  const trimmed = String(text || '').trim();
  if (!trimmed) throw new Error('File is empty.');
  if (lower.endsWith('.geojson') || lower.endsWith('.json') || trimmed.startsWith('{')) return parseGeoJson(trimmed);
  if (lower.endsWith('.gpx') || /<gpx\b/i.test(trimmed)) return parseGpx(trimmed);
  if (lower.endsWith('.kml') || /<kml\b/i.test(trimmed)) return parseKml(trimmed);
  if (lower.endsWith('.csv') || lower.endsWith('.tsv') || trimmed.includes(',')) return parseCsv(trimmed);
  throw new Error('Unsupported format. Please drop a GeoJSON, CSV (with lat/lon), GPX, or KML file.');
}

export function to3DGeoJSON(features) {
  return {
    type: 'FeatureCollection',
    features: features.map((f) => ({
      type: 'Feature',
      id: f.id,
      geometry: {
        type: 'Point',
        coordinates: f.z !== null && Number.isFinite(f.z) ? [f.lon, f.lat, f.z] : [f.lon, f.lat],
      },
      properties: {
        name: f.name,
        elevation_m: f.z,
        elevation_ft: f.z !== null && Number.isFinite(f.z) ? Math.round(f.z * 3.28084 * 100) / 100 : null,
        z_source: f.z_source || 'none',
        coverage_status: f.coverage_status || null,
        ...f.properties,
      },
    })),
  };
}

export function to2DGeoJSON(features) {
  return {
    type: 'FeatureCollection',
    features: features.map((f) => ({
      type: 'Feature',
      id: f.id,
      geometry: { type: 'Point', coordinates: [f.lon, f.lat] },
      properties: { name: f.name, ...f.properties },
    })),
  };
}

function csvEscape(v) {
  const s = v === null || v === undefined ? '' : String(v);
  const safe = /^[=+@\t\r]/.test(s) ? "'" + s : s;
  if (/[",\n\r]/.test(safe)) return '"' + safe.replace(/"/g, '""') + '"';
  return safe;
}

export function toCsvWithZ(features) {
  const header = ['id', 'name', 'lat', 'lon', 'elevation_m', 'elevation_ft', 'z_source', 'coverage_status'];
  const lines = [header.join(',')];
  for (const f of features) {
    const zFt = f.z !== null && Number.isFinite(f.z) ? Math.round(f.z * 3.28084 * 100) / 100 : '';
    lines.push([f.id, f.name, f.lat, f.lon, f.z !== null && Number.isFinite(f.z) ? f.z : '', zFt, f.z_source || 'none', f.coverage_status || ''].map(csvEscape).join(','));
  }
  return lines.join('\n') + '\n';
}

export function toTilbit3DGeoJSON(features, addressFn) {
  return {
    type: 'FeatureCollection',
    features: features.map((f) => {
      const z = f.z !== null && Number.isFinite(f.z) ? f.z : 0;
      const addr = typeof addressFn === 'function' ? addressFn(f.lon, f.lat, z, f.aglOffsetM || 0) : null;
      return {
        type: 'Feature',
        id: f.id,
        geometry: {
          type: 'Point',
          coordinates: f.z !== null && Number.isFinite(f.z) ? [f.lon, f.lat, addr ? addr.absElevationM : f.z] : [f.lon, f.lat],
        },
        properties: {
          name: f.name,
          elevation_m: f.z,
          agl_offset_m: f.aglOffsetM || 0,
          z_source: f.z_source || 'none',
          ...(addr ? {
            crs: 'ITRF2020',
            ecef_x_m: addr.ecef[0],
            ecef_y_m: addr.ecef[1],
            ecef_z_m: addr.ecef[2],
            morton_114: addr.morton114,
          } : {}),
          ...f.properties,
        },
      };
    }),
  };
}

export function toTilbitCsv(features, addressFn) {
  const header = ['id', 'name', 'lat', 'lon', 'ground_m', 'agl_m', 'abs_elev_m', 'ecef_x_m', 'ecef_y_m', 'ecef_z_m', 'morton_114', 'z_source'];
  const lines = [header.join(',')];
  for (const f of features) {
    const z = f.z !== null && Number.isFinite(f.z) ? f.z : 0;
    const addr = typeof addressFn === 'function' ? addressFn(f.lon, f.lat, z, f.aglOffsetM || 0) : null;
    lines.push([
      f.id,
      f.name,
      f.lat,
      f.lon,
      f.z !== null && Number.isFinite(f.z) ? f.z : '',
      f.aglOffsetM || 0,
      addr ? addr.absElevationM : '',
      addr ? addr.ecef[0] : '',
      addr ? addr.ecef[1] : '',
      addr ? addr.ecef[2] : '',
      addr ? addr.morton114 : '',
      f.z_source || 'none',
    ].map(csvEscape).join(','));
  }
  return lines.join('\n') + '\n';
}
