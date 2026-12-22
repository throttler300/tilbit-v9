// Tilbit Stage 1: "Step Into Your Photo" Reference Lens (Client-Side Only)
// Pure ES module, zero DOM dependencies for core EXIF & pose math.
// Hard Privacy Invariants:
// - ZERO outbound image bytes (100% client-side ArrayBuffer parsing)
// - Opt-in only for any other people's content (defaults OFF)
// - No person-identity search anywhere

import { encodeFrame0Uri } from "./tilbit_math.js";

export const PRIVACY_INVARIANTS = Object.freeze({
  zeroOutboundImageBytes: true,
  optInOnlyForExternalContent: true,
  defaultExternalContentOptIn: false,
  personIdentitySearchEnabled: false,
});

export const DEFAULT_GATEWAY_ORIGIN = "https://tilbit-v9-query.bfurrow26.workers.dev";
const R_EARTH_M = 6371008.8;

function readAscii(view, start, length) {
  let out = "";
  const end = Math.min(view.byteLength, start + length);
  for (let i = start; i < end; i++) {
    const c = view.getUint8(i);
    if (c === 0) break;
    out += String.fromCharCode(c);
  }
  return out.trim();
}

function readRational(view, offset, littleEndian) {
  if (offset < 0 || offset + 8 > view.byteLength) return null;
  const num = view.getUint32(offset, littleEndian);
  const den = view.getUint32(offset + 4, littleEndian);
  if (!den) return null;
  return num / den;
}

function readDms(view, offset, littleEndian) {
  const d = readRational(view, offset, littleEndian);
  const m = readRational(view, offset + 8, littleEndian);
  const s = readRational(view, offset + 16, littleEndian);
  if (d === null || m === null || s === null) return null;
  return d + m / 60 + s / 3600;
}

/**
 * Pure client-side JPEG EXIF parser extracting GPSLatitude, GPSLongitude,
 * GPSAltitude, GPSImgDirection, DateTimeOriginal, FocalLength, Make, Model,
 * and honest GPS uncertainty radius (5-10 m default when absent).
 */
export function parsePhotoExif(arrayBuffer) {
  const view = new DataView(arrayBuffer);
  if (view.byteLength < 12 || view.getUint16(0, false) !== 0xffd8) {
    return { ok: false, error: "Not a valid JPEG image (missing SOI marker)." };
  }

  let offset = 2;
  let exifStart = -1;
  while (offset + 4 <= view.byteLength) {
    const marker = view.getUint16(offset, false);
    if (marker === 0xffda || marker === 0xffd9) break;
    const segLen = view.getUint16(offset + 2, false);
    if (segLen < 2 || offset + 2 + segLen > view.byteLength) break;
    if (marker === 0xffe1 && segLen >= 10) {
      if (
        view.getUint8(offset + 4) === 0x45 &&
        view.getUint8(offset + 5) === 0x78 &&
        view.getUint8(offset + 6) === 0x69 &&
        view.getUint8(offset + 7) === 0x66 &&
        view.getUint8(offset + 8) === 0x00 &&
        view.getUint8(offset + 9) === 0x00
      ) {
        exifStart = offset + 10;
        break;
      }
    }
    offset += 2 + segLen;
  }

  if (exifStart < 0 || exifStart + 8 > view.byteLength) {
    return { ok: false, error: "No EXIF APP1 header found in this JPEG." };
  }

  const tiffOrder = view.getUint16(exifStart, false);
  const littleEndian = tiffOrder === 0x4949;
  if (!littleEndian && tiffOrder !== 0x4d4d) {
    return { ok: false, error: "Invalid EXIF TIFF byte order." };
  }
  if (view.getUint16(exifStart + 2, littleEndian) !== 0x002a) {
    return { ok: false, error: "Invalid EXIF TIFF magic." };
  }

  const ifd0Pos = exifStart + view.getUint32(exifStart + 4, littleEndian);
  if (ifd0Pos + 2 > view.byteLength) {
    return { ok: false, error: "Truncated EXIF IFD0." };
  }

  let gpsIfdRel = -1;
  let exifIfdRel = -1;
  let make = "";
  let model = "";
  let dateTime = "";

  const ifd0Count = view.getUint16(ifd0Pos, littleEndian);
  for (let i = 0; i < ifd0Count; i++) {
    const entry = ifd0Pos + 2 + i * 12;
    if (entry + 12 > view.byteLength) break;
    const tag = view.getUint16(entry, littleEndian);
    const count = view.getUint32(entry + 4, littleEndian);
    const valOrOff = view.getUint32(entry + 8, littleEndian);
    if (tag === 0x8825) gpsIfdRel = valOrOff;
    else if (tag === 0x8769) exifIfdRel = valOrOff;
    else if (tag === 0x010f && count > 0) make = readAscii(view, count <= 4 ? entry + 8 : exifStart + valOrOff, count);
    else if (tag === 0x0110 && count > 0) model = readAscii(view, count <= 4 ? entry + 8 : exifStart + valOrOff, count);
    else if (tag === 0x0132 && count > 0) dateTime = readAscii(view, count <= 4 ? entry + 8 : exifStart + valOrOff, count);
  }

  let dateTimeOriginal = dateTime;
  let focalLengthMm = null;
  if (exifIfdRel >= 0 && exifStart + exifIfdRel + 2 <= view.byteLength) {
    const ePos = exifStart + exifIfdRel;
    const eCount = view.getUint16(ePos, littleEndian);
    for (let i = 0; i < eCount; i++) {
      const entry = ePos + 2 + i * 12;
      if (entry + 12 > view.byteLength) break;
      const tag = view.getUint16(entry, littleEndian);
      const count = view.getUint32(entry + 4, littleEndian);
      const valOrOff = view.getUint32(entry + 8, littleEndian);
      if (tag === 0x9003 && count > 0) {
        dateTimeOriginal = readAscii(view, count <= 4 ? entry + 8 : exifStart + valOrOff, count);
      } else if (tag === 0x920a) {
        focalLengthMm = readRational(view, exifStart + valOrOff, littleEndian);
      }
    }
  }

  if (gpsIfdRel < 0 || exifStart + gpsIfdRel + 2 > view.byteLength) {
    return { ok: false, error: "Photo has EXIF data but no GPS tags (location may have been stripped)." };
  }

  const gpsPos = exifStart + gpsIfdRel;
  const gpsCount = view.getUint16(gpsPos, littleEndian);
  let latRef = "N";
  let lonRef = "E";
  let latVal = null;
  let lonVal = null;
  let altRef = 0;
  let altVal = null;
  let imgDirRef = "T";
  let imgDir = null;
  let hPosErr = null;

  for (let i = 0; i < gpsCount; i++) {
    const entry = gpsPos + 2 + i * 12;
    if (entry + 12 > view.byteLength) break;
    const tag = view.getUint16(entry, littleEndian);
    const valOrOff = view.getUint32(entry + 8, littleEndian);
    if (tag === 0x0001) latRef = String.fromCharCode(view.getUint8(entry + 8)).toUpperCase();
    else if (tag === 0x0002) latVal = readDms(view, exifStart + valOrOff, littleEndian);
    else if (tag === 0x0003) lonRef = String.fromCharCode(view.getUint8(entry + 8)).toUpperCase();
    else if (tag === 0x0004) lonVal = readDms(view, exifStart + valOrOff, littleEndian);
    else if (tag === 0x0005) altRef = view.getUint8(entry + 8);
    else if (tag === 0x0006) altVal = readRational(view, exifStart + valOrOff, littleEndian);
    else if (tag === 0x0010) imgDirRef = String.fromCharCode(view.getUint8(entry + 8)).toUpperCase();
    else if (tag === 0x0011) imgDir = readRational(view, exifStart + valOrOff, littleEndian);
    else if (tag === 0x001f) hPosErr = readRational(view, exifStart + valOrOff, littleEndian);
  }

  if (latVal === null || lonVal === null || !Number.isFinite(latVal) || !Number.isFinite(lonVal)) {
    return { ok: false, error: "GPS latitude/longitude tags were missing or unreadable." };
  }

  const latDeg = latRef === "S" ? -Math.abs(latVal) : Math.abs(latVal);
  const lonDeg = lonRef === "W" ? -Math.abs(lonVal) : Math.abs(lonVal);
  const altitudeM = altVal !== null && Number.isFinite(altVal) ? (altRef === 1 ? -altVal : altVal) : null;
  const headingDeg = imgDir !== null && Number.isFinite(imgDir) ? ((imgDir % 360) + 360) % 360 : null;
  const headingMissing = headingDeg === null;
  const uncertaintyRadiusM = hPosErr !== null && Number.isFinite(hPosErr) && hPosErr >= 1 && hPosErr <= 50
    ? Math.round(hPosErr * 10) / 10
    : 7.5; // Honest phone GPS default: +/- 5-10 m

  let timestampUs = null;
  if (dateTimeOriginal) {
    const m = /^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(dateTimeOriginal);
    if (m) {
      const iso = m[1] + "-" + m[2] + "-" + m[3] + "T" + m[4] + ":" + m[5] + ":" + m[6] + "Z";
      const ms = Date.parse(iso);
      if (Number.isFinite(ms)) timestampUs = ms * 1000;
    }
  }

  const extraAxes = {};
  if (timestampUs !== null) extraAxes["t:us"] = timestampUs;
  extraAxes["u:mm"] = Math.round(uncertaintyRadiusM * 1000);
  const tilbitUri = encodeFrame0Uri(lonDeg, latDeg, altitudeM ?? 0, extraAxes);

  return {
    ok: true,
    latDeg: Math.round(latDeg * 1e7) / 1e7,
    lonDeg: Math.round(lonDeg * 1e7) / 1e7,
    altitudeM: altitudeM !== null ? Math.round(altitudeM * 100) / 100 : null,
    headingDeg: headingDeg !== null ? Math.round(headingDeg * 10) / 10 : null,
    headingRef: imgDirRef,
    headingMissing,
    dateTimeOriginal: dateTimeOriginal || null,
    timestampUs,
    focalLengthMm: focalLengthMm !== null ? Math.round(focalLengthMm * 10) / 10 : null,
    make: make || null,
    model: model || null,
    uncertaintyRadiusM,
    tilbitUri,
    privacy: { ...PRIVACY_INVARIANTS },
  };
}

/**
 * Trust-gate fix: DJI drone JPEGs usually carry no GPSImgDirection but store the camera
 * heading in the XMP packet as drone-dji:GimbalYawDegree (-180..180, true north).
 * Reads only the XMP packet near the file head; returns degrees 0..360 or null.
 */
export function parseDjiXmpGimbalYaw(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const n = Math.min(bytes.byteLength, 262144);
  let text = "";
  for (let i = 0; i < n; i++) text += String.fromCharCode(bytes[i]);
  const start = text.indexOf("<x:xmpmeta");
  if (start < 0) return null;
  const end = text.indexOf("</x:xmpmeta>", start);
  const xmp = text.slice(start, end > start ? end : undefined);
  const m = /drone-dji:GimbalYawDegree\s*=\s*"\s*([+-]?\d+(?:\.\d+)?)\s*"/.exec(xmp)
    || /drone-dji:GimbalYawDegree\s*>\s*([+-]?\d+(?:\.\d+)?)\s*</.exec(xmp);
  if (!m) return null;
  const v = Number(m[1]);
  if (!Number.isFinite(v)) return null;
  return Math.round((((v % 360) + 360) % 360) * 10) / 10;
}

/**
 * Build a GeoJSON Polygon ring representing honest GPS uncertainty (+/- radiusM).
 */
export function buildUncertaintyRingGeoJSON(lonDeg, latDeg, radiusM = 7.5, steps = 48) {
  const coords = [];
  const latRad = (latDeg * Math.PI) / 180;
  const dLat = (radiusM / R_EARTH_M) * (180 / Math.PI);
  const dLon = dLat / Math.max(0.05, Math.cos(latRad));
  for (let i = 0; i <= steps; i++) {
    const theta = (2 * Math.PI * i) / steps;
    coords.push([
      Math.round((lonDeg + dLon * Math.cos(theta)) * 1e7) / 1e7,
      Math.round((latDeg + dLat * Math.sin(theta)) * 1e7) / 1e7,
    ]);
  }
  return {
    type: "FeatureCollection",
    features: [
      {
        type: "Feature",
        properties: { kind: "photo_uncertainty_ring", radius_m: radiusM },
        geometry: { type: "Polygon", coordinates: [coords] },
      },
      {
        type: "Feature",
        properties: { kind: "photo_exif_anchor", radius_m: radiusM },
        geometry: { type: "Point", coordinates: [lonDeg, latDeg] },
      },
    ],
  };
}

/**
 * Apply interactive terrain/building silhouette pose-snap adjustments within uncertainty ring.
 */
export function applyPoseSnapOffset(basePose, adj = {}) {
  const northM = Number.isFinite(Number(adj.northM)) ? Number(adj.northM) : 0;
  const eastM = Number.isFinite(Number(adj.eastM)) ? Number(adj.eastM) : 0;
  const aglM = Number.isFinite(Number(adj.aglM)) ? Number(adj.aglM) : 1.7;
  const bearingDeg = Number.isFinite(Number(adj.bearingDeg))
    ? ((Number(adj.bearingDeg) % 360) + 360) % 360
    : (basePose.headingDeg ?? 0);
  const pitchDeg = Number.isFinite(Number(adj.pitchDeg))
    ? Math.max(0, Math.min(80, Number(adj.pitchDeg)))
    : 65;

  const latRad = (basePose.latDeg * Math.PI) / 180;
  const latDeg = basePose.latDeg + (northM / R_EARTH_M) * (180 / Math.PI);
  const lonDeg = basePose.lonDeg + (eastM / (R_EARTH_M * Math.max(0.05, Math.cos(latRad)))) * (180 / Math.PI);
  const absH = (basePose.altitudeM ?? 0) + aglM;
  const snappedRadiusMm = Math.round((Math.abs(northM) > 0.05 || Math.abs(eastM) > 0.05 ? 1.5 : basePose.uncertaintyRadiusM) * 1000);

  const extraAxes = {};
  if (basePose.timestampUs) extraAxes["t:us"] = basePose.timestampUs;
  extraAxes["u:mm"] = snappedRadiusMm;
  const tilbitUri = encodeFrame0Uri(lonDeg, latDeg, absH, extraAxes);

  return {
    lonDeg: Math.round(lonDeg * 1e7) / 1e7,
    latDeg: Math.round(latDeg * 1e7) / 1e7,
    absHM: Math.round(absH * 100) / 100,
    aglM: Math.round(aglM * 100) / 100,
    bearingDeg: Math.round(bearingDeg * 10) / 10,
    pitchDeg: Math.round(pitchDeg * 10) / 10,
    tilbitUri,
    uncertaintyRadiusM: snappedRadiusMm / 1000,
  };
}

/**
 * Generate 1-click copyable HTTP REST curl + Remote MCP JSON-RPC calls for a photo's Tilbit N-D URI.
 */
export function buildPhotoApiAndMcpCalls(tilbitUri, gatewayOrigin = DEFAULT_GATEWAY_ORIGIN) {
  const enc = encodeURIComponent(tilbitUri);
  const resolveCurl = 'curl -s "' + gatewayOrigin + "/resolve?uri=" + enc + '"';
  const projectCurl = 'curl -s "' + gatewayOrigin + "/project?uri=" + enc + '&target=2d"';
  const mcpPayload = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "resolve_uri", arguments: { uri: tilbitUri } },
  });
  const mcpCurl = "curl -s -X POST " + gatewayOrigin + '/mcp -H "Content-Type: application/json" -d \'' + mcpPayload + "'";
  return { resolveCurl, projectCurl, mcpCurl, combined: resolveCurl + "\n\n" + mcpCurl };
}

/**
 * Build a minimal valid binary JPEG with real EXIF GPS + DateTimeOriginal + FocalLength tags
 * purely in browser memory (0 bytes uploaded) for instant "Try Sample Photo" testing.
 */
export function buildSampleExifJpegBuffer({
  latDeg = 40.7116,
  lonDeg = -74.0138,
  altitudeM = 12.5,
  headingDeg = 18.0,
  focalLengthMm = 26.0,
  dateTimeOriginal = "2026:10:14 15:42:10",
} = {}) {
  const buf = new ArrayBuffer(512);
  const view = new DataView(buf);
  let p = 0;
  // SOI
  view.setUint16(p, 0xffd8, false); p += 2;
  // APP1 marker + placeholder length
  view.setUint16(p, 0xffe1, false); p += 2;
  const lenPos = p;
  view.setUint16(p, 0, false); p += 2;
  // "Exif\0\0"
  const exifHdr = [0x45, 0x78, 0x69, 0x66, 0x00, 0x00];
  for (const b of exifHdr) view.setUint8(p++, b);
  const tiff = p;
  // Little-endian TIFF header ("II", 42, IFD0 offset = 8)
  view.setUint16(p, 0x4949, false); p += 2;
  view.setUint16(p, 0x002a, true); p += 2;
  view.setUint32(p, 8, true); p += 4;

  // IFD0: 2 entries (ExifIFDPointer, GPSInfoIFDPointer)
  const ifd0Entries = 2;
  view.setUint16(p, ifd0Entries, true); p += 2;
  const exifIfdRel = 8 + 2 + ifd0Entries * 12 + 4;
  const exifEntries = 2; // DateTimeOriginal, FocalLength
  const gpsIfdRel = exifIfdRel + 2 + exifEntries * 12 + 4;
  const gpsEntries = 8; // LatRef, Lat, LonRef, Lon, AltRef, Alt, ImgDirRef, ImgDir
  let dataRel = gpsIfdRel + 2 + gpsEntries * 12 + 4;

  // IFD0 entry 0: ExifIFDPointer (0x8769)
  view.setUint16(p, 0x8769, true); view.setUint16(p + 2, 4, true); view.setUint32(p + 4, 1, true); view.setUint32(p + 8, exifIfdRel, true); p += 12;
  // IFD0 entry 1: GPSInfoIFDPointer (0x8825)
  view.setUint16(p, 0x8825, true); view.setUint16(p + 2, 4, true); view.setUint32(p + 4, 1, true); view.setUint32(p + 8, gpsIfdRel, true); p += 12;
  // Next IFD = 0
  view.setUint32(p, 0, true); p += 4;

  function writeAsciiData(str) {
    const start = dataRel;
    for (let i = 0; i < str.length; i++) view.setUint8(tiff + dataRel++, str.charCodeAt(i));
    view.setUint8(tiff + dataRel++, 0);
    return start;
  }
  function writeRatData(num, den) {
    const start = dataRel;
    view.setUint32(tiff + dataRel, num, true); dataRel += 4;
    view.setUint32(tiff + dataRel, den, true); dataRel += 4;
    return start;
  }
  function writeDmsData(degAbs) {
    const d = Math.floor(degAbs);
    const mFloat = (degAbs - d) * 60;
    const m = Math.floor(mFloat);
    const sScaled = Math.round((mFloat - m) * 60 * 1000);
    const start = dataRel;
    writeRatData(d, 1);
    writeRatData(m, 1);
    writeRatData(sScaled, 1000);
    return start;
  }

  // ExifIFD
  p = tiff + exifIfdRel;
  view.setUint16(p, exifEntries, true); p += 2;
  const dtOff = writeAsciiData(dateTimeOriginal);
  view.setUint16(p, 0x9003, true); view.setUint16(p + 2, 2, true); view.setUint32(p + 4, dateTimeOriginal.length + 1, true); view.setUint32(p + 8, dtOff, true); p += 12;
  const flOff = writeRatData(Math.round(focalLengthMm * 10), 10);
  view.setUint16(p, 0x920a, true); view.setUint16(p + 2, 5, true); view.setUint32(p + 4, 1, true); view.setUint32(p + 8, flOff, true); p += 12;
  view.setUint32(p, 0, true); p += 4;

  // GPS IFD
  p = tiff + gpsIfdRel;
  view.setUint16(p, gpsEntries, true); p += 2;
  const latOff = writeDmsData(Math.abs(latDeg));
  const lonOff = writeDmsData(Math.abs(lonDeg));
  const altOff = writeRatData(Math.round(Math.abs(altitudeM) * 100), 100);
  const dirOff = writeRatData(Math.round(((headingDeg % 360) + 360) % 360 * 10), 10);

  // 0x0001 LatRef
  view.setUint16(p, 0x0001, true); view.setUint16(p + 2, 2, true); view.setUint32(p + 4, 2, true); view.setUint8(p + 8, (latDeg >= 0 ? "N" : "S").charCodeAt(0)); p += 12;
  // 0x0002 Lat
  view.setUint16(p, 0x0002, true); view.setUint16(p + 2, 5, true); view.setUint32(p + 4, 3, true); view.setUint32(p + 8, latOff, true); p += 12;
  // 0x0003 LonRef
  view.setUint16(p, 0x0003, true); view.setUint16(p + 2, 2, true); view.setUint32(p + 4, 2, true); view.setUint8(p + 8, (lonDeg >= 0 ? "E" : "W").charCodeAt(0)); p += 12;
  // 0x0004 Lon
  view.setUint16(p, 0x0004, true); view.setUint16(p + 2, 5, true); view.setUint32(p + 4, 3, true); view.setUint32(p + 8, lonOff, true); p += 12;
  // 0x0005 AltRef
  view.setUint16(p, 0x0005, true); view.setUint16(p + 2, 1, true); view.setUint32(p + 4, 1, true); view.setUint8(p + 8, altitudeM < 0 ? 1 : 0); p += 12;
  // 0x0006 Alt
  view.setUint16(p, 0x0006, true); view.setUint16(p + 2, 5, true); view.setUint32(p + 4, 1, true); view.setUint32(p + 8, altOff, true); p += 12;
  // 0x0010 ImgDirRef
  view.setUint16(p, 0x0010, true); view.setUint16(p + 2, 2, true); view.setUint32(p + 4, 2, true); view.setUint8(p + 8, "T".charCodeAt(0)); p += 12;
  // 0x0011 ImgDir
  view.setUint16(p, 0x0011, true); view.setUint16(p + 2, 5, true); view.setUint32(p + 4, 1, true); view.setUint32(p + 8, dirOff, true); p += 12;
  view.setUint32(p, 0, true);

  const endPos = tiff + dataRel;
  view.setUint16(lenPos, endPos - lenPos, false);
  // EOI
  view.setUint16(endPos, 0xffd9, false);
  return buf.slice(0, endPos + 2);
}
