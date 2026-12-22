// Tilbit Local Data Discovery — 100% In-Browser Folder & EXIF GPS Scanner
// PRIVACY INVARIANT: Zero network calls in this module (no fetch, no XHR, no sendBeacon, no WebSocket).
// All files and photos stay strictly on the user's device inside browser memory.

import { detectAndParseSpatialFile } from "./parsers.js";
import { buildTilbitAddress } from "./tilbit_math.js";

export const LOCAL_SCANNER_CONSENT_COPY =
  "You probably already have location files or geotagged photos on this device. " +
  "Pick a folder and your browser reads them right here. Nothing is uploaded or stored.";

const SPATIAL_EXTS = new Set([".geojson", ".json", ".kml", ".gpx", ".csv", ".tsv"]);
const IMAGE_EXTS = new Set([".jpg", ".jpeg"]);
const DEFAULT_MAX_FILES = 600;
const DEFAULT_MAX_HITS = 2500;
const MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024;

function getExt(name) {
  const s = String(name || "").toLowerCase();
  const idx = s.lastIndexOf(".");
  return idx >= 0 ? s.slice(idx) : "";
}

function readAscii(view, offset, length) {
  let out = "";
  const end = Math.min(view.byteLength, offset + length);
  for (let i = offset; i < end; i++) {
    const code = view.getUint8(i);
    if (code === 0) break;
    out += String.fromCharCode(code);
  }
  return out.trim();
}

function readRational(view, offset, littleEndian) {
  if (offset < 0 || offset + 8 > view.byteLength) return NaN;
  const num = view.getUint32(offset, littleEndian);
  const den = view.getUint32(offset + 4, littleEndian);
  if (den === 0) return NaN;
  return num / den;
}

function dmsToDecimal(d, m, s, ref) {
  if (!Number.isFinite(d) || !Number.isFinite(m) || !Number.isFinite(s)) return NaN;
  let val = d + m / 60 + s / 3600;
  if (ref === "S" || ref === "W") val = -val;
  return val;
}

export function parseJpegExifGps(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < 12) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint16(0, false) !== 0xffd8) return null;

  let offset = 2;
  let exifStart = -1;
  while (offset + 4 <= view.byteLength) {
    const marker = view.getUint16(offset, false);
    if (marker === 0xffda || marker === 0xffd9) break;
    if ((marker & 0xff00) !== 0xff00) break;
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
  if (exifStart < 0 || exifStart + 8 > view.byteLength) return null;

  const tiffOrder = view.getUint16(exifStart, false);
  const littleEndian = tiffOrder === 0x4949;
  if (!littleEndian && tiffOrder !== 0x4d4d) return null;
  if (view.getUint16(exifStart + 2, littleEndian) !== 0x002a) return null;

  const ifd0Rel = view.getUint32(exifStart + 4, littleEndian);
  const ifd0Pos = exifStart + ifd0Rel;
  if (ifd0Pos + 2 > view.byteLength) return null;

  const ifd0Count = view.getUint16(ifd0Pos, littleEndian);
  let gpsIfdRel = -1;
  let cameraMake = "";
  let cameraModel = "";
  let dateTime = "";

  for (let i = 0; i < ifd0Count; i++) {
    const entry = ifd0Pos + 2 + i * 12;
    if (entry + 12 > view.byteLength) break;
    const tag = view.getUint16(entry, littleEndian);
    const count = view.getUint32(entry + 4, littleEndian);
    const valOrOff = view.getUint32(entry + 8, littleEndian);
    if (tag === 0x8825) {
      gpsIfdRel = valOrOff;
    } else if (tag === 0x010f && count > 0) {
      cameraMake = readAscii(view, count <= 4 ? entry + 8 : exifStart + valOrOff, count);
    } else if (tag === 0x0110 && count > 0) {
      cameraModel = readAscii(view, count <= 4 ? entry + 8 : exifStart + valOrOff, count);
    } else if (tag === 0x0132 && count > 0) {
      dateTime = readAscii(view, count <= 4 ? entry + 8 : exifStart + valOrOff, count);
    }
  }
  if (gpsIfdRel < 0) return null;
  const gpsPos = exifStart + gpsIfdRel;
  if (gpsPos + 2 > view.byteLength) return null;

  const gpsCount = view.getUint16(gpsPos, littleEndian);
  let latRef = "N";
  let lonRef = "E";
  let latDms = null;
  let lonDms = null;
  let altRef = 0;
  let altVal = null;

  for (let i = 0; i < gpsCount; i++) {
    const entry = gpsPos + 2 + i * 12;
    if (entry + 12 > view.byteLength) break;
    const tag = view.getUint16(entry, littleEndian);
    const count = view.getUint32(entry + 4, littleEndian);
    const valOrOff = view.getUint32(entry + 8, littleEndian);
    if (tag === 0x0001) {
      latRef = readAscii(view, entry + 8, Math.min(count, 4)).toUpperCase() || "N";
    } else if (tag === 0x0003) {
      lonRef = readAscii(view, entry + 8, Math.min(count, 4)).toUpperCase() || "E";
    } else if (tag === 0x0002 && count >= 3) {
      const off = exifStart + valOrOff;
      latDms = [readRational(view, off, littleEndian), readRational(view, off + 8, littleEndian), readRational(view, off + 16, littleEndian)];
    } else if (tag === 0x0004 && count >= 3) {
      const off = exifStart + valOrOff;
      lonDms = [readRational(view, off, littleEndian), readRational(view, off + 8, littleEndian), readRational(view, off + 16, littleEndian)];
    } else if (tag === 0x0005) {
      altRef = view.getUint8(entry + 8);
    } else if (tag === 0x0006 && count >= 1) {
      const r = readRational(view, exifStart + valOrOff, littleEndian);
      if (Number.isFinite(r)) altVal = r;
    }
  }

  if (!latDms || !lonDms) return null;
  const lat = dmsToDecimal(latDms[0], latDms[1], latDms[2], latRef);
  const lon = dmsToDecimal(lonDms[0], lonDms[1], lonDms[2], lonRef);
  if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
  const altitudeM = altVal === null ? null : altRef === 1 ? -Math.abs(altVal) : Math.abs(altVal);
  return {
    lat: Number(lat.toFixed(6)),
    lon: Number(lon.toFixed(6)),
    altitudeM: altitudeM === null ? null : Number(altitudeM.toFixed(2)),
    camera: [cameraMake, cameraModel].filter(Boolean).join(" ") || null,
    dateTime: dateTime || null,
  };
}

export async function parseLocalFileToHits(file, relPath = "") {
  const name = file?.name || "unnamed";
  const ext = getExt(name);
  const displayPath = relPath || name;
  if (file.size > MAX_SINGLE_FILE_BYTES) return { skipped: true, reason: 'exceeds 25 MB cap', hits: [] };

  if (IMAGE_EXTS.has(ext)) {
    const slice = typeof file.slice === "function" ? file.slice(0, 131072) : file;
    const buf = await slice.arrayBuffer();
    const exif = parseJpegExifGps(buf);
    if (!exif) return { skipped: false, hits: [] };
    const z = exif.altitudeM !== null ? exif.altitudeM : 0;
    const addr = buildTilbitAddress(exif.lon, exif.lat, z, 0);
    return {
      skipped: false,
      hits: [{
        id: "local-img-" + displayPath + "-" + addr.morton114.slice(0, 10),
        kind: "photo_exif",
        sourceType: "JPEG EXIF",
        fileName: name,
        relPath: displayPath,
        name,
        lon: exif.lon,
        lat: exif.lat,
        z: exif.altitudeM,
        hasZ: exif.altitudeM !== null,
        addr,
        morton114: addr.morton114,
        props: {
          source: "Local JPEG EXIF (in-browser)",
          file: displayPath,
          camera: exif.camera || "Unknown camera",
          captured: exif.dateTime || "Unknown time",
          exif_altitude_m: exif.altitudeM !== null ? exif.altitudeM : "None (lifted via terrain)",
        },
      }],
    };
  }

  if (SPATIAL_EXTS.has(ext)) {
    const text = await file.text();
    let parsed;
    try {
      parsed = detectAndParseSpatialFile(name, text, file.size);
    } catch (_err) {
      return { skipped: false, hits: [] };
    }
    const hits = [];
    for (let i = 0; i < parsed.features.length; i++) {
      const f = parsed.features[i];
      const hasZ = Number.isFinite(f.z);
      const zVal = hasZ ? f.z : 0;
      const addr = buildTilbitAddress(f.lon, f.lat, zVal, 0);
      hits.push({
        id: "local-vec-" + displayPath + "-" + i,
        kind: "spatial_file",
        sourceType: parsed.format.toUpperCase(),
        fileName: name,
        relPath: displayPath,
        name: f.name || name + " #" + (i + 1),
        lon: f.lon,
        lat: f.lat,
        z: hasZ ? f.z : null,
        hasZ,
        addr,
        morton114: addr.morton114,
        props: Object.assign({ source: "Local " + parsed.format.toUpperCase() + " (in-browser)", file: displayPath }, f.props || {}),
      });
    }
    return { skipped: false, hits };
  }
  return { skipped: true, reason: "unsupported extension", hits: [] };
}

export async function scanDirectoryHandle(dirHandle, options = {}) {
  const { onHit = () => {}, onProgress = () => {}, signal = null, maxFiles = DEFAULT_MAX_FILES, maxHits = DEFAULT_MAX_HITS } = options;
  const stats = { filesScanned: 0, filesMatched: 0, photosMatched: 0, spatialFilesMatched: 0, hitsFound: 0, capped: false, aborted: false };
  const allHits = [];

  async function walk(handle, prefix) {
    if (signal?.aborted) { stats.aborted = true; return; }
    if (stats.filesScanned >= maxFiles || stats.hitsFound >= maxHits) { stats.capped = true; return; }
    for await (const [entryName, entry] of handle.entries()) {
      if (signal?.aborted) { stats.aborted = true; return; }
      if (stats.filesScanned >= maxFiles || stats.hitsFound >= maxHits) { stats.capped = true; return; }
      if (entry.kind === "directory" && (entryName.startsWith(".") || entryName === "node_modules" || entryName === "__pycache__")) continue;
      const rel = prefix ? prefix + "/" + entryName : entryName;
      if (entry.kind === "directory") {
        await walk(entry, rel);
      } else if (entry.kind === "file") {
        const ext = getExt(entryName);
        if (!SPATIAL_EXTS.has(ext) && !IMAGE_EXTS.has(ext)) continue;
        stats.filesScanned++;
        try {
          const file = await entry.getFile();
          const result = await parseLocalFileToHits(file, rel);
          if (result.hits.length > 0) {
            stats.filesMatched++;
            if (IMAGE_EXTS.has(ext)) stats.photosMatched++; else stats.spatialFilesMatched++;
            for (const h of result.hits) {
              if (stats.hitsFound >= maxHits) { stats.capped = true; break; }
              stats.hitsFound++;
              allHits.push(h);
              onHit(h, { ...stats });
            }
          }
        } catch (_err) {}
        onProgress({ ...stats, currentFile: rel });
      }
    }
  }
  await walk(dirHandle, dirHandle.name || "");
  onProgress({ ...stats, done: true });
  return { stats, hits: allHits };
}

export async function scanFileList(fileList, options = {}) {
  const { onHit = () => {}, onProgress = () => {}, signal = null, maxFiles = DEFAULT_MAX_FILES, maxHits = DEFAULT_MAX_HITS } = options;
  const files = Array.from(fileList || []);
  const stats = { filesScanned: 0, filesMatched: 0, photosMatched: 0, spatialFilesMatched: 0, hitsFound: 0, capped: false, aborted: false };
  const allHits = [];
  for (const file of files) {
    if (signal?.aborted) { stats.aborted = true; break; }
    if (stats.filesScanned >= maxFiles || stats.hitsFound >= maxHits) { stats.capped = true; break; }
    const ext = getExt(file.name);
    if (!SPATIAL_EXTS.has(ext) && !IMAGE_EXTS.has(ext)) continue;
    const rel = file.webkitRelativePath || file.name;
    stats.filesScanned++;
    try {
      const result = await parseLocalFileToHits(file, rel);
      if (result.hits.length > 0) {
        stats.filesMatched++;
        if (IMAGE_EXTS.has(ext)) stats.photosMatched++; else stats.spatialFilesMatched++;
        for (const h of result.hits) {
          if (stats.hitsFound >= maxHits) { stats.capped = true; break; }
          stats.hitsFound++;
          allHits.push(h);
          onHit(h, { ...stats });
        }
      }
    } catch (_err) {}
    onProgress({ ...stats, currentFile: rel });
  }
  onProgress({ ...stats, done: true });
  return { stats, hits: allHits };
}

export function supportsDirectoryPicker() {
  return typeof globalThis.showDirectoryPicker === "function";
}
