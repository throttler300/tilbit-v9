import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { LOCAL_SCANNER_CONSENT_COPY, parseJpegExifGps, scanFileList } from "../docs/local_scanner.js";
import { computeVolumetricOwnership } from "../docs/selection_engine.js";
import { LIVE_TWIN_DEMO_BANNER, LiveTwinDemoStream, computeFreshness } from "../docs/live_twin.js";
import { encodeShareHash, decodeShareHash } from "../docs/tilbit_math.js";
import { encodeMorton114Hex, geodeticToEcef } from "../workers/tilbit-v9-query/src/envelope.js";

function buildTestJpegWithExif({ latDeg, latMin, latSec, latRef, lonDeg, lonMin, lonSec, lonRef, altM, altRef = 0, littleEndian = true }) {
  const buf = new ArrayBuffer(512);
  const v = new DataView(buf);
  const u8 = new Uint8Array(buf);
  v.setUint16(0, 0xffd8, false);
  v.setUint16(2, 0xffe1, false);
  v.setUint16(4, 300, false);
  u8.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 6);
  const tiff = 12;
  v.setUint16(tiff, littleEndian ? 0x4949 : 0x4d4d, false);
  v.setUint16(tiff + 2, 0x002a, littleEndian);
  v.setUint32(tiff + 4, 8, littleEndian);
  const ifd0 = tiff + 8;
  v.setUint16(ifd0, 1, littleEndian);
  v.setUint16(ifd0 + 2, 0x8825, littleEndian);
  v.setUint16(ifd0 + 4, 4, littleEndian);
  v.setUint32(ifd0 + 6, 1, littleEndian);
  v.setUint32(ifd0 + 10, 30, littleEndian);
  v.setUint32(ifd0 + 14, 0, littleEndian);
  const gps = tiff + 30;
  v.setUint16(gps, 6, littleEndian);
  const dataBase = 120;
  const writeEntry = (idx, tag, type, count, valOrOff) => {
    const off = gps + 2 + idx * 12;
    v.setUint16(off, tag, littleEndian);
    v.setUint16(off + 2, type, littleEndian);
    v.setUint32(off + 4, count, littleEndian);
    v.setUint32(off + 8, valOrOff, littleEndian);
  };
  const e0 = gps + 2;
  v.setUint16(e0, 0x0001, littleEndian); v.setUint16(e0 + 2, 2, littleEndian); v.setUint32(e0 + 4, 2, littleEndian);
  u8[e0 + 8] = latRef.charCodeAt(0); u8[e0 + 9] = 0;
  writeEntry(1, 0x0002, 5, 3, dataBase);
  const e2 = gps + 2 + 24;
  v.setUint16(e2, 0x0003, littleEndian); v.setUint16(e2 + 2, 2, littleEndian); v.setUint32(e2 + 4, 2, littleEndian);
  u8[e2 + 8] = lonRef.charCodeAt(0); u8[e2 + 9] = 0;
  writeEntry(3, 0x0004, 5, 3, dataBase + 24);
  const e4 = gps + 2 + 48;
  v.setUint16(e4, 0x0005, littleEndian); v.setUint16(e4 + 2, 1, littleEndian); v.setUint32(e4 + 4, 1, littleEndian);
  u8[e4 + 8] = altRef;
  writeEntry(5, 0x0006, 5, 1, dataBase + 48);
  const writeRat = (relOff, num, den) => {
    v.setUint32(tiff + relOff, num, littleEndian);
    v.setUint32(tiff + relOff + 4, den, littleEndian);
  };
  writeRat(dataBase, latDeg, 1); writeRat(dataBase + 8, latMin, 1); writeRat(dataBase + 16, Math.round(latSec * 100), 100);
  writeRat(dataBase + 24, lonDeg, 1); writeRat(dataBase + 32, lonMin, 1); writeRat(dataBase + 40, Math.round(lonSec * 100), 100);
  writeRat(dataBase + 48, Math.round(Math.abs(altM) * 100), 100);
  return u8;
}

test("Security invariant: zero network upload in local_scanner.js & zero innerHTML/eval in docs/*.js", () => {
  const docsDir = path.resolve("docs");
  const scannerSrc = fs.readFileSync(path.join(docsDir, "local_scanner.js"), "utf8").replace(/\/\/.*$/gm, "");
  assert.doesNotMatch(scannerSrc, /\bfetch\s*\(/);
  assert.doesNotMatch(scannerSrc, /\bXMLHttpRequest\b/);
  assert.doesNotMatch(scannerSrc, /\bsendBeacon\b/);
  assert.doesNotMatch(scannerSrc, /\bWebSocket\b/);
  assert.ok(LOCAL_SCANNER_CONSENT_COPY.includes("Nothing is uploaded or stored."));
  for (const fname of fs.readdirSync(docsDir)) {
    if (!fname.endsWith(".js")) continue;
    const src = fs.readFileSync(path.join(docsDir, fname), "utf8");
    assert.doesNotMatch(src, /\.innerHTML\s*=/, "innerHTML found in " + fname);
    assert.doesNotMatch(src, /\.outerHTML\s*=/, "outerHTML found in " + fname);
    assert.doesNotMatch(src, /\bdocument\.write\s*\(/, "document.write found in " + fname);
    assert.doesNotMatch(src, /\beval\s*\(/, "eval found in " + fname);
  }
});

test("Local scanner parses JPEG EXIF GPS + signed altitude (little-endian & big-endian)", () => {
  const jpegLe = buildTestJpegWithExif({
    latDeg: 40, latMin: 42, latSec: 45.87, latRef: "N",
    lonDeg: 74, lonMin: 0, lonSec: 48.18, lonRef: "W",
    altM: 386.0, altRef: 0, littleEndian: true,
  });
  const parsedLe = parseJpegExifGps(jpegLe);
  assert.ok(parsedLe);
  assert.ok(Math.abs(parsedLe.lat - 40.712742) < 1e-4);
  assert.ok(Math.abs(parsedLe.lon - -74.013383) < 1e-4);
  assert.equal(parsedLe.altitudeM, 386);
  const jpegBe = buildTestJpegWithExif({
    latDeg: 35, latMin: 7, latSec: 17.76, latRef: "N",
    lonDeg: 120, lonMin: 37, lonSec: 16.68, lonRef: "W",
    altM: 18.5, altRef: 1, littleEndian: false,
  });
  const parsedBe = parseJpegExifGps(jpegBe);
  assert.ok(parsedBe);
  assert.equal(parsedBe.altitudeM, -18.5);
  assert.equal(parseJpegExifGps(new Uint8Array([0, 1, 2, 3])), null);
});

test("scanFileList streams GeoJSON, CSV, and EXIF JPEG with Worker Morton-114 parity", async () => {
  const jpegBytes = buildTestJpegWithExif({
    latDeg: 40, latMin: 42, latSec: 45.87, latRef: "N",
    lonDeg: 74, lonMin: 0, lonSec: 48.18, lonRef: "W",
    altM: 386.0, altRef: 0, littleEndian: true,
  });
  const fakeFiles = [
    { name: "one_wtc.jpg", size: jpegBytes.byteLength, slice: (a, b) => ({ arrayBuffer: async () => jpegBytes.slice(a, b).buffer }), arrayBuffer: async () => jpegBytes.buffer },
    { name: "sites.csv", size: 64, text: async () => "name,lat,lon,elev_m\nHoover,36.016,-114.7377,376\n" },
    { name: "notes.txt", size: 10, text: async () => "ignore me" },
  ];
  const streamed = [];
  const res = await scanFileList(fakeFiles, { onHit: (h) => streamed.push(h) });
  assert.equal(res.stats.filesScanned, 2);
  assert.equal(res.stats.photosMatched, 1);
  assert.equal(res.stats.spatialFilesMatched, 1);
  assert.equal(streamed.length, 2);
  for (const hit of streamed) {
    const ecef = geodeticToEcef(hit.lon, hit.lat, hit.z ?? 0);
    const workerMorton = encodeMorton114Hex(ecef[0], ecef[1], ecef[2]);
    assert.equal(hit.morton114, workerMorton);
  }
});

test("Volumetric ownership computes surface + gravity + subsurface and explicitly excludes FAA airspace", () => {
  const entity = {
    id: "pluto-1000840036", name: "7 WORLD TRADE CENTER", lon: -74.0121, lat: 40.7134,
    groundM: 3, numFloors: 52, lotAreaSqFt: 47250,
    sourceLabel: "NYC Dept. of City Planning MapPLUTO (Live Public ArcGIS)",
  };
  const vol = computeVolumetricOwnership(entity, 45);
  assert.equal(vol.airspaceExcluded, true);
  assert.match(vol.airspaceLabel, /FAA Airspace/i);
  assert.equal(vol.subsurfaceDepthM, 45);
  assert.ok(vol.gravityVolumeM3 > 100000);
  assert.ok(vol.subsurfaceVolumeM3 > 100000);
  assert.equal(new Set([vol.mortonBounds.bottom, vol.mortonBounds.surface, vol.mortonBounds.top]).size, 3);
  const faaStratum = vol.strata.find((s) => s.id === "faa_airspace");
  assert.equal(faaStratum.owned, false);
});

test("Live Twin DEMO stream tags every patch demo_simulated:true and decays freshness", () => {
  assert.match(LIVE_TWIN_DEMO_BANNER, /DEMO REPLAY/i);
  const stream = new LiveTwinDemoStream();
  stream.setWorld("manhattan_xray");
  const now = 1700000000000;
  const p1 = stream.step(now);
  assert.equal(p1.demo_simulated, true);
  const snapFresh = stream.getSnapshot(now + 1000);
  const snapOld = stream.getSnapshot(now + 30000);
  assert.equal(snapFresh.demo_simulated, true);
  assert.ok(snapFresh.polygonsGeoJSON.features[0].properties.freshness > snapOld.polygonsGeoJSON.features[0].properties.freshness);
  assert.ok(computeFreshness(now, now + 50000) < computeFreshness(now, now + 2000));
});

test("Deterministic Shareable URL round-trips full viewer state and preserves legacy 6-tuple hashes", () => {
  const hash = encodeShareHash({
    lat: 40.712742, lon: -74.013382, agl: -35, pitch: 62, bearing: -15, zoom: 16.25,
    world: "manhattan_xray", slice: "subsurface", select: true, subdepth: 50, twin: true, tab: "machine", basemap: "hybrid",
  });
  const decoded = decodeShareHash(hash);
  assert.equal(decoded.world, "manhattan_xray");
  assert.equal(decoded.slice, "subsurface");
  assert.equal(decoded.select, true);
  assert.equal(decoded.subdepth, 50);
  assert.equal(decoded.twin, true);
  assert.equal(decoded.tab, "machine");
  assert.equal(decoded.basemap, "hybrid");
  const legacy = decodeShareHash("#tilbit=36.016000,-114.737700,0.0,58,-25,15.20");
  assert.equal(legacy.lat, 36.016);
  assert.equal(legacy.slice, "all");
  assert.equal(legacy.select, false);
});

test("Published docs/llms.txt and docs/openapi.json are present and valid", () => {
  const llms = fs.readFileSync(path.resolve("docs/llms.txt"), "utf8");
  assert.ok(llms.includes("Tilbit"));
  assert.ok(llms.includes("throttler300.github.io/tilbit-v9"));
  const spec = JSON.parse(fs.readFileSync(path.resolve("docs/openapi.json"), "utf8"));
  assert.equal(spec.openapi, "3.1.0");
  assert.ok(spec.paths["/point"]);
  assert.ok(spec.paths["/convert"]);
});
