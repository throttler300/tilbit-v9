"""Automated static, security, math, tile-decoder, and parser tests for the Tilbit Spatial Viewer (docs/)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DOCS = REPO / "docs"
WORKER_URL = "https://tilbit-v9-query.bfurrow26.workers.dev"
ALL_JS = ("parsers.js", "tilbit_math.js", "elevation_tiles.js", "demos.js", "viewer3d.js", "app.js")


def test_viewer_files_exist_and_reference_live_v040_worker() -> None:
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    app_js = (DOCS / "app.js").read_text(encoding="utf-8")
    assert (DOCS / "styles.css").exists()
    for fname in ALL_JS:
        assert (DOCS / fname).exists(), f"Missing docs/{fname}"
    assert WORKER_URL in app_js
    assert f"{WORKER_URL}/mcp" in html
    assert f"{WORKER_URL}/.well-known/tilbit.json" in html
    assert f"{WORKER_URL}/openapi.json" in html
    assert "maplibre-gl" in html


def test_viewer_zero_sky_ag_and_zero_unsafe_html_sinks() -> None:
    for fname in ("index.html", "styles.css", *ALL_JS):
        txt = (DOCS / fname).read_text(encoding="utf-8")
        assert "sky ag" not in txt.lower(), f"Brand leak in {fname}"
        assert "sky-ag" not in txt.lower(), f"Brand leak in {fname}"
        if fname.endswith(".js"):
            assert ".innerHTML" not in txt, f"Unsafe innerHTML sink in {fname}"
            assert ".outerHTML" not in txt, f"Unsafe outerHTML sink in {fname}"
            assert "document.write(" not in txt, f"Unsafe document.write in {fname}"
            assert "eval(" not in txt, f"Unsafe eval in {fname}"


def test_viewer_js_syntax_and_unit_tests_via_node() -> None:
    for fname in ALL_JS:
        res = subprocess.run(["node", "--check", str(DOCS / fname)], capture_output=True, text=True)
        assert res.returncode == 0, f"node --check failed for {fname}: {res.stderr}"

    node_script = r"""
import assert from 'node:assert/strict';
import {
  detectAndParseSpatialFile,
  to3DGeoJSON,
  to2DGeoJSON,
  toCsvWithZ,
  toTilbit3DGeoJSON,
  toTilbitCsv,
  MAX_FILE_BYTES,
} from './docs/parsers.js';
import {
  buildTilbitAddress,
  compareTwo3DSpots,
  computeDatasetMetrics,
  encodeShareHash,
  decodeShareHash,
  buildClientEnvelope,
} from './docs/tilbit_math.js';
import {
  decodeTerrariumRgb,
  lonLatToTilePixel,
  planTilesForFeatures,
} from './docs/elevation_tiles.js';
import {
  LANDING_SPOT,
  DEMO_VERTICAL_STACK,
  DEMO_CANYON_LIFT,
  DEMO_DRONE_FIELD,
} from './docs/demos.js';

// 1. GeoJSON (Point + LineString + XSS name)
const gj = JSON.stringify({
  type: 'FeatureCollection',
  features: [
    { type: 'Feature', geometry: { type: 'Point', coordinates: [-122.34, 47.54, 15.2] }, properties: { name: '<img src=x onerror=alert(1)>' } },
    { type: 'Feature', geometry: { type: 'LineString', coordinates: [[-97.74, 30.26], [-97.75, 30.27, 150]] }, properties: { name: 'Austin Track' } },
  ],
});
const pGj = detectAndParseSpatialFile('sample.geojson', gj);
assert.equal(pGj.format, 'geojson');
assert.equal(pGj.features.length, 3);
assert.equal(pGj.features[0].z, 15.2);
assert.equal(pGj.features[1].z, null);
assert.equal(pGj.features[2].z, 150);

// 2. CSV (RFC-4180 quotes + formula neutralization on export)
const csv = 'name,latitude,longitude,elevation_m\n"Seattle, WA",47.54,-122.34,12.5\n=SUM(A1),35.6762,139.6503,\n';
const pCsv = detectAndParseSpatialFile('pins.csv', csv);
assert.equal(pCsv.format, 'csv');
assert.equal(pCsv.features.length, 2);
assert.equal(pCsv.features[0].name, 'Seattle, WA');
assert.equal(pCsv.features[1].z, null);

const csvOut = toCsvWithZ(pCsv.features);
assert.ok(csvOut.includes("'=SUM(A1)"), 'CSV export must neutralize formula injection');
assert.ok(csvOut.includes('-122.34'), 'Negative lon must stay numeric');

const tCsvOut = toTilbitCsv(pCsv.features, buildTilbitAddress);
assert.ok(tCsvOut.includes('morton_114'), 'Tilbit CSV must include morton_114 column');
assert.ok(tCsvOut.includes("'=SUM(A1)"), 'Tilbit CSV must neutralize formula injection');

// 3. GPX & KML
const gpx = '<gpx><wpt lat="42.895" lon="-92.8013"><ele>290.5</ele><name>Greene IA</name></wpt><trkpt lat="42.896" lon="-92.802"/></gpx>';
const pGpx = detectAndParseSpatialFile('track.gpx', gpx);
assert.equal(pGpx.format, 'gpx');
assert.equal(pGpx.features.length, 2);

const kml = '<kml><Placemark><name>Tokyo</name><Point><coordinates>139.6503,35.6762</coordinates></Point></Placemark></kml>';
const pKml = detectAndParseSpatialFile('places.kml', kml);
assert.equal(pKml.format, 'kml');
assert.equal(pKml.features.length, 1);

// 4. Exporters 3D vs 2D GeoJSON + Tilbit 3D GeoJSON
const g3 = to3DGeoJSON(pGj.features);
assert.equal(g3.features[0].geometry.coordinates.length, 3);
assert.equal(g3.features[1].geometry.coordinates.length, 2);
const g2 = to2DGeoJSON(pGj.features);
assert.equal(g2.features[0].geometry.coordinates.length, 2);
const tg3 = toTilbit3DGeoJSON(pGj.features, buildTilbitAddress);
assert.ok(tg3.features[0].properties.morton_114.startsWith('0x'));

// 5. Tilbit 3D Math (Same 2D pin collision proof + exact Morton-114 + share hash)
const addrGround = buildTilbitAddress(-114.7377, 36.016, 375.5, 0);
assert.equal(addrGround.morton114, '0x0d531404fe27fd2779030a7622638');
const addrDrone = buildTilbitAddress(-114.7377, 36.016, 375.5, 90);
const cmp = compareTwo3DSpots(addrGround, addrDrone);
assert.equal(cmp.same2DPin, true);
assert.ok(Math.abs(cmp.distance3DM - 90) < 0.05);
assert.equal(cmp.mortonDiffers, true);

const env = buildClientEnvelope(addrGround);
assert.equal(env.schema, 'tilbit.envelope/v1');
assert.equal(env.anchor.morton_114, addrGround.morton114);

const hash = encodeShareHash({ lat: 36.016, lon: -114.7377, agl: 25, pitch: 60, bearing: -28, zoom: 15.3 });
const decoded = decodeShareHash(hash);
assert.ok(decoded && Math.abs(decoded.lat - 36.016) < 1e-5 && decoded.agl === 25);

// 6. Terrarium tile decoder & zero-cap planner
assert.equal(decodeTerrariumRgb(128, 0, 0), 0);
assert.ok(Math.abs(decodeTerrariumRgb(128, 100, 128) - 100.5) < 1e-6);
const loc = lonLatToTilePixel(-122.34, 47.54, 12);
assert.equal(loc.z, 12);
assert.ok(loc.px >= 0 && loc.px <= 255 && loc.py >= 0 && loc.py <= 255);
const pts1000 = Array.from({ length: 1000 }, (_, i) => ({ lon: -92.8013 + (i % 40) * 0.001, lat: 42.895 + Math.floor(i / 40) * 0.001 }));
const plan = planTilesForFeatures(pts1000, 12);
assert.ok(plan.tiles.length <= 2, '1000 field points should fit in 1-2 tiles');

// 7. Showcase demos & dataset metrics
assert.equal(DEMO_VERTICAL_STACK.levels.length, 4);
const canyon = DEMO_CANYON_LIFT.getFeatures();
assert.ok(canyon.length >= 40);
const drone = DEMO_DRONE_FIELD.getData();
const dm = computeDatasetMetrics(drone.features, drone.parcel);
assert.ok(dm.areaAcres > 60 && dm.areaAcres < 120, 'Expected ~80 acres, got ' + dm.areaAcres);

// 8. Guards
assert.throws(() => detectAndParseSpatialFile('huge.geojson', '{}', MAX_FILE_BYTES + 1), /too large/i);
assert.throws(() => detectAndParseSpatialFile('bad.geojson', '{not valid'), /Invalid JSON/i);

console.log(JSON.stringify({ ok: true, tests: 8 }));
"""
    res = subprocess.run(["node", "--input-type=module", "-e", node_script], cwd=str(REPO), capture_output=True, text=True)
    assert res.returncode == 0, f"Node viewer tests failed: {res.stderr}\n{res.stdout}"
    data = json.loads(res.stdout.strip())
    assert data["ok"] is True


def test_stage1l_landing_hero_and_discovery_current() -> None:
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    app_js = (DOCS / "app.js").read_text(encoding="utf-8")
    assert 'id="launch-landing"' in html
    assert "Tilbit gives spatial understanding to everyone" in html
    assert 'id="btn-launch-sample"' in html and "Step Into Your Photo" in html
    assert "initLaunchLanding" in app_js
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "https://throttler300.github.io/tilbit-v9/" in readme
    assert "Step Into Your Photo" in readme
    llms = (DOCS / "llms.txt").read_text(encoding="utf-8")
    for needle in ("/frames", "/axes", "/resolve?uri=", "/project?uri=", "/aliases?gers=", "Step Into Your Photo"):
        assert needle in llms, f"docs/llms.txt missing {needle}"
    openapi = json.loads((DOCS / "openapi.json").read_text(encoding="utf-8"))
    for p in ("/frames", "/axes", "/resolve", "/project", "/aliases"):
        assert p in openapi["paths"], f"docs/openapi.json missing {p}"


def test_stage1l_usage_sensor_is_isolate_aware() -> None:
    src = (REPO / "scripts" / "usage_sensor.py").read_text(encoding="utf-8")
    assert "X-Tilbit-Internal" in src
    res = subprocess.run(["python3", "-m", "py_compile", str(REPO / "scripts" / "usage_sensor.py")], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
