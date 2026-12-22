"""Automated static, security, and Node parser tests for the GitHub Pages Default Spatial Viewer (docs/)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DOCS = REPO / "docs"
WORKER_URL = "https://tilbit-v9-query.bfurrow26.workers.dev"


def test_viewer_files_exist_and_reference_live_v040_worker() -> None:
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    app_js = (DOCS / "app.js").read_text(encoding="utf-8")
    assert (DOCS / "styles.css").exists()
    assert (DOCS / "parsers.js").exists()
    assert (DOCS / "viewer3d.js").exists()
    assert WORKER_URL in app_js
    assert f"{WORKER_URL}/mcp" in html
    assert f"{WORKER_URL}/.well-known/tilbit.json" in html
    assert f"{WORKER_URL}/openapi.json" in html


def test_viewer_zero_sky_ag_and_zero_unsafe_html_sinks() -> None:
    for fname in ("index.html", "app.js", "parsers.js", "viewer3d.js", "styles.css"):
        txt = (DOCS / fname).read_text(encoding="utf-8")
        assert "sky ag" not in txt.lower(), f"Brand leak in {fname}"
        assert "sky-ag" not in txt.lower(), f"Brand leak in {fname}"
        if fname.endswith(".js"):
            assert ".innerHTML" not in txt, f"Unsafe innerHTML sink in {fname}"
            assert ".outerHTML" not in txt, f"Unsafe outerHTML sink in {fname}"
            assert "document.write(" not in txt, f"Unsafe document.write in {fname}"
            assert "eval(" not in txt, f"Unsafe eval in {fname}"


def test_viewer_js_syntax_and_parsers_via_node() -> None:
    for fname in ("parsers.js", "viewer3d.js", "app.js"):
        res = subprocess.run(["node", "--check", str(DOCS / fname)], capture_output=True, text=True)
        assert res.returncode == 0, f"node --check failed for {fname}: {res.stderr}"

    node_script = r"""
import assert from 'node:assert/strict';
import {
  detectAndParseSpatialFile,
  to3DGeoJSON,
  to2DGeoJSON,
  toCsvWithZ,
  MAX_FILE_BYTES,
} from './docs/parsers.js';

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

// 3. GPX
const gpx = '<gpx><wpt lat="42.895" lon="-92.8013"><ele>290.5</ele><name>Greene IA</name></wpt><trkpt lat="42.896" lon="-92.802"/></gpx>';
const pGpx = detectAndParseSpatialFile('track.gpx', gpx);
assert.equal(pGpx.format, 'gpx');
assert.equal(pGpx.features.length, 2);
assert.equal(pGpx.features[0].z, 290.5);
assert.equal(pGpx.features[1].z, null);

// 4. KML
const kml = '<kml><Placemark><name>Tokyo</name><Point><coordinates>139.6503,35.6762</coordinates></Point></Placemark></kml>';
const pKml = detectAndParseSpatialFile('places.kml', kml);
assert.equal(pKml.format, 'kml');
assert.equal(pKml.features.length, 1);
assert.equal(pKml.features[0].lon, 139.6503);
assert.equal(pKml.features[0].z, null);

// 5. Exporters 3D vs 2D GeoJSON
const g3 = to3DGeoJSON(pGj.features);
assert.equal(g3.features[0].geometry.coordinates.length, 3);
assert.equal(g3.features[1].geometry.coordinates.length, 2); // honest 2D when z is null
const g2 = to2DGeoJSON(pGj.features);
assert.equal(g2.features[0].geometry.coordinates.length, 2);

// 6. Guards (oversize file & malformed input)
assert.throws(() => detectAndParseSpatialFile('huge.geojson', '{}', MAX_FILE_BYTES + 1), /too large/i);
assert.throws(() => detectAndParseSpatialFile('bad.geojson', '{not valid'), /Invalid JSON/i);

console.log(JSON.stringify({ ok: true, tests: 6 }));
"""
    res = subprocess.run(["node", "--input-type=module", "-e", node_script], cwd=str(REPO), capture_output=True, text=True)
    assert res.returncode == 0, f"Node parser tests failed: {res.stderr}\n{res.stdout}"
    data = json.loads(res.stdout.strip())
    assert data["ok"] is True
