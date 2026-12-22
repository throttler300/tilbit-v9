import {
  detectAndParseSpatialFile,
  to3DGeoJSON,
  to2DGeoJSON,
  toCsvWithZ,
  WORKER_ENRICH_BATCH_CAP,
  isValidLonLat,
} from "./parsers.js";
import { SpatialViewer3D } from "./viewer3d.js";

const WORKER_ORIGIN = "https://tilbit-v9-query.bfurrow26.workers.dev";
const FETCH_TIMEOUT_MS = 22000;

const SAMPLES = {
  seattle: { name: "Seattle Waterfront, WA", lat: 47.54, lon: -122.34 },
  austin: { name: "Austin, TX", lat: 30.2672, lon: -97.7431 },
  greene: { name: "Greene, IA", lat: 42.895, lon: -92.8013 },
  tokyo: { name: "Tokyo, Japan (non-US test)", lat: 35.6762, lon: 139.6503 },
};

const state = {
  mode: "pin",
  features: [],
  lastPointResp: null,
  lastEnrichResp: null,
  lastEnrichPayload: null,
  activeAbort: null,
};

const el = (id) => document.getElementById(id);
const bannerEl = el("banner");
const latInput = el("latInput");
const lonInput = el("lonInput");
const summaryTitle = el("summaryTitle");
const coverageBadge = el("coverageBadge");
const factElevation = el("factElevation");
const factElevationSub = el("factElevationSub");
const factFlood = el("factFlood");
const factFloodSub = el("factFloodSub");
const factSoil = el("factSoil");
const factSoilSub = el("factSoilSub");
const factNearby = el("factNearby");
const factNearbySub = el("factNearbySub");
const plainSummaryEl = el("plainSummary");
const featureListEl = el("featureList");
const devCurlEl = el("devCurl");
const devEnrichEl = el("devEnrich");
const devRawJsonEl = el("devRawJson");

const viewer3d = new SpatialViewer3D(el("canvas3d"));
let map = null;
let markerLayer = null;

function initMap() {
  if (typeof window.L !== "undefined") {
    map = window.L.map("map2d", { zoomControl: true }).setView([47.54, -122.34], 12);
    window.L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19,
      attribution: "&copy; OpenStreetMap contributors",
    }).addTo(map);
    markerLayer = window.L.layerGroup().addTo(map);
    map.on("click", (ev) => {
      const lat = Math.round(ev.latlng.lat * 1e6) / 1e6;
      const lon = Math.round(ev.latlng.lng * 1e6) / 1e6;
      querySinglePin(lat, lon, "Dropped Pin");
    });
  } else {
    const mapDiv = el("map2d");
    mapDiv.textContent = "2D map tiles unavailable offline — switch to the 3D View tab or enter coordinates above.";
    mapDiv.style.padding = "24px";
    mapDiv.style.color = "#475569";
  }
}

function showBanner(kind, message) {
  if (!message) {
    bannerEl.className = "banner";
    bannerEl.textContent = "";
    return;
  }
  bannerEl.className = "banner visible " + kind;
  bannerEl.textContent = message;
}

function updateMapMarkers(features) {
  if (!map || !markerLayer) return;
  markerLayer.clearLayers();
  const bounds = [];
  for (const f of features) {
    const m = window.L.circleMarker([f.lat, f.lon], {
      radius: 7,
      color: f.z !== null ? "#0369a1" : "#d97706",
      fillColor: f.z !== null ? "#0ea5e9" : "#fbbf24",
      fillOpacity: 0.85,
      weight: 2,
    });
    const zText = f.z !== null ? (Math.round(f.z * 3.28084) + " ft (" + f.z.toFixed(1) + " m)") : "No US 3DEP elevation";
    // Safe DOM element tooltip prevents any HTML/XSS injection from untrusted uploaded filenames or properties
    const tipNode = document.createElement("span");
    tipNode.textContent = String(f.name) + " — " + zText;
    m.bindTooltip(tipNode);
    m.addTo(markerLayer);
    bounds.push([f.lat, f.lon]);
  }
  if (bounds.length === 1) map.setView(bounds[0], 13);
  else if (bounds.length > 1) map.fitBounds(bounds, { padding: [32, 32], maxZoom: 15 });
}

function renderFeatureList(features) {
  featureListEl.textContent = "";
  if (features.length <= 1) {
    featureListEl.style.display = "none";
    return;
  }
  featureListEl.style.display = "block";
  const maxShow = Math.min(features.length, 50);
  for (let i = 0; i < maxShow; i++) {
    const f = features[i];
    const row = document.createElement("div");
    row.className = "feature-row";
    const left = document.createElement("span");
    left.textContent = f.name + " (" + f.lat.toFixed(4) + ", " + f.lon.toFixed(4) + ")";
    const right = document.createElement("strong");
    right.textContent =
      f.z !== null && Number.isFinite(f.z)
        ? Math.round(f.z * 3.28084) + " ft / " + f.z.toFixed(1) + " m"
        : "No Z";
    row.appendChild(left);
    row.appendChild(right);
    featureListEl.appendChild(row);
  }
  if (features.length > maxShow) {
    const more = document.createElement("div");
    more.className = "feature-row";
    more.textContent = "…and " + (features.length - maxShow) + " more features (all included in exports).";
    featureListEl.appendChild(more);
  }
}

function updateDevDrawer() {
  if (state.mode === "pin" && state.features.length) {
    const f = state.features[0];
    const url = WORKER_ORIGIN + "/point?lat=" + f.lat + "&lon=" + f.lon + "&radius_m=1500";
    devCurlEl.textContent = 'curl -s "' + url + '" | jq .summary';
    const sampleEnrich = {
      input: {
        type: "FeatureCollection",
        features: [{ type: "Feature", id: f.id, geometry: { type: "Point", coordinates: [f.lon, f.lat] }, properties: { name: f.name } }],
      },
      layers: ["elevation", "flood"],
      detail: "compact",
    };
    devEnrichEl.textContent =
      'curl -s -X POST "' + WORKER_ORIGIN + '/enrich" \\\n' +
      '  -H "Content-Type: application/json" \\\n' +
      "  -d '" + JSON.stringify(sampleEnrich) + "'";
    devRawJsonEl.textContent = state.lastPointResp
      ? JSON.stringify(state.lastPointResp, null, 2).slice(0, 8000)
      : "// Waiting for live response…";
  } else if (state.mode === "file" && state.lastEnrichPayload) {
    const payloadStr = JSON.stringify(state.lastEnrichPayload, null, 2);
    devCurlEl.textContent =
      'curl -s -X POST "' + WORKER_ORIGIN + '/enrich" \\\n' +
      '  -H "Content-Type: application/json" \\\n' +
      "  -d '" + JSON.stringify(state.lastEnrichPayload).slice(0, 900) + "'";
    devEnrichEl.textContent = payloadStr.slice(0, 3000);
    devRawJsonEl.textContent = state.lastEnrichResp
      ? JSON.stringify(state.lastEnrichResp, null, 2).slice(0, 8000)
      : "// Local file loaded (no live enrich response yet).";
  }
}

async function fetchWithTimeout(url, options = {}) {
  if (state.activeAbort) state.activeAbort.abort();
  const ctrl = new AbortController();
  state.activeAbort = ctrl;
  const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

function setCoverageBadge(status) {
  if (status === "full") {
    coverageBadge.className = "badge ok";
    coverageBadge.textContent = "US Federal Coverage";
  } else if (status === "partial") {
    coverageBadge.className = "badge warn";
    coverageBadge.textContent = "Partial Coverage";
  } else if (status === "outside_coverage") {
    coverageBadge.className = "badge warn";
    coverageBadge.textContent = "Outside US 3DEP Coverage";
  } else {
    coverageBadge.className = "badge neutral";
    coverageBadge.textContent = status || "Ready";
  }
}

async function querySinglePin(lat, lon, label = "Selected Location") {
  if (!isValidLonLat(lon, lat)) {
    showBanner("error", "Please enter a valid latitude (-90 to 90) and longitude (-180 to 180).");
    return;
  }
  latInput.value = String(lat);
  lonInput.value = String(lon);
  state.mode = "pin";
  state.lastPointResp = null;
  state.features = [
    { id: "pin-1", name: label, lon, lat, z: null, z_source: "none", coverage_status: "loading", properties: {} },
  ];
  summaryTitle.textContent = label;
  setCoverageBadge("Loading live data…");
  plainSummaryEl.textContent = "Checking live federal elevation, flood zone, soil, and nearby landmarks…";
  factElevation.textContent = "Loading…";
  factElevationSub.textContent = "";
  factFlood.textContent = "Loading…";
  factFloodSub.textContent = "";
  factSoil.textContent = "Loading…";
  factSoilSub.textContent = "";
  factNearby.textContent = "Loading…";
  factNearbySub.textContent = "";
  showBanner("info", "Fetching live public spatial facts for " + lat.toFixed(4) + ", " + lon.toFixed(4) + "…");

  updateMapMarkers(state.features);
  viewer3d.setFeatures(state.features);
  renderFeatureList(state.features);
  updateDevDrawer();

  const url = WORKER_ORIGIN + "/point?lat=" + encodeURIComponent(lat) + "&lon=" + encodeURIComponent(lon) + "&radius_m=1500";
  try {
    const resp = await fetchWithTimeout(url);
    const data = await resp.json();
    state.lastPointResp = data;
    if (!resp.ok) {
      throw new Error(data && data.error ? data.error : "Gateway returned HTTP " + resp.status);
    }

    const sum = data.summary || {};
    const auto = data.autonomy || {};
    const elevM = typeof sum.elevation_m === "number" && Number.isFinite(sum.elevation_m) ? sum.elevation_m : null;
    const elevFt = typeof sum.elevation_ft === "number" && Number.isFinite(sum.elevation_ft) ? sum.elevation_ft : null;

    state.features[0].z = elevM;
    state.features[0].z_source = elevM !== null ? "usgs_3dep" : "unavailable";
    state.features[0].coverage_status = auto.coverage_status || (elevM !== null ? "full" : "outside_coverage");
    setCoverageBadge(state.features[0].coverage_status);

    if (elevM !== null && elevFt !== null) {
      factElevation.textContent = Math.round(elevFt).toLocaleString() + " ft (" + elevM.toFixed(1) + " m)";
      factElevationSub.textContent = "USGS 3DEP elevation (~1.5 m vertical accuracy)";
    } else {
      factElevation.textContent = "Unavailable outside US 3DEP coverage";
      factElevationSub.textContent = "Honest null — never fabricated as 0 ft";
    }

    const floods = Array.isArray(sum.flood_zones) ? sum.flood_zones : [];
    factFlood.textContent = floods.length ? floods.join(", ") : (elevM !== null ? "None returned" : "US-only layer");
    factFloodSub.textContent = "FEMA National Flood Hazard Layer (advisory)";

    const soils = Array.isArray(sum.soil_units) ? sum.soil_units : [];
    factSoil.textContent = soils.length ? soils.slice(0, 2).join("; ") : (elevM !== null ? "None returned" : "US-only layer");
    factSoilSub.textContent = "USDA SSURGO map units";

    const counts = sum.open_layer_counts || {};
    const totalNearby = Object.values(counts).reduce((a, b) => a + (Number(b) || 0), 0);
    const breakdown = Object.entries(counts)
      .filter(([, v]) => Number(v) > 0)
      .map(([k, v]) => v + " " + k.replace(/_/g, " "))
      .slice(0, 3)
      .join(", ");
    factNearby.textContent = totalNearby > 0 ? totalNearby + " features within 1.5 km" : "0 open features in 1.5 km";
    factNearbySub.textContent = breakdown || "Airports, populated places, ports, obstacles";

    plainSummaryEl.textContent =
      elevM !== null
        ? (sum.one_line_summary || "Live spatial summary loaded.")
        : "This coordinate is outside US federal elevation/flood/soil coverage. Coordinates are still plotted accurately in 2D and 3D.";

    showBanner("", "");
    updateMapMarkers(state.features);
    viewer3d.setFeatures(state.features);
    updateDevDrawer();
  } catch (err) {
    const isAbort = err && err.name === "AbortError";
    setCoverageBadge("partial");
    factElevation.textContent = "Timed out / unavailable";
    factElevationSub.textContent = "Federal upstream was slow — pin still visible & exportable";
    factFlood.textContent = "—";
    factSoil.textContent = "—";
    factNearby.textContent = "—";
    plainSummaryEl.textContent = isAbort
      ? "Public federal data sources took longer than 22 seconds to respond. Your pin is still plotted and exportable — try again or click another spot."
      : "Could not complete live lookup (" + (err && err.message ? err.message : "network error") + ").";
    showBanner("warn", plainSummaryEl.textContent);
    updateDevDrawer();
  }
}

async function handleUploadedFile(file) {
  if (!file) return;
  showBanner("info", "Reading " + file.name + " locally in your browser…");
  let text;
  try { text = await file.text(); } catch { showBanner("error", "Could not read file text."); return; }

  let parsed;
  try { parsed = detectAndParseSpatialFile(file.name, text, file.size); }
  catch (err) { showBanner("error", err.message || "Could not parse file."); return; }

  state.mode = "file";
  state.features = parsed.features;
  state.lastEnrichResp = null;

  summaryTitle.textContent = file.name + " (" + parsed.format.toUpperCase() + ", " + parsed.features.length + " pts)";
  updateMapMarkers(state.features);
  viewer3d.setFeatures(state.features);
  renderFeatureList(state.features);

  const batch = parsed.features.slice(0, WORKER_ENRICH_BATCH_CAP);
  const payload = {
    input: {
      type: "FeatureCollection",
      features: batch.map((f) => ({
        type: "Feature",
        id: f.id,
        geometry: { type: "Point", coordinates: f.z !== null ? [f.lon, f.lat, f.z] : [f.lon, f.lat] },
        properties: { name: f.name, ...f.properties },
      })),
    },
    layers: ["elevation"],
    output_format: "tilbit_envelope",
  };
  state.lastEnrichPayload = payload;
  updateDevDrawer();

  const batchNote =
    parsed.features.length > WORKER_ENRICH_BATCH_CAP
      ? "Showing all " + parsed.features.length + " points locally; enriching the first " + WORKER_ENRICH_BATCH_CAP + " via live USGS 3DEP (free public batch cap)."
      : "Enriching " + batch.length + " point(s) with live USGS 3DEP elevation via POST /enrich…";
  showBanner("info", batchNote);
  setCoverageBadge("Enriching…");

  try {
    const resp = await fetchWithTimeout(WORKER_ORIGIN + "/enrich", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    state.lastEnrichResp = data;
    if (!resp.ok) {
      throw new Error(data && data.error ? data.error : "Gateway returned HTTP " + resp.status);
    }

    const enrichedList = Array.isArray(data.results) ? data.results : [];
    const byId = new Map(enrichedList.map((ef) => [String(ef.id), ef]));

    let withZ = 0;
    let outsideCount = 0;
    for (const f of state.features) {
      const ef = byId.get(f.id);
      if (ef) {
        const hM = ef.anchor && typeof ef.anchor.h_m === "number" && Number.isFinite(ef.anchor.h_m) ? ef.anchor.h_m : null;
        if (hM !== null) {
          f.z = hM;
          f.z_source = (ef.provenance && ef.provenance.vertical_datum) || "usgs_3dep";
          f.coverage_status = "full";
        } else {
          f.coverage_status = "outside_coverage";
        }
      }
      if (f.z !== null && Number.isFinite(f.z)) withZ++;
      else if (f.coverage_status === "outside_coverage") outsideCount++;
    }

    const zs = state.features.map((f) => f.z).filter((z) => z !== null && Number.isFinite(z));
    if (zs.length) {
      const minM = Math.min(...zs), maxM = Math.max(...zs);
      factElevation.textContent =
        Math.round(minM * 3.28084) + "–" + Math.round(maxM * 3.28084) + " ft (" + minM.toFixed(1) + "–" + maxM.toFixed(1) + " m)";
      factElevationSub.textContent = withZ + " of " + state.features.length + " points have elevation";
    } else {
      factElevation.textContent = "Unavailable outside US 3DEP coverage";
      factElevationSub.textContent = "Honest null — no elevation fabricated";
    }

    factFlood.textContent = "Pin-level layer";
    factFloodSub.textContent = "Click any spot on the map for FEMA flood zone";
    factSoil.textContent = "Pin-level layer";
    factSoilSub.textContent = "Click any spot on the map for USDA soil units";
    factNearby.textContent = state.features.length + " features loaded";
    factNearbySub.textContent =
      parsed.features.length > WORKER_ENRICH_BATCH_CAP
        ? "First " + WORKER_ENRICH_BATCH_CAP + " live-enriched; all " + state.features.length + " exportable"
        : "Parsed locally in browser (" + parsed.format.toUpperCase() + ")";

    const overallCov = data.autonomy ? data.autonomy.coverage_status : (withZ > 0 ? "full" : "outside_coverage");
    setCoverageBadge(overallCov);
    plainSummaryEl.textContent =
      parsed.features.length > WORKER_ENRICH_BATCH_CAP
        ? "Loaded all " + state.features.length + " features locally and enriched the first " + WORKER_ENRICH_BATCH_CAP + " via live USGS 3DEP. Export 3D GeoJSON, CSV with Z, or PNG anytime."
        : outsideCount > 0 && withZ === 0
          ? "Loaded " + state.features.length + " features. Coordinates are outside US 3DEP elevation coverage, so elevation is left honestly blank."
          : "Loaded and enriched " + state.features.length + " features. Switch to 3D View to orbit or export immediately.";

    showBanner(parsed.truncated ? "warn" : "", parsed.truncated ? "File had more than 500 features; displaying the first 500." : "");
    updateMapMarkers(state.features);
    viewer3d.setFeatures(state.features);
    renderFeatureList(state.features);
    updateDevDrawer();
  } catch (err) {
    setCoverageBadge("partial");
    plainSummaryEl.textContent = "Parsed all " + state.features.length + " features locally, but live elevation enrichment failed (" + (err && err.message ? err.message : "timeout") + "). You can still view in 2D/3D and export.";
    showBanner("warn", plainSummaryEl.textContent);
    updateDevDrawer();
  }
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function wireEvents() {
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const s = SAMPLES[btn.getAttribute("data-sample")];
      if (s) querySinglePin(s.lat, s.lon, s.name);
    });
  });

  el("coordForm").addEventListener("submit", (e) => {
    e.preventDefault();
    querySinglePin(Number(latInput.value), Number(lonInput.value), "Custom Coordinates");
  });

  const tab2d = el("tab2d"), tab3d = el("tab3d");
  const map2d = el("map2d"), view3dWrap = el("view3d-wrap");
  tab2d.addEventListener("click", () => {
    tab2d.classList.add("active"); tab3d.classList.remove("active");
    map2d.classList.remove("hidden"); view3dWrap.classList.remove("active");
    if (map) setTimeout(() => map.invalidateSize(), 60);
  });
  tab3d.addEventListener("click", () => {
    tab3d.classList.add("active"); tab2d.classList.remove("active");
    map2d.classList.add("hidden"); view3dWrap.classList.add("active");
    viewer3d.render();
  });

  el("zScale").addEventListener("input", (e) => viewer3d.setExaggeration(e.target.value));
  el("reset3d").addEventListener("click", () => viewer3d.resetView());

  const dropzone = el("dropzone"), fileInput = el("fileInput");
  el("pickFileBtn").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) handleUploadedFile(e.target.files[0]);
    e.target.value = "";
  });
  dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag-over"); });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("drag-over");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) handleUploadedFile(e.dataTransfer.files[0]);
  });

  el("exp3dGeoJson").addEventListener("click", () => {
    if (!state.features.length) return;
    downloadBlob("tilbit-export-3d.geojson", JSON.stringify(to3DGeoJSON(state.features), null, 2) + "\n", "application/geo+json");
  });
  el("exp2dGeoJson").addEventListener("click", () => {
    if (!state.features.length) return;
    downloadBlob("tilbit-export-2d.geojson", JSON.stringify(to2DGeoJSON(state.features), null, 2) + "\n", "application/geo+json");
  });
  el("expCsv").addEventListener("click", () => {
    if (!state.features.length) return;
    downloadBlob("tilbit-export-with-z.csv", toCsvWithZ(state.features), "text/csv;charset=utf-8");
  });
  el("expPng").addEventListener("click", () => {
    const dataUrl = viewer3d.exportPngDataUrl();
    const a = document.createElement("a");
    a.href = dataUrl;
    a.download = "tilbit-3d-snapshot.png";
    document.body.appendChild(a);
    a.click();
    a.remove();
  });

  const wireCopy = (btnId, srcId) => {
    el(btnId).addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(el(srcId).textContent);
        const orig = el(btnId).textContent;
        el(btnId).textContent = "Copied!";
        setTimeout(() => { el(btnId).textContent = orig; }, 1400);
      } catch {
        showBanner("info", "Select and copy the snippet directly from the drawer.");
      }
    });
  };
  wireCopy("copyCurlBtn", "devCurl");
  wireCopy("copyEnrichBtn", "devEnrich");
  wireCopy("copyMcpBtn", "devMcpUrl");
}

initMap();
wireEvents();
querySinglePin(SAMPLES.seattle.lat, SAMPLES.seattle.lon, SAMPLES.seattle.name);
