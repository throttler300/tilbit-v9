// Tilbit Spatial Viewer — Vertical X-Ray & Play-First 3D Addressing Protocol Showcase
// Zero build step, zero innerHTML/eval sinks, global tile-based 3D elevation ($0 spend).

import {
  buildTilbitAddress,
  compareTwo3DSpots,
  computeDatasetMetrics,
  buildClientEnvelope,
  canonicalSha256Hex,
  encodeShareHash,
  decodeShareHash,
} from "./tilbit_math.js";
import { TerrariumElevationClient } from "./elevation_tiles.js";
import {
  detectAndParseSpatialFile,
  toTilbit3DGeoJSON,
  toTilbitCsv,
} from "./parsers.js";
import {
  LANDING_SPOT,
  DEMO_VERTICAL_STACK,
  DEMO_CANYON_LIFT,
  DEMO_DRONE_FIELD,
} from "./demos.js";
import {
  XRAY_WORLDS,
  WORLD_PACIFIC_XRAY,
  FALLBACK_USGS_QUAKES,
  fetchLiveUsgsQuakes,
} from "./xray_data.js";
import {
  buildVerticalCoreSample,
  filterByDepthSlice,
  formatElevationCompact,
} from "./xray_engine.js";

const WORKER_BASE = "https://tilbit-v9-query.bfurrow26.workers.dev";
const ENRICH_TIMEOUT_MS = 22000;

const terrarium = new TerrariumElevationClient();

// --- App State ---
const state = {
  map: null,
  mapReady: false,
  basemap: "sat", // sat | hybrid | map
  activeWorld: "pacific_xray", // pacific_xray | manhattan_xray | null
  activeDemo: null,
  depthSlice: "all", // all | subsurface | surface | airspace
  liveQuakes: FALLBACK_USGS_QUAKES,
  quakesLive: false,
  pinA: {
    name: WORLD_PACIFIC_XRAY.focusPin.name,
    lon: WORLD_PACIFIC_XRAY.focusPin.lon,
    lat: WORLD_PACIFIC_XRAY.focusPin.lat,
    groundM: WORLD_PACIFIC_XRAY.focusPin.groundM,
    aglM: WORLD_PACIFIC_XRAY.focusPin.aglM,
    addr: null,
    verification: null,
  },
  compareMode: false,
  pinB: null,
  dataset: null, // { title, features, polygonRing, liftInfo }
  machineView: false,
  tried: {
    slider: false,
    tap: false,
    compare: false,
    spotOrSearch: false,
  },
};

// --- DOM refs ---
const el = {
  map: document.getElementById("map"),
  webglFallback: document.getElementById("webgl-fallback"),
  fallbackNote: document.getElementById("fallback-note"),
  searchForm: document.getElementById("search-form"),
  searchInput: document.getElementById("search-input"),
  btnMySpot: document.getElementById("btn-my-spot"),
  fileInput: document.getElementById("file-input"),
  btnBasemap: document.getElementById("btn-basemap"),
  worldPills: [...document.querySelectorAll(".world-pill[data-world]")],
  demoPills: [...document.querySelectorAll(".demo-pill[data-demo]")],
  slicePills: [...document.querySelectorAll(".slice-pill[data-slice]")],
  usgsBadge: document.getElementById("usgs-status-badge"),
  btnCompare: document.getElementById("btn-compare"),
  nudgePill: document.getElementById("nudge-pill"),
  nudgeText: document.getElementById("nudge-text"),
  addressCard: document.getElementById("address-card"),
  cardToggle: document.getElementById("card-toggle"),
  spotTitle: document.getElementById("spot-title"),
  spotElevSummary: document.getElementById("spot-elev-summary"),
  tabHuman: document.getElementById("tab-human"),
  tabMachine: document.getElementById("tab-machine"),
  paneHuman: document.getElementById("pane-human"),
  paneMachine: document.getElementById("pane-machine"),
  box2d: document.getElementById("box-2d"),
  badge2dCollision: document.getElementById("badge-2d-collision"),
  valLatLon: document.getElementById("val-latlon"),
  note2d: document.getElementById("note-2d"),
  valMorton: document.getElementById("val-morton"),
  valEcef: document.getElementById("val-ecef"),
  btnCopyMorton: document.getElementById("btn-copy-morton"),
  corePanel: document.getElementById("core-panel"),
  coreCollisionBadge: document.getElementById("core-collision-badge"),
  coreAttribution: document.getElementById("core-attribution"),
  coreLayers: document.getElementById("core-layers"),
  valBand: document.getElementById("val-band"),
  valAltReadout: document.getElementById("val-alt-readout"),
  aglSlider: document.getElementById("agl-slider"),
  presetChips: [...document.querySelectorAll(".preset-chip")],
  comparePanel: document.getElementById("compare-panel"),
  comparePrompt: document.getElementById("compare-prompt"),
  compareMetrics: document.getElementById("compare-metrics"),
  compareMortons: document.getElementById("compare-mortons"),
  cmp3d: document.getElementById("cmp-3d"),
  cmp2d: document.getElementById("cmp-2d"),
  cmpDh: document.getElementById("cmp-dh"),
  cmpSlope: document.getElementById("cmp-slope"),
  btnCompareSame2d: document.getElementById("btn-compare-same2d"),
  btnCompareClose: document.getElementById("btn-compare-close"),
  datasetPanel: document.getElementById("dataset-panel"),
  datasetTitle: document.getElementById("dataset-title"),
  datasetLiftBadge: document.getElementById("dataset-lift-badge"),
  datasetMetrics: document.getElementById("dataset-metrics"),
  profileWrap: document.getElementById("profile-wrap"),
  profileSvg: document.getElementById("profile-svg"),
  btnExportGeojson: document.getElementById("btn-export-geojson"),
  btnExportCsv: document.getElementById("btn-export-csv"),
  btnDatasetClear: document.getElementById("btn-dataset-clear"),
  btnShareLink: document.getElementById("btn-share-link"),
  btnVerify3dep: document.getElementById("btn-verify-3dep"),
  workerStatus: document.getElementById("worker-status"),
  mcpUrl: document.getElementById("mcp-url"),
  btnCopyMcp: document.getElementById("btn-copy-mcp"),
  machineJson: document.getElementById("machine-json"),
  dropOverlay: document.getElementById("drop-overlay"),
  toast: document.getElementById("toast"),
};

// --- Utilities ---
let toastTimer = null;
function showToast(msg, ms = 2600) {
  el.toast.textContent = msg;
  el.toast.classList.remove("hidden");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.toast.classList.add("hidden"), ms);
}

function fmtDist(m) {
  if (!Number.isFinite(m)) return "—";
  if (m >= 1000) return (m / 1000).toFixed(2) + " km";
  return m.toFixed(2) + " m";
}

function fmtSignedM(m) {
  const s = m >= 0 ? "+" : "";
  return s + m.toFixed(1) + " m";
}

async function copyText(text, label = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label);
  } catch (_err) {
    showToast("Copy unavailable — select text manually");
  }
}

function downloadBlob(filename, text, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function makeCirclePolygon(lon, lat, radiusM = 14, steps = 20) {
  const dLat = radiusM / 111320;
  const dLon = radiusM / (111320 * Math.max(0.15, Math.cos((lat * Math.PI) / 180)));
  const ring = [];
  for (let i = 0; i <= steps; i++) {
    const a = (i / steps) * Math.PI * 2;
    ring.push([lon + Math.cos(a) * dLon, lat + Math.sin(a) * dLat]);
  }
  return [ring];
}

// --- Micro-Nudge Discovery Cue ---
function updateNudge() {
  if (!state.tried.tap) {
    el.nudgeText.textContent = "Tap anywhere on the coast or switch to Lower Manhattan to drill a live 3D Vertical Core Sample";
  } else if (!state.tried.slider) {
    el.nudgeText.textContent = "Drag the height slider — watch 2D GPS freeze while Tilbit moves in 3D";
  } else if (!state.tried.compare) {
    el.nudgeText.textContent = "Tap Compare 2nd Pin to measure true 3D distance vs. flat 2D";
  } else if (!state.tried.spotOrSearch) {
    el.nudgeText.textContent = "Try My 3D Spot or search your hometown above";
  } else {
    el.nudgePill.style.opacity = "0";
    setTimeout(() => el.nudgePill.classList.add("hidden"), 350);
    return;
  }
  el.nudgePill.classList.remove("hidden");
  el.nudgePill.style.opacity = "1";
}

// --- Address Computation, Vertical Core Sample & Card Render ---
let pulseTimer = null;
function pulse2DCollision() {
  el.box2d.classList.add("pulse");
  el.badge2dCollision.textContent = "FROZEN · 2D COLLISION";
  if (pulseTimer) clearTimeout(pulseTimer);
  pulseTimer = setTimeout(() => el.box2d.classList.remove("pulse"), 700);
}

async function refreshMachineView() {
  if (!state.pinA.addr) return;
  const env = buildClientEnvelope(state.pinA.addr, state.pinA.verification, state.pinA.name);
  if (!env.provenance.content_sha256 && globalThis.crypto?.subtle) {
    try {
      env.provenance.content_sha256 = await canonicalSha256Hex(env.anchor);
    } catch (_e) {
      // ignore if crypto.subtle unavailable on insecure context
    }
  }
  el.machineJson.textContent = JSON.stringify(env, null, 2);
}

function renderVerticalCoreSample() {
  const world = state.activeWorld ? XRAY_WORLDS[state.activeWorld] : null;
  const core = buildVerticalCoreSample({
    lon: state.pinA.lon,
    lat: state.pinA.lat,
    groundM: state.pinA.groundM,
    activeAglM: state.pinA.aglM,
    worldLayers: world ? world.staticLayers : [],
    cableRoutes: world ? world.cables : [],
    liveQuakes: state.activeWorld === "pacific_xray" ? state.liveQuakes : [],
    nearbyRadiusKm: world ? world.nearbyRadiusKm : 80,
    depthSlice: state.depthSlice,
  });

  el.coreCollisionBadge.textContent =
    core.same2DCollisionCount +
    " layers share 1 2D pin → " +
    core.uniqueSame2DMortonCount +
    " unique Morton-114";

  el.coreAttribution.textContent = world
    ? world.attribution
    : "Live 3D Core Sample · ITRF2020 ECEF + Client Terrarium DEM";

  el.coreLayers.replaceChildren();
  if (!core.layers.length) {
    const empty = document.createElement("div");
    empty.className = "core-meta";
    empty.textContent = "No layers in this depth slice here — switch to All Depths.";
    el.coreLayers.appendChild(empty);
    return;
  }

  for (const lyr of core.layers) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "core-row" + (lyr.isActivePin ? " active-pin" : "");
    btn.setAttribute("role", "listitem");
    btn.title = "Click to inspect " + lyr.name + " (" + lyr.morton114 + ")";

    const dot = document.createElement("span");
    dot.className = "core-dot";
    dot.style.backgroundColor = lyr.color;

    const main = document.createElement("div");
    main.className = "core-main";

    const nameEl = document.createElement("span");
    nameEl.className = "core-name";
    nameEl.textContent = lyr.name;

    const metaEl = document.createElement("span");
    metaEl.className = "core-meta";
    metaEl.textContent =
      lyr.mortonShort +
      " · ECEF(" +
      Math.round(lyr.ecef[0]) +
      ", " +
      Math.round(lyr.ecef[1]) +
      ", " +
      Math.round(lyr.ecef[2]) +
      ")";

    main.append(nameEl, metaEl);

    const right = document.createElement("div");
    right.className = "core-right";

    const elevEl = document.createElement("span");
    elevEl.className = "core-elev " + lyr.depthBand;
    elevEl.textContent = formatElevationCompact(lyr.elevationM);

    const tagEl = document.createElement("span");
    tagEl.className = "core-tag";
    tagEl.textContent = lyr.same2D ? "Same 2D pin" : lyr.distanceKm.toFixed(1) + " km away";

    right.append(elevEl, tagEl);
    btn.append(dot, main, right);

    btn.addEventListener("click", () => {
      if (lyr.same2D) {
        state.pinA.name = lyr.name;
        state.pinA.aglM = Number((lyr.elevationM - state.pinA.groundM).toFixed(1));
        renderAddressCard({ pulse2d: true });
        showToast("Snapped to " + lyr.name + " (" + formatElevationCompact(lyr.elevationM) + ") — same 2D pin, new Morton-114");
      } else {
        placePinA(lyr.lon, lyr.lat, {
          name: lyr.name,
          aglM: Number((lyr.elevationM - state.pinA.groundM).toFixed(1)),
          fly: true,
          camera: { zoom: Math.max(state.map?.getZoom() || 9, 9.5), pitch: 60 },
        });
      }
    });

    el.coreLayers.appendChild(btn);
  }
}

function renderAddressCard({ pulse2d = false } = {}) {
  const p = state.pinA;
  p.addr = buildTilbitAddress(p.lon, p.lat, p.groundM, p.aglM);
  const a = p.addr;

  el.spotTitle.textContent = p.name;
  const ft = (a.absElevationM * 3.28084).toFixed(0);
  el.spotElevSummary.textContent =
    "Ground " + a.groundM.toFixed(1) + " m · Pin " + a.absElevationM.toFixed(1) + " m ASL (" + ft + " ft)";

  el.valLatLon.textContent = a.lat.toFixed(6) + ", " + a.lon.toFixed(6);
  el.valMorton.textContent = a.mortonShort;
  el.valMorton.title = a.morton114;
  el.valEcef.textContent =
    "X " + a.ecef[0].toFixed(3) + " · Y " + a.ecef[1].toFixed(3) + " · Z " + a.ecef[2].toFixed(3) + " m";

  el.valBand.textContent = a.verticalBand;
  el.valAltReadout.textContent = fmtSignedM(a.aglM) + " AGL · " + a.absElevationM.toFixed(1) + " m ASL";
  el.aglSlider.value = String(Math.max(-50, Math.min(550, Math.round(a.aglM))));

  for (const chip of el.presetChips) {
    const val = Number(chip.dataset.agl);
    chip.classList.toggle("active", Math.abs(val - a.aglM) < 0.5);
  }

  if (pulse2d) pulse2DCollision();

  renderVerticalCoreSample();
  if (state.compareMode) renderComparePanel();
  if (state.machineView) refreshMachineView();
  syncMapOverlays();
}

function renderComparePanel() {
  el.comparePanel.classList.remove("hidden");
  if (!state.pinB || !state.pinA.addr) {
    el.comparePrompt.classList.remove("hidden");
    el.compareMetrics.classList.add("hidden");
    el.compareMortons.classList.add("hidden");
    return;
  }
  state.pinB.addr = buildTilbitAddress(state.pinB.lon, state.pinB.lat, state.pinB.groundM, state.pinB.aglM);
  const cmp = compareTwo3DSpots(state.pinA.addr, state.pinB.addr);
  el.comparePrompt.classList.add("hidden");
  el.compareMetrics.classList.remove("hidden");
  el.compareMortons.classList.remove("hidden");

  el.cmp3d.textContent = fmtDist(cmp.distance3DM);
  el.cmp2d.textContent = cmp.same2DPin ? "0.00 m (Collides!)" : fmtDist(cmp.distance2DM);
  el.cmpDh.textContent = fmtSignedM(cmp.deltaHM);
  el.cmpSlope.textContent = !Number.isFinite(cmp.slopePct)
    ? "Vertical (90°)"
    : cmp.slopePct.toFixed(1) + "% (" + cmp.slopeDeg.toFixed(1) + "°)";

  el.compareMortons.replaceChildren();
  const rowA = document.createElement("div");
  rowA.textContent = "A (" + fmtSignedM(state.pinA.aglM) + "): " + state.pinA.addr.morton114;
  const rowB = document.createElement("div");
  rowB.textContent = "B (" + fmtSignedM(state.pinB.aglM) + "): " + state.pinB.addr.morton114;
  el.compareMortons.append(rowA, rowB);
}

function renderElevationSparkline(profile) {
  const valid = profile.filter((pt) => typeof pt.z === "number" && Number.isFinite(pt.z));
  if (valid.length < 2) {
    el.profileWrap.classList.add("hidden");
    return;
  }
  el.profileWrap.classList.remove("hidden");
  const w = 320;
  const h = 56;
  const pad = 5;
  const minZ = Math.min(...valid.map((p) => p.z));
  const maxZ = Math.max(...valid.map((p) => p.z));
  const spanZ = Math.max(1, maxZ - minZ);
  const maxD = Math.max(1, valid[valid.length - 1].distM);

  const pts = valid.map((p) => {
    const x = pad + (p.distM / maxD) * (w - pad * 2);
    const y = h - pad - ((p.z - minZ) / spanZ) * (h - pad * 2);
    return x.toFixed(1) + "," + y.toFixed(1);
  });

  const ns = "http://www.w3.org/2000/svg";
  el.profileSvg.replaceChildren();

  const area = document.createElementNS(ns, "polygon");
  area.setAttribute(
    "points",
    pad + "," + (h - pad) + " " + pts.join(" ") + " " + (w - pad) + "," + (h - pad)
  );
  area.setAttribute("fill", "rgba(34, 211, 238, 0.18)");

  const line = document.createElementNS(ns, "polyline");
  line.setAttribute("points", pts.join(" "));
  line.setAttribute("fill", "none");
  line.setAttribute("stroke", "#22d3ee");
  line.setAttribute("stroke-width", "2");

  el.profileSvg.append(area, line);
}

function renderDatasetPanel() {
  if (!state.dataset) {
    el.datasetPanel.classList.add("hidden");
    return;
  }
  const ds = state.dataset;
  el.datasetPanel.classList.remove("hidden");
  el.datasetTitle.textContent = ds.title;
  el.datasetLiftBadge.textContent = ds.liftInfo || "Global 3D terrain lift active";

  const m = computeDatasetMetrics(ds.features, ds.polygonRing || null);
  el.datasetMetrics.replaceChildren();

  const cells = [
    { label: "Features", val: String(m.count) },
    { label: "Elev Range", val: m.minZ !== null ? m.minZ.toFixed(0) + " – " + m.maxZ.toFixed(0) + " m" : "—" },
    { label: "3D Path Dist", val: m.dist3DM > 0 ? fmtDist(m.dist3DM) + " (+" + m.elevGainM.toFixed(0) + "m)" : "—" },
  ];
  if (m.areaSqM > 10) {
    cells.push({ label: "Parcel Area", val: m.areaAcres.toFixed(1) + " ac (" + m.areaHa.toFixed(1) + " ha)" });
  } else {
    cells.push({ label: "2D vs 3D Δ", val: "+" + Math.max(0, m.dist3DM - m.dist2DM).toFixed(1) + " m" });
  }

  for (const c of cells) {
    const div = document.createElement("div");
    div.className = "metric-cell";
    const lbl = document.createElement("span");
    lbl.className = "m-label";
    lbl.textContent = c.label;
    const val = document.createElement("span");
    val.className = "m-val";
    val.textContent = c.val;
    div.append(lbl, val);
    el.datasetMetrics.appendChild(div);
  }

  renderElevationSparkline(m.profile);
}

// --- MapLibre GL JS 3D Map Setup ---
function buildMapStyle() {
  return {
    version: 8,
    sources: {
      "esri-sat": {
        type: "raster",
        tiles: ["https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"],
        tileSize: 256,
        maxzoom: 18,
        attribution: "Esri World Imagery",
      },
      "esri-ref": {
        type: "raster",
        tiles: ["https://services.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}"],
        tileSize: 256,
        maxzoom: 18,
      },
      "carto-map": {
        type: "raster",
        tiles: ["https://basemaps.cartocdn.com/rastertiles/voyager/{z}/{x}/{y}.png"],
        tileSize: 256,
        maxzoom: 19,
        attribution: "CARTO / OpenStreetMap",
      },
      "terrain-dem": {
        type: "raster-dem",
        tiles: ["https://s3.amazonaws.com/elevation-tiles-prod/terrarium/{z}/{x}/{y}.png"],
        encoding: "terrarium",
        tileSize: 256,
        maxzoom: 14,
      },
    },
    layers: [
      { id: "layer-sat", type: "raster", source: "esri-sat", layout: { visibility: "visible" } },
      { id: "layer-ref", type: "raster", source: "esri-ref", layout: { visibility: "none" } },
      { id: "layer-map", type: "raster", source: "carto-map", layout: { visibility: "none" } },
    ],
    terrain: {
      source: "terrain-dem",
      exaggeration: 1.45,
    },
    sky: {
      "sky-color": "#0b192c",
      "horizon-color": "#1e3a5f",
      "sky-horizon-blend": 0.45,
    },
  };
}

function initVectorLayers(map) {
  const emptyFc = { type: "FeatureCollection", features: [] };

  map.addSource("tilbit-pillars", { type: "geojson", data: emptyFc });
  map.addSource("tilbit-points", { type: "geojson", data: emptyFc });
  map.addSource("tilbit-lines", { type: "geojson", data: emptyFc });
  map.addSource("tilbit-polygons", { type: "geojson", data: emptyFc });

  map.addLayer({
    id: "tilbit-polygon-fill",
    type: "fill",
    source: "tilbit-polygons",
    paint: {
      "fill-color": "#22d3ee",
      "fill-opacity": 0.16,
    },
  });

  map.addLayer({
    id: "tilbit-polygon-outline",
    type: "line",
    source: "tilbit-polygons",
    paint: {
      "line-color": "#22d3ee",
      "line-width": 2.2,
    },
  });

  map.addLayer({
    id: "tilbit-path-line",
    type: "line",
    source: "tilbit-lines",
    paint: {
      "line-color": ["coalesce", ["get", "color"], "#22d3ee"],
      "line-width": ["coalesce", ["get", "width"], 3],
      "line-opacity": 0.92,
    },
  });

  map.addLayer({
    id: "tilbit-3d-pillars",
    type: "fill-extrusion",
    source: "tilbit-pillars",
    paint: {
      "fill-extrusion-color": ["coalesce", ["get", "color"], "#22d3ee"],
      "fill-extrusion-height": ["coalesce", ["get", "height"], 12],
      "fill-extrusion-base": ["coalesce", ["get", "base"], 0],
      "fill-extrusion-opacity": ["coalesce", ["get", "opacity"], 0.85],
    },
  });

  map.addLayer({
    id: "tilbit-pin-circles",
    type: "circle",
    source: "tilbit-points",
    paint: {
      "circle-radius": ["coalesce", ["get", "radius"], 6],
      "circle-color": ["coalesce", ["get", "color"], "#22d3ee"],
      "circle-stroke-color": "#04131c",
      "circle-stroke-width": 2,
    },
  });
}

function syncMapOverlays() {
  if (!state.map || !state.mapReady) return;

  const pillars = [];
  const points = [];
  const lines = [];
  const polygons = [];

  // Active X-Ray World overlays (filtered by depthSlice!)
  const world = state.activeWorld ? XRAY_WORLDS[state.activeWorld] : null;
  if (world) {
    const visibleCables = filterByDepthSlice(world.cables || [], state.depthSlice);
    for (const c of visibleCables) {
      lines.push({
        type: "Feature",
        geometry: {
          type: "LineString",
          coordinates: c.coordinates.map((pt) => [pt[0], pt[1]]),
        },
        properties: { color: c.color || "#38bdf8", width: state.activeWorld === "manhattan_xray" ? 4 : 3.2 },
      });
    }

    const visibleStatic = filterByDepthSlice(world.staticLayers || [], state.depthSlice);
    for (const lyr of visibleStatic) {
      points.push({
        type: "Feature",
        geometry: { type: "Point", coordinates: [lyr.lon, lyr.lat] },
        properties: { color: lyr.color || "#22d3ee", radius: lyr.category === "subsea_landing" ? 7 : 5.5 },
      });
      if (state.activeWorld === "manhattan_xray" && lyr.elevationM > 10) {
        const capH = Math.min(lyr.elevationM, 650);
        pillars.push({
          type: "Feature",
          geometry: { type: "Polygon", coordinates: makeCirclePolygon(lyr.lon, lyr.lat, lyr.depthBand === "airspace" ? 48 : 26) },
          properties: {
            height: capH + 12,
            base: Math.max(0, capH - 4),
            color: lyr.color || "#38bdf8",
            opacity: lyr.depthBand === "airspace" ? 0.35 : 0.72,
          },
        });
      }
    }

    if (state.activeWorld === "pacific_xray") {
      const visibleQuakes = filterByDepthSlice(state.liveQuakes || [], state.depthSlice);
      for (const q of visibleQuakes) {
        points.push({
          type: "Feature",
          geometry: { type: "Point", coordinates: [q.lon, q.lat] },
          properties: {
            color: q.color || "#f97316",
            radius: Math.max(5, Math.min(11, (q.mag || 2.5) * 2.1)),
          },
        });
      }
    }
  }

  // Pin A 3D vertical address pillar
  const pA = state.pinA;
  const hA = Math.max(4, pA.aglM > 0 ? Math.min(pA.aglM, 600) : 6);
  const colorA = pA.aglM < 0 ? "#fbbf24" : "#22d3ee";
  pillars.push({
    type: "Feature",
    geometry: { type: "Polygon", coordinates: makeCirclePolygon(pA.lon, pA.lat, 12) },
    properties: { height: hA, base: 0, color: colorA, opacity: 0.88 },
  });
  if (pA.aglM > 4) {
    pillars.push({
      type: "Feature",
      geometry: { type: "Polygon", coordinates: makeCirclePolygon(pA.lon, pA.lat, 22) },
      properties: { height: hA + 6, base: hA, color: "#67e8f9", opacity: 0.95 },
    });
  }
  points.push({
    type: "Feature",
    geometry: { type: "Point", coordinates: [pA.lon, pA.lat] },
    properties: { color: colorA, radius: 8 },
  });

  // Vertical Stack demo: show all 4 tiered discs on the same 2D pin
  if (state.activeDemo === "vertical_stack") {
    for (const lvl of DEMO_VERTICAL_STACK.levels) {
      if (lvl.agl <= 0) continue;
      pillars.push({
        type: "Feature",
        geometry: { type: "Polygon", coordinates: makeCirclePolygon(DEMO_VERTICAL_STACK.lon, DEMO_VERTICAL_STACK.lat, 24) },
        properties: { height: lvl.agl + 4, base: lvl.agl, color: "#38bdf8", opacity: 0.55 },
      });
    }
  }

  // Pin B (Compare mode)
  if (state.compareMode && state.pinB) {
    const pB = state.pinB;
    const hB = Math.max(4, pB.aglM > 0 ? Math.min(pB.aglM, 600) : 6);
    pillars.push({
      type: "Feature",
      geometry: { type: "Polygon", coordinates: makeCirclePolygon(pB.lon, pB.lat, 10) },
      properties: { height: hB, base: 0, color: "#fbbf24", opacity: 0.85 },
    });
    points.push({
      type: "Feature",
      geometry: { type: "Point", coordinates: [pB.lon, pB.lat] },
      properties: { color: "#fbbf24", radius: 7 },
    });
    lines.push({
      type: "Feature",
      geometry: { type: "LineString", coordinates: [[pA.lon, pA.lat], [pB.lon, pB.lat]] },
      properties: { color: "#fbbf24", width: 3 },
    });
  }

  // Dataset overlays (Canyon trail, Drone field, uploaded files)
  if (state.dataset) {
    const feats = state.dataset.features;
    if (state.dataset.polygonRing && state.dataset.polygonRing.length >= 3) {
      polygons.push({
        type: "Feature",
        geometry: { type: "Polygon", coordinates: [state.dataset.polygonRing] },
        properties: {},
      });
    }
    if (feats.length >= 2) {
      lines.push({
        type: "Feature",
        geometry: { type: "LineString", coordinates: feats.map((f) => [f.lon, f.lat]) },
        properties: { color: "#34d399", width: 3 },
      });
    }
    const step = Math.max(1, Math.floor(feats.length / 200));
    for (let i = 0; i < feats.length; i += step) {
      const f = feats[i];
      points.push({
        type: "Feature",
        geometry: { type: "Point", coordinates: [f.lon, f.lat] },
        properties: { color: "#34d399", radius: 4.5 },
      });
      if (f.aglOffsetM && f.aglOffsetM > 0) {
        pillars.push({
          type: "Feature",
          geometry: { type: "Polygon", coordinates: makeCirclePolygon(f.lon, f.lat, 5, 10) },
          properties: { height: f.aglOffsetM, base: 0, color: "#34d399", opacity: 0.65 },
        });
      }
    }
  }

  state.map.getSource("tilbit-pillars")?.setData({ type: "FeatureCollection", features: pillars });
  state.map.getSource("tilbit-points")?.setData({ type: "FeatureCollection", features: points });
  state.map.getSource("tilbit-lines")?.setData({ type: "FeatureCollection", features: lines });
  state.map.getSource("tilbit-polygons")?.setData({ type: "FeatureCollection", features: polygons });
}

// --- Elevation Fetch & Pin Placement ---
async function placePinA(lon, lat, { name = "Pinned 3D Spot", aglM = state.pinA.aglM, fly = false, camera = null } = {}) {
  state.pinA.lon = lon;
  state.pinA.lat = lat;
  state.pinA.name = name;
  state.pinA.aglM = aglM;
  state.pinA.verification = null;
  el.workerStatus.textContent = "Global Terrarium DEM";

  if (fly && state.map) {
    state.map.flyTo({
      center: camera?.center ?? [lon, lat],
      zoom: camera?.zoom ?? Math.max(state.map.getZoom(), 14),
      pitch: camera?.pitch ?? 60,
      bearing: camera?.bearing ?? state.map.getBearing(),
      duration: 1200,
    });
  }

  renderAddressCard();
  try {
    const res = await terrarium.getElevation(lon, lat);
    state.pinA.groundM = res.elevationM;
    el.workerStatus.textContent = "Terrarium tile · " + res.elapsedMs + " ms";
    renderAddressCard();
  } catch (_err) {
    el.workerStatus.textContent = "Elevation tile unavailable";
  }
}

async function placePinB(lon, lat, { name = "Compare Pin B", aglM = 0 } = {}) {
  state.pinB = { name, lon, lat, groundM: state.pinA.groundM, aglM, addr: null };
  renderComparePanel();
  syncMapOverlays();
  try {
    const res = await terrarium.getElevation(lon, lat);
    state.pinB.groundM = res.elevationM;
    renderComparePanel();
    syncMapOverlays();
  } catch (_err) {
    // keep fallback groundM
  }
}

// --- Live Worker US 3DEP Verification ---
async function verifyPinWithWorker() {
  const p = state.pinA;
  el.btnVerify3dep.disabled = true;
  el.workerStatus.textContent = "Querying Tilbit v0.4.0 Worker…";
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ENRICH_TIMEOUT_MS);
  try {
    const resp = await fetch(WORKER_BASE + "/enrich", {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: ctrl.signal,
      body: JSON.stringify({
        layers: ["elevation"],
        detail: "compact",
        input: {
          type: "FeatureCollection",
          features: [
            {
              type: "Feature",
              geometry: { type: "Point", coordinates: [p.lon, p.lat] },
              properties: { name: p.name },
            },
          ],
        },
      }),
    });
    const data = await resp.json();
    const first = data.items?.[0] ?? data.results?.[0];
    const elev = first?.h_m ?? first?.elevation?.elevation_m ?? first?.anchor?.h_m ?? null;
    const cov = data.autonomy?.coverage_status || first?.coverage_status || "unknown";
    if (resp.ok && typeof elev === "number" && Number.isFinite(elev)) {
      state.pinA.groundM = elev;
      state.pinA.verification = {
        verified: true,
        worker: WORKER_BASE,
        elevation_3dep_m: elev,
        coverage_status: cov,
        content_sha256: data.content_sha256 || first?.provenance?.content_sha256 || null,
      };
      el.workerStatus.textContent = "✓ US 3DEP Verified (" + elev.toFixed(2) + " m)";
      showToast("Verified against live Tilbit US 3DEP Worker");
      renderAddressCard();
    } else {
      el.workerStatus.textContent = "Outside US 3DEP — using Global Terrarium";
      showToast("Outside US 3DEP coverage — global Terrarium elevation kept");
    }
  } catch (_err) {
    el.workerStatus.textContent = "Worker timeout — using Global Terrarium";
    showToast("Live Worker unreachable — client 3D math still active");
  } finally {
    clearTimeout(timer);
    el.btnVerify3dep.disabled = false;
  }
}

// --- Vertical X-Ray World Switcher ---
function syncActiveSwitcherButtons() {
  for (const pill of el.worldPills) {
    pill.classList.toggle("active", pill.dataset.world === state.activeWorld);
  }
  for (const pill of el.demoPills) {
    pill.classList.toggle("active", pill.dataset.demo === state.activeDemo);
  }
}

async function activateWorld(worldId, { fly = true } = {}) {
  const world = XRAY_WORLDS[worldId];
  if (!world) return;
  state.activeWorld = worldId;
  state.activeDemo = null;
  state.dataset = null;
  state.compareMode = false;
  state.pinB = null;
  el.btnCompare.classList.remove("active");
  el.btnCompare.setAttribute("aria-pressed", "false");
  el.comparePanel.classList.add("hidden");
  renderDatasetPanel();
  syncActiveSwitcherButtons();

  await placePinA(world.focusPin.lon, world.focusPin.lat, {
    name: world.focusPin.name,
    aglM: world.focusPin.aglM,
    fly,
    camera: world.camera,
  });

  if (fly) {
    showToast(world.title);
  }
}

// --- Showcase Demos (Preserved: Hoover Dam, Vertical Stack, Canyon Lift, Drone Field) ---
async function runDemo(demoId) {
  state.activeWorld = null;
  state.activeDemo = demoId;
  syncActiveSwitcherButtons();

  if (demoId === "hoover_dam") {
    state.dataset = null;
    state.compareMode = false;
    state.pinB = null;
    el.btnCompare.classList.remove("active");
    el.comparePanel.classList.add("hidden");
    renderDatasetPanel();
    await placePinA(LANDING_SPOT.lon, LANDING_SPOT.lat, {
      name: LANDING_SPOT.name,
      aglM: LANDING_SPOT.agl,
      fly: true,
      camera: LANDING_SPOT.camera,
    });
    showToast("Hoover Dam Crest · drag height to test 2D collision");
    return;
  }

  if (demoId === "vertical_stack") {
    state.dataset = null;
    renderDatasetPanel();
    state.compareMode = true;
    el.btnCompare.classList.add("active");
    el.btnCompare.setAttribute("aria-pressed", "true");
    state.tried.compare = true;
    updateNudge();

    await placePinA(DEMO_VERTICAL_STACK.lon, DEMO_VERTICAL_STACK.lat, {
      name: "Golden Gate · Waterline",
      aglM: 0,
      fly: true,
      camera: DEMO_VERTICAL_STACK.camera,
    });
    await placePinB(DEMO_VERTICAL_STACK.lon, DEMO_VERTICAL_STACK.lat, {
      name: "Golden Gate · Tower Spire",
      aglM: 227,
    });
    showToast("Same 2D pin: 0.00 m in 2D GPS vs 227.00 m in Tilbit 3D");
    return;
  }

  if (demoId === "canyon_lift") {
    state.compareMode = false;
    state.pinB = null;
    el.btnCompare.classList.remove("active");
    el.comparePanel.classList.add("hidden");

    const features = DEMO_CANYON_LIFT.getFeatures();
    const lift = await terrarium.liftFeatures(features, { overwriteExisting: true });
    state.dataset = {
      title: DEMO_CANYON_LIFT.title,
      features,
      polygonRing: null,
      liftInfo:
        "Lifted " + lift.liftedCount + " pts from " + lift.tileCount + " terrain tile(s) in " + lift.elapsedMs + " ms (global, no cap)",
    };
    const mid = features[Math.floor(features.length / 2)];
    await placePinA(mid.lon, mid.lat, {
      name: "Bright Angel Ridge",
      aglM: 0,
      fly: true,
      camera: DEMO_CANYON_LIFT.camera,
    });
    renderDatasetPanel();
    syncMapOverlays();
    showToast("Lifted " + lift.liftedCount + " flat 2D points into 3D in " + lift.elapsedMs + " ms");
    return;
  }

  if (demoId === "drone_field") {
    state.compareMode = false;
    state.pinB = null;
    el.btnCompare.classList.remove("active");
    el.comparePanel.classList.add("hidden");

    const { parcel, features } = DEMO_DRONE_FIELD.getData();
    const lift = await terrarium.liftFeatures(features, { overwriteExisting: true });
    state.dataset = {
      title: DEMO_DRONE_FIELD.title,
      features,
      polygonRing: parcel,
      liftInfo:
        "Lifted " + lift.liftedCount + " flight waypoints (+15m AGL) from " + lift.tileCount + " tile in " + lift.elapsedMs + " ms",
    };
    const mid = features[Math.floor(features.length / 2)];
    await placePinA(mid.lon, mid.lat, {
      name: "Drone Pass · 15m AGL",
      aglM: 15,
      fly: true,
      camera: DEMO_DRONE_FIELD.camera,
    });
    renderDatasetPanel();
    syncMapOverlays();
    showToast("80-acre field + 15 m AGL 3D flight corridor loaded");
  }
}

// --- File Upload / Drop Handler (Global, Zero 15-Feature Cap) ---
async function handleSpatialFile(file) {
  try {
    const text = await file.text();
    const parsed = detectAndParseSpatialFile(file.name, text, file.size);
    const lift = await terrarium.liftFeatures(parsed.features, { overwriteExisting: false });
    state.activeDemo = null;
    state.activeWorld = null;
    syncActiveSwitcherButtons();

    state.dataset = {
      title: file.name,
      features: parsed.features,
      polygonRing: null,
      liftInfo:
        lift.liftedCount > 0
          ? "Lifted " + lift.liftedCount + " pts from " + lift.tileCount + " terrain tile(s) in " + lift.elapsedMs + " ms (global, no cap)"
          : "Loaded " + parsed.features.length + " 3D features (" + parsed.format.toUpperCase() + ")",
    };

    const first = parsed.features[0];
    await placePinA(first.lon, first.lat, {
      name: first.name || file.name,
      aglM: 0,
      fly: true,
      camera: { zoom: 14.5, pitch: 58 },
    });
    renderDatasetPanel();
    syncMapOverlays();
    showToast("Loaded " + parsed.features.length + " features from " + file.name);
  } catch (err) {
    showToast(err?.message || "Could not parse spatial file", 3600);
  }
}

// --- Search (Nominatim OSM) & Geolocation ("My 3D Spot") ---
async function flyToSearchQuery(q) {
  const query = q.trim();
  if (!query) return;
  state.tried.spotOrSearch = true;
  updateNudge();
  try {
    const url = "https://nominatim.openstreetmap.org/search?format=json&limit=1&q=" + encodeURIComponent(query);
    const resp = await fetch(url, { headers: { Accept: "application/json" } });
    if (!resp.ok) throw new Error("Search HTTP " + resp.status);
    const items = await resp.json();
    if (!items.length) {
      showToast('No place found for "' + query + '"');
      return;
    }
    const hit = items[0];
    const lat = Number(hit.lat);
    const lon = Number(hit.lon);
    const shortName = String(hit.display_name || query).split(",").slice(0, 2).join(",");
    await placePinA(lon, lat, {
      name: shortName,
      aglM: state.pinA.aglM,
      fly: true,
      camera: { zoom: 15.6, pitch: 60 },
    });
    showToast("Flew to " + shortName);
  } catch (_err) {
    showToast("Location search unavailable right now");
  }
}

function flyToMySpot() {
  state.tried.spotOrSearch = true;
  updateNudge();
  if (!navigator.geolocation) {
    showToast("Browser geolocation not available — try searching your city");
    return;
  }
  showToast("Finding your 3D spot…");
  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const { latitude, longitude } = pos.coords;
      await placePinA(longitude, latitude, {
        name: "My 3D Spot",
        aglM: 10,
        fly: true,
        camera: { zoom: 16.5, pitch: 62 },
      });
      showToast("Drag the height slider to test basement, roof & drone heights here");
    },
    () => {
      showToast("Location permission denied — type any place in Fly anywhere…", 3200);
    },
    { enableHighAccuracy: true, timeout: 10000 }
  );
}

// --- Live USGS 3D Earthquake Feed ---
async function loadLiveUsgsQuakes() {
  const res = await fetchLiveUsgsQuakes(8000);
  state.liveQuakes = res.quakes;
  state.quakesLive = res.live;
  if (el.usgsBadge) {
    if (res.live) {
      el.usgsBadge.textContent = "USGS 3D: " + res.quakes.length + " live CA quakes";
      el.usgsBadge.classList.add("live");
    } else {
      el.usgsBadge.textContent = "USGS 3D: Offline snapshot (" + res.quakes.length + ")";
      el.usgsBadge.classList.remove("live");
    }
  }
  renderVerticalCoreSample();
  syncMapOverlays();
}

// --- Event Wiring ---
function wireEvents() {
  // Slider & presets
  el.aglSlider.addEventListener("input", () => {
    state.pinA.aglM = Number(el.aglSlider.value);
    if (!state.tried.slider) {
      state.tried.slider = true;
      updateNudge();
    }
    renderAddressCard({ pulse2d: true });
  });

  for (const chip of el.presetChips) {
    chip.addEventListener("click", () => {
      state.pinA.aglM = Number(chip.dataset.agl);
      if (!state.tried.slider) {
        state.tried.slider = true;
        updateNudge();
      }
      renderAddressCard({ pulse2d: true });
    });
  }

  // Mobile sheet collapse/expand
  el.cardToggle.addEventListener("click", () => {
    const collapsed = el.addressCard.classList.toggle("collapsed");
    el.cardToggle.setAttribute("aria-expanded", String(!collapsed));
  });

  // View tabs (3D X-Ray vs Machines)
  el.tabHuman.addEventListener("click", () => {
    state.machineView = false;
    el.tabHuman.classList.add("active");
    el.tabHuman.setAttribute("aria-selected", "true");
    el.tabMachine.classList.remove("active");
    el.tabMachine.setAttribute("aria-selected", "false");
    el.paneHuman.classList.remove("hidden");
    el.paneMachine.classList.add("hidden");
  });

  el.tabMachine.addEventListener("click", () => {
    state.machineView = true;
    el.tabMachine.classList.add("active");
    el.tabMachine.setAttribute("aria-selected", "true");
    el.tabHuman.classList.remove("active");
    el.tabHuman.setAttribute("aria-selected", "false");
    el.paneMachine.classList.remove("hidden");
    el.paneHuman.classList.add("hidden");
    refreshMachineView();
  });

  // X-Ray Worlds
  for (const pill of el.worldPills) {
    pill.addEventListener("click", () => activateWorld(pill.dataset.world, { fly: true }));
  }

  // Classic Demos
  for (const pill of el.demoPills) {
    pill.addEventListener("click", () => runDemo(pill.dataset.demo));
  }

  // Depth X-Ray Slice Filter
  for (const pill of el.slicePills) {
    pill.addEventListener("click", () => {
      state.depthSlice = pill.dataset.slice || "all";
      for (const p of el.slicePills) {
        p.classList.toggle("active", p.dataset.slice === state.depthSlice);
      }
      renderVerticalCoreSample();
      syncMapOverlays();
    });
  }

  // Compare 2nd Pin toggle
  el.btnCompare.addEventListener("click", () => {
    state.compareMode = !state.compareMode;
    el.btnCompare.classList.toggle("active", state.compareMode);
    el.btnCompare.setAttribute("aria-pressed", String(state.compareMode));
    if (state.compareMode) {
      state.tried.compare = true;
      updateNudge();
      renderComparePanel();
      showToast("Tap a 2nd spot on the map to measure true 3D distance");
    } else {
      state.pinB = null;
      el.comparePanel.classList.add("hidden");
      syncMapOverlays();
    }
  });

  el.btnCompareSame2d.addEventListener("click", () => {
    const contrastAgl = state.pinA.aglM >= 40 ? 0 : 90;
    placePinB(state.pinA.lon, state.pinA.lat, { name: "Stacked Pin B", aglM: contrastAgl });
    showToast("Stacked Pin B at exact same 2D lat/lon (" + fmtSignedM(contrastAgl) + ")");
  });

  el.btnCompareClose.addEventListener("click", () => {
    state.compareMode = false;
    state.pinB = null;
    el.btnCompare.classList.remove("active");
    el.btnCompare.setAttribute("aria-pressed", "false");
    el.comparePanel.classList.add("hidden");
    syncMapOverlays();
  });

  // Basemap toggle
  el.btnBasemap.addEventListener("click", () => {
    const next = state.basemap === "sat" ? "hybrid" : state.basemap === "hybrid" ? "map" : "sat";
    state.basemap = next;
    el.btnBasemap.textContent = next === "sat" ? "Sat" : next === "hybrid" ? "Hybrid" : "Map";
    if (!state.map || !state.mapReady) return;
    state.map.setLayoutProperty("layer-sat", "visibility", next === "map" ? "none" : "visible");
    state.map.setLayoutProperty("layer-ref", "visibility", next === "hybrid" ? "visible" : "none");
    state.map.setLayoutProperty("layer-map", "visibility", next === "map" ? "visible" : "none");
  });

  // Search & My Spot
  el.searchForm.addEventListener("submit", (e) => {
    e.preventDefault();
    flyToSearchQuery(el.searchInput.value);
  });
  el.btnMySpot.addEventListener("click", flyToMySpot);

  // Copy & Share
  el.btnCopyMorton.addEventListener("click", () => {
    if (state.pinA.addr) copyText(state.pinA.addr.morton114, "Copied 114-bit Morton address");
  });
  el.btnCopyMcp.addEventListener("click", () => {
    copyText(el.mcpUrl.textContent.trim(), "Copied Remote MCP endpoint");
  });
  el.btnShareLink.addEventListener("click", () => {
    const hash = encodeShareHash({
      lat: state.pinA.lat,
      lon: state.pinA.lon,
      agl: state.pinA.aglM,
      pitch: state.map ? state.map.getPitch() : 58,
      bearing: state.map ? state.map.getBearing() : -16,
      zoom: state.map ? state.map.getZoom() : 6.7,
    });
    const url = window.location.origin + window.location.pathname + hash;
    try {
      window.history.replaceState(null, "", hash);
    } catch (_e) {
      // ignore
    }
    copyText(url, "Copied shareable 3D fly-to link");
  });
  el.btnVerify3dep.addEventListener("click", verifyPinWithWorker);

  // File input & Drag-and-drop
  el.fileInput.addEventListener("change", () => {
    const f = el.fileInput.files?.[0];
    if (f) handleSpatialFile(f);
    el.fileInput.value = "";
  });

  window.addEventListener("dragover", (e) => {
    e.preventDefault();
    el.dropOverlay.classList.remove("hidden");
  });
  window.addEventListener("dragleave", (e) => {
    if (e.relatedTarget === null) el.dropOverlay.classList.add("hidden");
  });
  window.addEventListener("drop", (e) => {
    e.preventDefault();
    el.dropOverlay.classList.add("hidden");
    const f = e.dataTransfer?.files?.[0];
    if (f) handleSpatialFile(f);
  });

  // Dataset export & clear
  el.btnExportGeojson.addEventListener("click", () => {
    if (!state.dataset) return;
    const gj = toTilbit3DGeoJSON(state.dataset.features, buildTilbitAddress);
    downloadBlob("tilbit-3d-export.geojson", JSON.stringify(gj, null, 2), "application/geo+json");
    showToast("Downloaded 3D GeoJSON with ECEF + Morton-114");
  });
  el.btnExportCsv.addEventListener("click", () => {
    if (!state.dataset) return;
    const csv = toTilbitCsv(state.dataset.features, buildTilbitAddress);
    downloadBlob("tilbit-3d-export.csv", csv, "text/csv");
    showToast("Downloaded CSV with ECEF + Morton-114");
  });
  el.btnDatasetClear.addEventListener("click", () => {
    state.dataset = null;
    state.activeDemo = null;
    syncActiveSwitcherButtons();
    renderDatasetPanel();
    syncMapOverlays();
  });
}

// --- Boot (Opens Frame 1 on World 1: Pacific Coast Subsea Cables & Live 3D Earthquakes) ---
function boot() {
  wireEvents();

  const shared = decodeShareHash(window.location.hash);
  const startCenter = shared ? [shared.lon, shared.lat] : WORLD_PACIFIC_XRAY.camera.center;
  const startZoom = shared ? shared.zoom : WORLD_PACIFIC_XRAY.camera.zoom;
  const startPitch = shared ? shared.pitch : WORLD_PACIFIC_XRAY.camera.pitch;
  const startBearing = shared ? shared.bearing : WORLD_PACIFIC_XRAY.camera.bearing;
  const startAgl = shared ? shared.agl : WORLD_PACIFIC_XRAY.focusPin.aglM;
  const startPinLon = shared ? shared.lon : WORLD_PACIFIC_XRAY.focusPin.lon;
  const startPinLat = shared ? shared.lat : WORLD_PACIFIC_XRAY.focusPin.lat;
  const startName = shared ? "Shared 3D Address" : WORLD_PACIFIC_XRAY.focusPin.name;

  if (shared) {
    state.activeWorld = null;
    syncActiveSwitcherButtons();
  }

  try {
    if (typeof globalThis.maplibregl === "undefined") {
      throw new Error("MapLibre GL JS failed to load");
    }
    const map = new globalThis.maplibregl.Map({
      container: "map",
      style: buildMapStyle(),
      center: startCenter,
      zoom: startZoom,
      pitch: startPitch,
      bearing: startBearing,
      maxPitch: 80,
      antialias: true,
    });

    map.addControl(new globalThis.maplibregl.NavigationControl({ visualizePitch: true }), "bottom-right");

    map.on("load", () => {
      state.mapReady = true;
      initVectorLayers(map);
      syncMapOverlays();
    });

    map.on("click", (e) => {
      const { lng, lat } = e.lngLat;
      if (state.compareMode) {
        placePinB(lng, lat, { name: "Compare Pin B", aglM: 0 });
        showToast("Updated Compare Pin B — see True 3D vs 2D distance");
        return;
      }
      if (!state.tried.tap) {
        state.tried.tap = true;
        updateNudge();
      }
      placePinA(lng, lat, { name: "Drilled 3D Core Spot", aglM: state.pinA.aglM });
    });

    state.map = map;
  } catch (err) {
    el.webglFallback.classList.remove("hidden");
    el.fallbackNote.textContent = "3D WebGL map unavailable (" + (err?.message || "no WebGL") + ") — Tilbit 3D math & terrain tiles still active.";
  }

  placePinA(startPinLon, startPinLat, { name: startName, aglM: startAgl });
  updateNudge();
  loadLiveUsgsQuakes();
}

boot();
