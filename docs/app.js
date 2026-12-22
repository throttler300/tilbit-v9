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
import {
  LOCAL_SCANNER_CONSENT_COPY,
  scanDirectoryHandle,
  scanFileList,
  supportsDirectoryPicker,
} from "./local_scanner.js";
import {
  computeVolumetricOwnership,
  fetchNycMapPlutoParcels,
  renderPlanViewCanvas,
  renderDepthCrossSectionCanvas,
  Extracted3DModelViewer,
} from "./selection_engine.js";
import {
  LIVE_TWIN_DEMO_BANNER,
  LiveTwinDemoStream,
} from "./live_twin.js";
import {
  parsePhotoExif,
  parseDjiXmpGimbalYaw,
  buildUncertaintyRingGeoJSON,
  applyPoseSnapOffset,
  buildPhotoApiAndMcpCalls,
  buildSampleExifJpegBuffer,
} from "./photo_pose.js";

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
  selectMode: false,
  parcels: [],
  parcelsGeoJSON: { type: "FeatureCollection", features: [] },
  parcelSourceLabel: "Building footprints & loaded features",
  selectedEntity: null,
  subsurfaceDepthM: 30,
  localHits: [],
  scanAbortController: null,
  liveTwinActive: false,
  liveTwinSnapshot: null,
  extracted3dViewer: null,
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
  machineCurl: document.getElementById("machine-curl"),
  machineMcpCall: document.getElementById("machine-mcp-call"),
  btnCopyCurl: document.getElementById("btn-copy-curl"),
  btnCopyMcpCall: document.getElementById("btn-copy-mcp-call"),
  btnCopyEnvelope: document.getElementById("btn-copy-envelope"),
  btnSelectMode: document.getElementById("btn-select-mode"),
  btnScanFolder: document.getElementById("btn-scan-folder"),
  btnLiveTwin: document.getElementById("btn-live-twin"),
  hoverBadge: document.getElementById("hover-badge"),
  twinBanner: document.getElementById("twin-banner"),
  twinBannerText: document.getElementById("twin-banner-text"),
  btnTwinStop: document.getElementById("btn-twin-stop"),
  scannerModal: document.getElementById("scanner-modal"),
  scannerConsent: document.getElementById("scanner-consent"),
  btnScannerClose: document.getElementById("btn-scanner-close"),
  btnPickFolder: document.getElementById("btn-pick-folder"),
  folderFallbackInput: document.getElementById("folder-fallback-input"),
  btnScanStop: document.getElementById("btn-scan-stop"),
  btnScanClear: document.getElementById("btn-scan-clear"),
  scannerStatus: document.getElementById("scanner-status"),
  scannerHits: document.getElementById("scanner-hits"),
  selectModal: document.getElementById("select-modal"),
  selectTitle: document.getElementById("select-title"),
  selectSourceBadge: document.getElementById("select-source-badge"),
  selectMetaRow: document.getElementById("select-meta-row"),
  selectPlanCanvas: document.getElementById("select-plan-canvas"),
  selectDepthCanvas: document.getElementById("select-depth-canvas"),
  subsurfaceDepthSlider: document.getElementById("subsurface-depth-slider"),
  subsurfaceDepthVal: document.getElementById("subsurface-depth-val"),
  volMetrics: document.getElementById("vol-metrics"),
  btnExtract3d: document.getElementById("btn-extract-3d"),
  btnExportVolume: document.getElementById("btn-export-volume"),
  btnSelectClose: document.getElementById("btn-select-close"),
  extract3dWrap: document.getElementById("extract-3d-wrap"),
  chkFaaGhost: document.getElementById("chk-faa-ghost"),
  select3dCanvas: document.getElementById("select-3d-canvas"),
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

function buildEquivalentApiCalls() {
  const p = state.pinA;
  const lat = Number(p.lat).toFixed(6);
  const lon = Number(p.lon).toFixed(6);
  const absZ = p.addr ? Number(p.addr.absElevationM).toFixed(2) : "0.00";
  const curl =
    "curl -s \"" + WORKER_BASE + "/point?lat=" + lat + "&lon=" + lon + "&radius_m=500&detail=compact\"";
  const mcpPayload = {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: {
      name: state.selectedEntity ? "tilbit_convert" : "tilbit_point",
      arguments: state.selectedEntity
        ? {
            target_format: "tilbit_envelope",
            input: {
              lat: Number(state.selectedEntity.lat.toFixed(6)),
              lon: Number(state.selectedEntity.lon.toFixed(6)),
              h_m: Number(state.selectedEntity.groundM || 0),
              subsurface_depth_m: state.subsurfaceDepthM,
              entity_id: state.selectedEntity.id,
            },
          }
        : {
            lat: Number(lat),
            lon: Number(lon),
            h_m: Number(absZ),
            radius_m: 500,
            detail: "compact",
          },
    },
  };
  return { curl, mcpJson: JSON.stringify(mcpPayload, null, 2) };
}

async function refreshMachineView() {
  if (!state.pinA.addr) return;
  const env = buildClientEnvelope(state.pinA.addr, state.pinA.verification, state.pinA.name);
  if (state.selectedEntity) {
    env.properties.selected_entity = state.selectedEntity.name;
    env.properties.volumetric_subsurface_depth_m = state.subsurfaceDepthM;
    env.properties.faa_airspace_excluded = true;
  }
  if (!env.provenance.content_sha256 && globalThis.crypto?.subtle) {
    try {
      env.provenance.content_sha256 = await canonicalSha256Hex(env.anchor);
    } catch (_e) {
      // ignore if crypto.subtle unavailable on insecure context
    }
  }
  const { curl, mcpJson } = buildEquivalentApiCalls();
  if (el.machineCurl) el.machineCurl.textContent = curl;
  if (el.machineMcpCall) el.machineMcpCall.textContent = mcpJson;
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
      "fill-extrusion-opacity": 0.82,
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

  // Real NYC MapPLUTO Parcels + Hover Highlight
  map.addSource("tilbit-parcels", { type: "geojson", data: emptyFc });
  map.addSource("tilbit-parcels-hover", { type: "geojson", data: emptyFc });
  map.addLayer({
    id: "tilbit-parcels-fill",
    type: "fill",
    source: "tilbit-parcels",
    paint: { "fill-color": "#38bdf8", "fill-opacity": 0.14 },
  });
  map.addLayer({
    id: "tilbit-parcels-outline",
    type: "line",
    source: "tilbit-parcels",
    paint: { "line-color": "#38bdf8", "line-width": 1.6, "line-opacity": 0.78 },
  });
  map.addLayer({
    id: "tilbit-parcels-extrusion",
    type: "fill-extrusion",
    source: "tilbit-parcels",
    paint: {
      "fill-extrusion-color": "#0ea5e9",
      "fill-extrusion-height": ["coalesce", ["get", "heightM"], 14],
      "fill-extrusion-base": 0,
      "fill-extrusion-opacity": 0.28,
    },
  });
  map.addLayer({
    id: "tilbit-parcels-hover-line",
    type: "line",
    source: "tilbit-parcels-hover",
    paint: { "line-color": "#34d399", "line-width": 3.6 },
  });

  // Local Scanner In-Browser Hits
  map.addSource("tilbit-local-hits", { type: "geojson", data: emptyFc });
  map.addLayer({
    id: "tilbit-local-hits-circles",
    type: "circle",
    source: "tilbit-local-hits",
    paint: {
      "circle-radius": 7,
      "circle-color": ["match", ["get", "kind"], "photo_exif", "#f472b6", "#fbbf24"],
      "circle-stroke-color": "#04131c",
      "circle-stroke-width": 2,
    },
  });

  // Live Twin (DEMO REPLAY) Freshness-Fade Polygons & Sensor Points
  map.addSource("tilbit-twin-polys", { type: "geojson", data: emptyFc });
  map.addSource("tilbit-twin-points", { type: "geojson", data: emptyFc });
  map.addLayer({
    id: "tilbit-twin-fill",
    type: "fill",
    source: "tilbit-twin-polys",
    paint: {
      "fill-color": ["match", ["get", "changeType"], "recently_edited", "#fbbf24", "#10b981"],
      "fill-opacity": ["*", ["coalesce", ["get", "freshness"], 0.4], 0.45],
    },
  });
  map.addLayer({
    id: "tilbit-twin-outline",
    type: "line",
    source: "tilbit-twin-polys",
    paint: {
      "line-color": ["match", ["get", "changeType"], "recently_edited", "#fde68a", "#34d399"],
      "line-width": 2,
      "line-opacity": ["coalesce", ["get", "freshness"], 0.5],
    },
  });
  map.addLayer({
    id: "tilbit-twin-circles",
    type: "circle",
    source: "tilbit-twin-points",
    paint: {
      "circle-radius": 6.5,
      "circle-color": "#34d399",
      "circle-opacity": ["coalesce", ["get", "freshness"], 0.6],
      "circle-stroke-color": "#04131c",
      "circle-stroke-width": 1.8,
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
  state.map.getSource("tilbit-parcels")?.setData(state.parcelsGeoJSON);
  const localFc = {
    type: "FeatureCollection",
    features: state.localHits.map((h) => ({
      type: "Feature",
      geometry: { type: "Point", coordinates: [h.lon, h.lat] },
      properties: { entityId: h.id, name: h.name, kind: h.kind, morton114: h.morton114 },
    })),
  };
  state.map.getSource("tilbit-local-hits")?.setData(localFc);
  if (state.liveTwinSnapshot) {
    state.map.getSource("tilbit-twin-polys")?.setData(state.liveTwinSnapshot.polygonsGeoJSON);
    state.map.getSource("tilbit-twin-points")?.setData(state.liveTwinSnapshot.pointsGeoJSON);
  } else {
    const empty = { type: "FeatureCollection", features: [] };
    state.map.getSource("tilbit-twin-polys")?.setData(empty);
    state.map.getSource("tilbit-twin-points")?.setData(empty);
  }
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
  if (worldId === "manhattan_xray") {
    setTimeout(() => loadParcelsForCurrentView(), 1300);
  }
  if (state.liveTwinActive) {
    liveTwin.setWorld(worldId);
  }
  scheduleShareUrlSync();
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

// --- Deterministic Shareable URL Sync ---
function buildCurrentShareHash() {
  return encodeShareHash({
    lat: state.pinA.lat,
    lon: state.pinA.lon,
    agl: state.pinA.aglM,
    pitch: state.map ? state.map.getPitch() : 58,
    bearing: state.map ? state.map.getBearing() : -16,
    zoom: state.map ? state.map.getZoom() : 6.7,
    world: state.activeWorld,
    demo: state.activeDemo,
    slice: state.depthSlice,
    select: state.selectMode,
    subdepth: state.subsurfaceDepthM,
    twin: state.liveTwinActive,
    tab: state.machineView ? "machine" : "human",
    basemap: state.basemap,
  });
}

let shareSyncTimer = null;
function scheduleShareUrlSync() {
  if (shareSyncTimer) clearTimeout(shareSyncTimer);
  shareSyncTimer = setTimeout(() => {
    try { window.history.replaceState(null, '', buildCurrentShareHash()); } catch (_e) {}
  }, 250);
}

// --- Selection Mode, Real NYC MapPLUTO Parcels, Split View & 3D Extractor ---
async function loadParcelsForCurrentView() {
  if (!state.map) return;
  const b = state.map.getBounds();
  const bbox = [b.getWest(), b.getSouth(), b.getEast(), b.getNorth()];
  const res = await fetchNycMapPlutoParcels(bbox, { limit: 45 });
  state.parcels = res.parcels;
  state.parcelsGeoJSON = res.geojson;
  state.parcelSourceLabel = res.sourceLabel;
  syncMapOverlays();
  if (res.ok && state.selectMode) {
    showToast("Loaded " + res.parcels.length + " real NYC MapPLUTO parcels — hover & click any parcel");
  }
}

function openSelectionInspector(entity) {
  if (!entity) return;
  state.selectedEntity = entity;
  const vol = computeVolumetricOwnership(entity, state.subsurfaceDepthM);
  el.selectTitle.textContent = entity.name || 'Selected Tilbit Volume';
  el.selectSourceBadge.textContent = 'Source: ' + (entity.sourceLabel || state.parcelSourceLabel);
  el.subsurfaceDepthSlider.value = String(state.subsurfaceDepthM);
  el.subsurfaceDepthVal.textContent = '-' + state.subsurfaceDepthM + ' m';

  el.selectMetaRow.replaceChildren();
  const chips = [];
  if (entity.bbl) chips.push('BBL: ' + entity.bbl);
  if (entity.owner) chips.push('Owner: ' + entity.owner);
  if (entity.numFloors) chips.push('Floors: ' + entity.numFloors);
  if (entity.zone && entity.zone !== '—') chips.push('Zone: ' + entity.zone);
  if (entity.yearBuilt) chips.push('Built: ' + entity.yearBuilt);
  chips.push('Morton-114: ' + (entity.morton114 || vol.mortonBounds.surface).slice(0, 18) + '…');
  chips.push('Airspace: FAA Excluded');
  for (const txt of chips) {
    const span = document.createElement("span");
    span.className = "meta-chip";
    span.textContent = txt;
    el.selectMetaRow.appendChild(span);
  }

  el.volMetrics.replaceChildren();
  const stats = [
    ['Footprint', Math.round(vol.footprintSqM).toLocaleString() + ' m²'],
    ['Gravity-Held Vol', Math.round(vol.gravityVolumeM3).toLocaleString() + ' m³'],
    ['Subsurface Vol', Math.round(vol.subsurfaceVolumeM3).toLocaleString() + ' m³'],
    ['Airspace', 'FAA Separate (Excluded)'],
  ];
  for (const [label, val] of stats) {
    const cell = document.createElement("div");
    cell.className = "metric-cell";
    const l = document.createElement("span"); l.className = "m-label"; l.textContent = label;
    const v = document.createElement("span"); v.className = "m-val"; v.textContent = val;
    cell.append(l, v);
    el.volMetrics.appendChild(cell);
  }

  el.selectModal.classList.remove("hidden");
  requestAnimationFrame(() => {
    renderPlanViewCanvas(el.selectPlanCanvas, entity, vol);
    renderDepthCrossSectionCanvas(el.selectDepthCanvas, vol);
    if (!el.extract3dWrap.classList.contains("hidden") && state.extracted3dViewer) {
      state.extracted3dViewer.setModel(entity, vol);
    }
  });
  if (state.machineView) refreshMachineView();
  scheduleShareUrlSync();
}

function findEntityById(entityId) {
  if (!entityId) return null;
  const p = state.parcels.find((x) => x.id === entityId);
  if (p) return p;
  const l = state.localHits.find((x) => x.id === entityId);
  if (l) return { ...l, groundM: l.z ?? 0, structureHeightM: 10, sourceLabel: 'Local in-browser scan (' + l.sourceType + ')' };
  const t = state.liveTwinSnapshot?.patches?.find((x) => x.id === entityId);
  if (t) return t;
  return null;
}

function toggleSelectMode(forceVal = null) {
  state.selectMode = forceVal !== null ? Boolean(forceVal) : !state.selectMode;
  el.btnSelectMode.classList.toggle("active", state.selectMode);
  el.btnSelectMode.setAttribute("aria-pressed", String(state.selectMode));
  if (state.map) {
    state.map.getCanvas().style.cursor = state.selectMode ? "crosshair" : "";
  }
  if (!state.selectMode) {
    el.hoverBadge.classList.add("hidden");
    state.map?.getSource("tilbit-parcels-hover")?.setData({ type: "FeatureCollection", features: [] });
  } else {
    loadParcelsForCurrentView();
    showToast("Select Mode ON — hover & click any parcel, feature, or local hit");
  }
  scheduleShareUrlSync();
}

// --- Local Folder & Photo Scanner (100% In-Browser) ---
function renderLocalScannerHits() {
  el.scannerHits.replaceChildren();
  const recent = state.localHits.slice(-80).reverse();
  for (const h of recent) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "scan-hit-row";
    btn.setAttribute("role", "listitem");
    const left = document.createElement("span");
    left.textContent = "[" + h.sourceType + "] " + h.name;
    const right = document.createElement("span");
    right.style.color = "#38bdf8";
    right.style.fontFamily = "ui-monospace, monospace";
    right.textContent = h.morton114.slice(0, 14) + "…";
    btn.append(left, right);
    btn.addEventListener("click", () => {
      el.scannerModal.classList.add("hidden");
      placePinA(h.lon, h.lat, {
        name: h.name,
        aglM: 0,
        fly: true,
        camera: { zoom: 16.2, pitch: 60 },
      });
    });
    el.scannerHits.appendChild(btn);
  }
}

async function runLocalFolderScan(mode, payload) {
  if (state.scanAbortController) state.scanAbortController.abort();
  state.scanAbortController = new AbortController();
  el.btnScanStop.classList.remove("hidden");
  const onHit = (hit, stats) => {
    state.localHits.push(hit);
    if (stats.hitsFound === 1 || stats.hitsFound % 8 === 0) {
      renderLocalScannerHits();
      syncMapOverlays();
    }
  };
  const onProgress = (stats) => {
    el.scannerStatus.textContent =
      "Scanned " + stats.filesScanned + " files · " + stats.photosMatched + " geotagged photos · " +
      stats.spatialFilesMatched + " spatial files · " + stats.hitsFound + " Tilbit hits" +
      (stats.done ? " (Done — 0 bytes uploaded)" : "");
  };
  try {
    const res = mode === "dir"
      ? await scanDirectoryHandle(payload, { onHit, onProgress, signal: state.scanAbortController.signal })
      : await scanFileList(payload, { onHit, onProgress, signal: state.scanAbortController.signal });
    renderLocalScannerHits();
    syncMapOverlays();
    if (res.hits.length > 0) {
      const first = res.hits[0];
      placePinA(first.lon, first.lat, { name: first.name, aglM: 0, fly: true, camera: { zoom: 14.5, pitch: 58 } });
      showToast("Discovered " + res.hits.length + " local 3D hits (0 bytes uploaded)");
    } else {
      showToast("No geotagged photos or spatial files found in that folder");
    }
  } catch (err) {
    if (err?.name !== "AbortError") showToast("Folder scan canceled or unavailable");
  } finally {
    el.btnScanStop.classList.add("hidden");
    state.scanAbortController = null;
  }
}

// --- Live Twin (DEMO REPLAY) ---
const liveTwin = new LiveTwinDemoStream({
  onUpdate: (snap) => {
    state.liveTwinSnapshot = snap;
    if (snap.running && snap.latest) {
      el.twinBannerText.textContent =
        LIVE_TWIN_DEMO_BANNER + " · Latest: " + snap.latest.name + " (" + snap.latest.morton114.slice(0, 12) + "…)";
    }
    syncMapOverlays();
  },
});

function toggleLiveTwin(forceVal = null) {
  const next = forceVal !== null ? Boolean(forceVal) : !state.liveTwinActive;
  state.liveTwinActive = next;
  el.btnLiveTwin.classList.toggle("active", next);
  el.btnLiveTwin.setAttribute("aria-pressed", String(next));
  el.twinBanner.classList.toggle("hidden", !next);
  if (next) {
    liveTwin.setWorld(state.activeWorld || "manhattan_xray");
    liveTwin.start();
    showToast("Live Twin DEMO REPLAY started (simulated stream, no live robots)");
  } else {
    liveTwin.stop();
    liveTwin.reset();
    state.liveTwinSnapshot = null;
    syncMapOverlays();
  }
  scheduleShareUrlSync();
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

  // Selection Mode & Split View / 3D Extractor
  el.btnSelectMode.addEventListener("click", () => toggleSelectMode());
  el.btnSelectClose.addEventListener("click", () => el.selectModal.classList.add("hidden"));
  el.subsurfaceDepthSlider.addEventListener("input", () => {
    state.subsurfaceDepthM = Number(el.subsurfaceDepthSlider.value);
    if (state.selectedEntity) openSelectionInspector(state.selectedEntity);
  });
  el.btnExtract3d.addEventListener("click", () => {
    el.extract3dWrap.classList.toggle("hidden");
    if (!el.extract3dWrap.classList.contains("hidden")) {
      if (!state.extracted3dViewer) {
        state.extracted3dViewer = new Extracted3DModelViewer(el.select3dCanvas);
      }
      if (state.selectedEntity) {
        const vol = computeVolumetricOwnership(state.selectedEntity, state.subsurfaceDepthM);
        state.extracted3dViewer.setModel(state.selectedEntity, vol);
      }
    }
  });
  el.chkFaaGhost.addEventListener("change", () => {
    state.extracted3dViewer?.setShowFaaGhost(el.chkFaaGhost.checked);
  });
  el.btnExportVolume.addEventListener("click", () => {
    if (!state.selectedEntity) return;
    const vol = computeVolumetricOwnership(state.selectedEntity, state.subsurfaceDepthM);
    downloadBlob("tilbit-volumetric-model.json", JSON.stringify({ entity: state.selectedEntity, volumetricOwnership: vol }, null, 2), "application/json");
    showToast("Exported Tilbit 3D volumetric model JSON");
  });

  // Local Folder & Photo Scanner
  if (el.scannerConsent) el.scannerConsent.textContent = LOCAL_SCANNER_CONSENT_COPY;
  el.btnScanFolder.addEventListener("click", () => el.scannerModal.classList.remove("hidden"));
  el.btnScannerClose.addEventListener("click", () => el.scannerModal.classList.add("hidden"));
  el.btnPickFolder.addEventListener("click", async () => {
    if (supportsDirectoryPicker()) {
      try {
        const dirHandle = await globalThis.showDirectoryPicker({ mode: "read" });
        await runLocalFolderScan("dir", dirHandle);
        return;
      } catch (err) {
        if (err?.name === "AbortError") return;
      }
    }
    el.folderFallbackInput.click();
  });
  el.folderFallbackInput.addEventListener("change", () => {
    if (el.folderFallbackInput.files?.length) {
      runLocalFolderScan("filelist", el.folderFallbackInput.files);
    }
    el.folderFallbackInput.value = "";
  });
  el.btnScanStop.addEventListener("click", () => state.scanAbortController?.abort());
  el.btnScanClear.addEventListener("click", () => {
    state.localHits = [];
    renderLocalScannerHits();
    syncMapOverlays();
    el.scannerStatus.textContent = "Cleared local hits.";
  });

  // Live Twin (DEMO REPLAY)
  el.btnLiveTwin.addEventListener("click", () => toggleLiveTwin());
  el.btnTwinStop.addEventListener("click", () => toggleLiveTwin(false));

  // Machines panel copy buttons
  el.btnCopyCurl?.addEventListener("click", () => copyText(el.machineCurl.textContent, "Copied Worker curl call"));
  el.btnCopyMcpCall?.addEventListener("click", () => copyText(el.machineMcpCall.textContent, "Copied MCP tool call JSON"));
  el.btnCopyEnvelope?.addEventListener("click", () => copyText(el.machineJson.textContent, "Copied tilbit.envelope/v1 JSON"));

  // Copy & Share
  el.btnCopyMorton.addEventListener("click", () => {
    if (state.pinA.addr) copyText(state.pinA.addr.morton114, "Copied 114-bit Morton address");
  });
  el.btnCopyMcp.addEventListener("click", () => {
    copyText(el.mcpUrl.textContent.trim(), "Copied Remote MCP endpoint");
  });
  el.btnShareLink.addEventListener("click", () => {
    const hash = buildCurrentShareHash();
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
    state.activeWorld = shared.world || null;
    state.activeDemo = shared.demo || null;
    state.depthSlice = shared.slice || "all";
    state.subsurfaceDepthM = shared.subdepth || 30;
    syncActiveSwitcherButtons();
    for (const p of el.slicePills) p.classList.toggle("active", p.dataset.slice === state.depthSlice);
    if (shared.tab === "machine") el.tabMachine.click();
    if (shared.select) setTimeout(() => toggleSelectMode(true), 400);
    if (shared.twin) setTimeout(() => toggleLiveTwin(true), 500);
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

    map.on("mousemove", (e) => {
      if (!state.selectMode || !state.mapReady) return;
      const hits = map.queryRenderedFeatures(e.point, {
        layers: ["tilbit-parcels-extrusion", "tilbit-parcels-fill", "tilbit-local-hits-circles", "tilbit-twin-fill", "tilbit-pin-circles"],
      });
      if (!hits.length) {
        el.hoverBadge.classList.add("hidden");
        map.getSource("tilbit-parcels-hover")?.setData({ type: "FeatureCollection", features: [] });
        return;
      }
      const top = hits[0];
      const props = top.properties || {};
      el.hoverBadge.textContent = (props.name || "Tilbit Feature") + (props.morton114 ? " · " + String(props.morton114).slice(0, 14) + "…" : "");
      el.hoverBadge.style.left = Math.min(window.innerWidth - 290, e.originalEvent.clientX + 14) + "px";
      el.hoverBadge.style.top = Math.max(10, e.originalEvent.clientY - 32) + "px";
      el.hoverBadge.classList.remove("hidden");
      if (top.geometry?.type === "Polygon" || top.geometry?.type === "MultiPolygon") {
        map.getSource("tilbit-parcels-hover")?.setData({ type: "FeatureCollection", features: [{ type: "Feature", geometry: top.geometry, properties: {} }] });
      }
    });

    map.on("click", (e) => {
      const { lng, lat } = e.lngLat;
      if (state.selectMode && state.mapReady) {
        const hits = map.queryRenderedFeatures(e.point, {
          layers: ["tilbit-parcels-extrusion", "tilbit-parcels-fill", "tilbit-local-hits-circles", "tilbit-twin-fill"],
        });
        const entity = hits.length ? findEntityById(hits[0].properties?.entityId) : null;
        if (entity) {
          openSelectionInspector(entity);
          return;
        }
        const fallbackAddr = buildTilbitAddress(lng, lat, state.pinA.groundM, 0);
        openSelectionInspector({
          id: "spot-" + fallbackAddr.morton114.slice(0, 12),
          kind: "footprint_fallback",
          name: "Selected 3D Footprint (" + lat.toFixed(5) + ", " + lng.toFixed(5) + ")",
          lon: lng,
          lat,
          groundM: state.pinA.groundM,
          structureHeightM: Math.max(12, Math.max(0, state.pinA.aglM)),
          morton114: fallbackAddr.morton114,
          sourceLabel: state.parcelSourceLabel + " (no parcel polygon at click — using 20m×20m footprint)",
        });
        return;
      }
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
      scheduleShareUrlSync();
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


// --- Stage 1: "Step Into Your Photo" Client-Side Reference Lens ---
(function initStepIntoPhoto() {
  const btnOpen = document.getElementById("btn-step-photo");
  const panel = document.getElementById("photo-pose-panel");
  const btnClose = document.getElementById("btn-photo-close");
  const fileInput = document.getElementById("photo-file-input");
  const btnSample = document.getElementById("btn-photo-sample");
  const statusEl = document.getElementById("photo-status");
  const resultsEl = document.getElementById("photo-results");
  const thumbEl = document.getElementById("photo-thumb");
  const exifMetaEl = document.getElementById("photo-exif-meta");
  const headingWarnEl = document.getElementById("photo-heading-warn");
  const uriEl = document.getElementById("photo-tilbit-uri");
  const inspectorEl = document.getElementById("photo-inspector");
  const btnCopyApi = document.getElementById("btn-photo-copy-api");
  const btnReset = document.getElementById("btn-photo-reset");
  const overlayWrap = document.getElementById("photo-silhouette-overlay");
  const overlayImg = document.getElementById("photo-silhouette-img");
  const slBearing = document.getElementById("photo-sl-bearing");
  const slPitch = document.getElementById("photo-sl-pitch");
  const slAgl = document.getElementById("photo-sl-agl");
  const slNs = document.getElementById("photo-sl-ns");
  const slEw = document.getElementById("photo-sl-ew");
  const slOpacity = document.getElementById("photo-sl-opacity");
  const valBearing = document.getElementById("photo-val-bearing");
  const valPitch = document.getElementById("photo-val-pitch");
  const valAgl = document.getElementById("photo-val-agl");
  const valNs = document.getElementById("photo-val-ns");
  const valEw = document.getElementById("photo-val-ew");
  const valOpacity = document.getElementById("photo-val-opacity");
  if (!btnOpen || !panel) return;

  let basePose = null;
  let currentUri = "";
  let currentObjectUrl = null;

  function renderUncertaintyRing(lon, lat, radiusM) {
    const map = state.map;
    if (!map || !map.isStyleLoaded || !map.isStyleLoaded()) return;
    const fc = buildUncertaintyRingGeoJSON(lon, lat, radiusM);
    if (map.getSource("photo-uncertainty-src")) {
      map.getSource("photo-uncertainty-src").setData(fc);
    } else {
      map.addSource("photo-uncertainty-src", { type: "geojson", data: fc });
      map.addLayer({
        id: "photo-uncertainty-fill",
        type: "fill",
        source: "photo-uncertainty-src",
        filter: ["==", ["geometry-type"], "Polygon"],
        paint: { "fill-color": "#38bdf8", "fill-opacity": 0.18 },
      });
      map.addLayer({
        id: "photo-uncertainty-line",
        type: "line",
        source: "photo-uncertainty-src",
        filter: ["==", ["geometry-type"], "Polygon"],
        paint: { "line-color": "#38bdf8", "line-width": 2, "line-dasharray": [2, 2] },
      });
    }
  }

  function clearUncertaintyRing() {
    const map = state.map;
    if (!map || !map.getSource) return;
    if (map.getSource("photo-uncertainty-src")) {
      map.getSource("photo-uncertainty-src").setData({ type: "FeatureCollection", features: [] });
    }
  }

  function syncPoseFromSliders(fly = false) {
    if (!basePose) return;
    const snapped = applyPoseSnapOffset(basePose, {
      bearingDeg: Number(slBearing.value),
      pitchDeg: Number(slPitch.value),
      aglM: Number(slAgl.value),
      northM: Number(slNs.value),
      eastM: Number(slEw.value),
    });
    currentUri = snapped.tilbitUri;
    valBearing.textContent = snapped.bearingDeg + "°";
    valPitch.textContent = snapped.pitchDeg + "°";
    valAgl.textContent = snapped.aglM + " m";
    valNs.textContent = Number(slNs.value).toFixed(1) + " m";
    valEw.textContent = Number(slEw.value).toFixed(1) + " m";
    const op = Number(slOpacity.value);
    valOpacity.textContent = op + "%";
    if (overlayWrap && overlayImg) {
      overlayWrap.classList.toggle("hidden", op <= 0 || !overlayImg.src);
      overlayImg.style.opacity = String(op / 100);
    }
    uriEl.textContent = currentUri;
    inspectorEl.textContent =
      "Frame 0 Anchor: " + snapped.latDeg.toFixed(6) + ", " + snapped.lonDeg.toFixed(6) +
      " · Abs H: " + snapped.absHM.toFixed(1) + " m\n" +
      "Uncertainty Ring: ±" + snapped.uncertaintyRadiusM.toFixed(1) + " m (EXIF GPS ±" + basePose.uncertaintyRadiusM.toFixed(1) + " m)\n" +
      "Layers at Spot: Subsurface (-30 m parcel core) · Surface · Linked Frames (0@v1)";

    renderUncertaintyRing(basePose.lonDeg, basePose.latDeg, basePose.uncertaintyRadiusM);
    if (state.map) {
      const cam = {
        center: [snapped.lonDeg, snapped.latDeg],
        zoom: 17.5,
        bearing: snapped.bearingDeg,
        pitch: snapped.pitchDeg,
      };
      if (fly) state.map.flyTo({ ...cam, duration: 1100 });
      else state.map.jumpTo(cam);
    }
  }

  // Trust gate: DJI drone photos store heading in XMP (GimbalYawDegree), not GPSImgDirection.
  function applyDjiHeadingFallback(parsed, buf) {
    if (!parsed || !parsed.ok || !parsed.headingMissing) return;
    const yaw = parseDjiXmpGimbalYaw(buf);
    if (yaw === null) return;
    parsed.headingDeg = yaw;
    parsed.headingMissing = false;
    parsed.headingSource = "dji_xmp_gimbal_yaw";
  }

  function loadParsedPhoto(parsed, label, imgUrl) {
    if (!parsed.ok) {
      statusEl.textContent = parsed.error;
      resultsEl.classList.add("hidden");
      return;
    }
    basePose = parsed;
    statusEl.textContent = "Loaded locally (" + label + ") · 0 bytes uploaded.";
    resultsEl.classList.remove("hidden");
    if (imgUrl) {
      thumbEl.src = imgUrl;
      thumbEl.classList.remove("hidden");
      overlayImg.src = imgUrl;
    } else {
      thumbEl.classList.add("hidden");
      overlayImg.removeAttribute("src");
    }
    exifMetaEl.textContent =
      "GPS: " + parsed.latDeg.toFixed(6) + ", " + parsed.lonDeg.toFixed(6) + "\n" +
      "Altitude: " + (parsed.altitudeM !== null ? parsed.altitudeM + " m" : "Ground (0 m)") +
      " · Heading: " + (parsed.headingDeg !== null ? parsed.headingDeg + "°" + (parsed.headingSource === "dji_xmp_gimbal_yaw" ? " (DJI gimbal yaw)" : (parsed.headingRef === "M" ? " magnetic" : "")) : "Missing") + "\n" +
      "Captured: " + (parsed.dateTimeOriginal || "Unknown") +
      (parsed.focalLengthMm ? " · " + parsed.focalLengthMm + "mm" : "");
    headingWarnEl.classList.toggle("hidden", !parsed.headingMissing);
    slBearing.value = String(Math.round(parsed.headingDeg ?? 0));
    slPitch.value = "65";
    slAgl.value = "1.7";
    slNs.value = "0";
    slEw.value = "0";
    slOpacity.value = "0";
    syncPoseFromSliders(true);
  }

  btnOpen.addEventListener("click", () => panel.classList.toggle("hidden"));
  btnClose.addEventListener("click", () => {
    panel.classList.add("hidden");
    if (overlayWrap) overlayWrap.classList.add("hidden");
    clearUncertaintyRing();
  });
  fileInput.addEventListener("change", async (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    if (currentObjectUrl) URL.revokeObjectURL(currentObjectUrl);
    currentObjectUrl = URL.createObjectURL(file);
    const buf = await file.arrayBuffer();
    const parsed = parsePhotoExif(buf);
    applyDjiHeadingFallback(parsed, buf);
    loadParsedPhoto(parsed, file.name, currentObjectUrl);
  });
  btnSample.addEventListener("click", () => {
    const buf = buildSampleExifJpegBuffer({
      latDeg: 40.7116,
      lonDeg: -74.0138,
      altitudeM: 12.5,
      headingDeg: 18.0,
      focalLengthMm: 26.0,
      dateTimeOriginal: "2026:10:14 15:42:10",
    });
    const parsed = parsePhotoExif(buf);
    loadParsedPhoto(parsed, "Sample EXIF — Lower Manhattan / One WTC Viewpoint", null);
  });
  for (const sl of [slBearing, slPitch, slAgl, slNs, slEw, slOpacity]) {
    sl.addEventListener("input", () => syncPoseFromSliders(false));
  }
  btnReset.addEventListener("click", () => {
    if (!basePose) return;
    slBearing.value = String(Math.round(basePose.headingDeg ?? 0));
    slPitch.value = "65";
    slAgl.value = "1.7";
    slNs.value = "0";
    slEw.value = "0";
    slOpacity.value = "0";
    syncPoseFromSliders(true);
  });
  btnCopyApi.addEventListener("click", async () => {
    if (!currentUri) return;
    const cmds = buildPhotoApiAndMcpCalls(currentUri);
    try {
      await navigator.clipboard.writeText(cmds.combined);
      showToast("Copied Tilbit /resolve + /mcp call for this photo!");
    } catch {
      showToast("URI ready: " + currentUri);
    }
  });
})();

// --- Stage 1L: Free public launch landing card (hero = Step Into Your Photo) ---
(function initLaunchLanding() {
  const card = document.getElementById("launch-landing");
  if (!card) return;
  const hide = () => card.classList.add("hidden");
  if (window.location.hash && window.location.hash.length > 1) hide(); // shared views open straight to the map
  const closeBtn = document.getElementById("btn-launch-close");
  const explore = document.getElementById("btn-launch-explore");
  const sample = document.getElementById("btn-launch-sample");
  const pick = document.getElementById("btn-launch-pick");
  if (closeBtn) closeBtn.addEventListener("click", hide);
  if (explore) explore.addEventListener("click", hide);
  if (sample) sample.addEventListener("click", () => {
    hide();
    const panel = document.getElementById("photo-pose-panel");
    if (panel) panel.classList.remove("hidden");
    const b = document.getElementById("btn-photo-sample");
    if (b) b.click();
  });
  if (pick) pick.addEventListener("click", () => {
    hide();
    const panel = document.getElementById("photo-pose-panel");
    if (panel) panel.classList.remove("hidden");
    const f = document.getElementById("photo-file-input");
    if (f) f.click();
  });
})();
