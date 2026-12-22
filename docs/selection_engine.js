// Tilbit Selection Mode, Split View (Plan + Depth Core), Volumetric Ownership & 3D Model Extractor
// Real public NYC MapPLUTO parcel polygons (ArcGIS FeatureServer, CORS *, no key);
// outside NYC or if unreachable, falls back cleanly to building footprints / loaded features and labels the source in UI.

import { buildTilbitAddress, polygonAreaSqM } from "./tilbit_math.js";

export const NYC_MAPPLUTO_ENDPOINT =
  "https://services5.arcgis.com/GfwWNkhOj9bNBqoJ/arcgis/rest/services/MAPPLUTO/FeatureServer/0/query";

export const FAA_CLASS_B_FLOOR_M = 213.36;
export const FAA_CLASS_B_CEILING_M = 2133.6;
export const FLOOR_HEIGHT_M = 3.8;

export function computeVolumetricOwnership(entity, subsurfaceDepthM = 30) {
  const depthM = Math.max(5, Math.min(200, Math.abs(Number(subsurfaceDepthM) || 30)));
  const groundM = Number.isFinite(entity.groundM) ? entity.groundM : 0;
  const ring = entity.ring || null;

  let footprintSqM = 0;
  if (ring && ring.length >= 3) {
    footprintSqM = polygonAreaSqM(ring);
  } else if (Number.isFinite(entity.lotAreaSqFt) && entity.lotAreaSqFt > 0) {
    footprintSqM = entity.lotAreaSqFt * 0.09290304;
  } else {
    footprintSqM = 400;
  }

  const structureHeightM = Number.isFinite(entity.structureHeightM)
    ? Math.max(0, entity.structureHeightM)
    : Number.isFinite(entity.numFloors) && entity.numFloors > 0
      ? Number((entity.numFloors * FLOOR_HEIGHT_M).toFixed(1))
      : 12;

  const gravityVolumeM3 = footprintSqM * structureHeightM;
  const subsurfaceVolumeM3 = footprintSqM * depthM;
  const totalOwnedVolumeM3 = gravityVolumeM3 + subsurfaceVolumeM3;
  const lon = entity.lon;
  const lat = entity.lat;

  const addrSubsurfaceBottom = buildTilbitAddress(lon, lat, groundM, -depthM);
  const addrSurface = buildTilbitAddress(lon, lat, groundM, 0);
  const addrStructureTop = buildTilbitAddress(lon, lat, groundM, structureHeightM);
  const addrFaaFloor = buildTilbitAddress(lon, lat, groundM, Math.max(structureHeightM + 10, FAA_CLASS_B_FLOOR_M));

  return {
    entityId: entity.id,
    name: entity.name,
    sourceLabel: entity.sourceLabel || "Building footprint / feature",
    lon,
    lat,
    groundM,
    footprintSqM: Number(footprintSqM.toFixed(1)),
    footprintSqFt: Number((footprintSqM / 0.09290304).toFixed(0)),
    structureHeightM: Number(structureHeightM.toFixed(1)),
    subsurfaceDepthM: depthM,
    gravityVolumeM3: Number(gravityVolumeM3.toFixed(1)),
    subsurfaceVolumeM3: Number(subsurfaceVolumeM3.toFixed(1)),
    totalOwnedVolumeM3: Number(totalOwnedVolumeM3.toFixed(1)),
    airspaceExcluded: true,
    airspaceLabel: "FAA Airspace (Separate · Excluded from Parcel Ownership)",
    strata: [
      {
        id: "faa_airspace",
        label: "FAA Controlled Airspace (Excluded)",
        band: "airspace_excluded",
        topM: Math.max(structureHeightM + 80, FAA_CLASS_B_FLOOR_M + 60),
        bottomM: structureHeightM,
        owned: false,
        color: "#6366f1",
        morton114: addrFaaFloor.morton114,
        note: "Public navigable airspace — NOT part of parcel ownership",
      },
      {
        id: "gravity_held",
        label: "Gravity-Held Structure / Surface Improvements",
        band: "gravity_held",
        topM: structureHeightM,
        bottomM: 0,
        owned: true,
        color: "#0ea5e9",
        morton114: addrStructureTop.morton114,
        note: "0 m to +" + structureHeightM.toFixed(1) + " m AGL (" + Math.round(gravityVolumeM3).toLocaleString() + " m³)",
      },
      {
        id: "surface_datum",
        label: "Parcel Surface Boundary (0 m AGL)",
        band: "surface",
        topM: 0,
        bottomM: 0,
        owned: true,
        color: "#10b981",
        morton114: addrSurface.morton114,
        note: "Footprint " + Math.round(footprintSqM).toLocaleString() + " m² · Ground " + groundM.toFixed(1) + " m ASL",
      },
      {
        id: "subsurface_owned",
        label: "Subsurface Volume (0 m to -" + depthM + " m)",
        band: "subsurface",
        topM: 0,
        bottomM: -depthM,
        owned: true,
        color: "#f59e0b",
        morton114: addrSubsurfaceBottom.morton114,
        note: "Foundation / mineral / utility corridor (" + Math.round(subsurfaceVolumeM3).toLocaleString() + " m³)",
      },
    ],
    mortonBounds: {
      bottom: addrSubsurfaceBottom.morton114,
      surface: addrSurface.morton114,
      top: addrStructureTop.morton114,
    },
  };
}

function ringCentroid(ring) {
  if (!ring || !ring.length) return [0, 0];
  let sx = 0, sy = 0;
  for (const pt of ring) { sx += pt[0]; sy += pt[1]; }
  return [sx / ring.length, sy / ring.length];
}

export async function fetchNycMapPlutoParcels(bbox, { limit = 40, timeoutMs = 8000 } = {}) {
  const [west, south, east, north] = bbox;
  if (east < -74.3 || west > -73.65 || north < 40.45 || south > 40.95) {
    return {
      ok: false,
      sourceLabel: "Building footprints & loaded features (NYC MapPLUTO only covers NYC)",
      parcels: [],
      geojson: { type: "FeatureCollection", features: [] },
    };
  }
  const params = new URLSearchParams({
    where: "1=1",
    geometry: [west, south, east, north].join(","),
    geometryType: "esriGeometryEnvelope",
    inSR: "4326",
    spatialRel: "esriSpatialRelIntersects",
    outFields: "BBL,Address,OwnerName,BldgClass,NumFloors,LotArea,BldgArea,YearBuilt,ZoneDist1",
    outSR: "4326",
    f: "geojson",
    resultRecordCount: String(limit),
  });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(NYC_MAPPLUTO_ENDPOINT + "?" + params.toString(), { signal: controller.signal });
    if (!resp.ok) throw new Error("MapPLUTO HTTP " + resp.status);
    const gj = await resp.json();
    const rawFeatures = Array.isArray(gj?.features) ? gj.features : [];
    const parcels = [];
    const outFeatures = [];
    for (let i = 0; i < rawFeatures.length; i++) {
      const f = rawFeatures[i];
      const geom = f.geometry;
      if (!geom) continue;
      let ring = null;
      if (geom.type === "Polygon" && Array.isArray(geom.coordinates?.[0])) ring = geom.coordinates[0];
      else if (geom.type === "MultiPolygon" && Array.isArray(geom.coordinates?.[0]?.[0])) ring = geom.coordinates[0][0];
      if (!ring || ring.length < 3) continue;
      const p = f.properties || {};
      const [lon, lat] = ringCentroid(ring);
      const floors = Number(p.NumFloors) || 0;
      const heightM = floors > 0 ? Number((floors * FLOOR_HEIGHT_M).toFixed(1)) : 14;
      const bbl = String(p.BBL || "parcel-" + i);
      const addr = buildTilbitAddress(lon, lat, 3.0, 0);
      const entity = {
        id: "pluto-" + bbl,
        kind: "parcel",
        bbl,
        name: p.Address ? String(p.Address).trim() : "NYC Parcel BBL " + bbl,
        owner: p.OwnerName ? String(p.OwnerName).trim() : "Public / Unlisted",
        bldgClass: p.BldgClass || "—",
        numFloors: floors,
        lotAreaSqFt: Number(p.LotArea) || 0,
        bldgAreaSqFt: Number(p.BldgArea) || 0,
        yearBuilt: Number(p.YearBuilt) || null,
        zone: p.ZoneDist1 || "—",
        lon, lat, groundM: 3.0, structureHeightM: heightM, ring,
        morton114: addr.morton114,
        sourceLabel: "NYC Dept. of City Planning MapPLUTO (Live Public ArcGIS)",
      };
      parcels.push(entity);
      outFeatures.push({
        type: "Feature",
        id: i + 1,
        geometry: geom,
        properties: {
          entityId: entity.id, bbl: entity.bbl, name: entity.name, owner: entity.owner,
          heightM: entity.structureHeightM, numFloors: entity.numFloors, morton114: entity.morton114,
        },
      });
    }
    return {
      ok: parcels.length > 0,
      sourceLabel: "NYC Dept. of City Planning MapPLUTO (Live Public ArcGIS)",
      parcels,
      geojson: { type: "FeatureCollection", features: outFeatures },
    };
  } catch (_err) {
    return {
      ok: false,
      sourceLabel: "Building footprints & loaded features (NYC MapPLUTO unreachable)",
      parcels: [],
      geojson: { type: "FeatureCollection", features: [] },
    };
  } finally {
    clearTimeout(timer);
  }
}

export function renderPlanViewCanvas(canvas, entity, vol) {
  if (!canvas) return;
  const dpr = Math.min(globalThis.devicePixelRatio || 1, 2);
  const w = canvas.clientWidth || 300;
  const h = canvas.clientHeight || 220;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = "#0b1322";
  ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = "rgba(56, 189, 248, 0.12)";
  ctx.lineWidth = 1;
  for (let gx = 0; gx < w; gx += 28) { ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, h); ctx.stroke(); }
  for (let gy = 0; gy < h; gy += 28) { ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(w, gy); ctx.stroke(); }
  const ring = entity.ring && entity.ring.length >= 3 ? entity.ring : [
    [entity.lon - 0.00018, entity.lat - 0.00014],
    [entity.lon + 0.00018, entity.lat - 0.00014],
    [entity.lon + 0.00018, entity.lat + 0.00014],
    [entity.lon - 0.00018, entity.lat + 0.00014],
    [entity.lon - 0.00018, entity.lat - 0.00014],
  ];
  let minLon = Infinity, maxLon = -Infinity, minLat = Infinity, maxLat = -Infinity;
  for (const [x, y] of ring) {
    if (x < minLon) minLon = x; if (x > maxLon) maxLon = x;
    if (y < minLat) minLat = y; if (y > maxLat) maxLat = y;
  }
  const cosLat = Math.cos((entity.lat * Math.PI) / 180);
  const spanX = Math.max((maxLon - minLon) * cosLat, 1e-6);
  const spanY = Math.max(maxLat - minLat, 1e-6);
  const pad = 34;
  const scale = Math.min((w - pad * 2) / spanX, (h - pad * 2) / spanY);
  const midLon = (minLon + maxLon) / 2;
  const midLat = (minLat + maxLat) / 2;
  const toPx = (lon, lat) => ({ x: w / 2 + (lon - midLon) * cosLat * scale, y: h / 2 - (lat - midLat) * scale });
  ctx.beginPath();
  ring.forEach(([lon, lat], idx) => { const pt = toPx(lon, lat); if (idx === 0) ctx.moveTo(pt.x, pt.y); else ctx.lineTo(pt.x, pt.y); });
  ctx.closePath();
  ctx.fillStyle = "rgba(16, 185, 129, 0.24)";
  ctx.fill();
  ctx.strokeStyle = "#34d399";
  ctx.lineWidth = 2;
  ctx.stroke();
  const c = toPx(entity.lon, entity.lat);
  ctx.fillStyle = "#38bdf8";
  ctx.beginPath(); ctx.arc(c.x, c.y, 5, 0, Math.PI * 2); ctx.fill();
  ctx.strokeStyle = "#ffffff"; ctx.lineWidth = 1.5; ctx.stroke();
  ctx.fillStyle = "#94a3b8";
  ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
  ctx.fillText("PLAN VIEW (HORIZONTAL)", 10, 16);
  ctx.fillStyle = "#34d399";
  ctx.fillText("N ↑", w - 30, 16);
  ctx.fillStyle = "#cbd5e1";
  ctx.fillText("Footprint: " + Math.round(vol.footprintSqM).toLocaleString() + " m² (" + vol.footprintSqFt.toLocaleString() + " sq ft)", 10, h - 22);
  ctx.fillStyle = "#38bdf8";
  ctx.fillText("Surface Morton: " + vol.mortonBounds.surface.slice(0, 18) + "…", 10, h - 8);
}

export function renderDepthCrossSectionCanvas(canvas, vol) {
  if (!canvas) return;
  const dpr = Math.min(globalThis.devicePixelRatio || 1, 2);
  const w = canvas.clientWidth || 300;
  const h = canvas.clientHeight || 220;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = "#0b1322";
  ctx.fillRect(0, 0, w, h);
  const topElev = Math.max(vol.structureHeightM + 65, 90);
  const botElev = -Math.max(vol.subsurfaceDepthM + 15, 45);
  const span = topElev - botElev;
  const padTop = 24, padBot = 24;
  const mapY = (m) => padTop + ((topElev - m) / span) * (h - padTop - padBot);
  const colX = 48, colW = w - 64;
  const yTop = mapY(topElev), yRoof = mapY(vol.structureHeightM), yGround = mapY(0), ySub = mapY(-vol.subsurfaceDepthM);
  ctx.fillStyle = "rgba(99, 102, 241, 0.14)";
  ctx.fillRect(colX, yTop, colW, Math.max(4, yRoof - yTop));
  ctx.strokeStyle = "rgba(129, 140, 248, 0.45)";
  ctx.setLineDash([4, 4]);
  ctx.strokeRect(colX, yTop, colW, Math.max(4, yRoof - yTop));
  ctx.setLineDash([]);
  ctx.fillStyle = "#a5b4fc";
  ctx.font = "600 10px system-ui, -apple-system, sans-serif";
  ctx.fillText("FAA AIRSPACE (SEPARATE · EXCLUDED)", colX + 8, yTop + 14);
  ctx.fillStyle = "rgba(14, 165, 233, 0.30)";
  ctx.fillRect(colX + 18, yRoof, colW - 36, Math.max(4, yGround - yRoof));
  ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 1.6;
  ctx.strokeRect(colX + 18, yRoof, colW - 36, Math.max(4, yGround - yRoof));
  ctx.fillStyle = "#e0f2fe";
  ctx.fillText("Gravity-Held +" + vol.structureHeightM.toFixed(0) + "m", colX + 24, Math.min(yGround - 5, yRoof + 14));
  ctx.strokeStyle = "#10b981"; ctx.lineWidth = 2.2;
  ctx.beginPath(); ctx.moveTo(10, yGround); ctx.lineTo(w - 10, yGround); ctx.stroke();
  ctx.fillStyle = "rgba(245, 158, 11, 0.25)";
  ctx.fillRect(colX, yGround, colW, Math.max(6, ySub - yGround));
  ctx.strokeStyle = "#f59e0b"; ctx.lineWidth = 1.6;
  ctx.strokeRect(colX, yGround, colW, Math.max(6, ySub - yGround));
  ctx.fillStyle = "#fde68a";
  ctx.fillText("Owned Subsurface (0 to -" + vol.subsurfaceDepthM + "m)", colX + 8, Math.min(ySub - 5, yGround + 15));
  ctx.fillStyle = "#94a3b8";
  ctx.font = "600 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
  ctx.fillText("+" + vol.structureHeightM.toFixed(0) + "m", 6, yRoof + 3);
  ctx.fillStyle = "#34d399"; ctx.fillText("0m", 12, yGround + 3);
  ctx.fillStyle = "#fbbf24"; ctx.fillText("-" + vol.subsurfaceDepthM + "m", 6, ySub + 3);
  ctx.fillStyle = "#94a3b8"; ctx.fillText("DEPTH / CORE CROSS-SECTION", 10, 15);
  ctx.fillStyle = "#cbd5e1";
  ctx.fillText("Owned Vol: " + Math.round(vol.totalOwnedVolumeM3).toLocaleString() + " m³ · Airspace excluded", 10, h - 7);
}

export class Extracted3DModelViewer {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.yaw = -0.65; this.pitch = 0.48; this.zoom = 1.05;
    this.showFaaGhost = true; this.entity = null; this.vol = null;
    this.dragging = false; this.lastX = 0; this.lastY = 0;
    this._bindEvents();
  }
  _bindEvents() {
    this.canvas.addEventListener("pointerdown", (e) => {
      this.dragging = true; this.lastX = e.clientX; this.lastY = e.clientY;
      this.canvas.setPointerCapture(e.pointerId);
    });
    this.canvas.addEventListener("pointermove", (e) => {
      if (!this.dragging) return;
      const dx = e.clientX - this.lastX, dy = e.clientY - this.lastY;
      this.lastX = e.clientX; this.lastY = e.clientY;
      this.yaw += dx * 0.012;
      this.pitch = Math.max(-1.2, Math.min(1.25, this.pitch + dy * 0.01));
      this.render();
    });
    const endDrag = () => { this.dragging = false; };
    this.canvas.addEventListener("pointerup", endDrag);
    this.canvas.addEventListener("pointercancel", endDrag);
    this.canvas.addEventListener("wheel", (e) => {
      e.preventDefault();
      this.zoom = Math.max(0.5, Math.min(2.8, this.zoom * (e.deltaY > 0 ? 0.92 : 1.08)));
      this.render();
    }, { passive: false });
  }
  setModel(entity, vol) { this.entity = entity; this.vol = vol; this.render(); }
  setShowFaaGhost(show) { this.showFaaGhost = Boolean(show); this.render(); }
  _normalizeRing() {
    const ring = this.entity?.ring && this.entity.ring.length >= 3 ? this.entity.ring : [[-0.5,-0.5],[0.5,-0.5],[0.5,0.5],[-0.5,0.5]];
    const pts = ring.slice(0, ring.length > 24 ? 24 : ring.length);
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    const cosLat = Math.cos(((this.entity?.lat || 0) * Math.PI) / 180);
    const scaled = pts.map(([x, y]) => {
      const sx = x * cosLat;
      if (sx < minX) minX = sx; if (sx > maxX) maxX = sx;
      if (y < minY) minY = y; if (y > maxY) maxY = y;
      return [sx, y];
    });
    const midX = (minX + maxX) / 2, midY = (minY + maxY) / 2;
    const span = Math.max(maxX - minX, maxY - minY, 1e-6);
    return scaled.map(([x, y]) => [((x - midX) / span) * 1.4, ((y - midY) / span) * 1.4]);
  }
  render() {
    if (!this.canvas || !this.entity || !this.vol) return;
    const dpr = Math.min(globalThis.devicePixelRatio || 1, 2);
    const w = this.canvas.clientWidth || 360, h = this.canvas.clientHeight || 260;
    this.canvas.width = Math.round(w * dpr); this.canvas.height = Math.round(h * dpr);
    const ctx = this.ctx; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const bg = ctx.createLinearGradient(0, 0, 0, h);
    bg.addColorStop(0, "#08101e"); bg.addColorStop(1, "#0f1c30");
    ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
    const poly = this._normalizeRing();
    const maxDim = Math.max(this.vol.structureHeightM + this.vol.subsurfaceDepthM, 50);
    const hTop = (this.vol.structureHeightM / maxDim) * 1.65;
    const hBot = -(this.vol.subsurfaceDepthM / maxDim) * 1.65;
    const hFaa = hTop + 0.55;
    const cosY = Math.cos(this.yaw), sinY = Math.sin(this.yaw);
    const cosP = Math.cos(this.pitch), sinP = Math.sin(this.pitch);
    const scale = Math.min(w, h) * 0.34 * this.zoom;
    const project = (x, y, z) => {
      const rx = x * cosY - y * sinY, ry = x * sinY + y * cosY;
      const rz = z * cosP - ry * sinP, depth = z * sinP + ry * cosP;
      return { x: w / 2 + rx * scale, y: h * 0.56 - rz * scale, depth };
    };
    const drawPrism = (z0, z1, fillSide, fillTop, strokeColor, dashed = false) => {
      if (dashed) ctx.setLineDash([4, 4]);
      const botPts = poly.map(([x, y]) => project(x, y, z0));
      const topPts = poly.map(([x, y]) => project(x, y, z1));
      const quads = [];
      for (let i = 0; i < poly.length; i++) {
        const j = (i + 1) % poly.length;
        quads.push({ i, j, avgDepth: (botPts[i].depth + botPts[j].depth + topPts[i].depth + topPts[j].depth) / 4 });
      }
      quads.sort((a, b) => a.avgDepth - b.avgDepth);
      for (const q of quads) {
        ctx.beginPath();
        ctx.moveTo(botPts[q.i].x, botPts[q.i].y); ctx.lineTo(botPts[q.j].x, botPts[q.j].y);
        ctx.lineTo(topPts[q.j].x, topPts[q.j].y); ctx.lineTo(topPts[q.i].x, topPts[q.i].y);
        ctx.closePath(); ctx.fillStyle = fillSide; ctx.fill();
        ctx.strokeStyle = strokeColor; ctx.lineWidth = 1.2; ctx.stroke();
      }
      ctx.beginPath();
      topPts.forEach((p, idx) => (idx === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
      ctx.closePath(); ctx.fillStyle = fillTop; ctx.fill();
      ctx.strokeStyle = strokeColor; ctx.lineWidth = 1.5; ctx.stroke();
      if (dashed) ctx.setLineDash([]);
    };
    drawPrism(hBot, 0, "rgba(245, 158, 11, 0.24)", "rgba(16, 185, 129, 0.35)", "#f59e0b", false);
    if (hTop > 0.02) drawPrism(0, hTop, "rgba(14, 165, 233, 0.28)", "rgba(56, 189, 248, 0.45)", "#38bdf8", false);
    if (this.showFaaGhost) drawPrism(hTop + 0.04, hFaa, "rgba(99, 102, 241, 0.08)", "rgba(99, 102, 241, 0.14)", "#818cf8", true);
    ctx.fillStyle = "#e2e8f0"; ctx.font = "700 11px system-ui, -apple-system, sans-serif";
    ctx.fillText("EXTRACTED 3D TILBIT MODEL · " + String(this.entity.name || "").slice(0, 28), 10, 18);
    ctx.fillStyle = "#94a3b8"; ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.fillText("Drag to spin 360° · Scroll to zoom · Subsurface -" + this.vol.subsurfaceDepthM + "m · FAA Airspace excluded", 10, h - 10);
  }
}
