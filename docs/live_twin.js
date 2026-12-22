// Tilbit Live Machine Layer ("Live Twin") — Clearly Labeled DEMO REPLAY
// HONESTY INVARIANT: No real robot feed is connected. Every patch emitted is tagged
// demo_simulated: true and displayed with an explicit "DEMO REPLAY" banner.

import { buildTilbitAddress } from "./tilbit_math.js";

export const LIVE_TWIN_DEMO_BANNER =
  "DEMO REPLAY — Simulated Capture Stream (No live robot feed connected)";

const WORLD_TRACKS = {
  manhattan_xray: [
    { name: "WTC Transit Hub LiDAR Pass", lon: -74.0118, lat: 40.7116, groundM: 3, aglM: -18, sensor: "Subsurface LiDAR" },
    { name: "Fulton Utility Trench Scan", lon: -74.0096, lat: 40.7109, groundM: 3, aglM: -6, sensor: "GPR Subsurface" },
    { name: "Vesey St Autonomous Rover", lon: -74.0132, lat: 40.7135, groundM: 3, aglM: 2, sensor: "Mobile 3D LiDAR" },
    { name: "One WTC Facade Drone Sweep", lon: -74.0134, lat: 40.7127, groundM: 3, aglM: 145, sensor: "Aerial Photogrammetry" },
    { name: "Battery Park Seawall Scan", lon: -74.0154, lat: 40.7112, groundM: 2, aglM: 1, sensor: "Terrestrial Laser" },
    { name: "Cortlandt Subway Tunnel Bore", lon: -74.0113, lat: 40.7106, groundM: 3, aglM: -24, sensor: "Tunnel SLAM" },
    { name: "Greenwich St Curbside Twin", lon: -74.0124, lat: 40.7141, groundM: 3, aglM: 18, sensor: "Drone Thermal" },
    { name: "Church St Fiber Vault Edit", lon: -74.0102, lat: 40.7124, groundM: 3, aglM: -8, sensor: "Utility Twin" },
  ],
  pacific_xray: [
    { name: "Monterey Canyon AUV Pass #1", lon: -122.02, lat: 36.74, groundM: -1200, aglM: 0, sensor: "Multibeam Sonar" },
    { name: "Grover Beach Cable Trench ROV", lon: -120.6213, lat: 35.1216, groundM: -50, aglM: 0, sensor: "Subsea ROV" },
    { name: "Morro Bay Coastal Drone Pass", lon: -120.85, lat: 35.365, groundM: 8, aglM: 65, sensor: "Coastal LiDAR" },
    { name: "Hermosa Shelf Bathymetry", lon: -118.41, lat: 33.86, groundM: -180, aglM: 0, sensor: "AUV Sonar" },
    { name: "Point Sur Abyssal Node", lon: -122.15, lat: 36.31, groundM: -2400, aglM: 0, sensor: "Deep ROV" },
    { name: "El Segundo Landing Corridor", lon: -118.42, lat: 33.918, groundM: -35, aglM: 0, sensor: "Subsea Inspection" },
  ],
};

function makePatchPolygon(lon, lat, halfDegLon, halfDegLat) {
  return [
    [lon - halfDegLon, lat - halfDegLat],
    [lon + halfDegLon, lat - halfDegLat],
    [lon + halfDegLon, lat + halfDegLat],
    [lon - halfDegLon, lat + halfDegLat],
    [lon - halfDegLon, lat - halfDegLat],
  ];
}

export function computeFreshness(capturedAtMs, nowMs = Date.now(), fadeWindowMs = 35000) {
  const ageMs = Math.max(0, nowMs - capturedAtMs);
  if (ageMs >= fadeWindowMs) return 0.12;
  return Number(Math.max(0.12, 1 - ageMs / fadeWindowMs).toFixed(3));
}

export class LiveTwinDemoStream {
  constructor({ onUpdate = () => {} } = {}) {
    this.onUpdate = onUpdate;
    this.running = false;
    this.worldKey = "pacific_xray";
    this.cursor = 0;
    this.seq = 0;
    this.patches = [];
    this.timer = null;
    this.fadeTimer = null;
    this.intervalMs = 1500;
  }

  setWorld(worldKey) {
    const key = WORLD_TRACKS[worldKey] ? worldKey : "manhattan_xray";
    if (key !== this.worldKey) {
      this.worldKey = key;
      this.cursor = 0;
      this.patches = [];
    }
  }

  step(nowMs = Date.now()) {
    const track = WORLD_TRACKS[this.worldKey] || WORLD_TRACKS.manhattan_xray;
    const base = track[this.cursor % track.length];
    this.cursor++;
    this.seq++;
    const lap = Math.floor((this.cursor - 1) / track.length);
    const jitterScale = this.worldKey === "pacific_xray" ? 0.08 : 0.00055;
    const dLon = lap === 0 ? 0 : Math.sin(this.seq * 1.7) * jitterScale;
    const dLat = lap === 0 ? 0 : Math.cos(this.seq * 1.3) * jitterScale;
    const lon = Number((base.lon + dLon).toFixed(6));
    const lat = Number((base.lat + dLat).toFixed(6));
    const addr = buildTilbitAddress(lon, lat, base.groundM, base.aglM);
    const halfLon = this.worldKey === "pacific_xray" ? 0.12 : 0.00065;
    const halfLat = this.worldKey === "pacific_xray" ? 0.08 : 0.00048;
    const patch = {
      id: "twin-demo-" + this.seq,
      seq: this.seq,
      kind: "live_twin_demo",
      demo_simulated: true,
      changeType: lap === 0 ? "newly_explored" : "recently_edited",
      name: "[DEMO] " + base.name,
      sensor: base.sensor,
      lon, lat, groundM: base.groundM, aglM: base.aglM,
      structureHeightM: Math.max(8, Math.abs(base.aglM)),
      ring: makePatchPolygon(lon, lat, halfLon, halfLat),
      morton114: addr.morton114,
      capturedAtMs: nowMs,
      capturedUtc: new Date(nowMs).toISOString(),
      sourceLabel: LIVE_TWIN_DEMO_BANNER,
    };
    this.patches.unshift(patch);
    if (this.patches.length > 20) this.patches.length = 20;
    this.onUpdate(this.getSnapshot(nowMs));
    return patch;
  }

  getSnapshot(nowMs = Date.now()) {
    const polygons = [];
    const points = [];
    for (const p of this.patches) {
      const freshness = computeFreshness(p.capturedAtMs, nowMs);
      const ageSec = Math.max(0, Math.round((nowMs - p.capturedAtMs) / 1000));
      polygons.push({
        type: "Feature",
        geometry: { type: "Polygon", coordinates: [p.ring] },
        properties: {
          entityId: p.id, name: p.name, sensor: p.sensor, changeType: p.changeType,
          freshness, ageSec, morton114: p.morton114, demo_simulated: true,
        },
      });
      points.push({
        type: "Feature",
        geometry: { type: "Point", coordinates: [p.lon, p.lat] },
        properties: {
          entityId: p.id, name: p.name, sensor: p.sensor, freshness, ageSec,
          morton114: p.morton114, demo_simulated: true,
        },
      });
    }
    return {
      running: this.running,
      demo_simulated: true,
      banner: LIVE_TWIN_DEMO_BANNER,
      count: this.patches.length,
      latest: this.patches[0] || null,
      patches: this.patches,
      polygonsGeoJSON: { type: "FeatureCollection", features: polygons },
      pointsGeoJSON: { type: "FeatureCollection", features: points },
    };
  }

  start() {
    if (this.running) return;
    this.running = true;
    this.step();
    this.timer = setInterval(() => this.step(), this.intervalMs);
    this.fadeTimer = setInterval(() => {
      if (this.running) this.onUpdate(this.getSnapshot());
    }, 650);
  }

  stop() {
    this.running = false;
    if (this.timer) clearInterval(this.timer);
    if (this.fadeTimer) clearInterval(this.fadeTimer);
    this.timer = null; this.fadeTimer = null;
    this.onUpdate(this.getSnapshot());
  }

  reset() {
    this.patches = []; this.cursor = 0;
    this.onUpdate(this.getSnapshot());
  }
}
