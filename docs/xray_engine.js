// Tilbit Vertical X-Ray Engine — Live Vertical Core Sample ("Drill Here")
// Pure ES module, zero DOM dependencies, safe in both browser and Node.js.

import { buildTilbitAddress, haversineDistanceM } from "./tilbit_math.js";

export const DEPTH_SLICES = [
  { id: "all", label: "All Depths" },
  { id: "subsurface", label: "Subsurface / Subsea" },
  { id: "surface", label: "Surface" },
  { id: "airspace", label: "Airspace" },
];

export function classifyDepthBand(elevationM, explicitBand = null) {
  if (explicitBand === "subsurface" || explicitBand === "surface" || explicitBand === "airspace") {
    return explicitBand;
  }
  if (!Number.isFinite(elevationM)) return "surface";
  if (elevationM < -0.5) return "subsurface";
  if (elevationM >= 600) return "airspace";
  return "surface";
}

export function filterByDepthSlice(items, sliceMode = "all") {
  if (!Array.isArray(items)) return [];
  if (!sliceMode || sliceMode === "all") return items;
  return items.filter((item) => {
    const elev = Number.isFinite(item.elevationM) ? item.elevationM : item.z;
    const band = classifyDepthBand(elev, item.depthBand);
    return band === sliceMode;
  });
}

export function formatElevationCompact(m) {
  if (!Number.isFinite(m)) return "—";
  const rounded = Math.abs(m) >= 100 ? Math.round(m) : Number(m.toFixed(1));
  const absStr = Math.abs(rounded).toLocaleString("en-US");
  if (rounded > 0) return "+" + absStr + " m";
  if (rounded < 0) return "-" + absStr + " m";
  return "0 m";
}

function makeCoreLayer({
  id,
  name,
  lon,
  lat,
  elevationM,
  depthBand,
  category,
  color,
  source,
  same2D,
  distanceKm,
  isActivePin = false,
}) {
  // Pass groundM = 0, aglM = elevationM so absElevationM === elevationM exactly
  const addr = buildTilbitAddress(lon, lat, 0, elevationM);
  return {
    id,
    name,
    lon: addr.lon,
    lat: addr.lat,
    elevationM: addr.absElevationM,
    depthBand: classifyDepthBand(elevationM, depthBand),
    category: category || "layer",
    color: color || "#22d3ee",
    source: source || "Tilbit 3D",
    same2D: Boolean(same2D),
    distanceKm: Number(distanceKm.toFixed(2)),
    isActivePin,
    ecef: addr.ecef,
    morton114: addr.morton114,
    mortonShort: addr.mortonShort,
  };
}

/**
 * Build a Vertical Core Sample ("Drill Here") at any (lon, lat) on Earth.
 * Combines exact 2D vertical stack layers at (lon, lat), nearby subsea cables/quakes
 * from the active world, and the active terrain/pin/airspace column.
 */
export function buildVerticalCoreSample({
  lon,
  lat,
  groundM = 0,
  activeAglM = 0,
  worldLayers = [],
  cableRoutes = [],
  liveQuakes = [],
  nearbyRadiusKm = 120,
  depthSlice = "all",
} = {}) {
  const safeGround = Number.isFinite(groundM) ? groundM : 0;
  const safeAgl = Number.isFinite(activeAglM) ? activeAglM : 0;
  const activeAbsM = safeGround + safeAgl;

  const collected = [];
  const seenIds = new Set();

  // 1. World static layers (exact 2D stack within 50 m, or nearby within radius)
  for (const lyr of worldLayers || []) {
    if (!Number.isFinite(lyr.lon) || !Number.isFinite(lyr.lat) || !Number.isFinite(lyr.elevationM)) continue;
    const distM = haversineDistanceM(lon, lat, lyr.lon, lyr.lat);
    const distKm = distM / 1000;
    const same2D = distM <= 50;
    if (same2D || distKm <= nearbyRadiusKm) {
      // Only include up to a reasonable set of nearby non-exact layers; keep ALL exact-stack layers
      collected.push(
        makeCoreLayer({
          id: lyr.id,
          name: lyr.name,
          lon: same2D ? lon : lyr.lon,
          lat: same2D ? lat : lyr.lat,
          elevationM: lyr.elevationM,
          depthBand: lyr.depthBand,
          category: lyr.category,
          color: lyr.color,
          source: lyr.source,
          same2D,
          distanceKm: same2D ? 0 : distKm,
        })
      );
      seenIds.add(lyr.id);
    }
  }

  // 2. Nearest subsea cable waypoint (if within nearbyRadiusKm and not already represented at exact pin)
  let bestCable = null;
  for (const cable of cableRoutes || []) {
    if (!Array.isArray(cable.coordinates)) continue;
    for (const pt of cable.coordinates) {
      if (!Array.isArray(pt) || pt.length < 3) continue;
      const [cLon, cLat, cElev] = pt;
      const distKm = haversineDistanceM(lon, lat, cLon, cLat) / 1000;
      if (distKm <= nearbyRadiusKm && (!bestCable || distKm < bestCable.distKm)) {
        bestCable = { cable, cLon, cLat, cElev, distKm };
      }
    }
  }
  if (bestCable && bestCable.distKm > 0.05) {
    const cId = "nearest-" + bestCable.cable.id;
    if (!seenIds.has(cId)) {
      collected.push(
        makeCoreLayer({
          id: cId,
          name: bestCable.cable.name,
          lon: bestCable.cLon,
          lat: bestCable.cLat,
          elevationM: bestCable.cElev,
          depthBand: "subsurface",
          category: "subsea_cable",
          color: bestCable.cable.color || "#38bdf8",
          source: bestCable.cable.source || "Subsea Cable",
          same2D: false,
          distanceKm: bestCable.distKm,
        })
      );
      seenIds.add(cId);
    }
  }

  // 3. Nearest live USGS 3D earthquake hypocenters (up to 2 closest within nearbyRadiusKm)
  const nearQuakes = [];
  for (const q of liveQuakes || []) {
    if (!Number.isFinite(q.lon) || !Number.isFinite(q.lat) || !Number.isFinite(q.elevationM)) continue;
    const distKm = haversineDistanceM(lon, lat, q.lon, q.lat) / 1000;
    if (distKm <= Math.max(nearbyRadiusKm, 180)) {
      nearQuakes.push({ q, distKm });
    }
  }
  nearQuakes.sort((a, b) => a.distKm - b.distKm);
  for (const { q, distKm } of nearQuakes.slice(0, 2)) {
    const same2D = distKm < 0.05;
    collected.push(
      makeCoreLayer({
        id: q.id,
        name: q.name,
        lon: q.lon,
        lat: q.lat,
        elevationM: q.elevationM,
        depthBand: "subsurface",
        category: "earthquake",
        color: q.color || "#f97316",
        source: q.source || "USGS 3D Hypocenter",
        same2D,
        distanceKm: same2D ? 0 : distKm,
      })
    );
  }

  // 4. Trim non-exact nearby layers if too many so the core sample stays crisp & scannable
  const exactLayers = collected.filter((l) => l.same2D);
  const nearbyLayers = collected
    .filter((l) => !l.same2D)
    .sort((a, b) => a.distanceKm - b.distanceKm)
    .slice(0, 4);

  const merged = [...exactLayers, ...nearbyLayers];

  // 5. Always ensure exact-column Ground Surface + Active Pin + Ambient Airspace (if not already stacked)
  const hasGroundAtSame2D = merged.some((l) => l.same2D && Math.abs(l.elevationM - safeGround) < 2);
  if (!hasGroundAtSame2D) {
    merged.push(
      makeCoreLayer({
        id: "core-ground-surface",
        name: safeGround < 0 ? "Seafloor / Basin Surface" : "Ground / Terrain Surface",
        lon,
        lat,
        elevationM: safeGround,
        depthBand: safeGround < -1 ? "subsurface" : "surface",
        category: "surface",
        color: "#34d399",
        source: "Client Terrarium DEM",
        same2D: true,
        distanceKm: 0,
      })
    );
  }

  const hasActiveAtSame2D = merged.some((l) => l.same2D && Math.abs(l.elevationM - activeAbsM) < 1);
  if (!hasActiveAtSame2D) {
    merged.push(
      makeCoreLayer({
        id: "core-active-pin",
        name: "Your Active 3D Pin (" + (safeAgl >= 0 ? "+" : "") + safeAgl.toFixed(0) + " m AGL)",
        lon,
        lat,
        elevationM: activeAbsM,
        depthBand: classifyDepthBand(activeAbsM),
        category: "active_pin",
        color: "#22d3ee",
        source: "Live Slider / Drill Pin",
        same2D: true,
        distanceKm: 0,
        isActivePin: true,
      })
    );
  } else {
    for (const l of merged) {
      if (l.same2D && Math.abs(l.elevationM - activeAbsM) < 1) {
        l.isActivePin = true;
      }
    }
  }

  const hasAirspaceSame2D = merged.some((l) => l.same2D && l.depthBand === "airspace");
  if (!hasAirspaceSame2D) {
    merged.push(
      makeCoreLayer({
        id: "core-ambient-airspace",
        name: "Commercial Airspace Corridor (FL330)",
        lon,
        lat,
        elevationM: 10058,
        depthBand: "airspace",
        category: "airspace",
        color: "#a855f7",
        source: "ICAO Standard Flight Level FL330",
        same2D: true,
        distanceKm: 0,
      })
    );
  }

  // Apply depth slice filter
  const visibleLayers = filterByDepthSlice(merged, depthSlice);

  // Sort top-to-bottom (highest elevation first, deepest crust/seafloor last)
  visibleLayers.sort((a, b) => b.elevationM - a.elevationM);
  merged.sort((a, b) => b.elevationM - a.elevationM);

  const same2DLayers = merged.filter((l) => l.same2D);
  const uniqueSame2DMortons = new Set(same2DLayers.map((l) => l.morton114));
  const uniqueAllMortons = new Set(merged.map((l) => l.morton114));

  return {
    lon: Number(lon.toFixed(6)),
    lat: Number(lat.toFixed(6)),
    groundM: Number(safeGround.toFixed(2)),
    depthSlice,
    totalLayerCount: merged.length,
    visibleLayerCount: visibleLayers.length,
    same2DCollisionCount: same2DLayers.length,
    uniqueSame2DMortonCount: uniqueSame2DMortons.size,
    uniqueAllMortonCount: uniqueAllMortons.size,
    layers: visibleLayers,
    allLayers: merged,
  };
}
