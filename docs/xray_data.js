// Tilbit Vertical X-Ray Worlds — Multi-Depth Spatial Showcase Data
// Pure ES module, zero DOM dependencies, safe in browser and Node.js.
// World 1: Pacific Coast Subsea Cables & Live 3D Earthquakes (Monterey Canyon / Central-SoCal Coast)
// World 2: Lower Manhattan Full-Stack Vertical Slice (Subway -> Street -> One WTC -> FAA Class B)

export const USGS_QUAKES_URL =
  "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_week.geojson";

export const TELEGEOGRAPHY_ATTRIBUTION =
  "Source: TeleGeography Submarine Cable Map + NOAA/GEBCO Bathymetry";

export const SUBSEA_LANDINGS = [
  {
    id: "landing-grover-beach",
    name: "Grover Beach Cable Landing",
    lon: -120.6213,
    lat: 35.1216,
    elevationM: 6,
    depthBand: "surface",
    category: "subsea_landing",
    cables: ["Bifrost (19,888 km)", "JUNO", "PC-1", "PAC"],
    source: TELEGEOGRAPHY_ATTRIBUTION,
  },
  {
    id: "landing-morro-bay",
    name: "Morro Bay Cable Landing",
    lon: -120.8499,
    lat: 35.3658,
    elevationM: 8,
    depthBand: "surface",
    category: "subsea_landing",
    cables: ["Asia-America Gateway (AAG)", "Southern Cross Cable Network (SCCN)"],
    source: TELEGEOGRAPHY_ATTRIBUTION,
  },
  {
    id: "landing-hermosa-beach",
    name: "Hermosa Beach Cable Landing",
    lon: -118.3995,
    lat: 33.8622,
    elevationM: 5,
    depthBand: "surface",
    category: "subsea_landing",
    cables: ["JUPITER (14,557 km)", "Southern Cross NEXT (13,700 km)", "SEA-US"],
    source: TELEGEOGRAPHY_ATTRIBUTION,
  },
  {
    id: "landing-el-segundo",
    name: "El Segundo Cable Landing",
    lon: -118.4165,
    lat: 33.9192,
    elevationM: 9,
    depthBand: "surface",
    category: "subsea_landing",
    cables: ["Curie (10,476 km)", "PLCN"],
    source: TELEGEOGRAPHY_ATTRIBUTION,
  },
  {
    id: "landing-redondo-beach",
    name: "Redondo Beach Cable Landing",
    lon: -118.3884,
    lat: 33.8492,
    elevationM: 7,
    depthBand: "surface",
    category: "subsea_landing",
    cables: ["Unity"],
    source: TELEGEOGRAPHY_ATTRIBUTION,
  },
];

// Curated California trans-Pacific submarine cable routes diving down the continental shelf
// Each waypoint carries [lon, lat, depth_m] (negative meters = subsea depth)
export const SUBSEA_CABLES = [
  {
    id: "cable-bifrost",
    name: "Bifrost (19,888 km · Grover Beach → Singapore)",
    landing: "Grover Beach, CA",
    lengthKm: 19888,
    color: "#38bdf8",
    depthBand: "subsurface",
    category: "subsea_cable",
    source: TELEGEOGRAPHY_ATTRIBUTION,
    coordinates: [
      [-120.6213, 35.1216, -50],
      [-120.9800, 35.0600, -320],
      [-121.4800, 34.9200, -1450],
      [-122.1500, 34.7200, -3100],
      [-123.1000, 34.4800, -4000],
    ],
  },
  {
    id: "cable-juno-pc1-pac",
    name: "JUNO / PC-1 / PAC Corridor (Grover Beach)",
    landing: "Grover Beach, CA",
    lengthKm: 10000,
    color: "#0ea5e9",
    depthBand: "subsurface",
    category: "subsea_cable",
    source: TELEGEOGRAPHY_ATTRIBUTION,
    coordinates: [
      [-120.6213, 35.1216, -60],
      [-121.0800, 35.2100, -480],
      [-121.7500, 35.3400, -1950],
      [-122.5500, 35.5000, -3450],
      [-123.4500, 35.6800, -4000],
    ],
  },
  {
    id: "cable-aag-sccn",
    name: "Asia-America Gateway (AAG) & SCCN (Morro Bay)",
    landing: "Morro Bay, CA",
    lengthKm: 20000,
    color: "#22d3ee",
    depthBand: "subsurface",
    category: "subsea_cable",
    source: TELEGEOGRAPHY_ATTRIBUTION,
    coordinates: [
      [-120.8499, 35.3658, -50],
      [-121.2500, 35.4300, -410],
      [-121.8200, 35.5600, -1680],
      [-122.4800, 35.7200, -3200],
      [-123.3500, 35.9200, -3950],
    ],
  },
  {
    id: "cable-jupiter-scnext",
    name: "JUPITER (14,557 km) · Southern Cross NEXT (13,700 km) · SEA-US",
    landing: "Hermosa Beach, CA",
    lengthKm: 14557,
    color: "#818cf8",
    depthBand: "subsurface",
    category: "subsea_cable",
    source: TELEGEOGRAPHY_ATTRIBUTION,
    coordinates: [
      [-118.3995, 33.8622, -55],
      [-118.7800, 33.7600, -680],
      [-119.4800, 33.6200, -1520],
      [-120.4200, 33.4800, -2950],
      [-121.6500, 33.3200, -3900],
    ],
  },
  {
    id: "cable-curie-plcn",
    name: "Curie (10,476 km) & PLCN (El Segundo)",
    landing: "El Segundo, CA",
    lengthKm: 10476,
    color: "#a78bfa",
    depthBand: "subsurface",
    category: "subsea_cable",
    source: TELEGEOGRAPHY_ATTRIBUTION,
    coordinates: [
      [-118.4165, 33.9192, -50],
      [-118.8500, 33.8800, -720],
      [-119.6000, 33.8200, -1650],
      [-120.6500, 33.7400, -3100],
      [-121.8000, 33.6200, -3950],
    ],
  },
  {
    id: "cable-unity",
    name: "Unity Trans-Pacific (Redondo Beach → Chikura)",
    landing: "Redondo Beach, CA",
    lengthKm: 9620,
    color: "#60a5fa",
    depthBand: "subsurface",
    category: "subsea_cable",
    source: TELEGEOGRAPHY_ATTRIBUTION,
    coordinates: [
      [-118.3884, 33.8492, -65],
      [-118.8200, 33.6800, -840],
      [-119.5500, 33.4400, -1800],
      [-120.6000, 33.1800, -3300],
      [-121.7500, 32.9500, -4000],
    ],
  },
];

// Monterey Canyon bathymetric markers (NOAA/GEBCO Bathymetry) + Surface & Airspace anchors
export const MONTEREY_CANYON_LAYERS = [
  {
    id: "monterey-airspace-fl330",
    name: "Pacific Coast Commercial Jetway (FL330)",
    lon: -120.6213,
    lat: 35.1216,
    elevationM: 10058,
    depthBand: "airspace",
    category: "airspace",
    color: "#a855f7",
    source: "FAA High Altitude Enroute Structure (FL330)",
  },
  {
    id: "monterey-canyon-airspace",
    name: "Monterey Bay Commercial Airspace (FL330)",
    lon: -121.9250,
    lat: 36.7850,
    elevationM: 10058,
    depthBand: "airspace",
    category: "airspace",
    color: "#a855f7",
    source: "FAA High Altitude Enroute Structure (FL330)",
  },
  {
    id: "monterey-surface",
    name: "Pacific Ocean Surface · Monterey Bay",
    lon: -121.9250,
    lat: 36.7850,
    elevationM: 0,
    depthBand: "surface",
    category: "surface",
    color: "#34d399",
    source: "NOAA Mean Sea Level Reference",
  },
  {
    id: "monterey-canyon-head",
    name: "Monterey Canyon Head (Moss Landing)",
    lon: -121.8150,
    lat: 36.8030,
    elevationM: -120,
    depthBand: "subsurface",
    category: "bathymetry",
    color: "#22d3ee",
    source: "NOAA/GEBCO Bathymetry",
  },
  {
    id: "monterey-canyon-upper",
    name: "Monterey Canyon Upper Gorge",
    lon: -121.9250,
    lat: 36.7850,
    elevationM: -850,
    depthBand: "subsurface",
    category: "bathymetry",
    color: "#0ea5e9",
    source: "NOAA/GEBCO Bathymetry",
  },
  {
    id: "monterey-canyon-mid",
    name: "Monterey Canyon Mid-Thalweg",
    lon: -122.0850,
    lat: 36.7100,
    elevationM: -1850,
    depthBand: "subsurface",
    category: "bathymetry",
    color: "#3b82f6",
    source: "NOAA/GEBCO Bathymetry",
  },
  {
    id: "monterey-canyon-lower",
    name: "Monterey Canyon Lower Fan",
    lon: -122.3800,
    lat: 36.5800,
    elevationM: -3200,
    depthBand: "subsurface",
    category: "bathymetry",
    color: "#6366f1",
    source: "NOAA/GEBCO Bathymetry",
  },
  {
    id: "monterey-abyssal",
    name: "Monterey Abyssal Plain Floor",
    lon: -122.8500,
    lat: 36.4200,
    elevationM: -4000,
    depthBand: "subsurface",
    category: "bathymetry",
    color: "#4f46e5",
    source: "NOAA/GEBCO Bathymetry",
  },
  {
    id: "grover-bifrost-shelf",
    name: "Bifrost Subsea Fiber · Shelf Trench",
    lon: -120.6213,
    lat: 35.1216,
    elevationM: -50,
    depthBand: "subsurface",
    category: "subsea_cable",
    color: "#38bdf8",
    source: TELEGEOGRAPHY_ATTRIBUTION,
  },
  {
    id: "grover-crust-zone",
    name: "San Andreas / Hosgri Fault Crustal Zone",
    lon: -120.6213,
    lat: 35.1216,
    elevationM: -9400,
    depthBand: "subsurface",
    category: "geology",
    color: "#f97316",
    source: "USGS Fault & Crustal Depth Reference",
  },
];

// Graceful offline fallback earthquakes (California / Pacific M2.5+ realistic hypocenters)
// Used ONLY if live USGS GeoJSON fetch fails or device is offline.
export const FALLBACK_USGS_QUAKES = [
  {
    id: "fallback-q1",
    name: "M3.4 · 14 km W of Petrolia, CA (Fallback)",
    lon: -124.442,
    lat: 40.318,
    elevationM: -22530,
    mag: 3.4,
    depthKm: 22.53,
    time: null,
    depthBand: "subsurface",
    category: "earthquake",
    color: "#f97316",
    source: "USGS Fallback Snapshot (offline)",
  },
  {
    id: "fallback-q2",
    name: "M2.9 · 8 km NE of San Simeon, CA (Fallback)",
    lon: -121.115,
    lat: 35.692,
    elevationM: -8420,
    mag: 2.9,
    depthKm: 8.42,
    time: null,
    depthBand: "subsurface",
    category: "earthquake",
    color: "#f97316",
    source: "USGS Fallback Snapshot (offline)",
  },
  {
    id: "fallback-q3",
    name: "M3.1 · 11 km S of Salinas / Monterey Bay (Fallback)",
    lon: -121.652,
    lat: 36.578,
    elevationM: -11850,
    mag: 3.1,
    depthKm: 11.85,
    time: null,
    depthBand: "subsurface",
    category: "earthquake",
    color: "#f97316",
    source: "USGS Fallback Snapshot (offline)",
  },
  {
    id: "fallback-q4",
    name: "M2.7 · 6 km W of Malibu / Santa Monica Bay (Fallback)",
    lon: -118.842,
    lat: 34.018,
    elevationM: -13240,
    mag: 2.7,
    depthKm: 13.24,
    time: null,
    depthBand: "subsurface",
    category: "earthquake",
    color: "#f97316",
    source: "USGS Fallback Snapshot (offline)",
  },
  {
    id: "fallback-q5",
    name: "M2.6 · 9 km SE of Parkfield, CA (Fallback)",
    lon: -120.365,
    lat: 35.845,
    elevationM: -5160,
    mag: 2.6,
    depthKm: 5.16,
    time: null,
    depthBand: "subsurface",
    category: "earthquake",
    color: "#f97316",
    source: "USGS Fallback Snapshot (offline)",
  },
];

// Parse live USGS GeoJSON into Tilbit 3D earthquake layers (true negative elevation = -depth_km * 1000)
export function parseUsgsEarthquakes(geojson, { bbox = [-126, 31.5, -114, 42.5] } = {}) {
  if (!geojson || !Array.isArray(geojson.features)) return [];
  const [minLon, minLat, maxLon, maxLat] = bbox;
  const out = [];
  for (const f of geojson.features) {
    const coords = f?.geometry?.coordinates;
    if (!Array.isArray(coords) || coords.length < 3) continue;
    const [lon, lat, depthKm] = coords.map(Number);
    if (!Number.isFinite(lon) || !Number.isFinite(lat) || !Number.isFinite(depthKm)) continue;
    if (lon < minLon || lon > maxLon || lat < minLat || lat > maxLat) continue;
    const mag = Number(f?.properties?.mag ?? 2.5);
    const place = String(f?.properties?.place || "California / Pacific");
    const elevationM = -Math.abs(depthKm) * 1000;
    out.push({
      id: "usgs-" + String(f.id || out.length + 1),
      name: "M" + mag.toFixed(1) + " · " + place,
      lon: Number(lon.toFixed(6)),
      lat: Number(lat.toFixed(6)),
      elevationM: Number(elevationM.toFixed(1)),
      mag,
      depthKm: Number(depthKm.toFixed(2)),
      time: f?.properties?.time || null,
      depthBand: "subsurface",
      category: "earthquake",
      color: mag >= 3.5 ? "#ef4444" : "#f97316",
      source: "Live USGS M2.5+ 7-Day Feed",
    });
  }
  return out;
}

// Fetch live USGS M2.5+ 3D earthquakes with graceful fallback
export async function fetchLiveUsgsQuakes(timeoutMs = 8000) {
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    const resp = await fetch(USGS_QUAKES_URL, {
      signal: ctrl?.signal,
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) throw new Error("USGS HTTP " + resp.status);
    const data = await resp.json();
    const quakes = parseUsgsEarthquakes(data);
    if (quakes.length > 0) {
      return { quakes, live: true, totalGlobal: data.features?.length || quakes.length };
    }
    return { quakes: FALLBACK_USGS_QUAKES, live: false, totalGlobal: 0 };
  } catch (_err) {
    return { quakes: FALLBACK_USGS_QUAKES, live: false, totalGlobal: 0 };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// --- WORLD 1: Pacific Coast Subsea Cables & Live 3D Earthquakes (DEFAULT OPENING VIEW) ---
export const WORLD_PACIFIC_XRAY = {
  id: "pacific_xray",
  shortName: "Pacific X-Ray",
  title: "Pacific Coast Subsea Cables & Live 3D Earthquakes",
  subtitle: "Subsea fiber (-50 m to -4,000 m), Monterey Canyon, live USGS hypocenters (-5 km to -25 km) & FL330 airspace",
  attribution: TELEGEOGRAPHY_ATTRIBUTION + " · Live USGS Earthquakes",
  focusPin: {
    name: "Grover Beach · Bifrost Subsea Landing",
    lon: -120.6213,
    lat: 35.1216,
    aglM: -50,
    groundM: 6,
  },
  camera: {
    center: [-120.85, 35.25],
    zoom: 6.7,
    pitch: 58,
    bearing: -16,
  },
  cables: SUBSEA_CABLES,
  landings: SUBSEA_LANDINGS,
  staticLayers: [...SUBSEA_LANDINGS, ...MONTEREY_CANYON_LAYERS],
  nearbyRadiusKm: 160,
};

// --- WORLD 2: Lower Manhattan Full-Stack Vertical Slice ---
// Exact same 2D lat/lon (One WTC / Lower Manhattan: 40.712742, -74.013382)
export const MANHATTAN_STACK_LON = -74.013382;
export const MANHATTAN_STACK_LAT = 40.712742;

export const MANHATTAN_VERTICAL_LAYERS = [
  {
    id: "nyc-faa-class-b-ceiling",
    name: "FAA Class B Airspace Ceiling (7,000 ft)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: 2134,
    depthBand: "airspace",
    category: "airspace",
    color: "#a855f7",
    source: "FAA New York Class B Terminal Area",
  },
  {
    id: "nyc-one-wtc-spire",
    name: "One WTC Spire Tip (+541 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: 541,
    depthBand: "surface",
    category: "structure",
    color: "#38bdf8",
    source: "CTBUH / NYC DOB Structural Elevation",
  },
  {
    id: "nyc-one-wtc-obs",
    name: "One WTC Observation Deck (+386 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: 386,
    depthBand: "surface",
    category: "structure",
    color: "#22d3ee",
    source: "One World Observatory Floor 100–102",
  },
  {
    id: "nyc-faa-class-b-floor",
    name: "FAA Class B Airspace Floor (700 ft / +213 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: 213,
    depthBand: "airspace",
    category: "airspace",
    color: "#c084fc",
    source: "FAA New York Class B Low Sector",
  },
  {
    id: "nyc-street-level",
    name: "Street Level · Fulton & Vesey Plaza (0 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: 0,
    depthBand: "surface",
    category: "surface",
    color: "#34d399",
    source: "NYC Street Grade Datum",
  },
  {
    id: "nyc-water-utility",
    name: "Water, Steam & Fiber Utility Mains (-6 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: -6,
    depthBand: "subsurface",
    category: "utility",
    color: "#fbbf24",
    source: "NYC DEP / Subsurface Utility Corridor",
  },
  {
    id: "nyc-subway-123",
    name: "NYC Subway 1/2/3 IRT Broadway Line (-18 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: -18,
    depthBand: "subsurface",
    category: "subway",
    color: "#ef4444",
    source: "MTA Subway Tunnel Profile (WTC Cortlandt)",
  },
  {
    id: "nyc-subway-rw",
    name: "NYC Subway R/W BMT Broadway Line (-24 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: -24,
    depthBand: "subsurface",
    category: "subway",
    color: "#f59e0b",
    source: "MTA Subway Tunnel Profile (Cortlandt St)",
  },
  {
    id: "nyc-subway-ace",
    name: "NYC Subway A/C/E IND Eighth Ave Line (-35 m)",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    elevationM: -35,
    depthBand: "subsurface",
    category: "subway",
    color: "#3b82f6",
    source: "MTA Subway Tunnel Profile (Chambers / WTC)",
  },
];

// Subway tunnel corridor polylines for visual context in World 2
export const MANHATTAN_TUNNELS = [
  {
    id: "tunnel-123",
    name: "1/2/3 IRT Tunnel (-18 m)",
    color: "#ef4444",
    depthBand: "subsurface",
    coordinates: [
      [-74.0110, 40.7185, -18],
      [-74.013382, 40.712742, -18],
      [-74.0145, 40.7068, -18],
    ],
  },
  {
    id: "tunnel-rw",
    name: "R/W BMT Tunnel (-24 m)",
    color: "#f59e0b",
    depthBand: "subsurface",
    coordinates: [
      [-74.0092, 40.7168, -24],
      [-74.013382, 40.712742, -24],
      [-74.0138, 40.7052, -24],
    ],
  },
  {
    id: "tunnel-ace",
    name: "A/C/E IND Tunnel (-35 m)",
    color: "#3b82f6",
    depthBand: "subsurface",
    coordinates: [
      [-74.0098, 40.7178, -35],
      [-74.013382, 40.712742, -35],
      [-74.0086, 40.7090, -35],
    ],
  },
];

export const WORLD_MANHATTAN_XRAY = {
  id: "manhattan_xray",
  shortName: "Lower Manhattan",
  title: "Lower Manhattan Full-Stack Vertical Slice",
  subtitle: "9 stacked layers on ONE 2D lat/lon: Subway (-35 m) → Utilities (-6 m) → One WTC (+541 m) → FAA Class B (+2,134 m)",
  attribution: "MTA Subway Profiles · NYC DOB · FAA Class B Airspace",
  focusPin: {
    name: "One WTC · 9-Layer Vertical Stack",
    lon: MANHATTAN_STACK_LON,
    lat: MANHATTAN_STACK_LAT,
    aglM: 386,
    groundM: 0,
  },
  camera: {
    center: [MANHATTAN_STACK_LON, MANHATTAN_STACK_LAT],
    zoom: 15.8,
    pitch: 64,
    bearing: 26,
  },
  cables: MANHATTAN_TUNNELS,
  landings: [],
  staticLayers: MANHATTAN_VERTICAL_LAYERS,
  nearbyRadiusKm: 2.5,
};

export const XRAY_WORLDS = {
  pacific_xray: WORLD_PACIFIC_XRAY,
  manhattan_xray: WORLD_MANHATTAN_XRAY,
};
