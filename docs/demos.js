// Play-first Showcase Landmarks & 1-Click Discovery Demos for Tilbit Spatial Viewer
// Zero external brand leaks; designed for instant 5-second comprehension on mobile and desktop.

export const LANDING_SPOT = {
  id: "hoover_dam",
  name: "Hoover Dam Crest",
  subtitle: "Drag height below — watch 2D GPS freeze while Tilbit tracks exact 3D space",
  lon: -114.7377,
  lat: 36.0160,
  agl: 25,
  camera: { center: [-114.7377, 36.0160], zoom: 15.3, pitch: 60, bearing: -28 },
};

export const DEMO_VERTICAL_STACK = {
  id: "vertical_stack",
  title: "Vertical Stack · Golden Gate",
  description: "Four real-world locations at the EXACT same 2D lat/lon. Standard 2D GPS collides; Tilbit assigns 4 distinct millimeter-scale 3D addresses.",
  lon: -122.4783,
  lat: 37.8199,
  camera: { center: [-122.4783, 37.8199], zoom: 16.0, pitch: 64, bearing: 32 },
  levels: [
    { name: "Bay Floor Pier Footing", agl: -10, band: "Underground" },
    { name: "Bay Waterline", agl: 0, band: "Ground" },
    { name: "Roadway Deck", agl: 67, band: "Structure" },
    { name: "Tower Spire / Drone", agl: 227, band: "Airspace" },
  ],
};

function generateCanyonTrailPoints() {
  // Bright Angel Trail switchbacks descending into Grand Canyon (starts 2D-only, z: null)
  const anchors = [
    [-112.1438, 36.0574],
    [-112.1452, 36.0586],
    [-112.1439, 36.0598],
    [-112.1460, 36.0612],
    [-112.1448, 36.0630],
    [-112.1468, 36.0648],
    [-112.1482, 36.0671],
    [-112.1465, 36.0695],
    [-112.1490, 36.0720],
    [-112.1512, 36.0748],
  ];
  const pts = [];
  let idx = 1;
  for (let i = 0; i < anchors.length - 1; i++) {
    const [x1, y1] = anchors[i];
    const [x2, y2] = anchors[i + 1];
    const steps = 5;
    for (let s = 0; s < steps; s++) {
      const t = s / steps;
      pts.push({
        id: "canyon-" + idx,
        name: "Switchback " + idx,
        lon: Number((x1 + (x2 - x1) * t).toFixed(6)),
        lat: Number((y1 + (y2 - y1) * t).toFixed(6)),
        z: null,
        z_source: "none",
        source_format: "demo",
        properties: { trail: "Bright Angel Ridge" },
      });
      idx++;
    }
  }
  const last = anchors[anchors.length - 1];
  pts.push({
    id: "canyon-" + idx,
    name: "Canyon Overlook",
    lon: last[0],
    lat: last[1],
    z: null,
    z_source: "none",
    source_format: "demo",
    properties: { trail: "Bright Angel Ridge" },
  });
  return pts;
}

export const DEMO_CANYON_LIFT = {
  id: "canyon_lift",
  title: "2D → 3D Canyon Lift",
  description: "46 flat 2D waypoints lifted live into true 3D elevation from global terrain tiles in milliseconds — zero server rate limits.",
  camera: { center: [-112.1468, 36.0645], zoom: 14.3, pitch: 62, bearing: -35 },
  getFeatures: generateCanyonTrailPoints,
};

function generateDroneFieldData() {
  // ~80-acre agricultural parcel in rolling northern Iowa terrain + 15m AGL flight pass
  const parcel = [
    [-92.8058, 42.8976],
    [-92.7972, 42.8976],
    [-92.7972, 42.8932],
    [-92.8058, 42.8932],
    [-92.8058, 42.8976],
  ];
  // Serpentine flight lines across the parcel (36 waypoints, lifted to terrain + 15m AGL)
  const pts = [];
  let idx = 1;
  const rows = 6;
  const cols = 6;
  for (let r = 0; r < rows; r++) {
    const lat = 42.8936 + (r / (rows - 1)) * (42.8972 - 42.8936);
    for (let c = 0; c < cols; c++) {
      const colIdx = r % 2 === 0 ? c : cols - 1 - c;
      const lon = -92.8052 + (colIdx / (cols - 1)) * (-92.7978 - -92.8052);
      pts.push({
        id: "drone-" + idx,
        name: "Pass WP-" + idx,
        lon: Number(lon.toFixed(6)),
        lat: Number(lat.toFixed(6)),
        z: null,
        z_source: "none",
        aglOffsetM: 15,
        source_format: "demo",
        properties: { pass_agl_m: 15, mode: "terrain_following_15m_agl" },
      });
      idx++;
    }
  }
  return { parcel, features: pts };
}

export const DEMO_DRONE_FIELD = {
  id: "drone_field",
  title: "Precision Field · 15m AGL",
  description: "Rolling agricultural parcel with a 15 m AGL drone flight corridor — shows acreage, terrain undulation, and 3D separation above ground.",
  camera: { center: [-92.8015, 42.8954], zoom: 15.2, pitch: 58, bearing: 20 },
  getData: generateDroneFieldData,
};
