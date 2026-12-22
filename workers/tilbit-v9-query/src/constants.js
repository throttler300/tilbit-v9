export const VERSION = "0.4.0";
export const UA = { "User-Agent": `tilbit-v9-gateway/${VERSION} (+https://github.com/throttler300/tilbit-v9)` };

export const ALL_LAYERS = [
  "elevation",
  "flood",
  "soil",
  "populated_places",
  "airports",
  "ports",
  "faa_obstacles",
  "census_roads",
];

export const USER_PROFILES = {
  "us-west-aviation": {
    user_id: "us-west-aviation",
    description: "Western US aviation slice projected to lat/lon + ITRF2020 ECEF coordinates and place/airport/obstacle labels.",
    layers: ["elevation", "populated_places", "airports", "faa_obstacles"],
    include_fields: ["lat_deg", "lon_deg", "x_ecef_m", "y_ecef_m", "z_ecef_m", "name", "country", "ident", "oas", "amsl_ft", "h_msl_m", "source_file", "license"],
    exclude_fields: [],
    include_ecef: true,
    max_records: 5,
  },
  "us-east-ops": {
    user_id: "us-east-ops",
    description: "Eastern US operations slice with internal intake fields redacted.",
    layers: ["elevation", "flood", "soil", "populated_places", "airports", "census_roads"],
    include_fields: [],
    exclude_fields: ["submission_id", "source_lon_deg", "source_lat_deg", "source_h_m", "proj_pipeline", "position_index"],
    include_ecef: true,
    max_records: 10,
  },
  "europe-capitals": {
    user_id: "europe-capitals",
    description: "Western/Central Europe places with compact 2D coordinates (ECEF omitted), capped at 4 records.",
    layers: ["populated_places", "airports", "ports"],
    include_fields: ["lat_deg", "lon_deg", "morton_114", "name", "country", "source_file", "license"],
    exclude_fields: [],
    include_ecef: false,
    max_records: 4,
  },
};

export const ALLOWED_AREA_PARAMS = new Set([
  "west", "south", "east", "north", "bbox",
  "layers", "sources", "user_id", "include_fields", "exclude_fields",
  "max_records", "include_ecef", "format", "detail",
]);

export const ALLOWED_POINT_PARAMS = new Set([
  "lat", "lon", "radius_m",
  "layers", "sources", "user_id", "include_fields", "exclude_fields",
  "max_records", "include_ecef", "format", "detail",
]);

export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id",
};

export const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

export const MAX_BODY_BYTES = 262144; // 256 KB
export const RATE_LIMIT_WINDOW_MS = 60000;
export const RATE_LIMIT_MAX_REQUESTS = 120;

export const r4 = (n) => Math.round(n * 1e4) / 1e4;
export const r6 = (n) => Math.round(n * 1e6) / 1e6;

export const USAGE = {
  service: "Tilbit v9 Universal 3D Spatial Gateway",
  version: VERSION,
  endpoints: {
    point: "GET /point?lat=<deg>&lon=<deg>&radius_m=<50..10000>",
    area: "GET /area?bbox=<w,s,e,n>  OR  GET /area?west=&south=&east=&north=",
    convert: "POST /convert (2D <-> 3D <-> N-D deterministic conversion)",
    enrich: "POST /enrich (batch 3D + federal context enrichment)",
    discovery: "GET /.well-known/tilbit.json",
    mcp_http: "POST /mcp (Remote Streamable HTTP MCP)",
    metrics: "GET /metrics/summary (Zero-PII edge telemetry counters)",
    health: "GET /health",
    openapi: "GET /openapi.json",
    llms: "GET /llms.txt",
    frames: "GET /frames | POST /frames (immutable frame.manifest/v1 registry)",
    axes: "GET /axes | POST /axes (axis.registry/v1 extensible N-D axes)",
    resolve: "GET /resolve?uri=tilbit://... (signed DNS-style URI resolution)",
    project: "GET /project?uri=tilbit://...&target=3d|2d (deterministic down-projection)",
    aliases: "GET /aliases?gers=<id> (Overture GERS -> Frame 0 tilbit:// URI)",
    revocation: "GET /v1/revocation | POST /v1/witness/{key,register,revoke}",
  },
  filter_params: ["layers", "sources", "user_id", "include_fields", "exclude_fields", "max_records", "include_ecef", "format=json|geojson"],
  valid_layers: ALL_LAYERS,
  valid_profiles: Object.keys(USER_PROFILES),
  limits: "bbox side <= 0.25 degrees; point radius_m 50..10000; POST body <= 256 KB",
  client_requirements: "plain HTTP GET/POST, CORS enabled, zero install, zero SDK lock-in",
};
