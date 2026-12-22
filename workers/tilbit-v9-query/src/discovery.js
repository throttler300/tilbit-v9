import { VERSION, ALL_LAYERS, USER_PROFILES } from "./constants.js";

export function openApiDoc(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "Tilbit v9 Universal 3D Spatial Gateway",
      version: VERSION,
      description: "Brand-neutral 3D spatial truth (ITRF2020/ECEF) + GeoJSON + off-host cryptographic revocation witness. Zero install, zero auth for public reads.",
    },
    servers: [{ url: origin }],
    paths: {
      "/.well-known/tilbit.json": { get: { summary: "Zero-human machine self-discovery manifest (transports, schemas, autonomy contract, limits)", responses: { "200": { description: "Discovery manifest JSON" } } } },
      "/mcp": { post: { summary: "Zero-install Remote Streamable HTTP MCP (JSON-RPC 2.0: initialize, ping, tools/list, tools/call)", responses: { "200": { description: "JSON-RPC 2.0 MCP response" }, "202": { description: "Notification accepted" }, "413": { description: "Payload exceeds 256 KB" } } } },
      "/frames": {
        get: { summary: "List registered immutable coordinate frames (frame.manifest/v1)", responses: { "200": { description: "Registered frames including Earth Frame 0" } } },
        post: { summary: "Register an immutable coordinate frame version (409 on mutated method_hash, 422 on re-projection missing parent_version+transform_link)", responses: { "201": { description: "Frame registered" }, "409": { description: "Immutable frame conflict" }, "422": { description: "Re-projection link required" } } },
      },
      "/axes": {
        get: { summary: "List registered N-D axes (axis.registry/v1)", responses: { "200": { description: "Built-in and custom axes" } } },
        post: { summary: "Register a custom axis without altering existing addresses", responses: { "201": { description: "Axis registered" }, "409": { description: "Immutable axis conflict" } } },
      },
      "/resolve": {
        get: { summary: "DNS-style authoritative resolution of tilbit:// N-D URIs", parameters: [{ name: "uri", in: "query", required: true, schema: { type: "string" } }], responses: { "200": { description: "Signed resolution with registry_authority, method_hash, content_sha256, and parsed axes" } } },
      },
      "/project": {
        get: { summary: "Deterministic N-D -> 3D -> 2D down-projection of a tilbit:// URI", parameters: [{ name: "uri", in: "query", required: true, schema: { type: "string" } }, { name: "target", in: "query", schema: { type: "string", enum: ["3d", "2d"], default: "3d" } }], responses: { "200": { description: "Deterministically down-projected URI" } } },
      },
      "/aliases": {
        get: { summary: "Resolve Overture Maps GERS IDs to Frame 0 tilbit:// URIs", parameters: [{ name: "gers", in: "query", schema: { type: "string" } }], responses: { "200": { description: "GERS alias resolution" } } },
      },
      "/health": { get: { summary: "Gateway health & capability check", responses: { "200": { description: "OK" } } } },
      "/metrics/summary": { get: { summary: "Zero-PII edge telemetry counters (routes, status codes, error codes, caller class, coverage, latency buckets)", responses: { "200": { description: "Zero-PII telemetry summary JSON" } } } },
      "/point": {
        get: {
          summary: "Universal point + radius lookup with plain summary (elevation, flood, soil, nearby infrastructure)",
          parameters: [
            { name: "lat", in: "query", required: true, schema: { type: "number", minimum: -90, maximum: 90 } },
            { name: "lon", in: "query", required: true, schema: { type: "number", minimum: -180, maximum: 180 } },
            { name: "radius_m", in: "query", required: false, schema: { type: "number", minimum: 50, maximum: 10000, default: 1000 } },
            { name: "layers", in: "query", required: false, schema: { type: "string" } },
            { name: "user_id", in: "query", required: false, schema: { type: "string", enum: Object.keys(USER_PROFILES) } },
            { name: "format", in: "query", required: false, schema: { type: "string", enum: ["json", "geojson"], default: "json" } },
            { name: "max_records", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 500 } },
            { name: "include_ecef", in: "query", required: false, schema: { type: "boolean", default: true } },
          ],
          responses: { "200": { description: "Spatial summary and filtered layers (JSON or RFC 7946 GeoJSON)" }, "400": { description: "Validation error" }, "429": { description: "Rate limit exceeded" } },
        },
      },
      "/area": {
        get: {
          summary: "Bounding-box spatial query (west,south,east,north or OGC bbox=w,s,e,n)",
          parameters: [
            { name: "bbox", in: "query", required: false, schema: { type: "string", example: "-122.40,47.50,-122.30,47.58" } },
            { name: "west", in: "query", required: false, schema: { type: "number" } },
            { name: "south", in: "query", required: false, schema: { type: "number" } },
            { name: "east", in: "query", required: false, schema: { type: "number" } },
            { name: "north", in: "query", required: false, schema: { type: "number" } },
            { name: "layers", in: "query", required: false, schema: { type: "string" } },
            { name: "user_id", in: "query", required: false, schema: { type: "string", enum: Object.keys(USER_PROFILES) } },
            { name: "include_fields", in: "query", required: false, schema: { type: "string" } },
            { name: "exclude_fields", in: "query", required: false, schema: { type: "string" } },
            { name: "max_records", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 500 } },
            { name: "include_ecef", in: "query", required: false, schema: { type: "boolean", default: true } },
            { name: "format", in: "query", required: false, schema: { type: "string", enum: ["json", "geojson"], default: "json" } },
          ],
          responses: { "200": { description: "Filtered spatial response (JSON or application/geo+json)" }, "400": { description: "Validation error" }, "429": { description: "Rate limit exceeded" } },
        },
      },
      "/convert": {
        post: {
          summary: "Stateless bidirectional 2D <-> 3D <-> N-D deterministic conversion (tilbit.envelope/v1)",
          responses: { "200": { description: "Converted spatial envelopes/GeoJSON/ECEF with explicit provenance" }, "400": { description: "Validation error" }, "413": { description: "Payload exceeds 256 KB" } },
        },
      },
      "/enrich": {
        post: {
          summary: "Stateless batch 2D/3D/N-D enrichment with 3DEP elevation, FEMA flood, USDA soil, and open layers",
          responses: { "200": { description: "Enriched tilbit.envelope/v1 or GeoJSON FeatureCollection" }, "400": { description: "Validation error or feature cap exceeded" }, "413": { description: "Payload exceeds 256 KB" } },
        },
      },
      "/v1/revocation": { get: { summary: "Off-host signed revocation status check (no-store)", responses: { "200": { description: "Signed revocation witness response" } } } },
      "/v1/witness/key": { post: { summary: "Deposit immutable owner Ed25519 key", responses: { "200": { description: "Key deposited" } } } },
      "/v1/witness/register": { post: { summary: "Register portable share channel (Ed25519 signed)", responses: { "200": { description: "Channel registered" } } } },
      "/v1/witness/revoke": { post: { summary: "Permanently revoke portable share channel (sticky)", responses: { "200": { description: "Channel revoked" } } } },
    },
  };
}

export function llmsTxt(origin) {
  return `# Tilbit v9 Universal 3D Spatial Gateway (v${VERSION})
> Free, zero-install, zero-SDK-lock-in 3D spatial truth (ITRF2020/ECEF), GeoJSON, and off-host cryptographic revocation witness.

## Quick Examples (Plain HTTP GET, CORS Enabled)
- Point lookup (everyday/agent summary — elevation, flood zone, soil, nearby infrastructure):
  GET ${origin}/point?lat=47.54&lon=-122.34&radius_m=1500
- Area lookup (OGC bbox + RFC 7946 GeoJSON for QGIS/Leaflet/Mapbox):
  GET ${origin}/area?bbox=-122.40,47.50,-122.30,47.58&format=geojson
- Fast static-layer filtered query (skips upstream calls, <100ms):
  GET ${origin}/area?bbox=-122.40,47.50,-122.30,47.58&layers=populated_places,airports&max_records=5
- Bidirectional 2D <-> 3D <-> N-D conversion (lossless ECEF, synthesized 3DEP, lossy 2D disclosure):
  POST ${origin}/convert  {"target_format":"tilbit_envelope","z_policy":"synthesize_3dep","input":{"lat":47.54,"lon":-122.34}}
- Stateless batch 3D + federal context enrichment (up to 15 live / 50 static features):
  POST ${origin}/enrich   {"layers":["elevation","flood","soil"],"input":[{"lat":47.54,"lon":-122.34}]}
- Named profile filter:
  GET ${origin}/area?west=-122.40&south=47.50&east=-122.30&north=47.58&user_id=us-west-aviation

## Discovery & Standards
- Zero-Human Self-Discovery: ${origin}/.well-known/tilbit.json
- Zero-Install Remote Streamable HTTP MCP: POST ${origin}/mcp
- Compact Verifiable Handoff: add detail=compact on /point, /area, POST /convert, POST /enrich (returns morton_114 + content_sha256 + autonomy block)
- OpenAPI 3.1: ${origin}/openapi.json
- Zero-PII Telemetry Summary: ${origin}/metrics/summary
- Health: ${origin}/health
- Valid layers: ${ALL_LAYERS.join(", ")}
- Named profiles: ${Object.keys(USER_PROFILES).join(", ")}
- Immutable Frame Registry v1: GET ${origin}/frames | POST ${origin}/frames (409 on mutated method_hash, 422 on missing re-projection link)
- Extensible N-D Axis Registry v1: GET ${origin}/axes | POST ${origin}/axes (xyz:m114, xy:2d, t:us, u:mm, sc:lod, sp:nm, p:prob + custom axes)
- DNS-Style URI Resolution: GET ${origin}/resolve?uri=tilbit://0@v1/e1/xyz:m114/00000000000000000000000000000
- Deterministic N-D -> 3D -> 2D Down-Projection: GET ${origin}/project?uri=tilbit://...&target=3d|2d
- Overture GERS -> Frame 0 Aliasing: GET ${origin}/aliases?gers=<id>
- Live 3D Viewer & Step Into Your Photo (0 bytes uploaded): https://throttler300.github.io/tilbit-v9/
- Off-host Revocation Witness: GET ${origin}/v1/revocation | POST ${origin}/v1/witness/{key,register,revoke}
- Source & MCP Server: https://github.com/throttler300/tilbit-v9 (MCP Registry: io.github.throttler300/tilbit-v9)
- License: Public reads return source & license per layer (public domain / open datasets). Static public reads are free ($0).
`;
}
