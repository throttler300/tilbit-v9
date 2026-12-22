// Tilbit v0.4.0 Autonomous Machine & Cognitive-Mesh Protocol Invariants:
// 1. Canonical SHA-256 verifiable handoff (Web Crypto)
// 2. Machine-readable autonomy/uncertainty contract
// 3. Zero-human self-discovery (/.well-known/tilbit.json)
// 4. Zero-install Remote Streamable HTTP MCP (POST /mcp)

function canonicalSort(val) {
  if (val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) return val.map(canonicalSort);
  const out = {};
  for (const k of Object.keys(val).sort()) {
    out[k] = canonicalSort(val[k]);
  }
  return out;
}

export async function canonicalSha256Hex(obj) {
  const canon = JSON.stringify(canonicalSort(obj));
  const bytes = new TextEncoder().encode(canon);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function buildAutonomy({
  coverageStatus,
  advisoryOnly,
  verticalAccuracyNote,
  horizontalAccuracyM = null,
  safeForAutonomousAction,
}) {
  return {
    coverage_status: coverageStatus,
    advisory_only: Boolean(advisoryOnly),
    vertical_accuracy_note: verticalAccuracyNote,
    horizontal_accuracy_m: horizontalAccuracyM,
    safe_for_autonomous_action: Boolean(safeForAutonomousAction),
  };
}

export function wellKnownTilbit(origin, version, validLayers, validProfiles) {
  return {
    schema: "tilbit.discovery/v1",
    service: "tilbit-v9-gateway",
    version,
    crs: "ITRF2020",
    charges_enabled: false,
    auth_required_for_public_reads: false,
    transports: {
      http_rest: origin,
      mcp_streamable_http: origin + "/mcp",
      mcp_registry_id: "io.github.throttler300/tilbit-v9",
    },
    endpoints: {
      discovery: origin + "/.well-known/tilbit.json",
      health: origin + "/health",
      openapi: origin + "/openapi.json",
      llms_txt: origin + "/llms.txt",
      mcp: origin + "/mcp",
      point: origin + "/point",
      area: origin + "/area",
      convert: origin + "/convert",
      enrich: origin + "/enrich",
      frames: origin + "/frames",
      axes: origin + "/axes",
      resolve: origin + "/resolve",
      project: origin + "/project",
      aliases: origin + "/aliases",
      links: origin + "/links",
      branches: origin + "/branches",
      revocation_status: origin + "/v1/revocation",
      revocation_witness: origin + "/v1/witness/{key,register,revoke}",
    },
    schemas: {
      address: "tilbit.addr/v2",
      axis_registry: "axis.registry/v1",
      frame_manifest: "frame.manifest/v1",
      envelope: "tilbit.envelope/v1",
      convert_response: "tilbit.convert_response/v1",
      enrich_response: "tilbit.enrich_response/v1",
      compact_detail_param: "detail=compact",
      delegation_hook_fields: ["on_behalf_of", "issuer_agent_id", "scope", "expires_at", "max_hops"],
    },
    autonomy_contract: {
      fields: ["coverage_status", "advisory_only", "vertical_accuracy_note", "horizontal_accuracy_m", "safe_for_autonomous_action"],
      safe_rule: "true only for lossless deterministic geometric conversions with full coverage and zero upstream failure; false for advisory federal layers, partial failures, or outside_coverage.",
    },
    limits: {
      max_body_bytes: 262144,
      convert_max_features: 50,
      enrich_live_max_features: 15,
      enrich_static_max_features: 50,
      area_max_deg_per_side: 0.25,
      point_radius_m_range: [50, 10000],
    },
    valid_layers: validLayers,
    valid_profiles: validProfiles,
    error_contract: { format: { error: "string", code: "MACHINE_CODE" }, cors: "*" },
  };
}

const REMOTE_MCP_TOOLS = [
  {
    name: "query_point",
    description: "Zero-install 3D spatial point lookup (elevation m/ft, FEMA flood, USDA soil, open layers, autonomy block). Supports detail='compact'.",
    inputSchema: {
      type: "object",
      required: ["lat", "lon"],
      properties: {
        lat: { type: "number", minimum: -90, maximum: 90 },
        lon: { type: "number", minimum: -180, maximum: 180 },
        radius_m: { type: "number", minimum: 50, maximum: 10000, default: 1000 },
        layers: { type: "array", items: { type: "string" } },
        detail: { type: "string", enum: ["full", "compact"], default: "full" },
      },
    },
  },
  {
    name: "query_area",
    description: "Zero-install 3D spatial area query (bbox <= 0.25 deg/side) with dynamic layer filtering, GeoJSON, and detail='compact'.",
    inputSchema: {
      type: "object",
      required: ["bbox"],
      properties: {
        bbox: { type: "array", items: { type: "number" }, minItems: 4, maxItems: 4 },
        layers: { type: "array", items: { type: "string" } },
        max_records: { type: "integer", minimum: 1, maximum: 500 },
        format: { type: "string", enum: ["json", "geojson"], default: "json" },
        detail: { type: "string", enum: ["full", "compact"], default: "full" },
      },
    },
  },
  {
    name: "convert_spatial_envelope",
    description: "Deterministic bidirectional 2D <-> 3D <-> N-D conversion (tilbit.envelope/v1, GeoJSON, ITRF2020 ECEF) with explicit provenance, autonomy block, and delegation hook.",
    inputSchema: {
      type: "object",
      required: ["input"],
      properties: {
        input: { description: "GeoJSON Feature/FeatureCollection, ECEF object/array, pin, or tilbit.envelope/v1" },
        target_format: { type: "string", enum: ["tilbit_envelope", "2d_geojson", "3d_geojson", "ecef_itrf2020"], default: "tilbit_envelope" },
        z_policy: { type: "string", enum: ["preserve", "synthesize_3dep", "caller_default", "drop_to_2d"], default: "preserve" },
        default_h_m: { type: "number" },
        preserve_dimensions: { type: "boolean", default: true },
        detail: { type: "string", enum: ["full", "compact"], default: "full" },
      },
    },
  },
  {
    name: "enrich_spatial_features",
    description: "Stateless batch enrichment of 2D/3D/N-D spatial inputs (max 15 live / 50 static) with 3DEP elevation, FEMA flood, USDA soil, open layers, and autonomy block.",
    inputSchema: {
      type: "object",
      required: ["input"],
      properties: {
        input: { description: "GeoJSON Feature/FeatureCollection, pin array, or tilbit.envelope/v1" },
        layers: { type: "array", items: { type: "string" } },
        radius_m: { type: "number", minimum: 50, maximum: 10000, default: 1000 },
        output_format: { type: "string", enum: ["tilbit_envelope", "geojson"], default: "tilbit_envelope" },
        detail: { type: "string", enum: ["full", "compact"], default: "full" },
      },
    },
  },
  {
    name: "list_frames",
    description: "List registered immutable coordinate frames in Tilbit Frame Registry v1 (including Earth Anchor Frame 0).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "list_axes",
    description: "List registered dimensions in axis.registry/v1 (xyz:m114, xy:2d, t:us, u:mm, sc:lod, sp:nm, p:prob + custom axes).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "resolve_uri",
    description: "Resolve a versioned tilbit:// N-D URI to signed registry_authority, method_hash, content_sha256, parsed axes, and Frame-0 geodetic coordinates.",
    inputSchema: {
      type: "object",
      required: ["uri"],
      properties: { uri: { type: "string", description: "tilbit://<frame>@<ver>/e<enc>/<axes>/<keys>[#<branch>]" } },
    },
  },
  {
    name: "project_uri",
    description: "Deterministically down-project an N-D tilbit:// URI to 3D (xyz:m114) or 2D (xy:2d).",
    inputSchema: {
      type: "object",
      required: ["uri"],
      properties: {
        uri: { type: "string" },
        target: { type: "string", enum: ["3d", "2d"], default: "3d" },
      },
    },
  },
  {
    name: "resolve_gers_alias",
    description: "Resolve an Overture Maps GERS ID to its canonical Frame 0 tilbit:// URI.",
    inputSchema: {
      type: "object",
      properties: { gers: { type: "string", description: "Overture GERS ID (omit to list registered aliases)" } },
    },
  },
];

export async function handleRemoteMcp(request, env, deps) {
  const { json, corsHeaders, version, execPoint, execArea, execConvert, execEnrich, execFrames, execAxes, execResolve, execProject, execAliases } = deps;
  const mcpHeaders = { ...corsHeaders, "Cache-Control": "no-store" };

  let rpc;
  try {
    rpc = await request.json();
  } catch {
    return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400, mcpHeaders);
  }
  if (!rpc || typeof rpc !== "object" || rpc.jsonrpc !== "2.0") {
    return json({ jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } }, 400, mcpHeaders);
  }

  const method = rpc.method;
  const params = rpc.params || {};
  const hasId = Object.prototype.hasOwnProperty.call(rpc, "id");

  // Notifications carry no id (e.g. notifications/initialized) -> 202 Accepted per Streamable HTTP MCP
  if (!hasId) {
    return new Response(null, { status: 202, headers: mcpHeaders });
  }
  const id = rpc.id;

  if (method === "initialize") {
    const clientProto = typeof params.protocolVersion === "string" ? params.protocolVersion : "2025-03-26";
    return json({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: clientProto,
        serverInfo: { name: "tilbit-v9-gateway", version },
        capabilities: { tools: {} },
      },
    }, 200, mcpHeaders);
  }

  if (method === "ping") {
    return json({ jsonrpc: "2.0", id, result: {} }, 200, mcpHeaders);
  }

  if (method === "tools/list") {
    return json({ jsonrpc: "2.0", id, result: { tools: REMOTE_MCP_TOOLS } }, 200, mcpHeaders);
  }

  if (method === "tools/call") {
    const name = params.name;
    const args = params.arguments || {};
    try {
      let resp;
      if (name === "query_point") {
        resp = await execPoint(args, env);
      } else if (name === "query_area") {
        resp = await execArea(args, env);
      } else if (name === "convert_spatial_envelope") {
        resp = await execConvert(args);
      } else if (name === "enrich_spatial_features") {
        resp = await execEnrich(args, env);
      } else if (name === "list_frames" && execFrames) {
        resp = await execFrames();
      } else if (name === "list_axes" && execAxes) {
        resp = await execAxes();
      } else if (name === "resolve_uri" && execResolve) {
        resp = await execResolve(args);
      } else if (name === "project_uri" && execProject) {
        resp = await execProject(args);
      } else if (name === "resolve_gers_alias" && execAliases) {
        resp = await execAliases(args);
      } else {
        return json({ jsonrpc: "2.0", id, error: { code: -32601, message: "Unknown tool: " + String(name) } }, 200, mcpHeaders);
      }
      const payload = await resp.json();
      const isErr = resp.status >= 400;
      return json({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
          isError: isErr,
        },
      }, 200, mcpHeaders);
    } catch (err) {
      return json({ jsonrpc: "2.0", id, error: { code: -32000, message: String(err && err.message ? err.message : err) } }, 200, mcpHeaders);
    }
  }

  return json({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found: " + String(method) } }, 200, mcpHeaders);
}
