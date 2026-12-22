// Tilbit Stage 2: Persistent Cross-Frame Link Graph (Moat 2)
// Free-tier Cloudflare KV backed (env.TILBIT_KV) with in-memory fallback for tests.
// Rejects dangling / unregistered frame URIs with HTTP 422 (DANGLING_FRAME_URI).

import { canonicalSha256Hex } from "./mesh.js";
import {
  REGISTRY_AUTHORITY,
  TilbitAddressError,
  defaultFrameRegistry,
  formatUri,
  parseUri,
} from "./frames.js";

const KV_LINKS_KEY = "tilbit:links:v1";
const KV_FRAMES_KEY = "tilbit:frames:v1";
const VALID_RELATIONS = new Set([
  "attached_to",
  "describes",
  "subsurface_of",
  "observes",
  "governs",
  "derived_from",
  "overlaps",
  "references",
]);

let _memEdges = {};

export function resetLinksMemory() {
  _memEdges = {};
}

async function loadEdges(env) {
  if (env && env.TILBIT_KV) {
    try {
      const raw = await env.TILBIT_KV.get(KV_LINKS_KEY, "json");
      if (raw && typeof raw === "object") return { ...raw };
    } catch (_) {}
  }
  return { ..._memEdges };
}

async function saveEdges(env, edges) {
  _memEdges = { ...edges };
  if (env && env.TILBIT_KV) {
    await env.TILBIT_KV.put(KV_LINKS_KEY, JSON.stringify(edges));
  }
}

async function validateRegisteredUri(uri, role, env, frameRegistry = defaultFrameRegistry) {
  const parsed = parseUri(uri);
  let frame = await frameRegistry.get(parsed.frame_id, parsed.frame_ver);
  if (!frame && env && env.TILBIT_KV) {
    try {
      const kvFrames = await env.TILBIT_KV.get(KV_FRAMES_KEY, "json");
      if (kvFrames && kvFrames[parsed.frame_id + "@" + parsed.frame_ver]) {
        frame = kvFrames[parsed.frame_id + "@" + parsed.frame_ver];
      }
    } catch (_) {}
  }
  if (!frame) {
    throw new TilbitAddressError(
      "DANGLING_FRAME_URI",
      role + " references unregistered frame " + parsed.frame_id + "@" + parsed.frame_ver,
      422
    );
  }
  return formatUri(parsed);
}

export async function handlePostLinks(request, env, json, errJson) {
  let body;
  try {
    body = await request.json();
  } catch {
    return errJson("INVALID_JSON", "Request body must be valid JSON", 400);
  }
  try {
    const rel = String(body?.relation || "").trim().toLowerCase();
    if (!VALID_RELATIONS.has(rel)) {
      throw new TilbitAddressError("INVALID_RELATION", "Unsupported relation '" + rel + "'", 400);
    }
    const src = await validateRegisteredUri(body?.source_uri, "source_uri", env);
    const tgt = await validateRegisteredUri(body?.target_uri, "target_uri", env);
    if (src === tgt) {
      throw new TilbitAddressError("SELF_LINK", "source_uri and target_uri must differ", 400);
    }
    const edge_id = (await canonicalSha256Hex({ source_uri: src, target_uri: tgt, relation: rel })).slice(0, 24);
    const edges = await loadEdges(env);
    const edge = {
      edge_id,
      source_uri: src,
      target_uri: tgt,
      relation: rel,
      metadata: body?.metadata && typeof body.metadata === "object" ? body.metadata : {},
      created_utc: new Date().toISOString(),
    };
    edges[edge_id] = edge;
    await saveEdges(env, edges);
    const out = {
      schema: "tilbit.link/v1",
      registry_authority: REGISTRY_AUTHORITY,
      durable: Boolean(env && env.TILBIT_KV),
      edge,
      edge_count: Object.keys(edges).length,
    };
    out.content_sha256 = await canonicalSha256Hex(out);
    return json(out, 201, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("LINK_ERROR", String(err?.message || err), 400);
  }
}

export async function handleGetLinks(url, env, json, errJson) {
  const uri = url.searchParams.get("uri");
  const edges = await loadEdges(env);
  if (!uri) {
    const list = Object.values(edges);
    const out = {
      schema: "tilbit.links_list/v1",
      registry_authority: REGISTRY_AUTHORITY,
      durable: Boolean(env && env.TILBIT_KV),
      edge_count_total: list.length,
      edges: list,
    };
    out.content_sha256 = await canonicalSha256Hex(out);
    return json(out, 200, { "Cache-Control": "no-store" });
  }
  const depthRaw = url.searchParams.get("depth");
  const depth = depthRaw ? Number(depthRaw) : 1;
  if (!Number.isInteger(depth) || depth < 1 || depth > 3) {
    return errJson("INVALID_DEPTH", "depth must be an integer between 1 and 3", 400);
  }
  try {
    const root = await validateRegisteredUri(uri, "uri", env);
    const visited = new Set([root]);
    const matchedIds = new Set();
    const queue = [[root, 0]];
    while (queue.length > 0) {
      const [curr, d] = queue.shift();
      if (d >= depth) continue;
      for (const [eid, edge] of Object.entries(edges)) {
        if (edge.source_uri === curr) {
          matchedIds.add(eid);
          if (!visited.has(edge.target_uri)) {
            visited.add(edge.target_uri);
            queue.push([edge.target_uri, d + 1]);
          }
        } else if (edge.target_uri === curr) {
          matchedIds.add(eid);
          if (!visited.has(edge.source_uri)) {
            visited.add(edge.source_uri);
            queue.push([edge.source_uri, d + 1]);
          }
        }
      }
    }
    const matched_edges = [...matchedIds].sort().map((id) => edges[id]);
    const out = {
      schema: "tilbit.links_traversal/v1",
      registry_authority: REGISTRY_AUTHORITY,
      durable: Boolean(env && env.TILBIT_KV),
      root_uri: root,
      depth,
      edge_count_total: Object.keys(edges).length,
      matched_count: matched_edges.length,
      nodes: [...visited].sort(),
      matched_edges,
    };
    out.content_sha256 = await canonicalSha256Hex(out);
    return json(out, 200, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("LINK_TRAVERSE_ERROR", String(err?.message || err), 400);
  }
}
