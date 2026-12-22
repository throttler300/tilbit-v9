// Tilbit Stage 2: Git-Style Scenario Branches (Fork / Put / Diff / Merge / Discard)
// Free-tier Cloudflare KV backed (env.TILBIT_KV) with in-memory fallback for tests.

import { canonicalSha256Hex } from "./mesh.js";
import {
  REGISTRY_AUTHORITY,
  TilbitAddressError,
  formatUri,
  parseUri,
} from "./frames.js";

const KV_BRANCHES_KEY = "tilbit:branches:v1";
const BRANCH_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

function freshBranches() {
  return {
    main: {
      branch_id: "main",
      parent_branch: null,
      status: "active",
      description: "Primary physical reality branch",
      created_utc: new Date().toISOString(),
      observations: {},
    },
  };
}

let _memBranches = freshBranches();

export function resetBranchesMemory() {
  _memBranches = freshBranches();
}

async function loadBranches(env) {
  if (env && env.TILBIT_KV) {
    try {
      const raw = await env.TILBIT_KV.get(KV_BRANCHES_KEY, "json");
      if (raw && typeof raw === "object" && raw.main) return structuredClone(raw);
    } catch (_) {}
  }
  return structuredClone(_memBranches);
}

async function saveBranches(env, data) {
  _memBranches = structuredClone(data);
  if (env && env.TILBIT_KV) {
    await env.TILBIT_KV.put(KV_BRANCHES_KEY, JSON.stringify(data));
  }
}

function canonicalBaseUri(uri) {
  const p = parseUri(uri);
  return formatUri({ ...p, branch_id: null });
}

async function computeDiff(data, branch_id, base = "main") {
  const head = data[branch_id];
  const baseBr = data[base];
  if (!head) throw new TilbitAddressError("UNKNOWN_BRANCH", "Branch '" + branch_id + "' does not exist", 404);
  if (!baseBr) throw new TilbitAddressError("UNKNOWN_BRANCH", "Base branch '" + base + "' does not exist", 404);

  const obsBase = baseBr.observations || {};
  const obsHead = head.observations || {};
  const allUris = [...new Set([...Object.keys(obsBase), ...Object.keys(obsHead)])].sort();
  const added = [];
  const modified = [];
  const removed = [];

  for (const u of allUris) {
    const inB = Object.prototype.hasOwnProperty.call(obsBase, u);
    const inH = Object.prototype.hasOwnProperty.call(obsHead, u);
    if (!inB && inH) added.push({ uri: u, after: obsHead[u].observation });
    else if (inB && !inH) removed.push({ uri: u, before: obsBase[u].observation });
    else if (obsBase[u].observation_sha256 !== obsHead[u].observation_sha256) {
      modified.push({ uri: u, before: obsBase[u].observation, after: obsHead[u].observation });
    }
  }
  const out = {
    schema: "tilbit.branch_diff/v1",
    action: "diff",
    base,
    branch_id,
    added,
    modified,
    removed,
    changed_count: added.length + modified.length + removed.length,
    deterministic: true,
  };
  out.content_sha256 = await canonicalSha256Hex(out);
  return out;
}

export async function handleGetBranches(url, env, json, errJson) {
  const data = await loadBranches(env);
  const action = url.searchParams.get("action");
  const branch_id = url.searchParams.get("branch_id");
  const base = url.searchParams.get("base") || "main";
  try {
    if (action === "diff") {
      if (!branch_id) return errJson("MISSING_BRANCH_ID", "branch_id query parameter required for diff", 400);
      const d = await computeDiff(data, branch_id, base);
      return json(d, 200, { "Cache-Control": "no-store" });
    }
    if (branch_id) {
      const br = data[branch_id];
      if (!br) return errJson("UNKNOWN_BRANCH", "Branch '" + branch_id + "' does not exist", 404);
      return json({ schema: "tilbit.branch_detail/v1", durable: Boolean(env && env.TILBIT_KV), branch: br }, 200, { "Cache-Control": "no-store" });
    }
    const branches = Object.values(data).map((b) => ({
      branch_id: b.branch_id,
      parent_branch: b.parent_branch,
      status: b.status,
      description: b.description,
      observation_count: Object.keys(b.observations || {}).length,
    }));
    const out = {
      schema: "tilbit.branches_list/v1",
      registry_authority: REGISTRY_AUTHORITY,
      durable: Boolean(env && env.TILBIT_KV),
      count: branches.length,
      branches,
    };
    out.content_sha256 = await canonicalSha256Hex(out);
    return json(out, 200, { "Cache-Control": "no-store" });
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("BRANCH_ERROR", String(err?.message || err), 400);
  }
}

export async function handlePostBranches(request, env, json, errJson) {
  let body;
  try {
    body = await request.json();
  } catch {
    return errJson("INVALID_JSON", "Request body must be valid JSON", 400);
  }
  const action = String(body?.action || "").trim().toLowerCase();
  const data = await loadBranches(env);
  try {
    if (action === "fork") {
      const bid = String(body?.branch_id || "").trim();
      const from_branch = String(body?.from_branch || "main").trim();
      if (!BRANCH_RE.test(bid) || bid === "main") {
        throw new TilbitAddressError("INVALID_BRANCH_ID", "Invalid scenario branch_id '" + bid + "'", 400);
      }
      if (data[bid] && data[bid].status === "active") {
        throw new TilbitAddressError("BRANCH_EXISTS", "Active branch '" + bid + "' already exists", 409);
      }
      const parent = data[from_branch];
      if (!parent || parent.status !== "active") {
        throw new TilbitAddressError("UNKNOWN_BRANCH", "Parent branch '" + from_branch + "' is not active", 404);
      }
      data[bid] = {
        branch_id: bid,
        parent_branch: from_branch,
        status: "active",
        description: String(body?.description || ""),
        created_utc: new Date().toISOString(),
        observations: structuredClone(parent.observations || {}),
      };
      await saveBranches(env, data);
      const out = {
        schema: "tilbit.branch/v1",
        action: "fork",
        registry_authority: REGISTRY_AUTHORITY,
        branch_id: bid,
        parent_branch: from_branch,
        status: "active",
        observation_count: Object.keys(data[bid].observations).length,
      };
      out.content_sha256 = await canonicalSha256Hex(out);
      return json(out, 201, { "Cache-Control": "no-store" });
    }

    if (action === "put") {
      const bid = String(body?.branch_id || "").trim();
      const br = data[bid];
      if (!br || br.status !== "active") {
        throw new TilbitAddressError("UNKNOWN_BRANCH", "Active branch '" + bid + "' not found", 404);
      }
      const baseUri = canonicalBaseUri(body?.uri);
      const obs = body?.observation;
      if (!obs || typeof obs !== "object" || Array.isArray(obs)) {
        throw new TilbitAddressError("INVALID_OBSERVATION", "observation must be a JSON object", 400);
      }
      const obsHash = await canonicalSha256Hex(obs);
      const branchUri = bid === "main" ? baseUri : baseUri + "#" + bid;
      br.observations[baseUri] = { uri: baseUri, branch_uri: branchUri, observation: obs, observation_sha256: obsHash };
      await saveBranches(env, data);
      const out = {
        schema: "tilbit.branch_put/v1",
        action: "put",
        branch_id: bid,
        uri: baseUri,
        branch_uri: branchUri,
        observation_sha256: obsHash,
      };
      out.content_sha256 = await canonicalSha256Hex(out);
      return json(out, 200, { "Cache-Control": "no-store" });
    }

    if (action === "diff") {
      const bid = String(body?.branch_id || "").trim();
      const base = String(body?.base || "main").trim();
      const d = await computeDiff(data, bid, base);
      return json(d, 200, { "Cache-Control": "no-store" });
    }

    if (action === "merge") {
      const bid = String(body?.branch_id || "").trim();
      const target = String(body?.target || "main").trim();
      if (bid === target) throw new TilbitAddressError("INVALID_MERGE", "Cannot merge branch into itself", 400);
      const br = data[bid];
      const tgt = data[target];
      if (!br || br.status !== "active") throw new TilbitAddressError("UNKNOWN_BRANCH", "Active branch '" + bid + "' not found", 404);
      if (!tgt || tgt.status !== "active") throw new TilbitAddressError("UNKNOWN_BRANCH", "Target branch '" + target + "' not active", 404);
      const d = await computeDiff(data, bid, target);
      for (const item of [...d.added, ...d.modified]) {
        const obsHash = await canonicalSha256Hex(item.after);
        tgt.observations[item.uri] = {
          uri: item.uri,
          branch_uri: target === "main" ? item.uri : item.uri + "#" + target,
          observation: item.after,
          observation_sha256: obsHash,
        };
      }
      for (const item of d.removed) delete tgt.observations[item.uri];
      br.status = "merged";
      await saveBranches(env, data);
      const out = {
        schema: "tilbit.branch_merge/v1",
        action: "merge",
        branch_id: bid,
        target,
        status: "merged",
        applied_changes: d.changed_count,
        diff_sha256: d.content_sha256,
      };
      out.content_sha256 = await canonicalSha256Hex(out);
      return json(out, 200, { "Cache-Control": "no-store" });
    }

    if (action === "discard") {
      const bid = String(body?.branch_id || "").trim();
      if (bid === "main") throw new TilbitAddressError("PROTECTED_BRANCH", "Cannot discard main branch", 400);
      const br = data[bid];
      if (!br || br.status !== "active") throw new TilbitAddressError("UNKNOWN_BRANCH", "Active branch '" + bid + "' not found", 404);
      br.status = "discarded";
      br.observations = {};
      await saveBranches(env, data);
      const out = {
        schema: "tilbit.branch_discard/v1",
        action: "discard",
        branch_id: bid,
        status: "discarded",
      };
      out.content_sha256 = await canonicalSha256Hex(out);
      return json(out, 200, { "Cache-Control": "no-store" });
    }

    return errJson("INVALID_ACTION", "action must be one of fork, put, diff, merge, discard", 400);
  } catch (err) {
    if (err instanceof TilbitAddressError) return errJson(err.code, err.message, err.status);
    return errJson("BRANCH_ERROR", String(err?.message || err), 400);
  }
}
