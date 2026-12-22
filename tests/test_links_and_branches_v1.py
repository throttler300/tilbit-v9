"""Stage 2 Binary Done-Proofs & Moat 2 Check:
- Hard Binary Test: branch -> mutate observation on branch -> diff against main (main untouched) -> merge into main (and discard)
- Cross-Frame Link Graph: bidirectional Frame N <-> Frame 0 depth=2 traversal
- Moat 2 Check: persisted cross-frame edge count increments across requests & rejects dangling/unregistered frame URIs (HTTP 422)
- Worker JS parity via Node (mock KV)
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from tilbit_v9.branches import BranchStore
from tilbit_v9.frames import FrameRegistry, TilbitAddressError, encode_frame0_uri, format_uri
from tilbit_v9.links import LinkGraph

REPO = Path(__file__).resolve().parents[1]


def test_scenario_branch_fork_mutate_diff_merge_and_discard() -> None:
    """Hard Binary Test: fork -> mutate -> diff (main untouched) -> merge & discard deterministically."""
    store = BranchStore()
    uri_field = encode_frame0_uri(-92.8063, 42.8936, 295.4)
    uri_pipe = encode_frame0_uri(-92.8063, 42.8936, 293.0)

    # Seed main observation
    store.put("main", uri_field, {"crop": "corn", "drainage": "existing"})
    main_before = store.get_observations("main")

    # 1. Fork scenario branch
    forked = store.fork("tile-plan-2027", from_branch="main", description="What if we add subsurface tile?")
    assert forked["status"] == "active"

    # 2. Mutate existing URI + add new subsurface URI on branch
    store.put("tile-plan-2027", uri_field, {"crop": "corn", "drainage": "tiled_40ft"})
    store.put("tile-plan-2027", uri_pipe, {"asset": "subsurface_tile_line", "depth_m": -2.4})

    # 3. Confirm main is 100% untouched
    assert store.get_observations("main") == main_before
    assert uri_pipe not in store.get_observations("main")

    # 4. Deterministic diff against main
    d1 = store.diff("tile-plan-2027", base="main")
    d2 = store.diff("tile-plan-2027", base="main")
    assert d1["content_sha256"] == d2["content_sha256"]
    assert d1["changed_count"] == 2
    assert len(d1["added"]) == 1 and d1["added"][0]["uri"] == uri_pipe
    assert len(d1["modified"]) == 1 and d1["modified"][0]["before"]["drainage"] == "existing"
    assert d1["modified"][0]["after"]["drainage"] == "tiled_40ft"

    # 5. Merge into main
    merged = store.merge("tile-plan-2027", target="main")
    assert merged["status"] == "merged"
    assert merged["applied_changes"] == 2
    main_after = store.get_observations("main")
    assert main_after[uri_field]["observation"]["drainage"] == "tiled_40ft"
    assert uri_pipe in main_after

    # 6. Fork a second branch, mutate it, and discard cleanly without touching main
    store.fork("flood-2040", from_branch="main")
    store.put("flood-2040", uri_field, {"crop": "flooded"})
    disc = store.discard("flood-2040")
    assert disc["status"] == "discarded"
    assert store.get_observations("main")[uri_field]["observation"]["drainage"] == "tiled_40ft"


def test_cross_frame_link_graph_bidirectional_depth2_and_moat2_rejects_dangling_frame() -> None:
    """Moat 2 Check: Frame N <-> Frame 0 depth=2 bidirectional traversal + compounding edge count + 422 on dangling frame."""
    freg = FrameRegistry()
    freg.register({
        "frame_id": "knowledge-contracts",
        "frame_ver": "v1",
        "kind": "semantic_embedding",
        "projection_model_version": "embed-v1",
        "method_hash": "a" * 64,
    })
    freg.register({
        "frame_id": "cad-pipes",
        "frame_ver": "v1",
        "kind": "cad_local",
        "projection_model_version": "ifc-v4",
        "method_hash": "b" * 64,
    })

    graph = LinkGraph(frame_registry=freg)
    uri_contract = format_uri("knowledge-contracts", "v1", [("xy:2d", "10.0000000_20.0000000")])
    uri_parcel = encode_frame0_uri(-74.0134, 40.7127, 10.0)
    uri_pipe = format_uri("cad-pipes", "v1", [("xy:2d", "1.0000000_2.0000000")])

    # Edge 1: Contract (Frame N) -> Parcel (Frame 0)
    e1 = graph.add_link(uri_contract, uri_parcel, "governs", {"doc": "lease-2026"})
    assert e1["edge_count"] == 1

    # Edge 2: Pipe (Frame N2) -> Parcel (Frame 0)
    e2 = graph.add_link(uri_pipe, uri_parcel, "subsurface_of", {"diameter_mm": 300})
    assert e2["edge_count"] == 2

    # Bidirectional depth=2 traversal from Contract reaches Parcel AND Pipe!
    trav = graph.traverse(uri_contract, depth=2)
    assert trav["matched_count"] == 2
    assert set(trav["nodes"]) == {uri_contract, uri_parcel, uri_pipe}

    # Moat 2: Dangling / unregistered frame URI MUST fail with HTTP 422
    uri_dangling = format_uri("unregistered-ghost-frame", "v1", [("xy:2d", "0.0000000_0.0000000")])
    with pytest.raises(TilbitAddressError) as exc:
        graph.add_link(uri_dangling, uri_parcel, "attached_to")
    assert exc.value.status == 422
    assert exc.value.code == "DANGLING_FRAME_URI"


def test_worker_js_links_and_branches_parity_via_node() -> None:
    """Verify Worker JS /links & /branches end-to-end with mock KV persistence and Moat 2 422."""
    node_script = """
import assert from 'node:assert/strict';
import { handleFetch } from './workers/tilbit-v9-query/src/router.js';
import { resetLinksMemory } from './workers/tilbit-v9-query/src/links.js';
import { resetBranchesMemory } from './workers/tilbit-v9-query/src/branches.js';

resetLinksMemory();
resetBranchesMemory();

const kvMap = new Map();
const env = {
  TILBIT_KV: {
    async get(k, type) {
      const v = kvMap.get(k);
      if (v === undefined) return null;
      return type === 'json' ? JSON.parse(v) : v;
    },
    async put(k, v) { kvMap.set(k, String(v)); },
  },
};

const h = { 'Content-Type': 'application/json', 'X-Tilbit-Internal': '1' };

// Register Frame N
const rF = await handleFetch(new Request('https://tilbit.test/frames', {
  method: 'POST', headers: h,
  body: JSON.stringify({ frame_id: 'docs-farm', frame_ver: 'v1', kind: 'knowledge', projection_model_version: 'v1', method_hash: 'a'.repeat(64) }),
}), env);
assert.ok(rF.status === 201 || rF.status === 200);

const uriDoc = 'tilbit://docs-farm@v1/e1/xy:2d/1.0000000_2.0000000';
const uriParcel = 'tilbit://0@v1/e1/xyz:m114/65k67ljv5n2ihundhtodigm';
const uriSub = 'tilbit://0@v1/e1/xyz:m114/6ck0vq4f8af2pqnoc91p7ao';

// Create 2 persisted links
const l1 = await (await handleFetch(new Request('https://tilbit.test/links', {
  method: 'POST', headers: h,
  body: JSON.stringify({ source_uri: uriDoc, target_uri: uriParcel, relation: 'describes' }),
}), env)).json();
assert.equal(l1.edge_count, 1);
assert.equal(l1.durable, true);

const l2 = await (await handleFetch(new Request('https://tilbit.test/links', {
  method: 'POST', headers: h,
  body: JSON.stringify({ source_uri: uriParcel, target_uri: uriSub, relation: 'subsurface_of' }),
}), env)).json();
assert.equal(l2.edge_count, 2);

// Depth-2 traversal from Frame N reaches Frame 0 parcel + subsurface
const trav = await (await handleFetch(new Request('https://tilbit.test/links?uri=' + encodeURIComponent(uriDoc) + '&depth=2', { headers: { 'X-Tilbit-Internal': '1' } }), env)).json();
assert.equal(trav.matched_count, 2);
assert.equal(trav.nodes.length, 3);

// Moat 2: dangling frame rejected with 422
const bad = await handleFetch(new Request('https://tilbit.test/links', {
  method: 'POST', headers: h,
  body: JSON.stringify({ source_uri: 'tilbit://ghost-frame@v1/e1/xy:2d/0_0', target_uri: uriParcel, relation: 'attached_to' }),
}), env);
assert.equal(bad.status, 422);

// Branches: fork -> put -> diff (main untouched) -> merge
await handleFetch(new Request('https://tilbit.test/branches', {
  method: 'POST', headers: h,
  body: JSON.stringify({ action: 'put', branch_id: 'main', uri: uriParcel, observation: { state: 'baseline' } }),
}), env);
const rFork = await handleFetch(new Request('https://tilbit.test/branches', {
  method: 'POST', headers: h,
  body: JSON.stringify({ action: 'fork', branch_id: 'whatif-2030', from_branch: 'main' }),
}), env);
assert.equal(rFork.status, 201);

await handleFetch(new Request('https://tilbit.test/branches', {
  method: 'POST', headers: h,
  body: JSON.stringify({ action: 'put', branch_id: 'whatif-2030', uri: uriParcel, observation: { state: 'upgraded' } }),
}), env);

const dMain = await (await handleFetch(new Request('https://tilbit.test/branches?branch_id=main', { headers: { 'X-Tilbit-Internal': '1' } }), env)).json();
assert.equal(dMain.branch.observations[uriParcel].observation.state, 'baseline');

const dDiff = await (await handleFetch(new Request('https://tilbit.test/branches?action=diff&branch_id=whatif-2030&base=main', { headers: { 'X-Tilbit-Internal': '1' } }), env)).json();
assert.equal(dDiff.changed_count, 1);
assert.equal(dDiff.modified[0].after.state, 'upgraded');

const rMerge = await handleFetch(new Request('https://tilbit.test/branches', {
  method: 'POST', headers: h,
  body: JSON.stringify({ action: 'merge', branch_id: 'whatif-2030', target: 'main' }),
}), env);
assert.equal(rMerge.status, 200);
const dMain2 = await (await handleFetch(new Request('https://tilbit.test/branches?branch_id=main', { headers: { 'X-Tilbit-Internal': '1' } }), env)).json();
assert.equal(dMain2.branch.observations[uriParcel].observation.state, 'upgraded');

// Verify MCP tools/list still has 0 null entries (12 tools now)
const dMcp = await (await handleFetch(new Request('https://tilbit.test/mcp', {
  method: 'POST', headers: h,
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
}), env)).json();
assert.equal(dMcp.result.tools.length, 9);
assert.ok(dMcp.result.tools.every((t) => t && typeof t.name === 'string'));
console.log(JSON.stringify({ ok: true, mcp_tools: dMcp.result.tools.length }));
"""
    proc = subprocess.run(["node", "--input-type=module", "-e", node_script], cwd=str(REPO), capture_output=True, text=True)
    assert proc.returncode == 0, f"Worker Stage 2 Node test failed:\n{proc.stdout}\n{proc.stderr}"
    assert json.loads(proc.stdout.strip().splitlines()[-1])["ok"] is True
