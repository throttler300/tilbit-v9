"""Tilbit Stage 2: Typed Cross-Frame Link Graph (Moat 2).
Persists directional + bidirectional typed edges across registered Frame 0 <-> Frame N URIs.
Rejects dangling / unregistered frame URIs with HTTP 422 (DANGLING_FRAME_URI).
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Any

from tilbit_v9.frames import (
    DEFAULT_FRAME_REGISTRY,
    REGISTRY_AUTHORITY,
    FrameRegistry,
    TilbitAddressError,
    canonical_sha256_hex,
    parse_uri,
)

VALID_RELATIONS = frozenset({
    "attached_to",
    "describes",
    "subsurface_of",
    "observes",
    "governs",
    "derived_from",
    "overlaps",
    "references",
})


class LinkGraph:
    """In-memory / serializable Cross-Frame Link Graph (K4)."""

    def __init__(self, frame_registry: FrameRegistry | None = None) -> None:
        self._frames = frame_registry or DEFAULT_FRAME_REGISTRY
        self._edges: dict[str, dict[str, Any]] = {}

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    def _validate_registered_uri(self, uri: str, role: str) -> str:
        parsed = parse_uri(uri)
        frame = self._frames.get(parsed.frame_id, parsed.frame_ver)
        if frame is None:
            raise TilbitAddressError(
                "DANGLING_FRAME_URI",
                f"{role} references unregistered frame {parsed.frame_id}@{parsed.frame_ver}",
                status=422,
            )
        return parsed.to_uri()

    def add_link(
        self,
        source_uri: str,
        target_uri: str,
        relation: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        rel = str(relation or "").strip().lower()
        if rel not in VALID_RELATIONS:
            raise TilbitAddressError(
                "INVALID_RELATION",
                f"relation {relation!r} not in {sorted(VALID_RELATIONS)}",
                status=400,
            )
        src = self._validate_registered_uri(source_uri, "source_uri")
        tgt = self._validate_registered_uri(target_uri, "target_uri")
        if src == tgt:
            raise TilbitAddressError("SELF_LINK", "source_uri and target_uri must differ", status=400)

        edge_id = canonical_sha256_hex({"source_uri": src, "target_uri": tgt, "relation": rel})[:24]
        edge = {
            "edge_id": edge_id,
            "source_uri": src,
            "target_uri": tgt,
            "relation": rel,
            "metadata": dict(metadata or {}),
            "created_utc": datetime.now(timezone.utc).isoformat(),
        }
        self._edges[edge_id] = edge
        out: dict[str, Any] = {
            "schema": "tilbit.link/v1",
            "registry_authority": REGISTRY_AUTHORITY,
            "edge": edge,
            "edge_count": len(self._edges),
        }
        out["content_sha256"] = canonical_sha256_hex(out)
        return out

    def traverse(self, root_uri: str, depth: int = 1) -> dict[str, Any]:
        if not (1 <= depth <= 3):
            raise TilbitAddressError("INVALID_DEPTH", "depth must be between 1 and 3", status=400)
        root = self._validate_registered_uri(root_uri, "uri")

        visited_nodes: set[str] = {root}
        matched_ids: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(root, 0)])

        while queue:
            curr, d = queue.popleft()
            if d >= depth:
                continue
            for eid, edge in self._edges.items():
                if edge["source_uri"] == curr:
                    matched_ids.add(eid)
                    nxt = edge["target_uri"]
                    if nxt not in visited_nodes:
                        visited_nodes.add(nxt)
                        queue.append((nxt, d + 1))
                elif edge["target_uri"] == curr:
                    matched_ids.add(eid)
                    nxt = edge["source_uri"]
                    if nxt not in visited_nodes:
                        visited_nodes.add(nxt)
                        queue.append((nxt, d + 1))

        matched = [self._edges[eid] for eid in sorted(matched_ids)]
        out: dict[str, Any] = {
            "schema": "tilbit.links_traversal/v1",
            "registry_authority": REGISTRY_AUTHORITY,
            "root_uri": root,
            "depth": depth,
            "edge_count_total": len(self._edges),
            "matched_count": len(matched),
            "nodes": sorted(visited_nodes),
            "matched_edges": matched,
        }
        out["content_sha256"] = canonical_sha256_hex(out)
        return out
