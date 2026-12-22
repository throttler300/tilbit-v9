"""Tilbit Stage 2: Git-Style Scenario Branches (Fork / Put / Diff / Merge / Discard).
Allows users and agents to fork future/what-if states, mutate observations on a branch
without touching main, diff deterministically against main, and merge or discard cleanly.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Any

from tilbit_v9.frames import (
    REGISTRY_AUTHORITY,
    TilbitAddressError,
    canonical_sha256_hex,
    parse_uri,
)

BRANCH_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class BranchStore:
    """Deterministic Git-style scenario branch manager (K3/C32)."""

    def __init__(self) -> None:
        self._branches: dict[str, dict[str, Any]] = {
            "main": {
                "branch_id": "main",
                "parent_branch": None,
                "status": "active",
                "description": "Primary physical reality branch",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "observations": {},
            }
        }

    def _require_active(self, branch_id: str) -> dict[str, Any]:
        br = self._branches.get(branch_id)
        if br is None:
            raise TilbitAddressError("UNKNOWN_BRANCH", f"Branch {branch_id!r} does not exist", status=404)
        if br["status"] != "active":
            raise TilbitAddressError("BRANCH_CLOSED", f"Branch {branch_id!r} is {br['status']}", status=409)
        return br

    def _canonical_base_uri(self, uri: str) -> str:
        parsed = parse_uri(uri)
        parsed.branch_id = None
        return parsed.to_uri()

    def fork(self, branch_id: str, from_branch: str = "main", description: str = "") -> dict[str, Any]:
        bid = str(branch_id or "").strip()
        if not BRANCH_RE.match(bid) or bid == "main":
            raise TilbitAddressError("INVALID_BRANCH_ID", f"Invalid scenario branch_id {branch_id!r}", status=400)
        if bid in self._branches and self._branches[bid]["status"] == "active":
            raise TilbitAddressError("BRANCH_EXISTS", f"Active branch {bid!r} already exists", status=409)
        parent = self._require_active(from_branch)
        rec = {
            "branch_id": bid,
            "parent_branch": from_branch,
            "status": "active",
            "description": str(description or ""),
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "observations": copy.deepcopy(parent["observations"]),
        }
        self._branches[bid] = rec
        out: dict[str, Any] = {
            "schema": "tilbit.branch/v1",
            "action": "fork",
            "registry_authority": REGISTRY_AUTHORITY,
            "branch_id": bid,
            "parent_branch": from_branch,
            "status": "active",
            "observation_count": len(rec["observations"]),
        }
        out["content_sha256"] = canonical_sha256_hex(out)
        return out

    def put(self, branch_id: str, uri: str, observation: dict[str, Any]) -> dict[str, Any]:
        br = self._require_active(branch_id)
        base_uri = self._canonical_base_uri(uri)
        if not isinstance(observation, dict):
            raise TilbitAddressError("INVALID_OBSERVATION", "observation must be a JSON object", status=400)
        entry = {
            "uri": base_uri,
            "branch_uri": base_uri if branch_id == "main" else f"{base_uri}#{branch_id}",
            "observation": copy.deepcopy(observation),
            "observation_sha256": canonical_sha256_hex(observation),
        }
        br["observations"][base_uri] = entry
        out: dict[str, Any] = {
            "schema": "tilbit.branch_put/v1",
            "action": "put",
            "branch_id": branch_id,
            "uri": base_uri,
            "branch_uri": entry["branch_uri"],
            "observation_sha256": entry["observation_sha256"],
        }
        out["content_sha256"] = canonical_sha256_hex(out)
        return out

    def get_observations(self, branch_id: str) -> dict[str, Any]:
        br = self._branches.get(branch_id)
        if br is None:
            raise TilbitAddressError("UNKNOWN_BRANCH", f"Branch {branch_id!r} does not exist", status=404)
        return copy.deepcopy(br["observations"])

    def diff(self, branch_id: str, base: str = "main") -> dict[str, Any]:
        b_target = self._branches.get(branch_id)
        b_base = self._branches.get(base)
        if b_target is None:
            raise TilbitAddressError("UNKNOWN_BRANCH", f"Branch {branch_id!r} does not exist", status=404)
        if b_base is None:
            raise TilbitAddressError("UNKNOWN_BRANCH", f"Base branch {base!r} does not exist", status=404)

        obs_base = b_base["observations"]
        obs_head = b_target["observations"]
        added: list[dict[str, Any]] = []
        modified: list[dict[str, Any]] = []
        removed: list[dict[str, Any]] = []

        for uri in sorted(set(obs_base.keys()) | set(obs_head.keys())):
            in_base = uri in obs_base
            in_head = uri in obs_head
            if not in_base and in_head:
                added.append({"uri": uri, "after": obs_head[uri]["observation"]})
            elif in_base and not in_head:
                removed.append({"uri": uri, "before": obs_base[uri]["observation"]})
            elif obs_base[uri]["observation_sha256"] != obs_head[uri]["observation_sha256"]:
                modified.append({
                    "uri": uri,
                    "before": obs_base[uri]["observation"],
                    "after": obs_head[uri]["observation"],
                })

        out: dict[str, Any] = {
            "schema": "tilbit.branch_diff/v1",
            "action": "diff",
            "base": base,
            "branch_id": branch_id,
            "added": added,
            "modified": modified,
            "removed": removed,
            "changed_count": len(added) + len(modified) + len(removed),
            "deterministic": True,
        }
        out["content_sha256"] = canonical_sha256_hex(out)
        return out

    def merge(self, branch_id: str, target: str = "main") -> dict[str, Any]:
        if branch_id == target:
            raise TilbitAddressError("INVALID_MERGE", "Cannot merge a branch into itself", status=400)
        br = self._require_active(branch_id)
        tgt = self._require_active(target)
        d = self.diff(branch_id, base=target)

        for item in d["added"]:
            self.put(target, item["uri"], item["after"])
        for item in d["modified"]:
            self.put(target, item["uri"], item["after"])
        for item in d["removed"]:
            tgt["observations"].pop(item["uri"], None)

        br["status"] = "merged"
        out: dict[str, Any] = {
            "schema": "tilbit.branch_merge/v1",
            "action": "merge",
            "branch_id": branch_id,
            "target": target,
            "status": "merged",
            "applied_changes": d["changed_count"],
            "diff_sha256": d["content_sha256"],
        }
        out["content_sha256"] = canonical_sha256_hex(out)
        return out

    def discard(self, branch_id: str) -> dict[str, Any]:
        if branch_id == "main":
            raise TilbitAddressError("PROTECTED_BRANCH", "Cannot discard main branch", status=400)
        br = self._require_active(branch_id)
        br["status"] = "discarded"
        br["observations"] = {}
        out: dict[str, Any] = {
            "schema": "tilbit.branch_discard/v1",
            "action": "discard",
            "branch_id": branch_id,
            "status": "discarded",
        }
        out["content_sha256"] = canonical_sha256_hex(out)
        return out

    def list_branches(self) -> list[dict[str, Any]]:
        return [
            {
                "branch_id": b["branch_id"],
                "parent_branch": b["parent_branch"],
                "status": b["status"],
                "description": b["description"],
                "observation_count": len(b["observations"]),
            }
            for b in self._branches.values()
        ]
