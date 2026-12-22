#!/usr/bin/env python3
"""Single-source declarative contract checker & synchronizer for Tilbit v9.

Usage:
  python3 scripts/sync_contract.py --check   # exits 0 iff 0 drift across all synced files
  python3 scripts/sync_contract.py --write   # rewrites version fields from contract/tilbit.contract.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "contract" / "tilbit.contract.json"


def _check_or_update_regex(path: Path, pattern: str, replacement: str, expected_substr: str, write: bool) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if expected_substr in text:
        return []
    if not write:
        return [f"{path.relative_to(ROOT)}: missing expected {expected_substr!r}"]
    new_text, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count == 0:
        return [f"{path.relative_to(ROOT)}: could not match pattern {pattern!r}"]
    path.write_text(new_text, encoding="utf-8")
    return []


def run(write: bool = False) -> list[str]:
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    ver = contract["version"]
    drifts: list[str] = []

    # 1. pyproject.toml
    drifts.extend(_check_or_update_regex(
        ROOT / "pyproject.toml",
        r'^version = "[^"]+"',
        f'version = "{ver}"',
        f'version = "{ver}"',
        write,
    ))

    # 2. server.json
    srv_path = ROOT / "server.json"
    srv = json.loads(srv_path.read_text(encoding="utf-8"))
    srv_changed = False
    if srv.get("version") != ver:
        if write:
            srv["version"] = ver
            srv_changed = True
        else:
            drifts.append(f"server.json: top-level version {srv.get('version')!r} != {ver!r}")
    for idx, pkg in enumerate(srv.get("packages", [])):
        if pkg.get("version") != ver:
            if write:
                pkg["version"] = ver
                srv_changed = True
            else:
                drifts.append(f"server.json: packages[{idx}].version {pkg.get('version')!r} != {ver!r}")
    if srv_changed:
        srv_path.write_text(json.dumps(srv, indent=2) + "\n", encoding="utf-8")

    # 3. manifest.json
    man_path = ROOT / "manifest.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    if man.get("version") != ver:
        if write:
            man["version"] = ver
            man_path.write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
        else:
            drifts.append(f"manifest.json: version {man.get('version')!r} != {ver!r}")

    # 4. src/tilbit_v9/envelope.py
    drifts.extend(_check_or_update_regex(
        ROOT / "src" / "tilbit_v9" / "envelope.py",
        r'^VERSION = "[^"]+"',
        f'VERSION = "{ver}"',
        f'VERSION = "{ver}"',
        write,
    ))

    # 5. src/tilbit_v9/mcp_server.py
    drifts.extend(_check_or_update_regex(
        ROOT / "src" / "tilbit_v9" / "mcp_server.py",
        r'"serverInfo": \{"name": "tilbit-v9-mcp", "version": "[^"]+"\}',
        f'"serverInfo": {{"name": "tilbit-v9-mcp", "version": "{ver}"}}',
        f'"serverInfo": {{"name": "tilbit-v9-mcp", "version": "{ver}"}}',
        write,
    ))

    # 6. workers/tilbit-v9-query/src/constants.js
    const_path = ROOT / "workers" / "tilbit-v9-query" / "src" / "constants.js"
    drifts.extend(_check_or_update_regex(
        const_path,
        r'^export const VERSION = "[^"]+";',
        f'export const VERSION = "{ver}";',
        f'export const VERSION = "{ver}";',
        write,
    ))
    const_text = const_path.read_text(encoding="utf-8")
    for layer in contract["valid_layers"]:
        if f'"{layer}"' not in const_text:
            drifts.append(f"workers/tilbit-v9-query/src/constants.js: missing layer {layer!r}")
    for profile in contract["valid_profiles"]:
        if f'"{profile}"' not in const_text:
            drifts.append(f"workers/tilbit-v9-query/src/constants.js: missing profile {profile!r}")

    return drifts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify or sync Tilbit declarative contract")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Exit non-zero if any drift is detected")
    mode.add_argument("--write", action="store_true", help="Sync version strings from contract/tilbit.contract.json")
    args = ap.parse_args(argv)
    drifts = run(write=args.write)
    if drifts:
        for d in drifts:
            print(f"DRIFT: {d}", file=sys.stderr)
        return 1
    print(f"OK: 0 drift across {len(json.loads(CONTRACT_PATH.read_text())['synced_files'])} synced contract files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
