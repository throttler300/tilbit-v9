"""Declarative contract zero-drift & Python <-> JS golden-vector parity tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from tilbit_v9.tier1.geodesy import encode_morton_114, geodetic_to_ecef

ROOT = Path(__file__).resolve().parents[1]


def test_declarative_contract_zero_drift() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "sync_contract.py"), "--check"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"Contract drift detected:\n{proc.stdout}\n{proc.stderr}"


def test_python_matches_golden_vectors() -> None:
    doc = json.loads((ROOT / "contract" / "golden_vectors.json").read_text(encoding="utf-8"))
    tol = float(doc["ecef_tolerance_m"])
    assert len(doc["vectors"]) >= 10
    for v in doc["vectors"]:
        x, y, z = geodetic_to_ecef(v["lon_deg"], v["lat_deg"], v["h_m"])
        assert abs(x - v["expected"]["x_ecef_m"]) <= tol, v["id"]
        assert abs(y - v["expected"]["y_ecef_m"]) <= tol, v["id"]
        assert abs(z - v["expected"]["z_ecef_m"]) <= tol, v["id"]
        assert encode_morton_114(x, y, z) == v["expected"]["morton_114"], v["id"]


def test_node_js_golden_vector_parity_and_worker_modules() -> None:
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "workers" / "tilbit-v9-query" / "test" / "parity.test.mjs")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"Node parity/module tests failed:\n{proc.stdout}\n{proc.stderr}"
