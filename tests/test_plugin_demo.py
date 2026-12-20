"""Plugin demo command: read, write, encrypt, share, filtered read, revoke, fail closed."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tilbit_v9.sdk import VIEW_PRESET_LAYERS

SRC = Path(__file__).resolve().parents[1] / "src"


def test_plugin_demo_drone_hazards_and_revoked_read() -> None:
    env = dict(os.environ)
    env.update({"PGHOST": "/nonexistent-tilbit-pg-socket", "PGCONNECT_TIMEOUT": "3"})
    env["PYTHONPATH"] = str(SRC)
    proc = subprocess.run(
        [sys.executable, "-m", "tilbit_v9.plugin_demo", "--view", "drone_hazards"],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    names = [op["operation"] for op in payload["operations"]]
    assert names == [
        "read",
        "write",
        "encrypt",
        "share",
        "filtered_read",
        "revoke",
        "fail_closed",
    ]
    assert all(op["ok"] is True for op in payload["operations"])
    filtered = next(op for op in payload["operations"] if op["operation"] == "filtered_read")
    assert filtered["layers"] == sorted(VIEW_PRESET_LAYERS["drone_hazards"])
    closed = next(op for op in payload["operations"] if op["operation"] == "fail_closed")
    assert "GRANT_REVOKED" in closed["error"]
