"""4/4 Deviation Rail Test Suite for PLAN.lock v4 & scripts/rail_check.py."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RAIL = REPO / "scripts" / "rail_check.py"


def _copy_minimal_lock_env(tmp_path: Path) -> None:
    for rel in ("PLAN.lock", "STAGE.current", "CEILING_AND_ARCHITECTURE.md", "STAGE_PLAN.md", "PARKING_LOT.md"):
        shutil.copy2(REPO / rel, tmp_path / rel)


def test_1_valid_v4_lock_passes() -> None:
    proc = subprocess.run(
        ["python3", str(RAIL), "--root", str(REPO), "--verify-lock"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "lock=v4" in proc.stdout


def test_2_tampered_locked_file_and_v1_downgrade_fail(tmp_path: Path) -> None:
    _copy_minimal_lock_env(tmp_path)
    (tmp_path / "STAGE_PLAN.md").write_text("# tampered\n", encoding="utf-8")
    p1 = subprocess.run(["python3", str(RAIL), "--root", str(tmp_path), "--verify-lock"], capture_output=True, text=True)
    assert p1.returncode == 1
    assert "LOCK VIOLATION" in p1.stdout

    shutil.copy2(REPO / "STAGE_PLAN.md", tmp_path / "STAGE_PLAN.md")
    lock = json.loads((tmp_path / "PLAN.lock").read_text(encoding="utf-8"))
    lock["version"] = "v1"
    (tmp_path / "PLAN.lock").write_text(json.dumps(lock), encoding="utf-8")
    p2 = subprocess.run(["python3", str(RAIL), "--root", str(tmp_path), "--verify-lock"], capture_output=True, text=True)
    assert p2.returncode == 1
    assert "LOCK VERSION VIOLATION" in p2.stdout


def test_3_out_of_scope_file_fails(tmp_path: Path) -> None:
    _copy_minimal_lock_env(tmp_path)
    proc = subprocess.run(
        ["python3", str(RAIL), "--root", str(tmp_path), "--verify-lock", "--stage", "stage-1l", "--files", "workers/tilbit-v9-query/wrangler.toml"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert "OUT-OF-SCOPE FILE" in proc.stdout


def test_4_charges_enabled_true_fails(tmp_path: Path) -> None:
    _copy_minimal_lock_env(tmp_path)
    (tmp_path / "README.md").write_text('CHARGES_' + 'ENABLED = "true"\n', encoding="utf-8")
    proc = subprocess.run(
        ["python3", str(RAIL), "--root", str(tmp_path), "--verify-lock", "--stage", "stage-1l", "--files", "README.md"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert "MATT-GATE VIOLATION" in proc.stdout
