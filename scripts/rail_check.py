#!/usr/bin/env python3
"""
Tilbit Zero-AI Deviation Rail (rail_check.py)
Enforces PLAN.lock SHA-256 integrity, STAGE.current file/dir allowlists,
MATT-gate forbidden patterns (e.g. CHARGES_ENABLED = "true"), and optional binary done-proofs.
Exit 0 = PASS. Exit 1 = FAIL (blocks CI merge).
"""
import argparse
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

VALID_LOCK_VERSION = "v2"

FORBIDDEN_PATTERNS = [
    (r'CHARGES_ENABLED\s*=\s*["\']?true["\']?', "MATT-GATE VIOLATION: CHARGES_ENABLED set to true without v2+ lock approval"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_lock(root: Path) -> dict:
    lock_path = root / "PLAN.lock"
    if not lock_path.exists():
        print(f"FAIL: Missing {lock_path}", file=sys.stderr)
        sys.exit(1)
    return json.loads(lock_path.read_text(encoding="utf-8"))


def verify_lock_hashes(root: Path, lock: dict) -> list[str]:
    errors = []
    if lock.get("version") != VALID_LOCK_VERSION:
        errors.append(
            f"LOCK VERSION VIOLATION: expected PLAN.lock version {VALID_LOCK_VERSION!r}, got {lock.get('version')!r}"
        )
    for rel_path, expected_hash in lock.get("locked_files", {}).items():
        p = root / rel_path
        if not p.exists():
            errors.append(f"LOCK VIOLATION: Locked file missing: {rel_path}")
            continue
        actual = sha256_file(p)
        if actual != expected_hash:
            errors.append(
                f"LOCK VIOLATION: {rel_path} modified without Matt sign-off & version bump!\n"
                f"  expected: {expected_hash}\n"
                f"  actual:   {actual}"
            )
    return errors


def match_any_glob(rel_path: str, patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    for pat in patterns:
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(norm, pat):
            return True
    return False


def get_git_changed_files(root: Path, base: str) -> list[str]:
    cmd = ["git", "-C", str(root), "diff", "--name-only", base]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"FAIL: git diff failed: {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    uproc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
    )
    if uproc.returncode == 0:
        for line in uproc.stdout.splitlines():
            s = line.strip()
            if s and s not in files:
                files.append(s)
    return sorted(files)


def scan_forbidden_content(root: Path, files: list[str]) -> list[str]:
    errors = []
    skip = {"rail_check.py", "STAGE_PLAN.md", "CEILING_AND_ARCHITECTURE.md", "PLAN.lock", "STAGE_1_BUILDER_INSTRUCTION.md"}
    for rel in files:
        if Path(rel).name in skip:
            continue
        p = root / rel
        if not p.exists() or not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for pat, msg in FORBIDDEN_PATTERNS:
            if re.search(pat, text, flags=re.IGNORECASE):
                errors.append(f"{msg} (in {rel})")
    return errors


def check_stage_diff(root: Path, lock: dict, stage_id: str, files: list[str]) -> list[str]:
    stages = lock.get("stages", {})
    if stage_id not in stages:
        return [f"FAIL: Unknown stage '{stage_id}' in STAGE.current (known: {sorted(stages.keys())})"]
    if stages[stage_id].get("matt_gated"):
        return [f"MATT-GATE VIOLATION: {stage_id} requires explicit Matt sign-off and PLAN.lock v2+ bump"]
    non_parking = [f for f in files if f != "PARKING_LOT.md"]
    if non_parking == ["STAGE.current"]:
        return scan_forbidden_content(root, files)
    gov_allow = stages.get("stage-0", {}).get("allowlist", [])
    if non_parking and all(match_any_glob(f, gov_allow) for f in non_parking) and "PLAN.lock" in non_parking:
        return scan_forbidden_content(root, files)
    allowlist = stages[stage_id].get("allowlist", [])
    errors = []
    for f in files:
        if f == "PARKING_LOT.md":
            continue
        if not match_any_glob(f, allowlist):
            errors.append(f"OUT-OF-SCOPE FILE for {stage_id}: {f}")
    errors.extend(scan_forbidden_content(root, files))
    return errors


def run_done_proofs(root: Path, lock: dict, stage_id: str) -> list[str]:
    proofs = lock.get("stages", {}).get(stage_id, {}).get("done_proofs", [])
    errors = []
    for cmd in proofs:
        print(f"[rail_check] running done-proof: {cmd}")
        proc = subprocess.run(cmd, shell=True, cwd=str(root), capture_output=True, text=True)
        if proc.returncode != 0:
            errors.append(f"DONE-PROOF FAILED (exit {proc.returncode}): {cmd}\n{proc.stderr[:400]}")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Tilbit Zero-AI Deviation Rail")
    ap.add_argument("--root", default=".", help="Repo / plan root directory")
    ap.add_argument("--verify-lock", action="store_true", help="Verify PLAN.lock SHA-256 hashes")
    ap.add_argument("--base", default=None, help="Git base ref to diff against (e.g. origin/main or HEAD~1)")
    ap.add_argument("--files", nargs="*", default=None, help="Explicit changed file paths to validate")
    ap.add_argument("--stage", default=None, help="Override STAGE.current")
    ap.add_argument("--run-proofs", action="store_true", help="Execute stage binary done-proofs")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    lock = load_lock(root)

    stage_id = args.stage
    if not stage_id:
        stage_file = root / "STAGE.current"
        if not stage_file.exists():
            print(f"FAIL: Missing {stage_file}", file=sys.stderr)
            return 1
        stage_id = stage_file.read_text(encoding="utf-8").strip().splitlines()[0].strip()

    all_errors: list[str] = []

    if args.verify_lock:
        all_errors.extend(verify_lock_hashes(root, lock))

    changed_files: list[str] = []
    if args.files is not None:
        changed_files = args.files
    elif args.base is not None:
        changed_files = get_git_changed_files(root, args.base)

    if changed_files:
        all_errors.extend(check_stage_diff(root, lock, stage_id, changed_files))

    if args.run_proofs:
        all_errors.extend(run_done_proofs(root, lock, stage_id))

    if all_errors:
        print(f"RAIL_CHECK: FAIL ({len(all_errors)} violation(s) on {stage_id})")
        for e in all_errors:
            print(f"  - {e}")
        return 1

    print(
        f"RAIL_CHECK: PASS | lock={lock.get('version')} | stage={stage_id} | "
        f"files_checked={len(changed_files)} | lock_verified={args.verify_lock}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
