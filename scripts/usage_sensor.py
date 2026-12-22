#!/usr/bin/env python3
"""Tilbit Zero-AI Usage Sensor (PLAN.lock v2)
Reads Worker /metrics/summary and reports outside visits, files dropped/resolves,
and repeat use. Users' data stays private — ONLY aggregate integer counts are recorded.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_URL = "https://tilbit-v9-query.bfurrow26.workers.dev/metrics/summary"
DEFAULT_STATE_FILE = Path("/tmp/tilbit_usage_sensor_counts.json")
INTERNAL_ROUTES = {"/health", "/metrics/summary"}
ACTION_ROUTES = {"/resolve", "/project", "/convert", "/enrich", "/aliases", "/frames", "/axes", "/mcp", "/point", "/area", "/other"}


def fetch_summary(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "tilbit-usage-sensor/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def compute_counts(summary: dict, state_file: Path | None = None) -> dict:
    if summary.get("pii_logged") is not False:
        raise ValueError("PRIVACY VIOLATION: /metrics/summary must report pii_logged=false")

    by_route = summary.get("by_route") or {}
    by_caller = summary.get("by_caller_class") or {}

    total_requests = int(summary.get("total_requests", 0))
    internal_hits = sum(int(by_route.get(r, 0)) for r in INTERNAL_ROUTES)
    outside_visits = max(0, total_requests - internal_hits)
    files_dropped_or_resolves = sum(int(by_route.get(r, 0)) for r in ACTION_ROUTES)

    # Repeat use: count-only delta/excess across routes or prior snapshot (zero PII, no IPs)
    active_non_internal_routes = sum(1 for r, c in by_route.items() if r not in INTERNAL_ROUTES and int(c) > 0)
    repeat_use = max(0, outside_visits - active_non_internal_routes)

    prev_outside = 0
    if state_file and state_file.exists():
        try:
            prev = json.loads(state_file.read_text(encoding="utf-8"))
            prev_outside = int(prev.get("outside_visits", 0))
        except Exception:
            prev_outside = 0
    if state_file:
        state_file.write_text(
            json.dumps({
                "checked_utc": datetime.now(timezone.utc).isoformat(),
                "outside_visits": outside_visits,
                "files_dropped_or_resolves": files_dropped_or_resolves,
                "repeat_use": repeat_use,
            }, indent=2) + "\n",
            encoding="utf-8",
        )

    nonzero = (outside_visits > 0) or (files_dropped_or_resolves > 0) or (repeat_use > 0)
    return {
        "schema": "tilbit.usage_sensor/v1",
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "pii_logged": False,
        "total_requests": total_requests,
        "outside_visits": outside_visits,
        "files_dropped_or_resolves": files_dropped_or_resolves,
        "repeat_use": repeat_use,
        "delta_since_last_check": max(0, outside_visits - prev_outside),
        "by_caller_class": {k: int(v) for k, v in by_caller.items()},
        "nonzero_usage": nonzero,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Tilbit Zero-AI Usage Sensor")
    ap.add_argument("--url", default=DEFAULT_URL, help="Worker /metrics/summary URL")
    ap.add_argument("--json", action="store_true", help="Print JSON output")
    ap.add_argument("--require-nonzero", action="store_true", help="Exit 1 if usage counts are all zero (Stages 2-7 gate)")
    ap.add_argument("--state-file", default=str(DEFAULT_STATE_FILE), help="Local count-only state file")
    args = ap.parse_args(argv)

    summary = fetch_summary(args.url)
    report = compute_counts(summary, Path(args.state_file) if args.state_file else None)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"USAGE_SENSOR | outside_visits={report['outside_visits']} | "
            f"files_dropped_or_resolves={report['files_dropped_or_resolves']} | "
            f"repeat_use={report['repeat_use']} | pii_logged={report['pii_logged']} | "
            f"nonzero={report['nonzero_usage']}"
        )

    if args.require_nonzero and not report["nonzero_usage"]:
        print("FAIL: Stage 2-7 usage gate requires non-zero usage counts.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
