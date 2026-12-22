#!/usr/bin/env python3
"""Tilbit Zero-AI Usage Sensor (PLAN.lock v3 — Durable Cloudflare KV Telemetry)
Reads Worker /metrics/summary with X-Tilbit-Internal: 1 so sensor reads never inflate
outside_visits. Reports durable global counts only (zero IPs, zero PII).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone

DEFAULT_URL = "https://tilbit-v9-query.bfurrow26.workers.dev/metrics/summary"
INTERNAL_HEADERS = {
    "Accept": "application/json",
    "User-Agent": "tilbit-usage-sensor/3.0",
    "X-Tilbit-Internal": "1",
}


def fetch_json(url: str, headers: dict[str, str], timeout: float = 15.0) -> tuple[int, dict]:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def build_report(summary: dict, source_url: str) -> dict:
    if summary.get("pii_logged") is not False:
        raise RuntimeError("PRIVACY VIOLATION: /metrics/summary must report pii_logged=false")
    outside_visits = int(summary.get("outside_visits", 0))
    files_or_resolves = int(summary.get("files_dropped_or_resolves", 0))
    outside_by_route = summary.get("outside_by_route") or {}
    active_outside_routes = sum(1 for v in outside_by_route.values() if int(v) > 0)
    repeat_use = max(0, outside_visits - active_outside_routes)
    return {
        "schema": "tilbit.usage_sensor/v3",
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "source": source_url,
        "pii_logged": False,
        "durable": bool(summary.get("durable", False)),
        "storage": summary.get("storage", "in_memory"),
        "total_requests": int(summary.get("total_requests", 0)),
        "internal_requests": int(summary.get("internal_requests", 0)),
        "outside_visits": outside_visits,
        "files_dropped_or_resolves": files_or_resolves,
        "repeat_use": repeat_use,
        "by_route": dict(sorted((summary.get("by_route") or {}).items())),
        "internal_by_route": dict(sorted((summary.get("internal_by_route") or {}).items())),
        "outside_by_route": dict(sorted(outside_by_route.items())),
        "by_caller_class": dict(sorted((summary.get("by_caller_class") or {}).items())),
        "nonzero_outside_usage": outside_visits > 0,
    }


def run_selftest(metrics_url: str) -> dict:
    base = metrics_url.rsplit("/metrics/summary", 1)[0]
    _, before = fetch_json(metrics_url, INTERNAL_HEADERS)
    probe_status, _ = fetch_json(base + "/frames", INTERNAL_HEADERS)
    _, after = fetch_json(metrics_url, INTERNAL_HEADERS)

    total_delta = int(after.get("total_requests", 0)) - int(before.get("total_requests", 0))
    internal_delta = int(after.get("internal_requests", 0)) - int(before.get("internal_requests", 0))
    outside_delta = int(after.get("outside_visits", 0)) - int(before.get("outside_visits", 0))
    frames_delta = int((after.get("by_route") or {}).get("/frames", 0)) - int((before.get("by_route") or {}).get("/frames", 0))

    return {
        "probe": "GET /frames with X-Tilbit-Internal: 1",
        "probe_status": probe_status,
        "durable": bool(after.get("durable", False)),
        "total_before": int(before.get("total_requests", 0)),
        "total_after": int(after.get("total_requests", 0)),
        "total_delta": total_delta,
        "internal_delta": internal_delta,
        "outside_delta": outside_delta,
        "frames_route_delta": frames_delta,
        "passed": (probe_status == 200 and total_delta >= 1 and internal_delta >= 1 and frames_delta >= 1 and outside_delta == 0),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Tilbit Zero-AI Durable Usage Sensor")
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--require-nonzero", action="store_true", help="Stages 2-7 gate: exit 1 if outside_visits == 0")
    args = ap.parse_args(argv)

    try:
        _, summary = fetch_json(args.url, INTERNAL_HEADERS)
        report = build_report(summary, args.url)
        if args.selftest:
            report["selftest"] = run_selftest(args.url)
    except Exception as e:
        print(f"USAGE_SENSOR ERROR: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"USAGE_SENSOR | durable={report['durable']} | total={report['total_requests']} | "
            f"internal={report['internal_requests']} | outside_visits={report['outside_visits']} | "
            f"files_dropped_or_resolves={report['files_dropped_or_resolves']} | "
            f"repeat_use={report['repeat_use']} | pii_logged=False | nonzero_outside={report['nonzero_outside_usage']}"
        )
        if args.selftest:
            print("SELFTEST | " + json.dumps(report["selftest"], sort_keys=True))

    if args.selftest and not report["selftest"]["passed"]:
        print("FAIL: selftest did not observe internal increment with outside_delta == 0", file=sys.stderr)
        return 1
    if args.require_nonzero and not report["nonzero_outside_usage"]:
        print("FAIL: Stage 2-7 usage gate requires outside_visits > 0.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
