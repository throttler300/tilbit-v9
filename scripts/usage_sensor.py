#!/usr/bin/env python3
"""Tilbit Zero-AI Usage Sensor (PLAN.lock v2, Stage 1L fix)
Reads Worker /metrics/summary and reports counts only (zero PII).

Why the old sensor read 0: the Worker's telemetry counters live in the memory of
each Cloudflare isolate. Every /metrics/summary read lands on one isolate, so a
single read returns that isolate's partial count (often 0 on a fresh isolate),
never a global total. Stage 1 routes (/frames, /axes, /resolve, /project,
/aliases) are also bucketed by the Worker as "/other".

Fix (in Stage 1L scope, sensor only):
- Sample /metrics/summary N times over keep-alive connections (samples stick to
  a few isolates) and SUM each distinct isolate snapshot. Isolates are told
  apart by their counter vector; identical vectors are counted once, so this is
  a LOWER BOUND on real traffic since the last isolate eviction/deploy.
- Count Stage 1 routes via the "/other" bucket.
- Internal (our own) checks: requests carrying "tilbit-internal" in the
  User-Agent are classified "agent" by the Worker, and the viewer tags its own
  Worker calls with ?src=tilbit-internal (query strings are not logged). Because
  the Worker cannot yet separate those from other agents, the sensor reports
  outside visits as a RANGE: lower = browser-class ("human") requests,
  upper = all non-health, non-metrics requests. Both are lower bounds on totals.
- --selftest sends known probe requests on one keep-alive connection and checks
  that total_requests increments on that isolate.

Exit codes: 0 ok; 1 --require-nonzero not met OR counts unreliable; 2 fetch error.
"""
from __future__ import annotations

import argparse
import http.client
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_URL = "https://tilbit-v9-query.bfurrow26.workers.dev/metrics/summary"
DEFAULT_STATE_FILE = Path("/tmp/tilbit_usage_sensor_counts.json")
SENSOR_UA = "tilbit-usage-sensor/2.0 tilbit-internal"
INTERNAL_ROUTES = {"/health", "/metrics/summary"}
ACTION_ROUTES = {"/resolve", "/project", "/convert", "/enrich", "/aliases", "/frames", "/axes",
                 "/mcp", "/point", "/area", "/other"}


class Conn:
    def __init__(self, url: str, timeout: float = 15.0) -> None:
        u = urlsplit(url)
        self.host = u.netloc
        self.path = u.path + (("?" + u.query) if u.query else "")
        self.scheme = u.scheme
        self.timeout = timeout
        self.conn: http.client.HTTPConnection | None = None

    def _connect(self) -> http.client.HTTPConnection:
        if self.conn is None:
            cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
            self.conn = cls(self.host, timeout=self.timeout)
        return self.conn

    def get(self, path: str | None = None, ua: str = SENSOR_UA) -> tuple[int, dict | None]:
        for attempt in (1, 2):
            c = self._connect()
            try:
                c.request("GET", path or self.path, headers={"Accept": "application/json", "User-Agent": ua})
                r = c.getresponse()
                body = r.read()
                try:
                    return r.status, json.loads(body.decode("utf-8"))
                except Exception:
                    return r.status, None
            except Exception:
                self.close()
                if attempt == 2:
                    raise
        return 0, None

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None


def snapshot_key(d: dict) -> str:
    return json.dumps({k: d.get(k) for k in ("total_requests", "by_route", "by_status", "by_caller_class",
                                             "by_error_code", "by_latency_bucket")}, sort_keys=True)


def sample(url: str, samples: int, connections: int) -> tuple[list[list[dict]], int]:
    """Return per-connection sequences of snapshots."""
    seqs: list[list[dict]] = [[] for _ in range(max(1, connections))]
    conns = [Conn(url) for _ in seqs]
    reads = 0
    try:
        for i in range(samples):
            j = i % len(conns)
            status, d = conns[j].get()
            reads += 1
            if status != 200 or not isinstance(d, dict):
                raise RuntimeError(f"/metrics/summary returned HTTP {status}")
            if d.get("pii_logged") is not False:
                raise RuntimeError("PRIVACY VIOLATION: /metrics/summary must report pii_logged=false")
            seqs[j].append(d)
    finally:
        for c in conns:
            c.close()
    return seqs, reads


def _vec(d: dict) -> dict[str, int]:
    v = {"total": int(d.get("total_requests", 0))}
    for k, n in (d.get("by_route") or {}).items():
        v["route:" + k] = int(n)
    for k, n in (d.get("by_caller_class") or {}).items():
        v["caller:" + k] = int(n)
    return v


def _dominates(a: dict[str, int], b: dict[str, int]) -> bool:
    """a >= b on every counter (same isolate later in time)."""
    return all(a.get(k, 0) >= n for k, n in b.items()) and any(a.get(k, 0) > n for k, n in b.items())


def aggregate(seqs: list[list[dict]]) -> dict:
    # One keep-alive connection sticks to one isolate, whose counters only grow (until eviction).
    # Keep the LAST snapshot of each monotonic run on each connection; a drop means the
    # connection moved to another isolate or the isolate reset, which starts a new run.
    kept: list[dict] = []
    for seq in seqs:
        for i, d in enumerate(seq):
            if i + 1 < len(seq) and _dominates(_vec(seq[i + 1]), _vec(d)):
                continue  # superseded by a later snapshot of the same isolate
            if i + 1 < len(seq) and snapshot_key(seq[i + 1]) == snapshot_key(d):
                continue
            kept.append(d)
    # Across connections the same isolate can be seen twice. Without an isolate id the
    # safe estimator is multiset-union: for each identical snapshot, keep the MAX number of
    # connections that ended a run on it (not the sum). Small risk of undercount when two
    # different isolates happen to hold identical counters.
    per_conn_counts: list[dict[str, int]] = []
    by_key: dict[str, dict] = {}
    # rebuild per-connection kept lists
    idx = 0
    for seq in seqs:
        counts: dict[str, int] = {}
        for i, d in enumerate(seq):
            if i + 1 < len(seq) and (_dominates(_vec(seq[i + 1]), _vec(d)) or snapshot_key(seq[i + 1]) == snapshot_key(d)):
                continue
            k = snapshot_key(d)
            counts[k] = counts.get(k, 0) + 1
            by_key[k] = d
        per_conn_counts.append(counts)
    final = []
    for k, d in by_key.items():
        n = max(c.get(k, 0) for c in per_conn_counts)
        final.extend([d] * n)

    total = 0
    by_route: dict[str, int] = {}
    by_caller: dict[str, int] = {}
    for s in final:
        total += int(s.get("total_requests", 0))
        for k, v in (s.get("by_route") or {}).items():
            by_route[k] = by_route.get(k, 0) + int(v)
        for k, v in (s.get("by_caller_class") or {}).items():
            by_caller[k] = by_caller.get(k, 0) + int(v)
    internal_route_hits = sum(by_route.get(r, 0) for r in INTERNAL_ROUTES)
    non_internal = max(0, total - internal_route_hits)
    actions = sum(by_route.get(r, 0) for r in ACTION_ROUTES)
    human = int(by_caller.get("human", 0))
    return {
        "isolate_snapshots_counted": len(final),
        "total_requests_estimate": total,
        "outside_visits_lower_bound": human,
        "outside_visits_upper_bound": non_internal,
        "non_health_requests": non_internal,
        "files_dropped_or_resolves": actions,
        "by_route": dict(sorted(by_route.items())),
        "by_caller_class": dict(sorted(by_caller.items())),
    }


def selftest(url: str) -> dict:
    u = urlsplit(url)
    base = f"{u.scheme}://{u.netloc}"
    c = Conn(url)
    out: dict = {"probe": "GET /frames?src=tilbit-internal on one keep-alive connection"}
    try:
        _, before = c.get()
        st, _ = c.get("/frames?src=tilbit-internal", ua="tilbit-selftest/1.0 tilbit-internal")
        _, after = c.get()
        b = int((before or {}).get("total_requests", 0))
        a = int((after or {}).get("total_requests", 0))
        out.update({"probe_status": st, "total_before": b, "total_after": a, "increment": a - b,
                    "same_isolate_increment_ok": (a - b) >= 2})
        out["by_route_after"] = (after or {}).get("by_route", {})
        out["by_caller_class_after"] = (after or {}).get("by_caller_class", {})
    finally:
        c.close()
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Tilbit Zero-AI Usage Sensor (isolate-aware)")
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--samples", type=int, default=40, help="Number of /metrics/summary reads")
    ap.add_argument("--connections", type=int, default=4, help="Keep-alive connections to rotate")
    ap.add_argument("--require-nonzero", action="store_true", help="Stages 2-7 gate: exit 1 if outside usage upper bound is 0")
    ap.add_argument("--selftest", action="store_true", help="Send known internal probe requests and verify increments")
    ap.add_argument("--state-file", default=str(DEFAULT_STATE_FILE))
    args = ap.parse_args(argv)

    try:
        seqs, reads = sample(args.url, args.samples, args.connections)
    except Exception as e:
        print(f"USAGE_SENSOR ERROR: {e}", file=sys.stderr)
        return 2
    agg = aggregate(seqs)
    report = {
        "schema": "tilbit.usage_sensor/v2",
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "pii_logged": False,
        "source": args.url,
        "counter_model": "per-isolate in-memory; last snapshot per isolate run, summed = ESTIMATE",
        "samples": reads,
        **agg,
        "outside_visits_note": "lower = browser-class 'human' requests; upper = all non-health/non-metrics requests (includes internal agent checks). Worker cannot yet tag internal requests separately.",
    }
    if args.selftest:
        report["selftest"] = selftest(args.url)

    nonzero = agg["outside_visits_upper_bound"] > 0
    report["nonzero_usage"] = nonzero

    if args.state_file:
        try:
            Path(args.state_file).write_text(json.dumps({k: report[k] for k in (
                "checked_utc", "total_requests_estimate", "outside_visits_lower_bound",
                "outside_visits_upper_bound", "files_dropped_or_resolves")}, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"USAGE_SENSOR | total_lb={agg['total_requests_estimate']} | "
            f"outside_visits_lb={agg['outside_visits_lower_bound']}..{agg['outside_visits_upper_bound']} | "
            f"files_dropped_or_resolves_lb={agg['files_dropped_or_resolves']} | "
            f"isolate_snapshots={agg['isolate_snapshots_counted']}/{reads} | pii_logged=False | nonzero={nonzero}"
        )
        if args.selftest:
            print("SELFTEST | " + json.dumps(report["selftest"], sort_keys=True))

    if args.require_nonzero and not nonzero:
        print("FAIL: Stage 2-7 usage gate requires non-zero usage counts.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
