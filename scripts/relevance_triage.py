#!/usr/bin/env python3
"""Deterministic zero-AI Automated Relevance Triage for Tilbit.

Ingests zero-PII edge telemetry summaries (GET /metrics/summary or JSON file)
and external GitHub signal snapshots (check_external_signals.py output), then
ranks real external friction points into concrete candidate build tickets in
RELEVANCE_QUEUE.md.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

DEFAULT_OUT = Path("/workspace/tilbit-plan/v1_redesign/RELEVANCE_QUEUE.md")
DEFAULT_SIGNALS = Path("/workspace/tilbit-plan/v1_redesign/external_signals.json")

ERROR_TICKET_MAP = {
    "PAYLOAD_TOO_LARGE": ("Raise/stream large-payload ingest path (>256 KB)", "Add chunked/streaming upload or R2 presigned ingest for large GeoJSON/KML batches."),
    "UNSUPPORTED_MEDIA_TYPE": ("Expand accepted input Content-Types / formats", "Add direct GPX/KML/CSV Content-Type adapters at /convert and /enrich."),
    "INVALID_LAYERS": ("Add requested spatial layers to gateway", "Inspect unsupported layer names requested by callers and prioritize top missing dataset."),
    "BBOX_TOO_LARGE": ("Support tiled / async large-area queries", "Add pagination or R2 FlatGeobuf range queries for >0.25 deg bounding boxes."),
    "RATE_LIMIT_EXCEEDED": ("Introduce authenticated free/pro API keys with higher quotas", "Offer opt-in API keys with elevated per-minute limits for high-volume builders/agents."),
    "INVALID_COORDS": ("Improve coordinate parsing & helpful error hints", "Support common WKT / DMS / swapped-order hints in validation errors."),
    "NOT_FOUND": ("Audit 404 routes for missing discovery/alias paths", "Check whether callers expect standard OGC/STAC/MCP aliases and add redirects."),
}


def load_json_source(path_or_url: str | None) -> dict:
    if not path_or_url:
        return {}
    if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
        req = urllib.request.Request(path_or_url, headers={"User-Agent": "tilbit-relevance-triage/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    p = Path(path_or_url)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def rank_tickets(telemetry: dict, signals: dict) -> list[dict]:
    tickets: list[dict] = []

    # 1. Rank error codes from zero-PII telemetry
    by_err = telemetry.get("by_error_code") or {}
    for code, count in sorted(by_err.items(), key=lambda kv: (-kv[1], kv[0])):
        if count <= 0:
            continue
        title, action = ERROR_TICKET_MAP.get(
            code,
            (f"Resolve recurring edge error {code}", f"Investigate root cause of {code} responses and add regression test."),
        )
        tickets.append({
            "score": int(count) * 10,
            "category": "edge_error",
            "signal": f"{code} x{count}",
            "title": title,
            "action": action,
        })

    # 2. Out-of-coverage friction (e.g. non-US queries missing elevation/layers)
    cov = telemetry.get("by_coverage_status") or {}
    none_cnt = int(cov.get("none", 0))
    partial_cnt = int(cov.get("partial", 0))
    if none_cnt > 0:
        tickets.append({
            "score": none_cnt * 12,
            "category": "coverage_gap",
            "signal": f"coverage=none x{none_cnt}",
            "title": "Add global elevation fallback (Copernicus / AWS Terrarium) for non-US coordinates",
            "action": "Wire non-US global elevation fallback in feeds.js so /point and /enrich return full 3D globally.",
        })
    if partial_cnt > 0:
        tickets.append({
            "score": partial_cnt * 6,
            "category": "upstream_reliability",
            "signal": f"coverage=partial x{partial_cnt}",
            "title": "Cache & harden flaky federal upstream feeds (FEMA/USDA/USGS)",
            "action": "Add Cloudflare Cache API / R2 read-through cache behind feeds.js circuit breaker.",
        })

    # 3. High-latency bucket friction
    lat = telemetry.get("by_latency_bucket") or {}
    slow_cnt = int(lat.get(">=1000ms", 0))
    if slow_cnt > 0:
        tickets.append({
            "score": slow_cnt * 8,
            "category": "latency",
            "signal": f"latency>=1000ms x{slow_cnt}",
            "title": "Optimize slow edge queries (>=1000ms)",
            "action": "Move 26 MB gzipped FAA/Census static layers to R2 range-indexed FlatGeobuf/GeoParquet.",
        })

    # 4. External GitHub issues / PRs from check_external_signals.py
    ext = (signals.get("external_only_signals") or {})
    for issue in ext.get("external_issues_and_prs") or []:
        tickets.append({
            "score": 50,
            "category": "external_issue",
            "signal": f"GitHub #{issue.get('number')} by @{issue.get('user')}",
            "title": f"External user request: {issue.get('title')}",
            "action": "Triage external GitHub issue and convert to scoped build ticket.",
        })

    # 5. Zero external usage signal
    if signals and not signals.get("outside_use_verified", False):
        tickets.append({
            "score": 5,
            "category": "distribution",
            "signal": "outside_use_verified=false (0 external actors)",
            "title": "Complete MATT-gated Stage 2 public launch to unlock live external signal",
            "action": "Lock final brand/.com and approve OUTREACH_PACKET.md so real external traffic feeds this queue.",
        })

    tickets.sort(key=lambda t: (-t["score"], t["category"], t["title"]))
    return tickets


def render_markdown(tickets: list[dict], telemetry: dict, signals: dict, source_label: str) -> str:
    now_ct = datetime.now(ZoneInfo("America/Chicago")).strftime("%Y-%m-%d %I:%M %p CT")
    total_req = telemetry.get("total_requests", 0)
    caller = telemetry.get("by_caller_class") or {}
    ext_verified = signals.get("outside_use_verified", False) if signals else False

    lines = [
        "# Tilbit Automated Relevance Triage Queue",
        "",
        f"**Generated:** {now_ct}  ",
        f"**Telemetry Source:** `{source_label}` (`pii_logged: {telemetry.get('pii_logged', False)}`)  ",
        f"**Observed Requests:** `{total_req}` (human: {caller.get('human', 0)}, agent: {caller.get('agent', 0)}, mcp: {caller.get('mcp', 0)}, unknown: {caller.get('unknown', 0)})  ",
        f"**External GitHub Usage Verified:** `{ext_verified}`",
        "",
        "---",
        "",
        "## Ranked Candidate Build Tickets",
        "",
    ]
    if not tickets:
        lines.append("_No friction signals recorded yet._")
    else:
        lines.append("| Rank | Priority Score | Category | Observed Signal | Candidate Ticket | Recommended Action |")
        lines.append("|---:|---:|---|---|---|---|")
        for idx, t in enumerate(tickets, 1):
            lines.append(
                f"| {idx} | {t['score']} | `{t['category']}` | {t['signal']} | **{t['title']}** | {t['action']} |"
            )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Deterministic zero-AI Tilbit relevance triage")
    ap.add_argument("--telemetry", default=None, help="Path or HTTPS URL to /metrics/summary JSON")
    ap.add_argument("--signals", default=str(DEFAULT_SIGNALS), help="Path to external_signals.json")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="Output Markdown path")
    args = ap.parse_args(argv)

    telemetry = load_json_source(args.telemetry)
    signals = load_json_source(args.signals)
    tickets = rank_tickets(telemetry, signals)
    md = render_markdown(tickets, telemetry, signals, args.telemetry or "none")
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")
    print(f"Wrote {len(tickets)} ranked ticket(s) to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
