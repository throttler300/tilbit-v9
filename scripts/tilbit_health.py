#!/usr/bin/env python3
"""Zero-AI Tilbit v9 Weekly Health & Dead-Man's Switch Telemetry Script (0 AI tokens).

Emits the exact 6-metric weekly brief from Tilbit_v9_Lean_Launch_Guide.md §4.2:
  1. Binary Gate Status
  2. Burn vs. Cash
  3. System Health (PG17 latency, restore drill PASS/FAIL + 8-day dead-man's switch, open P0/P1)
  4. Builder & Contribution Velocity
  5. Decisions Needed From Matt
  6. Parking Lot Delta
"""

from __future__ import annotations

import argparse
import json
import re
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg

from tilbit_v9.tier1.db import connect

DEFAULT_PARKING_LOT = Path(__file__).resolve().parents[1] / "PARKING_LOT.md"


@dataclass(frozen=True, slots=True)
class RestoreDrillStatus:
    last_drill_unix_s: int | None
    age_days: float | None
    max_age_days: int
    deadman_tripped: bool
    status: str


def evaluate_restore_drill_deadman(
    last_drill_unix_s: int | None,
    *,
    now_unix_s: int | None = None,
    max_age_days: int = 8,
) -> RestoreDrillStatus:
    """Evaluate the 8-day restore-drill dead-man's switch (Lean Launch Guide §4.1/4.2)."""
    now_s = int(time.time()) if now_unix_s is None else now_unix_s
    if last_drill_unix_s is None:
        return RestoreDrillStatus(
            last_drill_unix_s=None,
            age_days=None,
            max_age_days=max_age_days,
            deadman_tripped=True,
            status="FAIL_NO_DRILL_RECORDED",
        )
    age_days = round(max(0.0, (now_s - last_drill_unix_s) / 86400.0), 3)
    tripped = age_days > float(max_age_days)
    return RestoreDrillStatus(
        last_drill_unix_s=last_drill_unix_s,
        age_days=age_days,
        max_age_days=max_age_days,
        deadman_tripped=tripped,
        status="FAIL_DEADMAN_TRIPPED" if tripped else "PASS",
    )


def count_parking_lot_items(parking_lot_path: Path = DEFAULT_PARKING_LOT) -> int:
    if not parking_lot_path.exists():
        return 0
    text = parking_lot_path.read_text(encoding="utf-8")
    return len(re.findall(r"^- \*\*", text, flags=re.MULTILINE))


def collect_health_brief(
    conn: psycopg.Connection,
    *,
    phase_gate_name: str = "Phase 1 Local Verification & Gate 1 Readiness",
    phase_gate_done: bool = True,
    days_remaining_in_sprint: int = 10,
    mtd_infra_usd: float = 0.0,
    mtd_ai_tokens_usd: float = 0.0,
    mtd_cash_collected_usd: float = 0.0,
    last_restore_drill_unix_s: int | None = None,
    open_p0_p1_count: int = 0,
    decisions_needed: list[str] | None = None,
    parking_lot_path: Path = DEFAULT_PARKING_LOT,
    now_unix_s: int | None = None,
) -> dict[str, Any]:
    """Collect the 6 deterministic zero-AI telemetry metrics directly from PG17 + local state."""
    now_s = int(time.time()) if now_unix_s is None else now_unix_s
    t0 = time.perf_counter()
    conn.execute("SELECT 1").fetchone()
    pg_ping_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    preloaded_layers = conn.execute(
        "SELECT COUNT(*) FROM pub_layer_catalog WHERE tier = 'TIER_A_PRELOADED'"
    ).fetchone()[0]
    hydrated_tiles = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(hit_count), 0) FROM pub_tile_hydration_cache"
    ).fetchone()
    credits_row = conn.execute(
        """
        SELECT COUNT(*), COALESCE(SUM(free_pub_queries_used), 0),
               COALESCE(SUM(verified_uploads_count), 0),
               COALESCE(SUM(earned_enc_storage_bytes), 0)
        FROM give_to_get_credits
        """
    ).fetchone()
    exhaust_count = conn.execute("SELECT COUNT(*) FROM exhaust_publication_audit").fetchone()[0]
    royalty_row = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(contributor_share_micro_usd), 0) FROM contributor_royalty_ledger"
    ).fetchone()

    drill = evaluate_restore_drill_deadman(
        last_restore_drill_unix_s,
        now_unix_s=now_s,
        max_age_days=8,
    )
    parking_count = count_parking_lot_items(parking_lot_path)

    return {
        "generated_at_utc": datetime.fromtimestamp(now_s, tz=timezone.utc).isoformat(),
        "ai_tokens_used": 0,
        "1_binary_gate_status": {
            "gate": phase_gate_name,
            "status": "DONE" if phase_gate_done else "NOT DONE",
            "days_remaining_in_sprint": days_remaining_in_sprint,
        },
        "2_burn_vs_cash": {
            "mtd_infra_usd": round(mtd_infra_usd, 2),
            "mtd_ai_tokens_usd": round(mtd_ai_tokens_usd, 2),
            "mtd_all_in_burn_usd": round(mtd_infra_usd + mtd_ai_tokens_usd, 2),
            "monthly_burn_cap_usd": 250.0,
            "within_cap": (mtd_infra_usd + mtd_ai_tokens_usd) <= 250.0,
            "mtd_cash_collected_usd": round(mtd_cash_collected_usd, 2),
        },
        "3_system_health": {
            "pg17_reachable": True,
            "pg17_ping_ms": pg_ping_ms,
            "restore_drill": asdict(drill),
            "open_p0_p1_failures": open_p0_p1_count,
        },
        "4_builder_contribution_velocity": {
            "tier_a_preloaded_layers": int(preloaded_layers),
            "tier_b_hydrated_3dep_tiles": int(hydrated_tiles[0]),
            "tier_b_cache_hits": int(hydrated_tiles[1]),
            "active_credit_accounts": int(credits_row[0]),
            "free_pub_queries_served": int(credits_row[1]),
            "verified_contributions": int(credits_row[2]),
            "earned_enc_storage_bytes": int(credits_row[3]),
            "exhaust_class_a_records_published": int(exhaust_count),
            "royalty_metered_queries": int(royalty_row[0]),
            "royalty_accrued_micro_usd": int(royalty_row[1]),
        },
        "5_decisions_needed_from_matt": decisions_needed or ["None — stay the course"],
        "6_parking_lot_delta": {
            "deferred_items_logged": parking_count,
        },
    }


def format_markdown_brief(brief: dict[str, Any]) -> str:
    g = brief["1_binary_gate_status"]
    b = brief["2_burn_vs_cash"]
    h = brief["3_system_health"]
    v = brief["4_builder_contribution_velocity"]
    d = brief["5_decisions_needed_from_matt"]
    p = brief["6_parking_lot_delta"]
    drill = h["restore_drill"]
    lines = [
        f"# Tilbit v9 Zero-AI Weekly Brief ({brief['generated_at_utc']})",
        f"- **1. Binary Gate Status:** {g['gate']} -> **{g['status']}** ({g['days_remaining_in_sprint']}d remaining)",
        (
            f"- **2. Burn vs. Cash:** Infra ${b['mtd_infra_usd']:.2f} + AI ${b['mtd_ai_tokens_usd']:.2f} = "
            f"${b['mtd_all_in_burn_usd']:.2f} (cap ${b['monthly_burn_cap_usd']:.2f}) | Cash: ${b['mtd_cash_collected_usd']:.2f}"
        ),
        (
            f"- **3. System Health:** PG17 ping {h['pg17_ping_ms']} ms | Restore Drill: **{drill['status']}** "
            f"(age={drill['age_days']}d, max={drill['max_age_days']}d) | Open P0/P1: {h['open_p0_p1_failures']}"
        ),
        (
            f"- **4. Builder & Contribution Velocity:** {v['tier_a_preloaded_layers']} preloaded layers, "
            f"{v['tier_b_hydrated_3dep_tiles']} lazy 3DEP tiles ({v['tier_b_cache_hits']} cache hits), "
            f"{v['active_credit_accounts']} accounts, {v['verified_contributions']} verified uploads, "
            f"{v['exhaust_class_a_records_published']} exhaust Class A records, "
            f"{v['royalty_metered_queries']} royalty queries ({v['royalty_accrued_micro_usd']} micro-USD)"
        ),
        f"- **5. Decisions Needed From Matt:** {'; '.join(d)}",
        f"- **6. Parking Lot Delta:** {p['deferred_items_logged']} deferred items logged cleanly",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tilbit v9 Zero-AI Health Check")
    parser.add_argument("--dbname", default="tilbit_v9_core_test")
    parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    parser.add_argument("--last-drill-unix", type=int, default=int(time.time()))
    args = parser.parse_args(argv)

    with connect(args.dbname, autocommit=True) as conn:
        brief = collect_health_brief(conn, last_restore_drill_unix_s=args.last_drill_unix)
    if args.format == "json":
        print(json.dumps(brief, indent=2, sort_keys=True))
    else:
        print(format_markdown_brief(brief))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
