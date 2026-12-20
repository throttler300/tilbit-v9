"""Step 63: TILE_ONLY demand signals for coarse tiles, with zero requester PII.

A public query logs one signal per coarse 0.5-degree tile (tier1.geodesy.tile_id)
that holds no public data. The signal keeps only the tile id, the requested layer,
a demand count, and the privacy scope. Nothing about the requester (account id,
contact details, exact coordinates) is written.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from tilbit_v9.tier1.geodesy import tile_id

PRIVACY_SCOPE = "TILE_ONLY"
SIGNAL_FIELDS = ("tile_id", "requested_layer", "demand_count", "privacy_scope", "last_requested_at_us")
DEFAULT_LAYER = "public_coverage"


def default_signal_path() -> Path:
    env = os.environ.get("TILBIT_DEMAND_SIGNALS")
    if env:
        return Path(env)
    return Path.home() / ".tilbit-v9" / "demand_signals.json"


def _load(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def log_tile_only_signal(
    tile: str,
    *,
    requested_layer: str = DEFAULT_LAYER,
    signal_path: str | Path | None = None,
    now_us: int | None = None,
) -> dict[str, Any]:
    path = Path(signal_path) if signal_path is not None else default_signal_path()
    signals = _load(path)
    key = f"{tile}|{requested_layer}"
    prev = signals.get(key) or {}
    # Build the stored record from the allowlisted fields only.
    record = {
        "tile_id": str(tile),
        "requested_layer": str(requested_layer),
        "demand_count": int(prev.get("demand_count", 0)) + 1,
        "privacy_scope": PRIVACY_SCOPE,
        "last_requested_at_us": int(time.time() * 1_000_000) if now_us is None else int(now_us),
    }
    signals[key] = record
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(signals, indent=2, sort_keys=True) + "\n")
    return dict(record)


def list_tile_only_signals(signal_path: str | Path | None = None) -> list[dict[str, Any]]:
    path = Path(signal_path) if signal_path is not None else default_signal_path()
    return [dict(v) for _, v in sorted(_load(path).items())]


def log_query_demand_if_uncovered(result: dict[str, Any], bbox: tuple[float, float, float, float]) -> dict[str, Any] | None:
    """Log a TILE_ONLY signal when the queried coarse tile has no public data."""
    has_data = any(result.get("tier_a_layers", {}).values())
    has_data = has_data or any((layer or {}).get("records") for layer in (result.get("open_layers") or {}).values())
    has_data = has_data or bool(result.get("contributions"))
    if has_data:
        return None
    west, south, east, north = (float(v) for v in bbox)
    tile = tile_id((west + east) / 2.0, (south + north) / 2.0)
    return log_tile_only_signal(tile)


# ---------------------------------------------------------------------------
# Step 64: coverage bounties listing tiles with TILE_ONLY demand.
# ---------------------------------------------------------------------------


def publish_coverage_bounties(
    *,
    signal_path: str | Path | None = None,
    out_path: str | Path | None = None,
    min_demand: int = 1,
) -> list[dict[str, Any]]:
    """Publish bounties for tiles that have a TILE_ONLY demand signal.

    Multiplier and margin come from the existing bounded
    growth_expansion.compute_bounty_multiplier (1.0x-3.0x, margin >= 40%).
    """
    from tilbit_v9.tier2.growth_expansion import compute_bounty_multiplier

    bounties: list[dict[str, Any]] = []
    for sig in list_tile_only_signals(signal_path):
        if sig.get("privacy_scope") != PRIVACY_SCOPE:
            continue
        demand = int(sig.get("demand_count", 0))
        if demand < int(min_demand):
            continue
        mult, eff_bps = compute_bounty_multiplier(demand)
        bounties.append({
            "tile_id": sig["tile_id"],
            "requested_layer": sig["requested_layer"],
            "demand_count": demand,
            "royalty_multiplier": mult,
            "effective_royalty_bps": eff_bps,
            "platform_margin_bps": 10_000 - eff_bps,
            "privacy_scope": PRIVACY_SCOPE,
        })
    bounties.sort(key=lambda b: (-b["demand_count"], b["tile_id"]))
    if out_path is not None:
        Path(out_path).write_text(json.dumps({"bounties": bounties}, indent=2, sort_keys=True) + "\n")
    return bounties
