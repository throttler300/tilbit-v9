"""Public Tilbit v9 MCP Server (Phase 1 Lean Launch — Zero External Deps).

Run locally in 1 command (stdio JSON-RPC 2.0 MCP transport):
  python3 -m tilbit_v9.mcp_server --sandbox

Exposes typed, guardrailed 3D spatial tools to any external AI agent:
  - query_spatial_truth
  - ingest_spatial_file
  - share_3d_slice
  - revoke_access
  - get_credit_status
  - publish_exhaust
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from tilbit_v9.sdk import TilbitClient
from tilbit_v9.tier2.growth_expansion import QuotaExpansionGateError
from tilbit_v9.tier1.db import apply_migrations, connect, recreate_database

import psycopg


MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "query_spatial_truth",
        "description": (
            "Query Tilbit v9 vis=pub 3D physical truth layers (FAA airspace/obstacles, "
            "SSURGO soils, FEMA floodplains, public parcels, roads/utilities, coarse elevation) "
            "with optional on-demand lazy-hydration of USGS 3DEP LiDAR into ITRF2020 ECEF Parquet."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bbox": {
                    "type": "array",
                    "items": {"type": "number"},
                    "minItems": 4,
                    "maxItems": 4,
                    "description": "[west_lon, south_lat, east_lon, north_lat] in WGS84/ITRF2020 degrees",
                },
                "account_id": {
                    "type": "string",
                    "description": (
                        "Any account id: a UUID or a plain label (e.g. 'my-agent'). "
                        "Brand-new accounts are auto-provisioned on first public query "
                        "within the free public query cap; no manual account setup needed."
                    ),
                },
                "layers": {"type": "array", "items": {"type": "string"}},
                "view": {"type": "string", "enum": ["drone_hazards", "as_applied_audit", "elevation_profile"]},
                "user_id": {"type": "string", "description": "Optional end-user id whose saved filter profile tailors returned records."},
                "filter_config": {"type": "string", "description": "Optional path to per-end-user filter config JSON file."},
                "lazy_hydrate_lidar": {"type": "boolean", "default": False},
                "paid_query_micro_usd": {"type": "integer", "default": 0},
                "contributor_account_id": {"type": "string"},
            },
            "required": ["bbox"],
        },
    },
    {
        "name": "ingest_spatial_file",
        "description": (
            "Encrypt proprietary spatial job data into vis=enc (TB9S AES-256-GCM + DatasetKeyGate). "
            "When publish_physical_exhaust=true, deterministically strips all PII/business metadata "
            "and publishes pure Class A physical truth to vis=pub, earning Give-to-Get credits."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dataset_id": {"type": "string"},
                "owner_account_id": {"type": "string"},
                "job_payload": {"type": "object"},
                "publish_physical_exhaust": {"type": "boolean", "default": True},
                "producer_pubkey_id": {"type": "string", "default": "pk-opaque-mcp"},
                "target_layer_id": {"type": "string", "default": "faa_airspace_obstacles"},
                "owner_secret": {"type": "string", "description": "Required when the dataset already exists. The first ingest returns owner_secret once."},
            },
            "required": ["dataset_id", "owner_account_id", "job_payload"],
        },
    },
    {
        "name": "share_3d_slice",
        "description": "Issue a spatially-scoped, time-bounded DatasetKeyGate grant for an encrypted 3D slice.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dataset_id": {"type": "string"},
                "grantee_account_id": {"type": "string"},
                "bbox": {"type": "array", "items": {"type": "number"}, "minItems": 4, "maxItems": 4},
                "allowed_classes": {"type": "array", "items": {"type": "string"}},
                "ttl_sec": {"type": "integer", "default": 3600},
                "owner_secret": {"type": "string", "description": "Dataset owner secret returned by the first ingest (required)."},
            },
            "required": ["dataset_id", "grantee_account_id", "owner_secret"],
        },
    },
    {
        "name": "read_shared_slice",
        "description": (
            "Decrypt a shared encrypted slice/record with a grant. With PostgreSQL this is the "
            "DatasetKeyGate read (dataset_id, file_id, dek_id, upload_id, attempt_id, grantee_account_id, "
            "grant_id). Without PostgreSQL it reads the local file store with grant_id from "
            "share_3d_slice; a revoked grant fails closed with GRANT_REVOKED."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "grant_id": {"type": "string"},
                "grantee_account_id": {"type": "string"},
                "dataset_id": {"type": "string"},
                "file_id": {"type": "string"},
                "dek_id": {"type": "string"},
                "upload_id": {"type": "string"},
                "attempt_id": {"type": "string"},
                "slice_uri": {"type": "string"},
                "grant_kek_b64": {"type": "string"},
                "grant_read_secret": {"type": "string", "description": "grant_read_secret returned by share_3d_slice (required for a grantee read)."},
                "owner_secret": {"type": "string", "description": "Dataset owner secret (owner reads on the PostgreSQL path)."},
                "view": {"type": "string"},
            },
        },
    },
    {
        "name": "revoke_access",
        "description": "Immediately revoke a scoped grant in WORM + DatasetKeyGate (fail-closed <= 5 s).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dataset_id": {"type": "string"},
                "grant_id": {"type": "string"},
                "owner_secret": {"type": "string", "description": "Dataset owner secret returned by the first ingest (required)."},
            },
            "required": ["dataset_id", "grant_id", "owner_secret"],
        },
    },
    {
        "name": "get_credit_status",
        "description": "Read an account's Give-to-Get public query usage, cap, earned vis=enc storage, and rate-limit tier.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string"},
            },
            "required": ["account_id"],
        },
    },
    {
        "name": "get_coverage_bounties",
        "description": (
            "List privacy-preserving TILE_ONLY unmet-demand coverage bounties and bounded "
            "Contributor Royalty multipliers (1.0x-3.0x, floored at >=40% platform margin)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "requested_layer": {"type": "string"},
                "min_demand": {"type": "integer", "default": 1},
                "limit": {"type": "integer", "default": 25},
            },
        },
    },
    {
        "name": "publish_exhaust",
        "description": "One-Toggle Exhaust: encrypt job in vis=enc and emit PII-stripped Class A physical truth to vis=pub.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dataset_id": {"type": "string"},
                "owner_account_id": {"type": "string"},
                "job_payload": {"type": "object"},
                "producer_pubkey_id": {"type": "string", "default": "pk-opaque-mcp"},
                "target_layer_id": {"type": "string", "default": "faa_airspace_obstacles"},
                "owner_secret": {"type": "string", "description": "Required when the dataset already exists."},
            },
            "required": ["dataset_id", "owner_account_id", "job_payload"],
        },
    },
]


# Step 61: listed only by the no-PostgreSQL fallback, so the PostgreSQL tool list is unchanged.
FALLBACK_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "submit_public_dataset",
        "description": (
            "Contribution intake: submit a public dataset file (GeoJSON) with its source and license. "
            "Submissions without a source or license are rejected and not stored. Accepted submissions "
            "are normalized to ITRF2020 ECEF and stored as vis=pub with the contributor id. "
            "Works without PostgreSQL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the submitted GeoJSON file."},
                "source": {"type": "string", "description": "Where the dataset came from (required)."},
                "license": {"type": "string", "description": "License of the dataset (required)."},
                "contributor_id": {"type": "string", "description": "Contributor attribution (required to store as vis=pub)."},
            },
            "required": ["path", "source", "license"],
        },
    },
    {
        "name": "set_user_filter",
        "description": "Save a validated per-end-user filter profile (layers, fields, bbox, attributes, elevation bounds, max_records).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_id": {"type": "string"},
                "profile": {"type": "object"},
                "filter_config": {"type": "string"},
            },
            "required": ["user_id", "profile"],
        },
    },
    {
        "name": "get_user_filter",
        "description": "Retrieve a saved per-end-user filter profile by user_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_id": {"type": "string"},
                "filter_config": {"type": "string"},
            },
            "required": ["user_id"],
        },
    },
    {
        "name": "delete_user_filter",
        "description": "Delete a saved per-end-user filter profile by user_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_id": {"type": "string"},
                "filter_config": {"type": "string"},
            },
            "required": ["user_id"],
        },
    },
    {
        "name": "list_user_filters",
        "description": "List all saved per-end-user filter profiles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter_config": {"type": "string"},
            },
        },
    },
    {
        "name": "convert_spatial_envelope",
        "description": "Deterministic bidirectional 2D <-> 3D <-> N-D spatial conversion (tilbit.envelope/v1, GeoJSON, ITRF2020 ECEF) with explicit lossless/synthesized/lossy provenance.",
        "inputSchema": {
            "type": "object",
            "required": ["input"],
            "properties": {
                "input": {"description": "GeoJSON Feature/FeatureCollection, ECEF object/array, pin, or tilbit.envelope/v1"},
                "target_format": {"type": "string", "enum": ["tilbit_envelope", "2d_geojson", "3d_geojson", "ecef_itrf2020"]},
                "z_policy": {"type": "string", "enum": ["preserve", "synthesize_3dep", "caller_default", "drop_to_2d"]},
                "default_h_m": {"type": "number"},
                "preserve_dimensions": {"type": "boolean"},
                "detail": {"type": "string", "enum": ["full", "compact"]},
            },
        },
    },
    {
        "name": "enrich_spatial_features",
        "description": "Stateless batch enrichment of 2D/3D/N-D spatial inputs into tilbit.envelope/v1 or GeoJSON with elevation and explicit provenance.",
        "inputSchema": {
            "type": "object",
            "required": ["input"],
            "properties": {
                "input": {"description": "GeoJSON Feature/FeatureCollection, pin array, or tilbit.envelope/v1"},
                "layers": {"type": "array", "items": {"type": "string"}},
                "radius_m": {"type": "number"},
                "output_format": {"type": "string", "enum": ["tilbit_envelope", "geojson"]},
                "detail": {"type": "string", "enum": ["full", "compact"]},
            },
        },
    },
]


class TilbitMCPServer:
    """In-process and stdio JSON-RPC 2.0 MCP server backed by TilbitClient."""

    def __init__(self, client: TilbitClient) -> None:
        self.client = client

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any] | None:
        # JSON-RPC 2.0 notifications carry no "id" (MCP sends notifications/initialized).
        # They MUST NOT receive a response.
        if isinstance(request, dict) and "id" not in request:
            return None
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "serverInfo": {"name": "tilbit-v9-mcp", "version": "0.4.0"},
                        "capabilities": {"tools": {}},
                    },
                }

            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}

            if method == "tools/list":
                tools = TOOL_DEFINITIONS
                if not isinstance(self.client, TilbitClient):
                    tools = TOOL_DEFINITIONS + FALLBACK_TOOL_DEFINITIONS
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": tools},
                }

            if method == "tools/call":
                tool_name = params.get("name")
                args = params.get("arguments") or {}
                payload = self._dispatch_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown MCP method: {method}"},
            }
        except QuotaExpansionGateError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32000,
                    "message": str(exc),
                    "data": exc.to_payload(),
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    def _dispatch_tool(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "query_spatial_truth":
            bbox = tuple(float(v) for v in args["bbox"])
            return self.client.query_spatial_truth(
                bbox=bbox,  # type: ignore[arg-type]
                account_id=str(args.get("account_id") or "anonymous-public-agent"),
                layers=args.get("layers"),
                view=args.get("view"),
                user_id=args.get("user_id"),
                filter_config=args.get("filter_config"),
                lazy_hydrate_lidar=bool(args.get("lazy_hydrate_lidar", False)),
                paid_query_micro_usd=int(args.get("paid_query_micro_usd", 0)),
                contributor_account_id=args.get("contributor_account_id"),
            )
        if tool_name == "ingest_spatial_file":
            return self.client.ingest_spatial_file(
                dataset_id=args["dataset_id"],
                owner_account_id=args["owner_account_id"],
                job_payload=args["job_payload"],
                publish_physical_exhaust=bool(args.get("publish_physical_exhaust", True)),
                producer_pubkey_id=str(args.get("producer_pubkey_id", "pk-opaque-mcp")),
                target_layer_id=str(args.get("target_layer_id", "faa_airspace_obstacles")),
                owner_secret=args.get("owner_secret"),
            )
        if tool_name == "share_3d_slice":
            bbox_raw = args.get("bbox", [-92.85, 42.85, -92.75, 42.95])
            bbox = tuple(float(v) for v in bbox_raw)
            return self.client.share_3d_slice(
                dataset_id=args["dataset_id"],
                grantee_account_id=args["grantee_account_id"],
                bbox=bbox,  # type: ignore[arg-type]
                allowed_classes=args.get("allowed_classes") or ["A"],
                ttl_sec=int(args.get("ttl_sec", 3600)),
                owner_secret=args.get("owner_secret"),
            )
        if tool_name == "read_shared_slice":
            if hasattr(self.client, "read_shared_slice"):
                call_args = dict(args)
                if isinstance(self.client, TilbitClient):
                    call_args.pop("grant_kek_b64", None)
                return self.client.read_shared_slice(**call_args)
            raise ValueError("read_shared_slice is not supported by this backend")
        if tool_name == "revoke_access":
            return self.client.revoke_access(
                dataset_id=args["dataset_id"],
                grant_id=args["grant_id"],
                owner_secret=args.get("owner_secret"),
            )
        if tool_name == "get_credit_status":
            return self.client.get_credit_status(account_id=args["account_id"])
        if tool_name == "get_coverage_bounties":
            return {
                "bounties": self.client.get_coverage_bounties(
                    requested_layer=args.get("requested_layer"),
                    min_demand=int(args.get("min_demand", 1)),
                    limit=int(args.get("limit", 25)),
                )
            }
        if tool_name == "publish_exhaust":
            return self.client.publish_exhaust(
                dataset_id=args["dataset_id"],
                owner_account_id=args["owner_account_id"],
                job_payload=args["job_payload"],
                producer_pubkey_id=str(args.get("producer_pubkey_id", "pk-opaque-mcp")),
                target_layer_id=str(args.get("target_layer_id", "faa_airspace_obstacles")),
                owner_secret=args.get("owner_secret"),
            )
        if tool_name == "submit_public_dataset":
            from tilbit_v9.contribution_intake import (
                normalize_submission_to_itrf2020,
                store_accepted_contribution,
                submit_public_dataset,
            )

            received = submit_public_dataset(
                args["path"],
                source=args.get("source"),
                license=args.get("license"),
                contributor_id=args.get("contributor_id"),
            )
            out = {
                "submission_id": received["submission_id"],
                "status": received["status"],
                "source": received["source"],
                "license": received["license"],
                "contributor_id": received.get("contributor_id"),
            }
            if str(received.get("contributor_id") or "").strip():
                normalize_submission_to_itrf2020(received["submission_id"])
                stored = store_accepted_contribution(received["submission_id"])
                out.update({
                    "status": "stored",
                    "visibility": stored["visibility"],
                    "record_count": stored["record_count"],
                })
            return out
        if tool_name == "set_user_filter":
            saved = self.client.set_user_filter(
                user_id=args["user_id"],
                profile=args["profile"],
                filter_config=args.get("filter_config"),
            )
            return {"status": "saved", "profile": saved}
        if tool_name == "get_user_filter":
            prof = self.client.get_user_filter(
                user_id=args["user_id"],
                filter_config=args.get("filter_config"),
            )
            return {"user_id": args["user_id"], "found": prof is not None, "profile": prof}
        if tool_name == "delete_user_filter":
            return self.client.delete_user_filter(
                user_id=args["user_id"],
                filter_config=args.get("filter_config"),
            )
        if tool_name == "convert_spatial_envelope":
            from tilbit_v9.envelope import convert_spatial_envelope

            return convert_spatial_envelope(
                input=args["input"],
                target_format=str(args.get("target_format", "tilbit_envelope")),
                z_policy=str(args.get("z_policy", "preserve")),
                default_h_m=args.get("default_h_m"),
                preserve_dimensions=bool(args.get("preserve_dimensions", True)),
                detail=str(args.get("detail", "full")),
            )
        if tool_name == "enrich_spatial_features":
            from tilbit_v9.envelope import enrich_spatial_features

            return enrich_spatial_features(
                input=args["input"],
                layers=args.get("layers"),
                radius_m=float(args.get("radius_m", 1000.0)),
                output_format=str(args.get("output_format", "tilbit_envelope")),
                detail=str(args.get("detail", "full")),
            )
        if tool_name == "list_user_filters":
            profiles = self.client.list_user_filters(filter_config=args.get("filter_config"))
            return {"count": len(profiles), "profiles": profiles}
        raise ValueError(f"Unknown Tilbit MCP tool: {tool_name}")

    def serve_stdio(self) -> None:
        """Read newline-delimited JSON-RPC 2.0 requests from stdin and emit responses to stdout."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            req = json.loads(line)
            resp = self.handle_jsonrpc(req)
            if resp is None:
                continue
            sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
            sys.stdout.flush()


_UNREACHABLE_MARKERS = (
    "connection refused",
    "could not connect",
    "no such file or directory",
    "timeout expired",
    "could not translate host",
    "name or service not known",
    "is the server running",
)


def _postgres_unreachable(exc: BaseException) -> bool:
    """True only when PostgreSQL itself cannot be reached (not installed / not running).

    A reachable server that rejects the connection for another reason (missing database,
    bad password, ...) keeps the existing PostgreSQL error behaviour.
    """
    msg = str(exc).lower()
    return any(m in msg for m in _UNREACHABLE_MARKERS)


def build_client(dbname: str, *, sandbox: bool) -> Any:
    """Open the PostgreSQL-backed client, or fall back to the no-database public reader.

    The PostgreSQL path is unchanged whenever PostgreSQL is reachable.
    """
    try:
        if sandbox:
            recreate_database(dbname)
            conn = connect(dbname, autocommit=True, connect_timeout=5)
            apply_migrations(conn)
            client = TilbitClient(conn)
            client.init_sandbox()
            return client
        conn = connect(dbname, autocommit=True, connect_timeout=5)
        return TilbitClient(conn)
    except psycopg.OperationalError as exc:
        if not _postgres_unreachable(exc):
            raise
        sys.stderr.write(
            "tilbit-v9: PostgreSQL not reachable; starting no-database public read fallback "
            "(query_spatial_truth over public sandbox layers; ingest_spatial_file, share_3d_slice, "
            "read_shared_slice and revoke_access use the local file store at $TILBIT_LOCAL_STORE "
            "or ~/.tilbit-v9/local-store; credits, bounties, exhaust and lazy LiDAR still fail "
            "closed with DATABASE_REQUIRED).\n"
        )
        sys.stderr.flush()
        from tilbit_v9.local_store import LocalFileStoreMCPAdapter

        return LocalFileStoreMCPAdapter()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tilbit v9 Public MCP Server (Phase 1)")
    parser.add_argument("--sandbox", action="store_true", help="Initialize local Iowa vis=pub sandbox database")
    parser.add_argument("--dbname", default="tilbit_v9_sandbox", help="PostgreSQL 17 database name")
    args = parser.parse_args(argv)

    client = build_client(args.dbname, sandbox=args.sandbox)
    server = TilbitMCPServer(client)
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
