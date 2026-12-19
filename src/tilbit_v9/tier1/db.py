"""Tier 1 PostgreSQL 17 + PostGIS connection helper and forward-only SQL migration runner."""

from __future__ import annotations

import time
from datetime import date
from pathlib import Path
from typing import Sequence

import psycopg

DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "migrations"


def connect(dbname: str = "tilbit_v9_core_test", **kwargs: object) -> psycopg.Connection:
    """Open a psycopg 3 connection to local PostgreSQL 17."""
    return psycopg.connect(dbname=dbname, **kwargs)


def recreate_database(dbname: str, admin_db: str = "postgres") -> None:
    """Drop (if exists) and create a clean PostgreSQL 17 database for test isolation."""
    with psycopg.connect(dbname=admin_db, autocommit=True) as conn:
        conn.execute(
            """
            SELECT pg_terminate_backend(pid)
            FROM pg_stat_activity
            WHERE datname = %s AND pid <> pg_backend_pid()
            """,
            (dbname,),
        )
        conn.execute(f'DROP DATABASE IF EXISTS "{dbname}"')
        conn.execute(f'CREATE DATABASE "{dbname}"')


def apply_migrations(
    conn: psycopg.Connection,
    migrations_dir: Path = DEFAULT_MIGRATIONS_DIR,
) -> list[str]:
    """Apply all *.sql migrations in lexicographical order and record in schema_migrations."""
    files = sorted(p for p in migrations_dir.glob("*.sql") if p.is_file())
    applied: list[str] = []

    for mig_path in files:
        version = mig_path.name
        sql = mig_path.read_text(encoding="utf-8")
        with conn.transaction():
            conn.execute(sql)
        applied.append(version)

    # Record applied migrations in schema_migrations (created in 002)
    now_us = int(time.time() * 1_000_000)
    with conn.transaction():
        for version in applied:
            conn.execute(
                """
                INSERT INTO schema_migrations (version, applied_at_us)
                VALUES (%s, %s)
                ON CONFLICT (version) DO NOTHING
                """,
                (version, now_us),
            )
    return applied


def ensure_metering_partitions(
    conn: psycopg.Connection,
    *,
    start_month: date,
    months: int = 2,
) -> list[str]:
    """Create monthly metering.usage_meter partitions starting at start_month."""
    created: list[str] = []
    year = start_month.year
    month = start_month.month
    for _ in range(months):
        next_year = year + 1 if month == 12 else year
        next_month = 1 if month == 12 else month + 1
        part_name = f"metering.usage_meter_{year:04d}_{month:02d}"
        from_str = f"{year:04d}-{month:02d}-01"
        to_str = f"{next_year:04d}-{next_month:02d}-01"
        with conn.transaction():
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS {part_name} "
                f"PARTITION OF metering.usage_meter "
                f"FOR VALUES FROM ('{from_str}') TO ('{to_str}')"
            )
        created.append(part_name)
        year, month = next_year, next_month
    return created


def list_applied_migrations(conn: psycopg.Connection) -> Sequence[str]:
    rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    return [r[0] for r in rows]
