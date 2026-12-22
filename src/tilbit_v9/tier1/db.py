"""Tier 1 PostgreSQL 17 + PostGIS connection helper and forward-only SQL migration runner."""

from __future__ import annotations

import os
import time
from datetime import date
from pathlib import Path
from typing import Sequence

import psycopg

DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "migrations"


APP_ROLE = os.environ.get("TILBIT_PG_APP_ROLE", "tilbit_app")


def connect(dbname: str = "tilbit_v9_core_test", **kwargs: object) -> psycopg.Connection:
    """Open an application connection as the non-superuser role tilbit_app (peer map from the OS user).

    Pass user= explicitly for admin work. If the role or the peer map is not set up, fall back to
    the OS user so existing setups keep working.
    """
    if "user" not in kwargs and APP_ROLE:
        try:
            return psycopg.connect(dbname=dbname, user=APP_ROLE, **kwargs)
        except psycopg.OperationalError:
            pass
    return psycopg.connect(dbname=dbname, **kwargs)


def admin_connect(dbname: str, **kwargs: object) -> psycopg.Connection:
    """Open a connection as the database owner / admin OS user (migrations, grants)."""
    return psycopg.connect(dbname=dbname, **kwargs)


def harden_app_role(dbname: str, app_role: str = "tilbit_app") -> None:
    """Grant the app role DML only, and enable row security on every application table.

    The app role is not a superuser, owns nothing, cannot create roles or databases, and cannot
    change schema. Row security is enabled with an explicit policy for the app role and PUBLIC;
    the owner (admin) keeps full access. This removes superuser powers from the application path.
    """
    with admin_connect(dbname, autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (app_role,)).fetchone():
            return
        conn.execute(f'GRANT CONNECT ON DATABASE "{dbname}" TO "{app_role}"')
        rows = conn.execute(
            """
            SELECT n.nspname, c.relname, c.relkind
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND c.relname <> 'spatial_ref_sys'
            """
        ).fetchall()
        for schema in ("public", "metering", "billing"):
            if conn.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (schema,)).fetchone():
                conn.execute(f'GRANT USAGE ON SCHEMA "{schema}" TO "{app_role}"')
        for schema, name, _kind in rows:
            q = f'"{schema}"."{name}"'
            conn.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON {q} TO "{app_role}"')
            conn.execute(f'ALTER TABLE {q} ENABLE ROW LEVEL SECURITY')
            pol = f"tilbit_app_all"
            exists = conn.execute(
                "SELECT 1 FROM pg_policies WHERE schemaname = %s AND tablename = %s AND policyname = %s",
                (schema, name, pol),
            ).fetchone()
            if not exists:
                conn.execute(f'CREATE POLICY {pol} ON {q} FOR ALL TO "{app_role}" USING (true) WITH CHECK (true)')
        conn.execute(
            f'GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public, metering, billing TO "{app_role}"'
        )
        conn.execute(f'GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public, metering, billing TO "{app_role}"')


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
    if conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0] is not True:
        # Migrations create extensions and schemas: run them as the admin, then grant the app role.
        with admin_connect(conn.info.dbname, autocommit=conn.autocommit) as adm:
            return apply_migrations(adm, migrations_dir)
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
    try:
        dbname = conn.info.dbname
        harden_app_role(dbname)
    except Exception:  # noqa: BLE001  (hardening is best effort only if the role is absent)
        raise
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
