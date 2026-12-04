#!/usr/bin/env python3
"""One-time, transactional import of an S5M SQLite database into PostgreSQL.

Install: python3 -m pip install -r scripts/requirements-migration.txt
Run only after the new PostgreSQL database has been initialized by S5M:
  S5M_DATABASE_URL='postgresql://...' python3 scripts/migrate_sqlite_to_postgres.py /path/to/s5m.db
The target database must be empty apart from S5M's schema_migrations and default settings.
"""
import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime

import psycopg
from psycopg.types.json import Jsonb


def table_exists(conn, name):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def import_rows(src, dst, table, columns, conflict_sql, transform=None):
    if not table_exists(src, table):
        print(f"skip missing legacy table: {table}")
        return 0
    rows = src.execute(f"SELECT {','.join(columns)} FROM {table}").fetchall()
    if not rows:
        return 0
    sql = (
        f"INSERT INTO {table} ({','.join(columns)}) "
        f"VALUES ({','.join(['%s'] * len(columns))}) {conflict_sql}"
    )
    with dst.cursor() as cur:
        for row in rows:
            values = tuple(row)
            if transform is not None:
                values = transform(values)
            cur.execute(sql, values)
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sqlite_file")
    args = parser.parse_args()
    dsn = os.environ.get("S5M_DATABASE_URL")
    if not dsn:
        parser.error("S5M_DATABASE_URL is required")
    if not os.path.isfile(args.sqlite_file):
        parser.error(f"SQLite file does not exist: {args.sqlite_file}")

    src = sqlite3.connect(f"file:{os.path.abspath(args.sqlite_file)}?mode=ro", uri=True)
    src.row_factory = sqlite3.Row
    dst = psycopg.connect(dsn)
    counts = {}
    try:
        with dst.transaction():
            with dst.cursor() as cur:
                cur.execute("SELECT to_regclass('public.users'), to_regclass('public.proxies'), to_regclass('public.settings'), to_regclass('public.config_versions')")
                if any(value is None for value in cur.fetchone()):
                    raise RuntimeError("target PostgreSQL schema is missing; start S5M once to run migrations")
                for table in ("users", "proxies", "config_versions"):
                    cur.execute("SELECT COUNT(*) FROM " + table)
                    if cur.fetchone()[0]:
                        raise RuntimeError(f"target {table} table is not empty; refusing an unsafe merge")
                cur.execute("SELECT COUNT(*) FROM settings WHERE NOT (key='tun_enable' AND value='false')")
                if cur.fetchone()[0]:
                    raise RuntimeError("target settings table contains non-default data; refusing an unsafe merge")

            counts["users"] = import_rows(
                src, dst, "users",
                ["id", "username", "password_hash", "role", "enabled"],
                "ON CONFLICT (id) DO NOTHING",
                lambda row: (row[0], row[1], row[2], row[3], bool(row[4])),
            )
            counts["proxies"] = import_rows(
                src, dst, "proxies",
                ["id", "name", "mode", "type", "server", "port", "source_cidr", "config_json", "enabled"],
                "ON CONFLICT (id) DO NOTHING",
                lambda row: (row[0], row[1], row[2], row[3], row[4], row[5], Jsonb(json.loads(row[6] or "{}")), bool(row[7])),
            )
            counts["settings"] = import_rows(
                src, dst, "settings", ["key", "value"],
                "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value",
            )
            counts["config_versions"] = import_rows(
                src, dst, "config_versions",
                ["id", "version", "sha256", "yaml_text", "status", "created_at"],
                "ON CONFLICT (id) DO NOTHING",
                lambda row: (row[0], row[1], row[2], row[3], row[4], datetime.fromisoformat(row[5].replace("Z", "+00:00"))),
            )
            with dst.cursor() as cur:
                for table in ("users", "proxies", "config_versions"):
                    cur.execute(
                        "SELECT setval(pg_get_serial_sequence(%s,'id'), "
                        "GREATEST(COALESCE((SELECT MAX(id) FROM " + table + "),1),1), "
                        "EXISTS(SELECT 1 FROM " + table + "))",
                        (table,),
                    )
                cur.execute(
                    "SELECT setval('config_version_seq', "
                    "GREATEST(COALESCE((SELECT MAX(version) FROM config_versions),1),1), "
                    "EXISTS(SELECT 1 FROM config_versions))"
                )
        print(json.dumps({"status": "ok", "imported": counts}, ensure_ascii=False, indent=2))
    except Exception:
        dst.rollback()
        raise
    finally:
        src.close()
        dst.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"migration failed: {exc}", file=sys.stderr)
        sys.exit(1)
