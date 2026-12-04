# SQLite to PostgreSQL migration

1. Back up the existing SQLite database and stop the S5M service.
2. Provision an empty PostgreSQL database and configure `S5M_DATABASE_URL`.
3. Start the new S5M build once so its PostgreSQL schema migrations run, then stop it.
4. Install the one-time importer dependency: `python3 -m pip install -r scripts/requirements-migration.txt`.
5. Import the old database: `S5M_DATABASE_URL='postgresql://…' python3 scripts/migrate_sqlite_to_postgres.py /path/to/s5m.db`.
6. Start S5M and verify administrator login, node count, settings, configuration history, preview and publish.

The importer is intentionally fail-closed when the target already contains users. It imports user password hashes unchanged, preserves row IDs and updates PostgreSQL identity sequences. Keep the original SQLite file and a separate PostgreSQL backup until all checks are complete. Never run the importer against a live production database or use an unverified dump.
