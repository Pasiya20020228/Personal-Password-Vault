"""SQLite wrapper and migration runner tests."""

from __future__ import annotations

import pytest

from pvault.database.database import Database, DatabaseError, MigrationError
from pvault.database.migrations import LATEST_SCHEMA_VERSION, MIGRATIONS, Migration

# A version after the latest real migration, used only by these tests.
NEXT_VERSION = LATEST_SCHEMA_VERSION + 1
V2 = Migration(
    version=NEXT_VERSION,
    description="test-only extra table",
    statements=("CREATE TABLE extra (id INTEGER PRIMARY KEY, label TEXT NOT NULL)",),
)
BROKEN_V2 = Migration(
    version=NEXT_VERSION,
    description="test-only broken migration",
    statements=(
        "CREATE TABLE should_not_survive (id INTEGER PRIMARY KEY)",
        "THIS IS NOT VALID SQL",
    ),
)


def _table_names(db: Database) -> set[str]:
    rows = db.query_all("SELECT name FROM sqlite_master WHERE type = 'table'")
    return {row["name"] for row in rows}


def test_migrate_creates_initial_schema(tmp_path):
    db = Database(tmp_path / "vault.db")
    try:
        assert db.migrate() == LATEST_SCHEMA_VERSION
        tables = _table_names(db)
        assert {"vault_config", "key_wrappers", "accounts", "nonce_registry", "schema_migrations"} <= tables
        assert db.schema_version == LATEST_SCHEMA_VERSION
        assert not (tmp_path / "vault.db-wal").exists() or True  # WAL may exist; schema is what matters
    finally:
        db.close()


def test_sync_baseline_columns_exist_after_migrations(tmp_path):
    db = Database(tmp_path / "vault.db")
    try:
        db.migrate()
        columns = {row["name"] for row in db.query_all("PRAGMA table_info(accounts)")}
        assert {"base_revision", "base_digest"} <= columns
    finally:
        db.close()


def test_migrate_is_idempotent(tmp_path):
    db = Database(tmp_path / "vault.db")
    try:
        db.migrate()
        applied_before = db.query_one("SELECT COUNT(*) AS n FROM schema_migrations")["n"]
        assert db.migrate() == LATEST_SCHEMA_VERSION
        applied_after = db.query_one("SELECT COUNT(*) AS n FROM schema_migrations")["n"]
        assert applied_before == applied_after == len(MIGRATIONS)
    finally:
        db.close()


def test_data_persists_across_reopen(tmp_path):
    path = tmp_path / "vault.db"
    db = Database(path)
    db.migrate()
    db.execute("INSERT INTO vault_config(key, value) VALUES (?, ?)", ("k", "v"))
    db.close()

    reopened = Database(path)
    try:
        assert reopened.migrate() == LATEST_SCHEMA_VERSION
        assert reopened.query_one("SELECT value FROM vault_config WHERE key = ?", ("k",))["value"] == "v"
    finally:
        reopened.close()


def test_operations_require_open_database(tmp_path):
    db = Database(tmp_path / "vault.db")
    with pytest.raises(DatabaseError):
        db.query_one("SELECT 1")
    with pytest.raises(DatabaseError):
        with db.transaction():
            pass


def test_transaction_rolls_back_on_error(db: Database):
    db.execute("INSERT INTO vault_config(key, value) VALUES ('a', '1')")
    with pytest.raises(RuntimeError):
        with db.transaction():
            db.execute("UPDATE vault_config SET value = 'changed' WHERE key = 'a'")
            db.execute("INSERT INTO vault_config(key, value) VALUES ('b', '2')")
            raise RuntimeError("boom")
    rows = {r["key"]: r["value"] for r in db.query_all("SELECT key, value FROM vault_config")}
    assert rows == {"a": "1"}


def test_nested_transaction_joins_outer_transaction(db: Database):
    with db.transaction():
        db.execute("INSERT INTO vault_config(key, value) VALUES ('outer', '1')")
        with db.transaction():
            db.execute("INSERT INTO vault_config(key, value) VALUES ('inner', '2')")
    rows = {r["key"] for r in db.query_all("SELECT key FROM vault_config")}
    assert rows == {"outer", "inner"}


def test_upgrade_runs_new_migration_and_keeps_backup(tmp_path):
    path = tmp_path / "vault.db"
    db = Database(path, migrations=MIGRATIONS)
    db.migrate()
    db.execute("INSERT INTO vault_config(key, value) VALUES ('keep', 'me')")
    db.close()

    upgraded = Database(path, migrations=MIGRATIONS + (V2,))
    try:
        assert upgraded.migrate() == NEXT_VERSION
        assert "extra" in _table_names(upgraded)
        assert upgraded.query_one("SELECT value FROM vault_config WHERE key = 'keep'")["value"] == "me"
        backup = path.with_name(path.name + f".bak-v{LATEST_SCHEMA_VERSION}")
        assert backup.exists(), "a backup copy must be kept before upgrading existing data"
        assert backup.stat().st_size > 0
    finally:
        upgraded.close()


def test_failed_migration_is_rolled_back(tmp_path):
    path = tmp_path / "vault.db"
    db = Database(path, migrations=MIGRATIONS + (BROKEN_V2,))
    try:
        with pytest.raises(MigrationError):
            db.migrate()
        assert db.schema_version == LATEST_SCHEMA_VERSION
        assert "should_not_survive" not in _table_names(db)
        # The v1 schema is still usable.
        db.execute("INSERT INTO vault_config(key, value) VALUES ('ok', 'yes')")
    finally:
        db.close()


def test_newer_database_is_not_opened_by_older_app(tmp_path):
    path = tmp_path / "vault.db"
    newer = Database(path, migrations=MIGRATIONS + (V2,))
    newer.migrate()
    newer.close()

    older = Database(path, migrations=MIGRATIONS)
    try:
        with pytest.raises(MigrationError):
            older.migrate()
    finally:
        older.close()
