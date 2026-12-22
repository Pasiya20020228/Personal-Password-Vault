"""Local data directory selection and safe SQLite migration tests."""

from __future__ import annotations

import sqlite3

import pytest

from pvault.core.paths import (
    DATABASE_FILENAME,
    configured_data_dir,
    default_database_path,
    migrate_database_to_directory,
)


def _database(path):
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE vault_test (value TEXT NOT NULL)")
        conn.execute("INSERT INTO vault_test(value) VALUES ('encrypted-data-placeholder')")


def test_data_location_defaults_and_persisted_override(tmp_path, monkeypatch):
    config_dir = tmp_path / "app-default" / "PersonalVault"
    monkeypatch.delenv("PERSONAL_VAULT_DATA_DIR", raising=False)
    monkeypatch.delenv("FLET_APP_STORAGE_DATA", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(config_dir.parent))

    assert configured_data_dir() == config_dir
    assert default_database_path() == config_dir / DATABASE_FILENAME

    destination = tmp_path / "custom vault folder"
    source = tmp_path / "source" / DATABASE_FILENAME
    source.parent.mkdir()
    _database(source)
    target = migrate_database_to_directory(source, destination)

    assert target == destination / DATABASE_FILENAME
    assert configured_data_dir() == destination.resolve()
    assert default_database_path() == destination.resolve() / DATABASE_FILENAME
    assert source.exists()  # Migration copies; never deletes the original.
    with sqlite3.connect(target) as conn:
        assert conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT value FROM vault_test").fetchone()[0] == "encrypted-data-placeholder"


def test_data_migration_rejects_existing_destination_and_preserves_both(tmp_path, monkeypatch):
    config_dir = tmp_path / "config" / "PersonalVault"
    monkeypatch.delenv("PERSONAL_VAULT_DATA_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(config_dir.parent))
    source_dir = tmp_path / "source"
    dest_dir = tmp_path / "destination"
    source_dir.mkdir()
    dest_dir.mkdir()
    source = source_dir / DATABASE_FILENAME
    existing = dest_dir / DATABASE_FILENAME
    _database(source)
    existing.write_bytes(b"do not overwrite")

    with pytest.raises(OSError, match="already contains"):
        migrate_database_to_directory(source, dest_dir)

    assert existing.read_bytes() == b"do not overwrite"
    assert source.exists()
    assert not (config_dir / "data-location.txt").exists()


def test_data_migration_rejects_missing_source(tmp_path):
    with pytest.raises(OSError, match="not found"):
        migrate_database_to_directory(tmp_path / "missing.db", tmp_path / "destination")


def test_data_migration_same_folder_is_idempotent(tmp_path, monkeypatch):
    config_dir = tmp_path / "config" / "PersonalVault"
    monkeypatch.delenv("PERSONAL_VAULT_DATA_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(config_dir.parent))
    source = tmp_path / "vault" / DATABASE_FILENAME
    source.parent.mkdir()
    _database(source)

    result = migrate_database_to_directory(source, source.parent)
    assert result == source
    assert configured_data_dir() == source.parent.resolve()
