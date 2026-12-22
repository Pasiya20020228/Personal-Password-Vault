"""Ordered, safe schema migrations for the local SQLite database.

Rules for adding a migration:
* Never edit a released migration — append a new one with the next version.
* Each migration runs in its own transaction and is recorded in
  ``schema_migrations``.
* Before upgrading an existing database a copy of the file is kept next to it
  (``vault.db.bak-v<old version>``) so a failed upgrade never loses data.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Migration:
    version: int
    description: str
    statements: tuple[str, ...]


_INITIAL_SCHEMA = (
    # Non-secret configuration and small app preferences (key/value).
    """
    CREATE TABLE vault_config (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    # Active master-password key wrapper. Ciphertext only — no password or DEK.
    """
    CREATE TABLE key_wrappers (
        version     INTEGER PRIMARY KEY,
        vault_id    TEXT NOT NULL,
        alg         TEXT NOT NULL,
        kdf         TEXT NOT NULL,
        kdf_salt    BLOB NOT NULL,
        kdf_params  TEXT NOT NULL,
        nonce       BLOB NOT NULL,
        wrapped_dek BLOB NOT NULL,
        created_at  TEXT NOT NULL,
        active      INTEGER NOT NULL DEFAULT 1
    )
    """,
    "CREATE UNIQUE INDEX idx_key_wrappers_single_active ON key_wrappers(active) WHERE active = 1",
    # Account records: one AES-256-GCM ciphertext per row. The plaintext
    # (title, username, password, URL, notes, ...) never touches the disk.
    """
    CREATE TABLE accounts (
        id             TEXT PRIMARY KEY,
        ciphertext     BLOB NOT NULL,
        nonce          BLOB NOT NULL,
        alg            TEXT NOT NULL,
        schema_version INTEGER NOT NULL DEFAULT 1,
        revision       INTEGER NOT NULL DEFAULT 1,
        dirty          INTEGER NOT NULL DEFAULT 1,
        deleted        INTEGER NOT NULL DEFAULT 0,
        created_at     TEXT NOT NULL,
        updated_at     TEXT NOT NULL
    )
    """,
    "CREATE INDEX idx_accounts_dirty ON accounts(dirty)",
    # Every nonce ever used, per key scope, so a nonce can never be reused.
    """
    CREATE TABLE nonce_registry (
        scope      TEXT NOT NULL,
        nonce      BLOB NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (scope, nonce)
    )
    """,
)

# Phase 3 (cloud sync): each account remembers which remote revision and
# content digest it was last synchronised with, so a later sync can tell
# whether only the local copy changed, only the remote copy changed, or both.
_SYNC_BASELINE = (
    "ALTER TABLE accounts ADD COLUMN base_revision INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE accounts ADD COLUMN base_digest TEXT NOT NULL DEFAULT ''",
)

MIGRATIONS: tuple[Migration, ...] = (
    Migration(version=1, description="initial local vault schema", statements=_INITIAL_SCHEMA),
    Migration(version=2, description="sync baseline columns on accounts", statements=_SYNC_BASELINE),
)

LATEST_SCHEMA_VERSION = MIGRATIONS[-1].version
