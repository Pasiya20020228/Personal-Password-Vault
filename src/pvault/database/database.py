"""Thread-safe SQLite wrapper with explicit transactions and migrations."""

from __future__ import annotations

import shutil
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator

from pvault.database.migrations import MIGRATIONS, Migration
from pvault.security.encoding import utc_now_iso


class DatabaseError(Exception):
    """Base class for local database failures."""


class MigrationError(DatabaseError):
    """Raised when the local schema cannot be migrated safely."""


class Database:
    """A single SQLite connection shared behind a re-entrant lock.

    The UI runs blocking work (key derivation, account operations) in worker
    threads while the auto-lock task may run on the event loop, so all access
    is serialised through ``self._lock``.
    """

    def __init__(self, path: str | Path, migrations: tuple[Migration, ...] = MIGRATIONS) -> None:
        self.path = Path(path)
        self._migrations = tuple(migrations)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None

    # ------------------------------------------------------------- lifecycle
    @property
    def is_open(self) -> bool:
        return self._conn is not None

    def connect(self) -> sqlite3.Connection:
        with self._lock:
            if self._conn is not None:
                return self._conn
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                str(self.path),
                check_same_thread=False,
                isolation_level=None,  # explicit BEGIN/COMMIT below
                timeout=10.0,
            )
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
                # Zero freed pages so deleted ciphertext does not linger in the file.
                conn.execute("PRAGMA secure_delete = ON")
                conn.execute("PRAGMA busy_timeout = 10000")
            except sqlite3.Error:
                conn.close()
                raise
            self._conn = conn
            return conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise DatabaseError("Database is not open")
        return self._conn

    # -------------------------------------------------------------- execution
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._require_conn().execute(sql, tuple(params))

    def executemany(self, sql: str, seq: Iterable[Iterable[Any]]) -> sqlite3.Cursor:
        with self._lock:
            return self._require_conn().executemany(sql, seq)

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._require_conn().execute(sql, tuple(params)).fetchone()

    def query_all(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._require_conn().execute(sql, tuple(params)).fetchall()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run a block atomically. Nested calls join the outer transaction."""
        with self._lock:
            conn = self._require_conn()
            if conn.in_transaction:
                yield conn
                return
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    # -------------------------------------------------------------- migrations
    @property
    def schema_version(self) -> int:
        row = self.query_one("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations")
        return int(row["v"]) if row is not None else 0

    def migrate(self) -> int:
        """Apply pending migrations in order. Returns the resulting version."""
        with self._lock:
            conn = self.connect()
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, description TEXT NOT NULL, applied_at TEXT NOT NULL)"
            )
            current = self.schema_version
            known = {m.version for m in self._migrations}
            if current > max(known, default=0):
                raise MigrationError(
                    "This vault was created by a newer version of Personal Vault"
                )
            pending = sorted(
                (m for m in self._migrations if m.version > current), key=lambda m: m.version
            )
            if not pending:
                return current

            if current > 0:
                self._backup_before_upgrade(current)

            for migration in pending:
                self._apply(migration)
            return self.schema_version

    def _backup_before_upgrade(self, current_version: int) -> None:
        """Keep a consistent copy of an existing database before altering it."""
        backup_path = self.path.with_name(self.path.name + f".bak-v{current_version}")
        try:
            with self._lock:
                conn = self._require_conn()
                conn.execute("PRAGMA wal_checkpoint(FULL)")
                if not backup_path.exists():
                    shutil.copy2(self.path, backup_path)
        except (sqlite3.Error, OSError) as exc:
            raise MigrationError("Could not back up the database before upgrading") from exc

    def _apply(self, migration: Migration) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in migration.statements:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations(version, description, applied_at) VALUES (?, ?, ?)",
                    (migration.version, migration.description, utc_now_iso()),
                )
                conn.execute("COMMIT")
            except sqlite3.Error as exc:
                conn.execute("ROLLBACK")
                raise MigrationError(
                    f"Database migration {migration.version} failed and was rolled back"
                ) from exc
            # PRAGMA cannot be parameterised; the value is a validated int.
            conn.execute(f"PRAGMA user_version = {int(migration.version)}")
