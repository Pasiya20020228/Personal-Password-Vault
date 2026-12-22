"""Encrypted account rows. No plaintext credential ever passes through here."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, replace

from pvault.database.database import Database


@dataclass(frozen=True)
class AccountRow:
    """One encrypted account record as stored locally.

    ``revision`` counts local changes. ``base_revision`` and ``base_digest``
    describe the remote record this row was last synchronised with (both are
    0 / "" until the record has been synced once); cloud sync uses them to
    detect which side changed. ``dirty`` is 1 while local changes have not yet
    been pushed.
    """

    id: str
    ciphertext: bytes
    nonce: bytes
    alg: str
    schema_version: int
    revision: int
    dirty: bool
    deleted: bool
    created_at: str
    updated_at: str
    base_revision: int = 0
    base_digest: str = ""

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "AccountRow":
        keys = set(row.keys())
        return cls(
            id=row["id"],
            ciphertext=bytes(row["ciphertext"]),
            nonce=bytes(row["nonce"]),
            alg=row["alg"],
            schema_version=int(row["schema_version"]),
            revision=int(row["revision"]),
            dirty=bool(row["dirty"]),
            deleted=bool(row["deleted"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            base_revision=int(row["base_revision"]) if "base_revision" in keys else 0,
            base_digest=row["base_digest"] if "base_digest" in keys else "",
        )

    def with_sync_result(self, remote_revision: int, digest: str) -> "AccountRow":
        """Return a clean copy carrying the remote baseline (in memory only)."""
        return replace(
            self,
            dirty=False,
            base_revision=remote_revision,
            base_digest=digest,
        )


class AccountRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def upsert(self, row: AccountRow) -> None:
        self._db.execute(
            "INSERT INTO accounts "
            "(id, ciphertext, nonce, alg, schema_version, revision, dirty, deleted, created_at, "
            "updated_at, base_revision, base_digest) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET "
            "ciphertext = excluded.ciphertext, nonce = excluded.nonce, alg = excluded.alg, "
            "schema_version = excluded.schema_version, revision = excluded.revision, "
            "dirty = excluded.dirty, deleted = excluded.deleted, updated_at = excluded.updated_at, "
            "base_revision = excluded.base_revision, base_digest = excluded.base_digest",
            (
                row.id,
                row.ciphertext,
                row.nonce,
                row.alg,
                row.schema_version,
                row.revision,
                1 if row.dirty else 0,
                1 if row.deleted else 0,
                row.created_at,
                row.updated_at,
                row.base_revision,
                row.base_digest,
            ),
        )

    def get(self, account_id: str) -> AccountRow | None:
        row = self._db.query_one("SELECT * FROM accounts WHERE id = ?", (account_id,))
        return AccountRow.from_row(row) if row is not None else None

    def list_active(self) -> list[AccountRow]:
        rows = self._db.query_all("SELECT * FROM accounts WHERE deleted = 0")
        return [AccountRow.from_row(row) for row in rows]

    def list_all(self) -> list[AccountRow]:
        """Every row, including dirty records and deletion tombstones (used by sync)."""
        rows = self._db.query_all("SELECT * FROM accounts ORDER BY id")
        return [AccountRow.from_row(row) for row in rows]

    def tombstone(self, account_id: str, updated_at: str) -> bool:
        """Mark a record deleted and wipe its ciphertext.

        A tombstone (rather than a hard DELETE) is kept so cloud sync can
        propagate deletions to other devices. The previous sync baseline is
        deliberately left in place: the next sync compares it with the remote
        record to detect an edit/delete conflict.
        """
        cursor = self._db.execute(
            "UPDATE accounts SET deleted = 1, ciphertext = x'', nonce = x'', "
            "revision = revision + 1, dirty = 1, updated_at = ? "
            "WHERE id = ? AND deleted = 0",
            (updated_at, account_id),
        )
        return cursor.rowcount == 1

    def count_active(self) -> int:
        row = self._db.query_one("SELECT COUNT(*) AS n FROM accounts WHERE deleted = 0")
        return int(row["n"]) if row is not None else 0

    # ------------------------------------------------------------- cloud sync
    def list_dirty(self) -> list[AccountRow]:
        rows = self._db.query_all("SELECT * FROM accounts WHERE dirty = 1 ORDER BY updated_at")
        return [AccountRow.from_row(row) for row in rows]

    def mark_clean(self, account_id: str, revision: int) -> None:
        self._db.execute(
            "UPDATE accounts SET dirty = 0 WHERE id = ? AND revision = ?",
            (account_id, revision),
        )

    def mark_synced(
        self, account_id: str, *, expected_revision: int, remote_revision: int, digest: str
    ) -> bool:
        """Record that the row was written to (or matched) the remote record.

        The row only becomes clean when its local revision is still the one
        that was synchronised. If the user edited the record while a sync was
        in flight the row stays dirty, but its baseline moves forward so the
        newer edit is pushed next time instead of being mistaken for a conflict.
        """
        cursor = self._db.execute(
            "UPDATE accounts SET base_revision = ?, base_digest = ?, "
            "dirty = CASE WHEN revision = ? THEN 0 ELSE 1 END WHERE id = ?",
            (remote_revision, digest, expected_revision, account_id),
        )
        return cursor.rowcount == 1
