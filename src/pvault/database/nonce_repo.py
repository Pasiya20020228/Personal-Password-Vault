"""SQLite-backed nonce reservation store."""

from __future__ import annotations

from pvault.database.database import Database
from pvault.security.encoding import utc_now_iso


class SqliteNonceStore:
    """Durable :class:`pvault.security.nonces.NonceStore` implementation."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def reserve(self, scope: str, nonce: bytes) -> bool:
        cursor = self._db.execute(
            "INSERT OR IGNORE INTO nonce_registry (scope, nonce, created_at) VALUES (?, ?, ?)",
            (scope, bytes(nonce), utc_now_iso()),
        )
        return cursor.rowcount == 1
