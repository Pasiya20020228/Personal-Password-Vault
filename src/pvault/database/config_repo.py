"""Key/value access to the non-secret ``vault_config`` table."""

from __future__ import annotations

from pvault.database.database import Database


class ConfigRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def get(self, key: str, default: str | None = None) -> str | None:
        row = self._db.query_one("SELECT value FROM vault_config WHERE key = ?", (key,))
        return row["value"] if row is not None else default

    def set(self, key: str, value: str) -> None:
        self._db.execute(
            "INSERT INTO vault_config(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def delete(self, key: str) -> None:
        self._db.execute("DELETE FROM vault_config WHERE key = ?", (key,))

    def get_int(self, key: str, default: int) -> int:
        raw = self.get(key)
        if raw is None:
            return default
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default

    def get_float(self, key: str, default: float) -> float:
        raw = self.get(key)
        if raw is None:
            return default
        try:
            return float(raw)
        except (TypeError, ValueError):
            return default
