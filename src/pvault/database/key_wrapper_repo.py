"""Persistence of the master-password key wrapper (ciphertext only)."""

from __future__ import annotations

import json

from pvault.database.database import Database
from pvault.security.key_wrappers import KeyWrapper


class KeyWrapperRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def get_active(self) -> KeyWrapper | None:
        row = self._db.query_one(
            "SELECT * FROM key_wrappers WHERE active = 1 ORDER BY version DESC LIMIT 1"
        )
        if row is None:
            return None
        return KeyWrapper.from_row(row)

    def replace_active(self, wrapper: KeyWrapper) -> None:
        """Atomically make ``wrapper`` the only active wrapper.

        Old wrappers are removed in the same transaction so a previous master
        password can never unlock the vault again after a password change.
        """
        with self._db.transaction():
            self._db.execute("DELETE FROM key_wrappers")
            self._db.execute(
                "INSERT INTO key_wrappers "
                "(version, vault_id, alg, kdf, kdf_salt, kdf_params, nonce, wrapped_dek, created_at, active) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                (
                    wrapper.version,
                    wrapper.vault_id,
                    wrapper.alg,
                    wrapper.kdf,
                    wrapper.kdf_salt,
                    json.dumps(wrapper.kdf_params.to_dict(), sort_keys=True),
                    wrapper.nonce,
                    wrapper.wrapped_dek,
                    wrapper.created_at,
                ),
            )

    def count(self) -> int:
        row = self._db.query_one("SELECT COUNT(*) AS n FROM key_wrappers")
        return int(row["n"]) if row is not None else 0
