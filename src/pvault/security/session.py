"""In-memory unlocked vault session.

An :class:`UnlockedVault` exists only while the user is authenticated. It owns
the only plaintext copy of the vault DEK, keeps it in a mutable buffer so it
can be overwritten on lock, and tracks inactivity for auto-lock.
"""

from __future__ import annotations

from pvault.security.crypto import KEY_SIZE, CryptoError, wipe


class SessionLockedError(CryptoError):
    """Raised when key material is requested from a locked session."""


class UnlockedVault:
    def __init__(
        self,
        *,
        vault_id: str,
        dek: bytes | bytearray | memoryview,
        wrapper_version: int,
        now: float,
    ) -> None:
        if len(dek) != KEY_SIZE:
            raise ValueError("DEK must be 32 bytes")
        self.vault_id = vault_id
        self.wrapper_version = wrapper_version
        self.unlocked_at = now
        self.last_activity = now
        self.corrupted_ids: set[str] = set()
        self._key = bytearray(dek)
        self._locked = False

    @property
    def locked(self) -> bool:
        return self._locked

    @property
    def key(self) -> memoryview:
        """A view of the DEK buffer. Invalid (zeroed) immediately after lock."""
        if self._locked:
            raise SessionLockedError("Vault session is locked")
        return memoryview(self._key)

    def touch(self, now: float) -> None:
        """Record user activity."""
        if not self._locked:
            self.last_activity = now

    def idle_seconds(self, now: float) -> float:
        return max(0.0, now - self.last_activity)

    def is_idle_for(self, now: float, timeout_seconds: int) -> bool:
        return timeout_seconds > 0 and self.idle_seconds(now) >= timeout_seconds

    def lock(self) -> None:
        """Zero the DEK and make the session unusable. Idempotent."""
        if not self._locked:
            wipe(self._key)
            self._locked = True

    def __del__(self) -> None:  # pragma: no cover - best effort at GC time
        try:
            self.lock()
        except Exception:
            pass

    def __repr__(self) -> str:  # never include key material
        return (
            f"UnlockedVault(vault_id={self.vault_id!r}, "
            f"wrapper_version={self.wrapper_version!r}, locked={self._locked!r})"
        )
