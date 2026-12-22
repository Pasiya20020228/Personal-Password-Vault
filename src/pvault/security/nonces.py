"""Nonce uniqueness enforcement.

AES-GCM catastrophically loses confidentiality and integrity if a (key, nonce)
pair is ever reused. Nonces are 96-bit random values, so a collision is
already negligible, but Personal Vault adds a persistent registry as
defence-in-depth: every nonce is reserved before use and a collision causes a
fresh nonce to be drawn.

Scopes name the key family a nonce is used with. Account nonces use
``dek:<vault_id>`` (the vault DEK is unique per vault); wrapper and recovery
nonces use their own scopes.
"""

from __future__ import annotations

import secrets
import threading
from typing import Callable, Protocol

from pvault.security.crypto import CryptoError, NONCE_SIZE

_MAX_ATTEMPTS = 16


class NonceExhaustedError(CryptoError):
    """Raised when no fresh nonce could be reserved (practically impossible)."""


class NonceStore(Protocol):
    """Durable reservation backend (implemented in memory and on SQLite)."""

    def reserve(self, scope: str, nonce: bytes) -> bool:
        """Reserve ``nonce`` for ``scope``. Returns False if already used."""
        ...


class InMemoryNonceStore:
    """Thread-safe in-process registry, used by tests and ephemeral sessions."""

    def __init__(self) -> None:
        self._seen: set[tuple[str, bytes]] = set()
        self._lock = threading.Lock()

    def reserve(self, scope: str, nonce: bytes) -> bool:
        key = (scope, bytes(nonce))
        with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            return True


def _secure_nonce() -> bytes:
    return secrets.token_bytes(NONCE_SIZE)


class NonceRegistry:
    """Issues nonces that have never been used for a given scope."""

    def __init__(
        self,
        store: NonceStore | None = None,
        generator: Callable[[], bytes] = _secure_nonce,
    ) -> None:
        self._store: NonceStore = store if store is not None else InMemoryNonceStore()
        self._generator = generator

    def unique_nonce(self, scope: str) -> bytes:
        """Return a reserved, previously unused nonce for ``scope``."""
        if not scope:
            raise ValueError("scope is required")
        for _ in range(_MAX_ATTEMPTS):
            nonce = self._generator()
            if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
                raise NonceExhaustedError("Nonce generator returned an invalid nonce")
            if self._store.reserve(scope, bytes(nonce)):
                return bytes(nonce)
        raise NonceExhaustedError("Could not generate a unique nonce")
