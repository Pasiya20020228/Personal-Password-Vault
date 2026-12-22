"""Domain-level errors raised by the vault service.

The UI and other callers only ever deal with these; they never see raw crypto
or SQLite exceptions.
"""

from __future__ import annotations

import math


class VaultError(Exception):
    """Base class for all vault failures."""


class VaultNotInitializedError(VaultError):
    """No vault exists yet on this device."""


class VaultAlreadyExistsError(VaultError):
    """A vault already exists; setup cannot run again."""


class VaultLockedError(VaultError):
    """The vault is locked and the operation needs unlocked key material."""


class InvalidCredentialsError(VaultError):
    """The supplied master password is incorrect."""


class TooManyAttemptsError(VaultError):
    """Unlock is temporarily blocked after repeated failed attempts."""

    def __init__(self, retry_after: float) -> None:
        self.retry_after = max(0.0, float(retry_after))
        super().__init__("Too many failed attempts. Please wait before trying again.")

    @property
    def retry_after_seconds(self) -> int:
        return max(1, math.ceil(self.retry_after))


class ValidationError(VaultError):
    """Input failed validation. ``errors`` maps field name -> message."""

    def __init__(self, errors: dict[str, str]) -> None:
        self.errors = dict(errors)
        super().__init__("; ".join(self.errors.values()))


class AccountNotFoundError(VaultError):
    """The requested account does not exist (or was deleted)."""


class VaultCorruptionError(VaultError):
    """Encrypted data failed its integrity check (tampering or corruption)."""


class RecoveryNotAvailableError(VaultError):
    """Recovery features are not part of this build yet (Phase 5)."""
