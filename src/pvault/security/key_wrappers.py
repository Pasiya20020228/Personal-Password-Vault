"""Versioned key wrappers: how the master password protects the vault DEK.

Key hierarchy
-------------
* **DEK** — random 256-bit Vault Encryption Key. It encrypts every account
  record and never leaves the device in plaintext.
* **KEK** — 256-bit Key Encryption Key derived from the master password with
  Argon2id and a unique random salt.
* **Key wrapper** — the DEK sealed with AES-256-GCM under the KEK. It records
  the wrapper version, KDF algorithm, salt and parameters, so the master
  password can be changed (new wrapper, new salt, version + 1) without
  re-encrypting any account record.

The master password itself is never stored anywhere, in any form.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from pvault.security.aad import key_wrapper_aad
from pvault.security.crypto import (
    AEAD_ALG,
    DEFAULT_KDF_PARAMS,
    KEY_SIZE,
    SALT_SIZE,
    CryptoError,
    KdfParams,
    KdfParamsError,
    DecryptionError,
    derive_kek,
    open_sealed,
    random_bytes,
    random_nonce,
    seal,
    wipe,
)
from pvault.security.encoding import b64d, b64e

KDF_ARGON2ID = "argon2id"
WRAPPER_FORMAT_VERSION = 1


class KeyUnwrapError(CryptoError):
    """Wrong master password, or the wrapper was tampered with.

    The two cases are indistinguishable by design: AES-GCM authentication
    either succeeds or fails.
    """


@dataclass(frozen=True)
class KeyWrapper:
    """A sealed copy of the DEK. Everything here is safe to store in the cloud."""

    version: int
    vault_id: str
    kdf: str
    kdf_salt: bytes
    kdf_params: KdfParams
    nonce: bytes
    wrapped_dek: bytes
    created_at: str
    alg: str = AEAD_ALG

    def aad(self) -> bytes:
        return key_wrapper_aad(
            vault_id=self.vault_id,
            wrapper_version=self.version,
            kdf=self.kdf,
            salt=self.kdf_salt,
            kdf_params=self.kdf_params,
        )

    # ------------------------------------------------------------------ JSON
    def to_dict(self) -> dict[str, Any]:
        """Portable JSON form (used for Google Sheets and VaultConfig)."""
        return {
            "type": "key_wrapper",
            "format_version": WRAPPER_FORMAT_VERSION,
            "version": self.version,
            "vault_id": self.vault_id,
            "alg": self.alg,
            "kdf": self.kdf,
            "kdf_salt": b64e(self.kdf_salt),
            "kdf_params": self.kdf_params.to_dict(),
            "nonce": b64e(self.nonce),
            "wrapped_dek": b64e(self.wrapped_dek),
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KeyWrapper":
        if not isinstance(data, dict):
            raise ValueError("Key wrapper metadata must be an object")
        if data.get("type") != "key_wrapper":
            raise ValueError("Not a key wrapper record")
        if data.get("format_version") != WRAPPER_FORMAT_VERSION:
            raise ValueError("Unsupported key wrapper format version")
        return cls._build(
            version=data.get("version"),
            vault_id=data.get("vault_id"),
            alg=data.get("alg"),
            kdf=data.get("kdf"),
            kdf_salt=b64d(_require_str(data.get("kdf_salt"), "kdf_salt")),
            kdf_params=KdfParams.from_dict(data.get("kdf_params")),
            nonce=b64d(_require_str(data.get("nonce"), "nonce")),
            wrapped_dek=b64d(_require_str(data.get("wrapped_dek"), "wrapped_dek")),
            created_at=_require_str(data.get("created_at"), "created_at"),
        )

    # ------------------------------------------------------------------- Row
    @classmethod
    def from_row(cls, row: Any) -> "KeyWrapper":
        """Build from a ``key_wrappers`` SQLite row."""
        import json

        return cls._build(
            version=row["version"],
            vault_id=row["vault_id"],
            alg=row["alg"],
            kdf=row["kdf"],
            kdf_salt=bytes(row["kdf_salt"]),
            kdf_params=KdfParams.from_dict(json.loads(row["kdf_params"])),
            nonce=bytes(row["nonce"]),
            wrapped_dek=bytes(row["wrapped_dek"]),
            created_at=row["created_at"],
        )

    @classmethod
    def _build(
        cls,
        *,
        version: Any,
        vault_id: Any,
        alg: Any,
        kdf: Any,
        kdf_salt: bytes,
        kdf_params: KdfParams,
        nonce: bytes,
        wrapped_dek: bytes,
        created_at: Any,
    ) -> "KeyWrapper":
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ValueError("Invalid key wrapper version")
        if not isinstance(vault_id, str) or not vault_id:
            raise ValueError("Invalid vault_id")
        if alg != AEAD_ALG:
            raise ValueError("Unsupported key wrapper cipher")
        if kdf != KDF_ARGON2ID:
            raise ValueError("Unsupported key wrapper KDF")
        if not isinstance(created_at, str) or not created_at:
            raise ValueError("Invalid created_at")
        if len(kdf_salt) != SALT_SIZE:
            raise ValueError("Invalid KDF salt length")
        return cls(
            version=version,
            vault_id=vault_id,
            kdf=kdf,
            kdf_salt=kdf_salt,
            kdf_params=kdf_params,
            nonce=nonce,
            wrapped_dek=wrapped_dek,
            created_at=created_at,
            alg=alg,
        )


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def create_key_wrapper(
    *,
    dek: bytes | bytearray | memoryview,
    password: str,
    vault_id: str,
    version: int,
    created_at: str,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
    nonce: bytes | None = None,
    salt: bytes | None = None,
    nonce_factory: Callable[[], bytes] = random_nonce,
) -> KeyWrapper:
    """Derive a fresh KEK and seal ``dek`` into a new key wrapper.

    A new random salt and nonce are used for every wrapper. ``nonce`` and
    ``salt`` exist only so tests can pin values; production callers leave them
    unset (or pass a registered nonce).
    """
    if len(dek) != KEY_SIZE:
        raise ValueError("DEK must be 32 bytes")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError("version must be a positive integer")
    if not vault_id:
        raise ValueError("vault_id is required")
    kdf_params.validate()

    salt_bytes = random_bytes(SALT_SIZE) if salt is None else bytes(salt)
    nonce_bytes = nonce_factory() if nonce is None else bytes(nonce)
    kek = bytearray(derive_kek(password, salt_bytes, kdf_params))
    try:
        wrapper = KeyWrapper(
            version=version,
            vault_id=vault_id,
            kdf=KDF_ARGON2ID,
            kdf_salt=salt_bytes,
            kdf_params=kdf_params,
            nonce=nonce_bytes,
            wrapped_dek=b"",
            created_at=created_at,
        )
        sealed = seal(kek, bytes(dek), wrapper.aad(), nonce=nonce_bytes)
        return KeyWrapper(
            version=version,
            vault_id=vault_id,
            kdf=KDF_ARGON2ID,
            kdf_salt=salt_bytes,
            kdf_params=kdf_params,
            nonce=sealed.nonce,
            wrapped_dek=sealed.ciphertext,
            created_at=created_at,
        )
    finally:
        wipe(kek)


def unwrap_dek(wrapper: KeyWrapper, password: str) -> bytearray:
    """Recover the DEK from ``wrapper`` using ``password``.

    Raises :class:`KeyUnwrapError` for a wrong password or a modified wrapper.
    The returned buffer is mutable so the caller can wipe it after use.
    """
    try:
        kek = bytearray(derive_kek(password, wrapper.kdf_salt, wrapper.kdf_params))
    except (ValueError, KdfParamsError) as exc:
        raise KeyUnwrapError("Invalid wrapper parameters") from exc
    except CryptoError as exc:
        raise KeyUnwrapError("Key derivation failed") from exc
    try:
        dek = open_sealed(kek, wrapper.nonce, wrapper.wrapped_dek, wrapper.aad())
    except DecryptionError:
        raise KeyUnwrapError("Unable to unwrap the vault key") from None
    finally:
        wipe(kek)
    if len(dek) != KEY_SIZE:
        raise KeyUnwrapError("Unwrapped key has an invalid length")
    return bytearray(dek)
