"""Cryptographic primitives for Personal Vault.

This module is a thin, audited wrapper around well-known constructions:

* AES-256-GCM (``cryptography``) for authenticated encryption
* Argon2id (``argon2-cffi`` low-level API) for password-based key derivation
* HKDF-SHA256 (``cryptography``) for deriving purpose-specific subkeys
* ``secrets`` (OS CSPRNG) for all random values

No custom cryptographic algorithms live here. Every primitive validates its
inputs and raises :class:`CryptoError` (or a subclass) instead of leaking
low-level exception details to callers.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from argon2.low_level import Type as _Argon2Type
from argon2.low_level import hash_secret_raw as _argon2_hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32  # AES-256 / Argon2id output size in bytes
NONCE_SIZE = 12  # 96-bit GCM nonce
SALT_SIZE = 16  # 128-bit KDF salt
TAG_SIZE = 16  # GCM authentication tag
AEAD_ALG = "AES-256-GCM"

# Argon2id (RFC 9106) version 0x13 = 19. Older versions are not accepted.
_ARGON2_VERSION = 19


class CryptoError(Exception):
    """Base class for cryptographic failures."""


class DecryptionError(CryptoError):
    """Raised when authenticated decryption fails (tampering or wrong key)."""


class KdfParamsError(CryptoError):
    """Raised when Argon2id parameters are missing, malformed or unsafe."""


def random_bytes(length: int) -> bytes:
    """Return ``length`` cryptographically secure random bytes."""
    if not isinstance(length, int) or length <= 0:
        raise ValueError("length must be a positive integer")
    return secrets.token_bytes(length)


def random_nonce() -> bytes:
    """Return a fresh 96-bit nonce. A new nonce is generated for every seal."""
    return secrets.token_bytes(NONCE_SIZE)


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters.

    Defaults follow OWASP guidance (64 MiB memory, 3 iterations, 4 lanes),
    which is practical on mid-range Android phones and takes a few hundred
    milliseconds on a desktop CPU.
    """

    time_cost: int = 3
    memory_cost: int = 64 * 1024  # KiB (64 MiB)
    parallelism: int = 4
    hash_len: int = KEY_SIZE
    version: int = _ARGON2_VERSION

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        def _int(name: str, value: object) -> int:
            if isinstance(value, bool) or not isinstance(value, int):
                raise KdfParamsError(f"{name} must be an integer")
            return value

        _int("time_cost", self.time_cost)
        _int("memory_cost", self.memory_cost)
        _int("parallelism", self.parallelism)
        _int("hash_len", self.hash_len)
        _int("version", self.version)

        # Bounds stop a tampered vault record from turning unlock into a
        # denial-of-service (e.g. memory_cost = 100 GiB).
        if not 1 <= self.time_cost <= 16:
            raise KdfParamsError("time_cost out of range")
        if not 8 * 1024 <= self.memory_cost <= 1024 * 1024:
            raise KdfParamsError("memory_cost out of range")
        if not 1 <= self.parallelism <= 16:
            raise KdfParamsError("parallelism out of range")
        if self.hash_len != KEY_SIZE:
            raise KdfParamsError("hash_len must be 32 bytes")
        if self.version != _ARGON2_VERSION:
            raise KdfParamsError("unsupported Argon2 version")

    def to_dict(self) -> dict[str, int]:
        return {
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KdfParams":
        if not isinstance(data, dict):
            raise KdfParamsError("KDF parameters must be an object")
        expected = {"time_cost", "memory_cost", "parallelism", "hash_len", "version"}
        if set(data.keys()) != expected:
            raise KdfParamsError("Unexpected KDF parameter set")
        return cls(**{key: data[key] for key in expected})


DEFAULT_KDF_PARAMS = KdfParams()


def derive_kek(password: str, salt: bytes, params: KdfParams = DEFAULT_KDF_PARAMS) -> bytes:
    """Derive a 256-bit key from ``password`` with Argon2id.

    The caller owns the returned bytes and should wipe any mutable copy when
    it is no longer needed (see :func:`wipe`).
    """
    if not isinstance(password, str) or password == "":
        raise ValueError("password must be a non-empty string")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 8:
        raise ValueError("salt must be at least 8 bytes")
    params.validate()
    try:
        return _argon2_hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=bytes(salt),
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=params.hash_len,
            type=_Argon2Type.ID,
            version=params.version,
        )
    except Exception as exc:  # argon2 raises several low-level errors
        raise CryptoError("Argon2id derivation failed") from exc


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = KEY_SIZE) -> bytes:
    """HKDF-SHA256 for deriving a purpose-specific subkey from high-entropy input."""
    if length != KEY_SIZE:
        raise ValueError("Only 256-bit derived keys are supported")
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=salt, info=info
    ).derive(bytes(ikm))


@dataclass(frozen=True)
class SealedData:
    """Result of an AEAD encryption: nonce + ciphertext (which includes the tag)."""

    nonce: bytes
    ciphertext: bytes


def _check_key(key: bytes | bytearray | memoryview) -> None:
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key")


def seal(
    key: bytes | bytearray | memoryview,
    plaintext: bytes,
    aad: bytes,
    nonce: bytes | None = None,
) -> SealedData:
    """Encrypt ``plaintext`` with AES-256-GCM and authenticate ``aad``.

    A unique random nonce is generated unless one is supplied explicitly
    (explicit nonces exist for test vectors only; application code always
    obtains nonces from :class:`pvault.security.nonces.NonceRegistry`).
    """
    _check_key(key)
    if not isinstance(aad, bytes):
        raise TypeError("AAD must be bytes")
    actual_nonce = random_nonce() if nonce is None else bytes(nonce)
    if len(actual_nonce) != NONCE_SIZE:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    ciphertext = AESGCM(key).encrypt(actual_nonce, bytes(plaintext), aad)
    return SealedData(nonce=actual_nonce, ciphertext=ciphertext)


def open_sealed(
    key: bytes | bytearray | memoryview,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes,
) -> bytes:
    """Verify and decrypt AES-256-GCM data.

    Raises :class:`DecryptionError` if the key, nonce, ciphertext or AAD does
    not match exactly what was sealed.
    """
    try:
        _check_key(key)
    except ValueError as exc:
        raise DecryptionError("Invalid key length") from exc
    if not isinstance(aad, bytes):
        raise TypeError("AAD must be bytes")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
        raise DecryptionError("Invalid nonce")
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < TAG_SIZE:
        raise DecryptionError("Invalid ciphertext")
    try:
        return AESGCM(key).decrypt(bytes(nonce), bytes(ciphertext), aad)
    except InvalidTag:
        raise DecryptionError("Authenticated decryption failed") from None
    except ValueError:
        raise DecryptionError("Malformed ciphertext") from None


def wipe(buffer: bytearray | memoryview) -> None:
    """Overwrite mutable key material in place (best effort in Python)."""
    try:
        for index in range(len(buffer)):
            buffer[index] = 0
    except (TypeError, IndexError):
        pass
