"""Tests for the cryptographic primitives (AES-256-GCM, Argon2id, HKDF)."""

from __future__ import annotations

import pytest

from pvault.security.crypto import (
    AEAD_ALG,
    DEFAULT_KDF_PARAMS,
    KEY_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    DecryptionError,
    KdfParams,
    KdfParamsError,
    derive_kek,
    hkdf_sha256,
    open_sealed,
    random_bytes,
    random_nonce,
    seal,
    wipe,
)


def test_constants_match_aes_256_gcm():
    assert AEAD_ALG == "AES-256-GCM"
    assert KEY_SIZE == 32
    assert NONCE_SIZE == 12
    assert TAG_SIZE == 16


def test_seal_and_open_roundtrip():
    key = random_bytes(32)
    plaintext = b"top secret payload"
    aad = b"pvault|account|v1|abc"

    sealed = seal(key, plaintext, aad)

    assert len(sealed.nonce) == NONCE_SIZE
    assert len(sealed.ciphertext) == len(plaintext) + TAG_SIZE
    assert plaintext not in sealed.ciphertext
    assert open_sealed(key, sealed.nonce, sealed.ciphertext, aad) == plaintext


def test_roundtrip_with_bytearray_key_and_memoryview():
    key = bytearray(random_bytes(32))
    sealed = seal(memoryview(key), b"data", b"aad")
    assert open_sealed(memoryview(key), sealed.nonce, sealed.ciphertext, b"aad") == b"data"


def test_wrong_key_fails():
    sealed = seal(random_bytes(32), b"data", b"aad")
    with pytest.raises(DecryptionError):
        open_sealed(random_bytes(32), sealed.nonce, sealed.ciphertext, b"aad")


def test_wrong_aad_fails():
    key = random_bytes(32)
    sealed = seal(key, b"data", b"pvault|account|v1|record-a")
    with pytest.raises(DecryptionError):
        open_sealed(key, sealed.nonce, sealed.ciphertext, b"pvault|account|v1|record-b")


def test_modified_ciphertext_fails():
    key = random_bytes(32)
    sealed = seal(key, b"transfer 100", b"aad")
    tampered = bytearray(sealed.ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(DecryptionError):
        open_sealed(key, sealed.nonce, bytes(tampered), b"aad")


def test_modified_tag_fails():
    key = random_bytes(32)
    sealed = seal(key, b"data", b"aad")
    tampered = bytearray(sealed.ciphertext)
    tampered[-1] ^= 0x80
    with pytest.raises(DecryptionError):
        open_sealed(key, sealed.nonce, bytes(tampered), b"aad")


def test_modified_nonce_fails():
    key = random_bytes(32)
    sealed = seal(key, b"data", b"aad")
    tampered = bytearray(sealed.nonce)
    tampered[0] ^= 0x01
    with pytest.raises(DecryptionError):
        open_sealed(key, bytes(tampered), sealed.ciphertext, b"aad")


def test_truncated_or_malformed_inputs_fail():
    key = random_bytes(32)
    with pytest.raises(DecryptionError):
        open_sealed(key, b"short", b"x" * 32, b"aad")
    with pytest.raises(DecryptionError):
        open_sealed(key, b"0" * 12, b"too-short", b"aad")
    with pytest.raises(DecryptionError):
        open_sealed(b"short-key", b"0" * 12, b"x" * 32, b"aad")


def test_invalid_key_length_rejected_on_seal():
    with pytest.raises(ValueError):
        seal(b"short", b"data", b"aad")
    with pytest.raises(ValueError):
        seal(b"0" * 12, b"data", b"aad", nonce=b"bad")


def test_every_seal_gets_a_unique_nonce():
    key = random_bytes(32)
    nonces = {seal(key, b"same plaintext", b"aad").nonce for _ in range(500)}
    assert len(nonces) == 500
    assert all(len(n) == NONCE_SIZE for n in nonces)


def test_same_plaintext_produces_different_ciphertext():
    key = random_bytes(32)
    first = seal(key, b"same", b"aad")
    second = seal(key, b"same", b"aad")
    assert first.ciphertext != second.ciphertext
    assert first.nonce != second.nonce


def test_empty_plaintext_roundtrip():
    key = random_bytes(32)
    sealed = seal(key, b"", b"aad")
    assert open_sealed(key, sealed.nonce, sealed.ciphertext, b"aad") == b""


def test_seal_rejects_non_bytes_aad():
    with pytest.raises(TypeError):
        seal(random_bytes(32), b"data", "not-bytes")  # type: ignore[arg-type]


# ------------------------------------------------------------------ Argon2id
def test_derive_kek_is_deterministic_and_32_bytes():
    salt = random_bytes(16)
    first = derive_kek("a passphrase for tests", salt)
    second = derive_kek("a passphrase for tests", salt)
    assert first == second
    assert len(first) == KEY_SIZE


def test_derive_kek_depends_on_password_and_salt():
    salt = random_bytes(16)
    other_salt = random_bytes(16)
    base = derive_kek("passphrase one", salt)
    assert base != derive_kek("passphrase two", salt)
    assert base != derive_kek("passphrase one", other_salt)


def test_derive_kek_validates_inputs():
    with pytest.raises(ValueError):
        derive_kek("", random_bytes(16))
    with pytest.raises(ValueError):
        derive_kek("pw", b"salt")  # shorter than 8 bytes


def test_kdf_params_reject_unsafe_values():
    with pytest.raises(KdfParamsError):
        KdfParams(memory_cost=1024)  # too little memory
    with pytest.raises(KdfParamsError):
        KdfParams(memory_cost=10_000_000)  # DoS-sized memory
    with pytest.raises(KdfParamsError):
        KdfParams(time_cost=0)
    with pytest.raises(KdfParamsError):
        KdfParams(time_cost=True)  # type: ignore[arg-type]
    with pytest.raises(KdfParamsError):
        KdfParams(hash_len=16)
    with pytest.raises(KdfParamsError):
        KdfParams(version=16)
    with pytest.raises(KdfParamsError):
        KdfParams(parallelism=0)


def test_kdf_params_roundtrip_and_strict_parsing():
    params = KdfParams(time_cost=2, memory_cost=16 * 1024, parallelism=2)
    assert KdfParams.from_dict(params.to_dict()) == params
    with pytest.raises(KdfParamsError):
        KdfParams.from_dict({"time_cost": 2})
    with pytest.raises(KdfParamsError):
        KdfParams.from_dict({"time_cost": 2, "memory_cost": 16384, "parallelism": 1,
                             "hash_len": 32, "version": 19, "extra": 1})
    with pytest.raises(KdfParamsError):
        KdfParams.from_dict("not a dict")  # type: ignore[arg-type]


def test_hkdf_is_deterministic_and_domain_separated():
    ikm = random_bytes(32)
    salt = random_bytes(16)
    first = hkdf_sha256(ikm, salt, b"purpose-a")
    assert first == hkdf_sha256(ikm, salt, b"purpose-a")
    assert len(first) == 32
    assert first != hkdf_sha256(ikm, salt, b"purpose-b")
    assert first != hkdf_sha256(ikm, random_bytes(16), b"purpose-a")


def test_wipe_zeroes_buffer():
    buf = bytearray(random_bytes(32))
    view = memoryview(buf)
    wipe(buf)
    assert bytes(buf) == b"\x00" * 32
    assert all(b == 0 for b in view)


@pytest.mark.slow
def test_default_production_kdf_params_work():
    params = DEFAULT_KDF_PARAMS
    assert (params.memory_cost, params.time_cost, params.parallelism) == (64 * 1024, 3, 4)
    key = derive_kek("production parameter check", random_bytes(16), params)
    assert len(key) == KEY_SIZE
