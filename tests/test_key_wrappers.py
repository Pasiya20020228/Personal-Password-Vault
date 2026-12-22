"""Tests for versioned master-password key wrappers."""

from __future__ import annotations

import dataclasses

import pytest

from pvault.security.crypto import KdfParams, random_bytes, wipe
from pvault.security.key_wrappers import (
    KeyUnwrapError,
    KeyWrapper,
    create_key_wrapper,
    unwrap_dek,
)

FAST_KDF = KdfParams(time_cost=1, memory_cost=8 * 1024, parallelism=1)


def _make_wrapper(password: str, *, version: int = 1, vault_id: str = "vault-1"):
    dek = random_bytes(32)
    wrapper = create_key_wrapper(
        dek=dek,
        password=password,
        vault_id=vault_id,
        version=version,
        created_at="2026-12-22T10:00:00Z",
        kdf_params=FAST_KDF,
    )
    return dek, wrapper


def test_wrap_and_unwrap_roundtrip():
    dek, wrapper = _make_wrapper("first passphrase")
    recovered = unwrap_dek(wrapper, "first passphrase")
    assert bytes(recovered) == dek
    assert isinstance(recovered, bytearray)


def test_wrong_password_is_rejected():
    _, wrapper = _make_wrapper("correct passphrase")
    with pytest.raises(KeyUnwrapError):
        unwrap_dek(wrapper, "incorrect passphrase")


def test_wrapper_never_contains_the_dek_or_password():
    password = "passphrase-not-in-output"
    dek, wrapper = _make_wrapper(password)
    rendered = repr(wrapper)
    assert dek.hex() not in rendered
    assert password not in rendered
    assert dek not in wrapper.wrapped_dek
    assert len(wrapper.wrapped_dek) == 32 + 16  # DEK + GCM tag


def test_modified_wrapped_dek_is_rejected():
    _, wrapper = _make_wrapper("passphrase")
    tampered = bytearray(wrapper.wrapped_dek)
    tampered[5] ^= 0x01
    broken = dataclasses.replace(wrapper, wrapped_dek=bytes(tampered))
    with pytest.raises(KeyUnwrapError):
        unwrap_dek(broken, "passphrase")


def test_modified_nonce_is_rejected():
    _, wrapper = _make_wrapper("passphrase")
    tampered = bytearray(wrapper.nonce)
    tampered[0] ^= 0x01
    broken = dataclasses.replace(wrapper, nonce=bytes(tampered))
    with pytest.raises(KeyUnwrapError):
        unwrap_dek(broken, "passphrase")


def test_changing_wrapper_version_breaks_aad_binding():
    """A wrapper cannot be relabelled as another version: AAD no longer matches."""
    _, wrapper = _make_wrapper("passphrase", version=1)
    relabelled = dataclasses.replace(wrapper, version=2)
    with pytest.raises(KeyUnwrapError):
        unwrap_dek(relabelled, "passphrase")


def test_changing_kdf_params_breaks_aad_binding():
    _, wrapper = _make_wrapper("passphrase")
    other_params = dataclasses.replace(wrapper.kdf_params, time_cost=2)
    relabelled = dataclasses.replace(wrapper, kdf_params=other_params)
    with pytest.raises(KeyUnwrapError):
        unwrap_dek(relabelled, "passphrase")


def test_changing_vault_id_breaks_aad_binding():
    _, wrapper = _make_wrapper("passphrase", vault_id="vault-1")
    relabelled = dataclasses.replace(wrapper, vault_id="vault-2")
    with pytest.raises(KeyUnwrapError):
        unwrap_dek(relabelled, "passphrase")


def test_each_wrapper_uses_fresh_salt_and_nonce():
    dek = random_bytes(32)
    first = create_key_wrapper(dek=dek, password="pw", vault_id="v", version=1,
                               created_at="t", kdf_params=FAST_KDF)
    second = create_key_wrapper(dek=dek, password="pw", vault_id="v", version=2,
                                created_at="t", kdf_params=FAST_KDF)
    assert first.kdf_salt != second.kdf_salt
    assert first.nonce != second.nonce
    assert first.wrapped_dek != second.wrapped_dek
    # Both wrap the same DEK.
    assert bytes(unwrap_dek(first, "pw")) == bytes(unwrap_dek(second, "pw")) == dek


def test_dict_roundtrip():
    _, wrapper = _make_wrapper("passphrase", version=3)
    restored = KeyWrapper.from_dict(wrapper.to_dict())
    assert restored == wrapper
    assert bytes(unwrap_dek(restored, "passphrase")) == bytes(unwrap_dek(wrapper, "passphrase"))


def test_from_dict_rejects_malformed_metadata():
    _, wrapper = _make_wrapper("passphrase")
    good = wrapper.to_dict()

    for key, bad_value in [
        ("type", "not_a_wrapper"),
        ("format_version", 99),
        ("version", 0),
        ("alg", "AES-128-CBC"),
        ("kdf", "pbkdf2"),
        ("kdf_salt", "!!!not-base64!!!"),
        ("nonce", ""),
        ("wrapped_dek", None),
    ]:
        broken = dict(good)
        broken[key] = bad_value
        with pytest.raises(ValueError):
            KeyWrapper.from_dict(broken)


def test_create_rejects_bad_inputs():
    dek = random_bytes(32)
    with pytest.raises(ValueError):
        create_key_wrapper(dek=b"short", password="pw", vault_id="v", version=1,
                           created_at="t", kdf_params=FAST_KDF)
    with pytest.raises(ValueError):
        create_key_wrapper(dek=dek, password="pw", vault_id="", version=1,
                           created_at="t", kdf_params=FAST_KDF)
    with pytest.raises(ValueError):
        create_key_wrapper(dek=dek, password="pw", vault_id="v", version=0,
                           created_at="t", kdf_params=FAST_KDF)


def test_pinned_nonce_is_used():
    nonce = random_bytes(12)
    dek = random_bytes(32)
    wrapper = create_key_wrapper(dek=dek, password="pw", vault_id="v", version=1,
                                 created_at="t", kdf_params=FAST_KDF, nonce=nonce)
    assert wrapper.nonce == nonce
    recovered = unwrap_dek(wrapper, "pw")
    wipe(recovered)
    assert bytes(recovered) == b"\x00" * 32
