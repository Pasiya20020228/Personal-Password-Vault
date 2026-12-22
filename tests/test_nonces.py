"""Nonce registry tests: reused nonces are detected and replaced."""

from __future__ import annotations

import pytest

from pvault.security.crypto import random_bytes
from pvault.security.nonces import (
    InMemoryNonceStore,
    NonceExhaustedError,
    NonceRegistry,
)


def test_in_memory_store_rejects_duplicate_reservations():
    store = InMemoryNonceStore()
    nonce = random_bytes(12)
    assert store.reserve("scope", nonce) is True
    assert store.reserve("scope", nonce) is False
    # The same value under a different key scope is a different (key, nonce) pair.
    assert store.reserve("other-scope", nonce) is True


def test_registry_replaces_a_reused_nonce():
    nonce_a, nonce_b = random_bytes(12), random_bytes(12)
    sequence = iter([nonce_a, nonce_a, nonce_b])
    registry = NonceRegistry(generator=lambda: next(sequence))

    first = registry.unique_nonce("dek:vault")
    second = registry.unique_nonce("dek:vault")

    assert first == nonce_a
    # The generator offered nonce_a again; the registry rejected it and drew nonce_b.
    assert second == nonce_b
    assert first != second


def test_registry_raises_when_generator_only_repeats():
    repeated = random_bytes(12)
    registry = NonceRegistry(generator=lambda: repeated)
    assert registry.unique_nonce("scope") == repeated
    with pytest.raises(NonceExhaustedError):
        registry.unique_nonce("scope")


def test_registry_rejects_invalid_generated_nonces():
    registry = NonceRegistry(generator=lambda: b"too-short")
    with pytest.raises(NonceExhaustedError):
        registry.unique_nonce("scope")


def test_registry_requires_a_scope():
    registry = NonceRegistry()
    with pytest.raises(ValueError):
        registry.unique_nonce("")


def test_registry_issues_many_distinct_nonces():
    registry = NonceRegistry()
    nonces = [registry.unique_nonce("dek:vault") for _ in range(1000)]
    assert len(set(nonces)) == 1000
    assert all(len(n) == 12 for n in nonces)
