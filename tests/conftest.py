"""Shared pytest fixtures.

All credentials used by tests are generated at runtime with the standard
library ``secrets`` module — no real or reusable passwords live in the repo.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from pvault.core.vault import VaultService  # noqa: E402
from pvault.database.database import Database  # noqa: E402
from pvault.security.crypto import KdfParams  # noqa: E402

# Cheap Argon2id parameters for fast unit tests (production defaults are
# exercised separately in tests marked `slow`).
TEST_KDF = KdfParams(time_cost=1, memory_cost=8 * 1024, parallelism=1)


def make_master_password() -> str:
    """A fresh, strong, random master password for one test."""
    return f"Vault-{secrets.token_urlsafe(12)}-9x!"


def make_secret(nbytes: int = 14) -> str:
    """A fresh random value standing in for a username/password/title."""
    return secrets.token_urlsafe(nbytes)


@pytest.fixture
def master_password() -> str:
    return make_master_password()


@pytest.fixture
def db(tmp_path: Path):
    database = Database(tmp_path / "vault.db")
    database.migrate()
    try:
        yield database
    finally:
        database.close()


@pytest.fixture
def service(db: Database) -> VaultService:
    return VaultService(db, kdf_params=TEST_KDF)


@pytest.fixture
def unlocked(service: VaultService, master_password: str) -> VaultService:
    service.create_vault(master_password)
    service.unlock(master_password)
    return service
