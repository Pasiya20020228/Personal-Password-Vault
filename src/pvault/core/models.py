"""Plaintext domain models. These objects exist only in memory while unlocked."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids import cycles
    from pvault.database.account_repo import AccountRow
    from pvault.security.key_wrappers import KeyWrapper

CATEGORIES: tuple[str, ...] = (
    "Social Media",
    "Google Accounts",
    "Banking",
    "Gaming",
    "Work",
    "Education",
    "Shopping",
    "Other",
)
DEFAULT_CATEGORY = "Other"


@dataclass(frozen=True)
class AccountDraft:
    """User input for creating or editing an account."""

    title: str
    username: str = ""
    password: str = field(default="", repr=False)  # never shown in repr/logs
    url: str = ""
    notes: str = ""
    category: str = DEFAULT_CATEGORY
    favorite: bool = False


@dataclass(frozen=True)
class Account:
    """A decrypted account, held in memory only while the vault is unlocked."""

    id: str
    title: str
    username: str = ""
    password: str = field(default="", repr=False)  # never shown in repr/logs
    url: str = ""
    notes: str = ""
    category: str = DEFAULT_CATEGORY
    favorite: bool = False
    created_at: str = ""
    updated_at: str = ""

    def to_draft(self) -> AccountDraft:
        return AccountDraft(
            title=self.title,
            username=self.username,
            password=self.password,
            url=self.url,
            notes=self.notes,
            category=self.category,
            favorite=self.favorite,
        )

    def with_favorite(self, favorite: bool) -> "Account":
        return replace(self, favorite=favorite)


@dataclass(frozen=True)
class VaultStats:
    total: int
    favorites: int
    categories: dict[str, int]
    corrupted: int = 0


@dataclass(frozen=True)
class SyncLocalState:
    """Snapshot handed to the cloud sync engine while the vault is unlocked.

    It contains ciphertext rows only (plus the active key wrapper, which is
    itself ciphertext and public KDF metadata) — never plaintext credentials.
    """

    vault_id: str
    wrapper: "KeyWrapper"
    wrapper_version: int
    records: tuple["AccountRow", ...]


@dataclass(frozen=True)
class SyncMark:
    """Result of writing one local row to the remote store."""

    record_id: str
    expected_revision: int
    remote_revision: int
    digest: str
