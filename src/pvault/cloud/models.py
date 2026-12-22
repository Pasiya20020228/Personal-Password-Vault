"""Data models and the layout of the encrypted JSON vault file.

Everything stored in the vault file is either ciphertext, a nonce, a public
key-wrapper value, an identifier or bookkeeping metadata. Plaintext account
fields never reach this layer, and no account can be read without the master
password (or recovery key, once Phase 5 exists).
"""

from __future__ import annotations

from dataclasses import dataclass

# ----------------------------------------------------------- vault file format
VAULT_FILE_FORMAT = "personal-vault"
VAULT_FILE_FORMAT_VERSION = 1
VAULT_FILE_TITLE = "Personal Vault"
VAULT_FILE_NAME = "PersonalVault.vault.json"
#: Upper bound for a vault file, to keep parsing and downloads bounded.
VAULT_FILE_MAX_BYTES = 16 * 1024 * 1024

TAB_RECORDS = "VaultRecords"
TAB_CONFIG = "VaultConfig"
TAB_RECOVERY = "RecoveryMetadata"  # reserved for Phase 5; kept empty for now
TAB_SYNC = "SyncMetadata"
ALL_TABS: tuple[str, ...] = (TAB_RECORDS, TAB_CONFIG, TAB_RECOVERY, TAB_SYNC)

#: Column order of ``VaultRecords``. Changing it needs a new schema version.
RECORDS_HEADER: tuple[str, ...] = (
    "record_id",
    "record_type",
    "schema_version",
    "revision",
    "alg",
    "nonce",
    "ciphertext",
    "deleted",
    "created_at",
    "updated_at",
    "device_id",
)
CONFIG_HEADER: tuple[str, ...] = ("key", "value", "updated_at")
RECOVERY_HEADER: tuple[str, ...] = ("key", "value", "updated_at")
SYNC_HEADER: tuple[str, ...] = (
    "device_id",
    "device_name",
    "last_sync_at",
    "app_version",
    "schema_version",
)

RECORD_TYPE_ACCOUNT = "account"
REMOTE_SCHEMA_VERSION = 1

# Keys in the VaultConfig section.
CONFIG_VAULT_ID = "vault_id"
CONFIG_KEY_WRAPPER = "key_wrapper"
CONFIG_WRAPPER_VERSION = "wrapper_version"
CONFIG_SCHEMA_VERSION = "schema_version"

#: A1-style ranges used by the sync engine. They address rows and columns of
#: a section in the JSON file, which keeps the merge engine independent of
#: where the file is stored (local folder or WebDAV).
RANGE_RECORDS = f"{TAB_RECORDS}!A:K"
RANGE_CONFIG = f"{TAB_CONFIG}!A:C"
RANGE_SYNC = f"{TAB_SYNC}!A:E"


def column_letter(count: int) -> str:
    """A, B, ... Z, AA, ... for the given 1-based count of columns."""
    if count < 1:
        raise ValueError("column count must be positive")
    letters = ""
    while count:
        count, remainder = divmod(count - 1, 26)
        letters = chr(ord("A") + remainder) + letters
    return letters


def range_for_row(tab: str, row_number: int, column_count: int) -> str:
    last = column_letter(column_count)
    return f"{tab}!A{row_number}:{last}{row_number}"


def header_range(tab: str, column_count: int) -> str:
    return f"{tab}!A1:{column_letter(column_count)}1"


# --------------------------------------------------------------------- models
@dataclass(frozen=True)
class RemoteFileInfo:
    """What a backend gateway reports about the vault file."""

    target: str
    title: str
    sections: tuple[str, ...]


@dataclass(frozen=True)
class RemoteRecord:
    """One validated row of ``VaultRecords`` (ciphertext only)."""

    record_id: str
    revision: int
    schema_version: int
    alg: str
    nonce: bytes
    ciphertext: bytes
    deleted: bool
    created_at: str
    updated_at: str
    device_id: str
    digest: str
    row_number: int | None = None  # None for a record not written yet


@dataclass(frozen=True)
class CloudStatus:
    """Non-secret snapshot of the sync configuration, for the UI."""

    target_kind: str | None = None  # "file" | "webdav" | None
    file_path: str = ""
    webdav_url: str = ""
    webdav_username: str = ""
    has_webdav_password: bool = False
    last_sync_at: str | None = None
    device_name: str = ""

    @property
    def configured(self) -> bool:
        """True when Sync now has everything it needs for the selected target."""
        if self.target_kind == "file":
            return bool(self.file_path)
        if self.target_kind == "webdav":
            return bool(self.webdav_url and self.webdav_username and self.has_webdav_password)
        return False

    @property
    def target_label(self) -> str:
        if self.target_kind == "file":
            return self.file_path
        if self.target_kind == "webdav":
            return self.webdav_url
        return ""


@dataclass(frozen=True)
class SyncResult:
    """What one sync run did. Counts refer to account records."""

    created_file: bool = False
    pulled: int = 0
    pushed: int = 0
    conflicts: int = 0
    conflict_copies: int = 0
    skipped: int = 0
    wrapper_updated: bool = False
    wrapper_pushed: bool = False
    file_title: str = ""
    synced_at: str = ""

    def summary(self) -> str:
        if (
            self.pulled == 0
            and self.pushed == 0
            and self.conflicts == 0
            and not self.created_file
        ):
            text = "Everything is already in sync."
        else:
            parts: list[str] = []
            if self.created_file:
                parts.append("vault file created")
            parts.append(f"{self.pulled} received")
            parts.append(f"{self.pushed} saved")
            if self.conflicts:
                copies = (
                    f" ({self.conflict_copies} other version kept as a conflict copy)"
                    if self.conflict_copies
                    else ""
                )
                noun = "conflict" if self.conflicts == 1 else "conflicts"
                parts.append(f"{self.conflicts} {noun}{copies}")
            text = "Sync complete: " + ", ".join(parts) + "."
        if self.wrapper_updated:
            text += (
                " Your master password was changed on another device; use that password "
                "the next time you unlock this one."
            )
        elif self.wrapper_pushed:
            text += " The new master-password wrapper was saved to the vault file."
        if self.skipped:
            text += f" {self.skipped} damaged local record(s) were left untouched."
        return text


@dataclass(frozen=True)
class RemoteVaultPreview:
    """What a vault file contains before restoring it onto a fresh device."""

    source: str
    vault_id: str
    wrapper_version: int
    active_records: int
    total_records: int


@dataclass(frozen=True)
class RestoreOutcome:
    vault_id: str
    wrapper_version: int
    restored_records: int
    source: str
    synced_at: str
