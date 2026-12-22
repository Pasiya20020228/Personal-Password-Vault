"""The encrypted JSON vault file: document format and gateway.

File format (``format`` = ``personal-vault``, ``format_version`` = 1)::

    {
      "format": "personal-vault",
      "format_version": 1,
      "title": "Personal Vault",
      "tabs": {
        "VaultRecords": [["record_id", ...], ["<uuid>", "account", ...], ...],
        "VaultConfig":  [["key", "value", "updated_at"], ["vault_id", ...], ...],
        "RecoveryMetadata": [["key", "value", "updated_at"]],
        "SyncMetadata": [["device_id", "device_name", ...], ...]
      }
    }

Every account field is ciphertext produced with AES-256-GCM under the vault DEK;
the file also contains the password-wrapped DEK (public KDF metadata plus
ciphertext) so a new device can restore the vault and unlock it with the master
password. Nothing in the file reveals account titles, usernames, passwords or
notes, but the structure (for example how many records exist and when they were
updated) is visible to anyone holding the file.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Protocol, Sequence, runtime_checkable

from pvault.cloud.errors import SyncConflictError, SyncSchemaError
from pvault.cloud.models import (
    ALL_TABS,
    CONFIG_HEADER,
    RECORDS_HEADER,
    RECOVERY_HEADER,
    SYNC_HEADER,
    TAB_CONFIG,
    TAB_RECORDS,
    TAB_RECOVERY,
    TAB_SYNC,
    VAULT_FILE_FORMAT,
    VAULT_FILE_FORMAT_VERSION,
    VAULT_FILE_MAX_BYTES,
    VAULT_FILE_TITLE,
    RemoteFileInfo,
)
from pvault.cloud.ranges import parse_range
from pvault.cloud.stores import VaultFileStore, content_token


def fresh_tabs() -> dict[str, list[list[str]]]:
    """A new vault document with only the header rows."""
    return {
        TAB_RECORDS: [list(RECORDS_HEADER)],
        TAB_CONFIG: [list(CONFIG_HEADER)],
        TAB_RECOVERY: [list(RECOVERY_HEADER)],
        TAB_SYNC: [list(SYNC_HEADER)],
    }


@dataclass
class VaultDocument:
    """In-memory representation of one encrypted vault file."""

    title: str = VAULT_FILE_TITLE
    tabs: dict[str, list[list[str]]] = field(default_factory=fresh_tabs)

    @classmethod
    def fresh(cls, title: str = VAULT_FILE_TITLE) -> "VaultDocument":
        return cls(title=title or VAULT_FILE_TITLE, tabs=fresh_tabs())

    @classmethod
    def from_bytes(cls, data: bytes | bytearray) -> "VaultDocument":
        """Parse and validate a vault file. Raises :class:`SyncSchemaError`."""
        if not isinstance(data, (bytes, bytearray)):
            raise SyncSchemaError("The vault file could not be read.")
        if len(data) > VAULT_FILE_MAX_BYTES:
            raise SyncSchemaError("This file is too large to be a Personal Vault file.")
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise SyncSchemaError(
                "This is not a Personal Vault file: it is not UTF-8 JSON text."
            ) from None
        try:
            payload = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            raise SyncSchemaError(
                "This is not a Personal Vault file: the JSON is malformed."
            ) from None
        if not isinstance(payload, dict):
            raise SyncSchemaError("This is not a Personal Vault file.")
        if payload.get("format") != VAULT_FILE_FORMAT:
            raise SyncSchemaError(
                "This is not a Personal Vault file (missing or unknown format marker)."
            )
        version = payload.get("format_version")
        if isinstance(version, bool) or not isinstance(version, int):
            raise SyncSchemaError("The vault file has an invalid format version.")
        if version > VAULT_FILE_FORMAT_VERSION:
            raise SyncSchemaError(
                f"This vault file uses format version {version}, which is newer than this "
                "version of Personal Vault can read."
            )
        if version != VAULT_FILE_FORMAT_VERSION:
            raise SyncSchemaError(
                "The vault file has an unsupported format version."
            )
        raw_title = payload.get("title")
        if raw_title is None:
            title = VAULT_FILE_TITLE
        elif not isinstance(raw_title, str):
            raise SyncSchemaError("The vault file has an invalid title.")
        else:
            title = raw_title
        title = title.strip()[:200] or VAULT_FILE_TITLE

        raw_tabs = payload.get("tabs")
        if not isinstance(raw_tabs, dict):
            raise SyncSchemaError("The vault file is not valid: its sections are missing.")
        missing = [name for name in ALL_TABS if name not in raw_tabs]
        if missing:
            raise SyncSchemaError(
                "The vault file is missing required sections: " + ", ".join(missing) + "."
            )
        tabs: dict[str, list[list[str]]] = {}
        for name, raw_rows in raw_tabs.items():
            if not isinstance(name, str) or not name:
                raise SyncSchemaError("The vault file contains an invalid section name.")
            if not isinstance(raw_rows, list):
                raise SyncSchemaError(
                    f"The {name} section of the vault file is not a list of rows."
                )
            rows: list[list[str]] = []
            for raw_row in raw_rows:
                if not isinstance(raw_row, list):
                    raise SyncSchemaError(
                        f"The {name} section of the vault file contains an invalid row."
                    )
                row: list[str] = []
                for cell in raw_row:
                    if not isinstance(cell, str):
                        raise SyncSchemaError(
                            f"The {name} section of the vault file contains a non-text cell."
                        )
                    row.append(cell)
                rows.append(row)
            tabs[name] = rows
        return cls(title=title, tabs=tabs)

    def to_bytes(self) -> bytes:
        payload = {
            "format": VAULT_FILE_FORMAT,
            "format_version": VAULT_FILE_FORMAT_VERSION,
            "title": self.title,
            "tabs": self.tabs,
        }
        return (
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")

    def copy(self) -> "VaultDocument":
        return copy.deepcopy(self)

    # ------------------------------------------------------------- inspection
    def grid(self, section: str) -> list[list[str]]:
        return self.tabs.setdefault(section, [])

    def set_cell(self, section: str, row: int, col: int, value: str) -> None:
        """Set a 1-based cell (used by tests; pads rows and columns as needed)."""
        grid = self.grid(section)
        while len(grid) < row:
            grid.append([])
        line = grid[row - 1]
        while len(line) < col:
            line.append("")
        line[col - 1] = value

    def cell(self, section: str, row: int, col: int) -> str:
        grid = self.tabs.get(section, [])
        if 0 < row <= len(grid) and 0 < col <= len(grid[row - 1]):
            return grid[row - 1][col - 1]
        return ""

    def all_text(self) -> str:
        return "\n".join(
            "\t".join(line)
            for section in self.tabs.values()
            for line in section
        )


# ------------------------------------------------------------------- gateway
@runtime_checkable
class VaultGateway(Protocol):
    """What the sync engine needs from a storage backend."""

    def get_info(self, target: str) -> RemoteFileInfo: ...

    def read_values(self, target: str, range_name: str) -> list[list[str]]: ...

    def batch_write_values(
        self, target: str, updates: list[tuple[str, list[list[str]]]]
    ) -> None: ...


class MemoryStore:
    """In-memory :class:`VaultFileStore` (used for previews and tests)."""

    def __init__(self, data: bytes | None = None) -> None:
        self._data = bytes(data) if data is not None else None
        self._token: str | None = content_token(self._data) if self._data is not None else None

    def read(self) -> tuple[bytes | None, str | None]:
        return self._data, self._token

    def write(self, data: bytes, expected_token: str | None) -> str:
        if expected_token is None:
            if self._data is not None:
                raise SyncConflictError("A vault file already exists.")
        elif self._data is None or self._token != expected_token:
            raise SyncConflictError("The vault file changed while syncing.")
        self._data = bytes(data)
        self._token = content_token(self._data)
        return self._token


def _apply_grid(document: VaultDocument, range_name: str, values: Sequence[Sequence[str]]) -> None:
    section, first_col, last_col, first_row, last_row = parse_range(range_name)
    width = last_col - first_col + 1
    if width < 1:
        raise SyncSchemaError("The vault file received an invalid write range.")
    document.grid(section)
    for row_offset, line in enumerate(values):
        row_number = first_row + row_offset
        if last_row is not None and row_number > last_row:
            break
        for col_offset, cell in enumerate(line):
            if col_offset >= width:
                break
            document.set_cell(section, row_number, first_col + col_offset, str(cell))


class VaultFileGateway:
    """Gateway that reads and atomically rewrites one JSON vault file."""

    def __init__(self, store: VaultFileStore) -> None:
        self._store = store
        self._document: VaultDocument | None = None
        self._token: str | None = None
        self._exists = False
        self._loaded = False

    # ---------------------------------------------------------------- loading
    def load(self) -> None:
        """Read the file (if any) and parse it. Missing file -> fresh document."""
        data, token = self._store.read()
        if data is None:
            self._document = VaultDocument.fresh()
            self._token = None
            self._exists = False
        else:
            self._document = VaultDocument.from_bytes(data)
            if token is None:
                token = content_token(data)
            self._token = token
            self._exists = True
        self._loaded = True

    def _ensure_loaded(self) -> VaultDocument:
        if not self._loaded or self._document is None:
            self.load()
        assert self._document is not None
        return self._document

    @property
    def exists(self) -> bool:
        self._ensure_loaded()
        return self._exists

    @property
    def document(self) -> VaultDocument:
        return self._ensure_loaded()

    # --------------------------------------------------------------- protocol
    def get_info(self, target: str) -> RemoteFileInfo:
        document = self._ensure_loaded()
        return RemoteFileInfo(
            target=target,
            title=document.title,
            sections=tuple(document.tabs.keys()),
        )

    def read_values(self, target: str, range_name: str) -> list[list[str]]:
        document = self._ensure_loaded()
        section, first_col, last_col, first_row, last_row = parse_range(range_name)
        if section not in document.tabs:
            raise SyncSchemaError(
                f"The vault file is missing the {section} section."
            )
        grid = document.tabs[section]
        end_row = last_row if last_row is not None else max(len(grid), first_row)
        rows: list[list[str]] = []
        for row_number in range(first_row, end_row + 1):
            line = grid[row_number - 1] if row_number - 1 < len(grid) else []
            rows.append(
                [
                    line[col - 1] if col - 1 < len(line) else ""
                    for col in range(first_col, last_col + 1)
                ]
            )
        while rows and not any(cell != "" for cell in rows[-1]):
            rows.pop()
        return rows

    def write_values(
        self, target: str, range_name: str, values: list[list[str]]
    ) -> None:
        self.batch_write_values(target, [(range_name, values)])

    def batch_write_values(
        self, target: str, updates: list[tuple[str, list[list[str]]]]
    ) -> None:
        if not updates:
            return
        document = self._ensure_loaded()
        updated = document.copy()
        for range_name, values in updates:
            _apply_grid(updated, range_name, values)
        data = updated.to_bytes()
        new_token = self._store.write(data, self._token)
        self._document = updated
        self._token = new_token
        self._exists = True
