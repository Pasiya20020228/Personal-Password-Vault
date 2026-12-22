"""Encrypted merge engine for vault file sync.

The engine only ever sees ciphertext rows and the wrapped vault key. It never
has access to the DEK or to plaintext account fields, with two exceptions
done through :class:`VaultService`:

* remote records are authenticated/decrypted in memory to detect tampering
  before anything is uploaded, and
* when both sides changed the same live record, the remote version is
  re-sealed as a new local "conflict copy" so neither edit is lost.

Merge rules (per record ID)
---------------------------
* Local changed only (dirty; remote digest still equals the recorded
  baseline) -> upload the local record.
* Remote changed only (local clean; remote digest differs) -> download and
  store the remote record after authenticating it.
* Both changed:
    - same plaintext content -> converge on the remote baseline, no conflict;
    - both deleted -> converge, nothing to upload;
    - local edited, remote deleted -> local edit wins, uploaded over the
      tombstone, no copy (there is no remote content left to keep);
    - local deleted, remote edited -> deletion wins, remote content is kept
      as a new local conflict copy;
    - local edited, remote edited differently -> local version keeps the
      record ID, the remote version is kept as a new conflict copy.
* Record missing on one side:
    - new local record -> saved to the vault file;
    - previously synced local record that disappeared remotely -> saved
      again (never lose local data);
    - remote-only live record -> received;
    - remote-only or local-only tombstone with nothing to delete -> skipped.

All changes for one sync are sent in one ``batch_write_values`` call (one
atomic file rewrite) before the local baselines are committed. If that write
fails, nothing was changed in the vault file and nothing is marked as synced,
so the next sync starts from the same state. The storage backends detect a
file that changed between read and write (``If-Match``/``If-None-Match`` on
WebDAV, a content hash for local files) and then refuse the overwrite. If a
syncing-folder provider does not honour that, two devices writing at the exact
same instant can still lose one write; the next sync re-reads the file and
repairs or keeps a conflict copy.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from pvault import __version__
from pvault.cloud.errors import (
    CloudError,
    SyncConflictError,
    SyncError,
    SyncRemoteVaultError,
    SyncSchemaError,
    SyncTamperError,
)
from pvault.cloud.models import (
    ALL_TABS,
    CONFIG_HEADER,
    CONFIG_KEY_WRAPPER,
    CONFIG_SCHEMA_VERSION,
    CONFIG_VAULT_ID,
    CONFIG_WRAPPER_VERSION,
    RANGE_CONFIG,
    RANGE_RECORDS,
    RANGE_SYNC,
    RECORDS_HEADER,
    RECORD_TYPE_ACCOUNT,
    RECOVERY_HEADER,
    REMOTE_SCHEMA_VERSION,
    SYNC_HEADER,
    TAB_CONFIG,
    TAB_RECORDS,
    TAB_RECOVERY,
    TAB_SYNC,
    RemoteFileInfo,
    RemoteRecord,
    SyncResult,
    header_range,
    range_for_row,
)
from pvault.cloud.vault_file import VaultGateway
from pvault.core.errors import VaultCorruptionError
from pvault.core.models import Account, SyncMark
from pvault.core.vault import (
    CFG_SYNC_DEVICE_ID,
    CFG_SYNC_DEVICE_NAME,
    CFG_SYNC_LAST_AT,
    CFG_SYNC_REMOTE_KEY,
    VaultService,
)
from pvault.database.account_repo import AccountRow
from pvault.security.crypto import AEAD_ALG, NONCE_SIZE
from pvault.security.encoding import b64d, b64e, canonical_json, utc_now_iso
from pvault.security.key_wrappers import KeyWrapper

DEFAULT_DEVICE_NAME = "This device"
MAX_DEVICE_NAME_LENGTH = 80
CONFLICT_COPY_SUFFIX = " (conflict copy)"

_REQUIRED_HEADERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (TAB_RECORDS, RECORDS_HEADER),
    (TAB_CONFIG, CONFIG_HEADER),
    (TAB_RECOVERY, RECOVERY_HEADER),
    (TAB_SYNC, SYNC_HEADER),
)


# ------------------------------------------------------------------- helpers
def record_digest(fields: Sequence[str]) -> str:
    """SHA-256 of the exact 11 cells stored for a record.

    Any change to any cell of the row (content, revision, timestamps, device)
    changes the digest, which is how the engine detects that the remote copy
    changed since it was last synchronised.
    """
    return hashlib.sha256(canonical_json(list(fields))).hexdigest()


def record_row_values(row: AccountRow, *, revision: int, device_id: str) -> list[str]:
    """Build the 11 ``VaultRecords`` cells for a local record (ciphertext only)."""
    deleted = bool(row.deleted)
    return [
        row.id,
        RECORD_TYPE_ACCOUNT,
        str(row.schema_version),
        str(int(revision)),
        row.alg,
        "" if deleted else b64e(row.nonce),
        "" if deleted else b64e(row.ciphertext),
        "1" if deleted else "0",
        row.created_at or "",
        row.updated_at or "",
        device_id,
    ]


def _trim_trailing_empty(values: Sequence[str]) -> list[str]:
    trimmed = list(values)
    while trimmed and trimmed[-1] == "":
        trimmed.pop()
    return trimmed


def _parse_int(text: str, row_number: int, field_name: str) -> int:
    value = text.strip()
    if not re.fullmatch(r"[0-9]{1,9}", value):
        raise SyncTamperError(
            f"VaultRecords row {row_number} has an invalid {field_name} value."
        )
    return int(value)


def _parse_deleted(text: str, row_number: int) -> bool:
    value = text.strip().lower()
    if value in ("1", "true"):
        return True
    if value in ("0", "false"):
        return False
    raise SyncTamperError(f"VaultRecords row {row_number} has an invalid deleted flag.")


def parse_remote_records(
    data_rows: Sequence[Sequence[str]], *, first_row_number: int = 2
) -> dict[str, RemoteRecord]:
    """Validate and parse ``VaultRecords`` data rows (header excluded)."""
    width = len(RECORDS_HEADER)
    records: dict[str, RemoteRecord] = {}
    for offset, raw in enumerate(data_rows):
        row_number = first_row_number + offset
        fields = (list(raw) + [""] * width)[:width]
        if not any(cell != "" for cell in fields):
            continue
        record_id = fields[0].strip()
        if not record_id:
            raise SyncSchemaError(f"VaultRecords row {row_number} has no record_id.")
        if record_id in records:
            raise SyncSchemaError(
                f"VaultRecords contains the record ID {record_id} more than once."
            )
        record_type = fields[1].strip()
        if record_type != RECORD_TYPE_ACCOUNT:
            raise SyncSchemaError(
                f"VaultRecords row {row_number} has an unsupported record type."
            )
        schema_version = _parse_int(fields[2], row_number, "schema_version")
        if schema_version != REMOTE_SCHEMA_VERSION:
            raise SyncSchemaError(
                f"VaultRecords row {row_number} uses schema version {schema_version}, "
                "which this version of Personal Vault cannot read."
            )
        revision = _parse_int(fields[3], row_number, "revision")
        if revision < 1:
            raise SyncTamperError(f"VaultRecords row {row_number} has an invalid revision.")
        alg = fields[4].strip()
        if alg != AEAD_ALG:
            raise SyncTamperError(
                f"VaultRecords row {row_number} uses an unsupported or altered cipher."
            )
        deleted = _parse_deleted(fields[7], row_number)
        if deleted:
            nonce, ciphertext = b"", b""
        else:
            try:
                nonce = b64d(fields[5])
                ciphertext = b64d(fields[6])
            except ValueError:
                raise SyncTamperError(
                    f"VaultRecords row {row_number} contains malformed encrypted data."
                ) from None
            if len(nonce) != NONCE_SIZE or len(ciphertext) < 16:
                raise SyncTamperError(
                    f"VaultRecords row {row_number} contains malformed encrypted data."
                )
        records[record_id] = RemoteRecord(
            record_id=record_id,
            revision=revision,
            schema_version=schema_version,
            alg=alg,
            nonce=nonce,
            ciphertext=ciphertext,
            deleted=deleted,
            created_at=fields[8],
            updated_at=fields[9],
            device_id=fields[10],
            digest=record_digest(fields),
            row_number=row_number,
        )
    return records


def _same_content(a: Account, b: Account) -> bool:
    """Compare the user-visible content of two accounts, ignoring timestamps."""
    return (
        a.title == b.title
        and a.username == b.username
        and a.password == b.password
        and a.url == b.url
        and a.notes == b.notes
        and a.category == b.category
        and a.favorite == b.favorite
    )


def _local_row_from_remote(
    record: RemoteRecord, existing: AccountRow | None, *, fallback_time: str
) -> AccountRow:
    """Build the clean local row that mirrors a remote record."""
    if record.deleted:
        return AccountRow(
            id=record.record_id,
            ciphertext=b"",
            nonce=b"",
            alg=record.alg,
            schema_version=record.schema_version,
            revision=record.revision,
            dirty=False,
            deleted=True,
            created_at=(existing.created_at if existing else "")
            or record.created_at
            or fallback_time,
            updated_at=record.updated_at
            or (existing.updated_at if existing else "")
            or fallback_time,
            base_revision=record.revision,
            base_digest=record.digest,
        )
    return AccountRow(
        id=record.record_id,
        ciphertext=record.ciphertext,
        nonce=record.nonce,
        alg=record.alg,
        schema_version=record.schema_version,
        revision=record.revision,
        dirty=False,
        deleted=False,
        created_at=record.created_at
        or (existing.created_at if existing else "")
        or fallback_time,
        updated_at=record.updated_at
        or (existing.updated_at if existing else "")
        or fallback_time,
        base_revision=record.revision,
        base_digest=record.digest,
    )


def verify_layout(gateway: VaultGateway, target: str, info: RemoteFileInfo) -> None:
    """Check that every required section exists with the exact header row."""
    missing = [tab for tab in ALL_TABS if tab not in info.sections]
    if missing:
        raise SyncSchemaError(
            "This vault file is missing required sections: "
            + ", ".join(missing)
            + ". Use a vault file created by Personal Vault."
        )
    for tab, expected in _REQUIRED_HEADERS:
        rows = gateway.read_values(target, header_range(tab, len(expected)))
        actual = _trim_trailing_empty(rows[0]) if rows else []
        if actual != list(expected):
            raise SyncSchemaError(
                f"The {tab} section does not match the Personal Vault layout. "
                "Use a vault file created by Personal Vault."
            )


def parse_config_rows(rows: Sequence[Sequence[str]]) -> dict[str, tuple[str, int]]:
    """Map ``VaultConfig`` keys to ``(value, row_number)`` (header excluded)."""
    config: dict[str, tuple[str, int]] = {}
    for index, raw in enumerate(rows[1:] if rows else [], start=2):
        fields = (list(raw) + ["", "", ""])[:3]
        if not any(cell != "" for cell in fields):
            continue
        key = fields[0].strip()
        if not key:
            raise SyncSchemaError(f"VaultConfig row {index} has no key.")
        if key in config:
            raise SyncSchemaError(
                f"VaultConfig contains the key {key!r} more than once."
            )
        config[key] = (fields[1], index)
    return config


@dataclass
class _WrapperPlan:
    fresh: bool = False
    install: KeyWrapper | None = None
    updates: list[tuple[str, list[list[str]]]] = field(default_factory=list)
    wrapper_updated: bool = False
    wrapper_pushed: bool = False


# -------------------------------------------------------------------- engine
class SyncEngine:
    """Merges local encrypted records with one encrypted vault file."""

    def __init__(
        self,
        service: VaultService,
        gateway: VaultGateway,
        *,
        app_version: str = __version__,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._service = service
        self._gateway = gateway
        self._app_version = app_version
        self._clock = clock

    # ------------------------------------------------------------- public API
    def sync(self, target: str) -> SyncResult:
        if not isinstance(target, str) or not target.strip():
            raise SyncError("No sync target is configured yet.")
        target = target.strip()
        service = self._service
        gateway = self._gateway
        state = service.sync_state()
        if service.sync_get_setting(CFG_SYNC_REMOTE_KEY) not in (None, target):
            # The service only passes the configured target; a mismatch here is
            # a bug or tampering.
            raise SyncError("The linked vault file does not match this vault's sync settings.")
        device_id = self._device_id()
        device_name = self._device_name()
        synced_at = utc_now_iso(self._clock())

        # 1. Fetch and validate the vault file structure before any write.
        info = gateway.get_info(target)
        verify_layout(gateway, target, info)

        config_rows = gateway.read_values(target, RANGE_CONFIG)
        config = parse_config_rows(config_rows)
        records_rows = gateway.read_values(target, RANGE_RECORDS)
        data_rows = records_rows[1:] if records_rows else []
        remote = parse_remote_records(data_rows)
        next_record_row = len(records_rows) + 1

        # 2. Check the vault identity / wrapper before looking at any record, so
        # a file that belongs to a different vault is reported as such.
        plan = self._plan_wrapper(
            config,
            vault_id=state.vault_id,
            local_wrapper=state.wrapper,
            synced_at=synced_at,
        )
        if plan.fresh and remote:
            raise SyncSchemaError(
                "The VaultConfig section is empty but VaultRecords already contains "
                "records. Sync stopped without changing anything."
            )

        # 3. Authenticate every remote live record up front. A tampered record
        # aborts the sync before anything is uploaded or changed locally.
        remote_accounts: dict[str, Account] = {}
        for record_id, record in remote.items():
            if record.deleted:
                continue
            remote_accounts[record_id] = self._open_remote(record)

        if plan.install is not None:
            try:
                service.sync_install_remote_wrapper(plan.install)
            except VaultCorruptionError:
                raise SyncTamperError(
                    "The key wrapper in the vault file could not be installed."
                ) from None

        # 4. Decide what to do for every record (local union remote).
        local_rows = {row.id: row for row in state.records}
        pulls: list[tuple[RemoteRecord, AccountRow | None]] = []
        updates: list[tuple[str, list[list[str]]]] = []
        appends: list[list[str]] = []
        marks: list[SyncMark] = []
        copies: list[AccountRow] = []
        pulled = 0
        pushed = 0
        conflicts = 0
        conflict_copies = 0
        skipped = 0

        def add_upload(row: AccountRow, revision: int, remote_row: int | None) -> None:
            nonlocal pushed
            values = record_row_values(row, revision=revision, device_id=device_id)
            digest = record_digest(values)
            if remote_row is None:
                appends.append(values)
            else:
                updates.append(
                    (range_for_row(TAB_RECORDS, remote_row, len(RECORDS_HEADER)), [values])
                )
            marks.append(
                SyncMark(
                    record_id=row.id,
                    expected_revision=row.revision,
                    remote_revision=revision,
                    digest=digest,
                )
            )
            pushed += 1

        def add_conflict_copy(remote_account: Account) -> None:
            nonlocal pushed, conflict_copies
            copy_row = service.sync_prepare_conflict_copy(remote_account)
            values = record_row_values(copy_row, revision=1, device_id=device_id)
            appends.append(values)
            marks.append(
                SyncMark(
                    record_id=copy_row.id,
                    expected_revision=copy_row.revision,
                    remote_revision=1,
                    digest=record_digest(values),
                )
            )
            copies.append(copy_row)
            pushed += 1
            conflict_copies += 1

        for record_id, row in local_rows.items():
            record = remote.get(record_id)

            if record is None:
                if row.deleted:
                    # Nothing left to delete remotely. Tidy the local tombstone
                    # so it is no longer reported as a pending change.
                    if row.dirty or row.base_revision or row.base_digest:
                        marks.append(
                            SyncMark(
                                record_id=row.id,
                                expected_revision=row.revision,
                                remote_revision=0,
                                digest="",
                            )
                        )
                    continue
                if self._open_local_or_none(row) is None:
                    skipped += 1
                    continue
                add_upload(
                    row,
                    max(row.revision, row.base_revision + 1),
                    None,
                )
                continue

            remote_changed = record.digest != row.base_digest

            if row.dirty:
                if not remote_changed:
                    if not row.deleted and self._open_local_or_none(row) is None:
                        skipped += 1
                        continue
                    add_upload(row, max(row.revision, record.revision + 1), record.row_number)
                    continue

                # Both sides changed since the last shared baseline.
                if row.deleted and record.deleted:
                    marks.append(
                        SyncMark(
                            record_id=row.id,
                            expected_revision=row.revision,
                            remote_revision=record.revision,
                            digest=record.digest,
                        )
                    )
                    continue
                if row.deleted and not record.deleted:
                    conflicts += 1
                    add_upload(row, max(row.revision, record.revision + 1), record.row_number)
                    add_conflict_copy(remote_accounts[record_id])
                    continue

                local_account = self._open_local_or_none(row)
                if local_account is None:
                    skipped += 1
                    continue
                if record.deleted:
                    conflicts += 1
                    add_upload(row, max(row.revision, record.revision + 1), record.row_number)
                    continue
                remote_account = remote_accounts[record_id]
                if _same_content(local_account, remote_account):
                    # Both sides independently produced the same content.
                    marks.append(
                        SyncMark(
                            record_id=row.id,
                            expected_revision=row.revision,
                            remote_revision=record.revision,
                            digest=record.digest,
                        )
                    )
                    continue
                conflicts += 1
                add_upload(row, max(row.revision, record.revision + 1), record.row_number)
                add_conflict_copy(remote_account)
                continue

            # Clean local row.
            if not remote_changed:
                continue
            if row.base_revision == 0 and not row.base_digest and not row.deleted:
                # A record created before this device ever synced (no shared
                # baseline). Keep local content: converge when identical, or
                # upload it and keep the remote version as a conflict copy.
                local_account = self._open_local_or_none(row)
                if local_account is None:
                    skipped += 1
                    continue
                if not record.deleted:
                    remote_account = remote_accounts[record_id]
                    if _same_content(local_account, remote_account):
                        marks.append(
                            SyncMark(
                                record_id=row.id,
                                expected_revision=row.revision,
                                remote_revision=record.revision,
                                digest=record.digest,
                            )
                        )
                        continue
                    conflicts += 1
                    add_conflict_copy(remote_account)
                add_upload(row, max(row.revision, record.revision + 1), record.row_number)
                continue
            pulls.append((record, row))

        for record_id, record in remote.items():
            if record_id in local_rows or record.deleted:
                continue
            pulls.append((record, None))

        # 5. Apply local pulls first (validated remote data only).
        for record, existing in pulls:
            local_row = _local_row_from_remote(record, existing, fallback_time=synced_at)
            if service.sync_pull_record(local_row, expected_local=existing):
                pulled += 1

        # 6. Plan the single remote batch: config + wrapper + record changes.
        batch: list[tuple[str, list[list[str]]]] = []
        if plan.fresh:
            batch.extend(plan.updates)
            next_config_row = len(config_rows) + 1
            config_values = [
                [CONFIG_VAULT_ID, state.vault_id, synced_at],
                [CONFIG_SCHEMA_VERSION, str(REMOTE_SCHEMA_VERSION), synced_at],
                [
                    CONFIG_KEY_WRAPPER,
                    canonical_json(state.wrapper.to_dict()).decode("utf-8"),
                    synced_at,
                ],
                [CONFIG_WRAPPER_VERSION, str(state.wrapper.version), synced_at],
            ]
            for offset, values in enumerate(config_values):
                batch.append(
                    (
                        range_for_row(TAB_CONFIG, next_config_row + offset, len(CONFIG_HEADER)),
                        [values],
                    )
                )
        else:
            batch.extend(plan.updates)
        batch.extend(updates)
        for offset, values in enumerate(appends):
            row_number = next_record_row + offset
            batch.append(
                (
                    range_for_row(TAB_RECORDS, row_number, len(RECORDS_HEADER)),
                    [values],
                )
            )
        if batch:
            gateway.batch_write_values(target, batch)

        # 7. Commit local copies + remote baselines after the upload succeeded.
        if copies or marks:
            service.sync_commit_sync_result(copies=copies, marks=marks)

        # 8. Best-effort per-device bookkeeping and local last-sync timestamp.
        self._update_sync_metadata(target, device_id, device_name, synced_at)
        service.sync_set_setting(CFG_SYNC_LAST_AT, synced_at)

        return SyncResult(
            created_file=plan.fresh,
            pulled=pulled,
            pushed=pushed,
            conflicts=conflicts,
            conflict_copies=conflict_copies,
            skipped=skipped,
            wrapper_updated=plan.wrapper_updated,
            wrapper_pushed=plan.wrapper_pushed,
            file_title=info.title,
            synced_at=synced_at,
        )

    # ------------------------------------------------------------- vault file
    def _plan_wrapper(
        self,
        config: dict[str, tuple[str, int]],
        *,
        vault_id: str,
        local_wrapper: KeyWrapper,
        synced_at: str,
    ) -> _WrapperPlan:
        required = (CONFIG_VAULT_ID, CONFIG_SCHEMA_VERSION, CONFIG_KEY_WRAPPER, CONFIG_WRAPPER_VERSION)
        present = [key for key in required if key in config]
        if not present:
            return _WrapperPlan(fresh=True)
        if len(present) != len(required):
            raise SyncSchemaError(
                "The VaultConfig section is incomplete. Use a vault file created by "
                "Personal Vault."
            )

        remote_vault_id = config[CONFIG_VAULT_ID][0].strip()
        if remote_vault_id != vault_id:
            raise SyncRemoteVaultError(
                "This vault file belongs to a different vault. Sync stopped without "
                "changing anything."
            )
        remote_schema = config[CONFIG_SCHEMA_VERSION][0].strip()
        if remote_schema != str(REMOTE_SCHEMA_VERSION):
            raise SyncSchemaError(
                "This vault file uses a different sync format than this version of "
                "Personal Vault can read."
            )
        wrapper_text = config[CONFIG_KEY_WRAPPER][0]
        try:
            remote_wrapper = KeyWrapper.from_dict(json.loads(wrapper_text))
        except (ValueError, TypeError, json.JSONDecodeError):
            raise SyncTamperError(
                "The key wrapper in VaultConfig is invalid or has been tampered with."
            ) from None
        version_text = config[CONFIG_WRAPPER_VERSION][0].strip()
        if not re.fullmatch(r"[0-9]{1,9}", version_text):
            raise SyncTamperError("The key wrapper version in VaultConfig is invalid.")
        declared_version = int(version_text)
        if remote_wrapper.version != declared_version or remote_wrapper.vault_id != remote_vault_id:
            raise SyncTamperError(
                "The key wrapper in VaultConfig is inconsistent with its metadata."
            )

        if remote_wrapper.version > local_wrapper.version:
            return _WrapperPlan(install=remote_wrapper, wrapper_updated=True)
        if remote_wrapper.version == local_wrapper.version:
            if canonical_json(remote_wrapper.to_dict()) != canonical_json(local_wrapper.to_dict()):
                raise SyncConflictError(
                    "The vault file contains a different master-password key wrapper with "
                    "the same version number. Sync stopped without changing anything. Change "
                    "the master password once on this device to create a newer wrapper, then "
                    "sync again."
                )
            return _WrapperPlan()
        # Local wrapper is newer: upload it with the rest of the batch.
        return _WrapperPlan(
            updates=[
                (
                    range_for_row(TAB_CONFIG, config[CONFIG_KEY_WRAPPER][1], len(CONFIG_HEADER)),
                    [
                        [
                            CONFIG_KEY_WRAPPER,
                            canonical_json(local_wrapper.to_dict()).decode("utf-8"),
                            synced_at,
                        ]
                    ],
                ),
                (
                    range_for_row(TAB_CONFIG, config[CONFIG_WRAPPER_VERSION][1], len(CONFIG_HEADER)),
                    [[CONFIG_WRAPPER_VERSION, str(local_wrapper.version), synced_at]],
                ),
            ],
            wrapper_pushed=True,
        )

    # ------------------------------------------------------------- decryption
    def _open_remote(self, record: RemoteRecord) -> Account:
        try:
            return self._service.sync_open_remote(
                record_id=record.record_id,
                ciphertext=record.ciphertext,
                nonce=record.nonce,
                alg=record.alg,
                schema_version=record.schema_version,
            )
        except VaultCorruptionError:
            raise SyncTamperError(
                "A record in the vault file failed its integrity check. Sync stopped "
                "without changing anything."
            ) from None

    def _open_local_or_none(self, row: AccountRow) -> Account | None:
        try:
            return self._service.sync_open_remote(
                record_id=row.id,
                ciphertext=row.ciphertext,
                nonce=row.nonce,
                alg=row.alg,
                schema_version=row.schema_version,
            )
        except VaultCorruptionError:
            return None

    # ---------------------------------------------------------------- device
    def _device_id(self) -> str:
        existing = self._service.sync_get_setting(CFG_SYNC_DEVICE_ID)
        if isinstance(existing, str) and existing.strip():
            return existing.strip()
        new_id = uuid.uuid4().hex
        self._service.sync_set_setting(CFG_SYNC_DEVICE_ID, new_id)
        return new_id

    def _device_name(self) -> str:
        raw = self._service.sync_get_setting(CFG_SYNC_DEVICE_NAME)
        name = (raw or "").strip() or DEFAULT_DEVICE_NAME
        return name[:MAX_DEVICE_NAME_LENGTH]

    def _update_sync_metadata(
        self, target: str, device_id: str, device_name: str, synced_at: str
    ) -> None:
        try:
            rows = self._gateway.read_values(target, RANGE_SYNC)
            width = len(SYNC_HEADER)
            target_row: int | None = None
            for index, raw in enumerate(rows[1:] if rows else [], start=2):
                fields = (list(raw) + [""] * width)[:width]
                if fields[0].strip() == device_id:
                    target_row = index
                    break
            if target_row is None:
                target_row = len(rows) + 1 if rows else 2
            values = [
                device_id,
                device_name,
                synced_at,
                self._app_version,
                str(REMOTE_SCHEMA_VERSION),
            ]
            self._gateway.batch_write_values(
                target,
                [(range_for_row(TAB_SYNC, target_row, width), [values])],
            )
        except CloudError:
            # Bookkeeping only: never fail a completed sync over this row.
            pass
