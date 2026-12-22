"""Sync engine tests: push/pull, tombstones, conflicts, tamper and restore.

Every test drives real encrypted vaults against the in-memory fake vault file
in ``cloud_fakes.py``. No network access is used.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from cloud_fakes import FakeVaultGateway, MovingClock, RecordingGateway
from conftest import TEST_KDF, make_master_password
from pvault.cloud.errors import (
    CloudNetworkError,
    SyncConflictError,
    SyncError,
    SyncRemoteVaultError,
    SyncSchemaError,
    SyncTamperError,
)
from pvault.cloud.models import (
    CONFIG_KEY_WRAPPER,
    CONFIG_SCHEMA_VERSION,
    CONFIG_VAULT_ID,
    CONFIG_WRAPPER_VERSION,
    RANGE_CONFIG,
    RANGE_RECORDS,
    TAB_CONFIG,
    TAB_RECORDS,
)
from pvault.cloud.sync import (
    SyncEngine,
    _local_row_from_remote,
    parse_config_rows,
    parse_remote_records,
)
from pvault.core.models import AccountDraft, SyncMark
from pvault.core.vault import VaultService
from pvault.database.database import Database
from pvault.security.encoding import utc_now_iso
from pvault.security.key_wrappers import KeyWrapper

FILE_TARGET = "vault-file://personal"


class Device:
    def __init__(self, service: VaultService, clock: MovingClock) -> None:
        self.service = service
        self.clock = clock

    def sync(self, gateway, target: str = FILE_TARGET, app_version: str = "test"):
        engine = SyncEngine(
            self.service, gateway, app_version=app_version, clock=self.clock
        )
        return engine.sync(target)

    def accounts(self) -> dict[str, tuple[str, str, str]]:
        """Map title -> (username, password, notes) for active local accounts."""
        return {
            a.title: (a.username, a.password, a.notes)
            for a in self.service.list_accounts()
        }

    def titles(self) -> list[str]:
        return sorted(a.title for a in self.service.list_accounts())

    def close(self) -> None:
        self.service.close()


def draft(title: str, username: str = "", password: str = "", notes: str = "") -> AccountDraft:
    return AccountDraft(
        title=title,
        username=username or f"user-{title}",
        password=password or f"pw-{title}-{make_master_password()}",
        notes=notes,
        category="Other",
    )


def make_device(tmp_path: Path, name: str = "a", password: str | None = None) -> Device:
    password = password or make_master_password()
    directory = tmp_path / name
    directory.mkdir(parents=True, exist_ok=True)
    clock = MovingClock()
    db = Database(directory / "vault.db")
    db.migrate()
    service = VaultService(db, kdf_params=TEST_KDF, wall_clock=clock)
    service.create_vault(password)
    service.unlock(password)
    device = Device(service, clock)
    device.password = password  # type: ignore[attr-defined]
    return device


def restore_device(
    gateway: FakeVaultGateway, tmp_path: Path, name: str, password: str
) -> tuple[Device, str]:
    """Replicate a new-device restore from the vault file contents."""
    directory = tmp_path / name
    directory.mkdir(parents=True, exist_ok=True)
    clock = MovingClock()
    db = Database(directory / "vault.db")
    db.migrate()
    service = VaultService(db, kdf_params=TEST_KDF, wall_clock=clock)
    config = parse_config_rows(gateway.read_values(FILE_TARGET, RANGE_CONFIG))
    vault_id = config[CONFIG_VAULT_ID][0]
    wrapper = KeyWrapper.from_dict(json.loads(config[CONFIG_KEY_WRAPPER][0]))
    raw = gateway.read_values(FILE_TARGET, RANGE_RECORDS)
    remote = parse_remote_records(raw[1:] if raw else [])
    now = utc_now_iso(time.time())
    rows = [
        _local_row_from_remote(record, None, fallback_time=now)
        for record in remote.values()
        if not record.deleted
    ]
    restored = service.sync_restore_vault(
        vault_id=vault_id,
        wrapper=wrapper,
        records=rows,
        remote_key=FILE_TARGET,
        synced_at=now,
    )
    assert restored == len(rows)
    service.unlock(password)
    device = Device(service, clock)
    device.password = password  # type: ignore[attr-defined]
    return device, vault_id


@pytest.fixture
def gateway() -> FakeVaultGateway:
    gw = FakeVaultGateway()
    gw.add_sheet(FILE_TARGET)
    return gw


@pytest.fixture
def cleanup():
    devices: list[Device] = []
    yield devices
    for device in devices:
        device.close()


def _add(devices, device):
    devices.append(device)
    return device


def _seed_two_accounts(device: Device, password: str) -> tuple[str, str]:
    a1 = device.service.create_account(draft("GitHub", notes="secret-note-one"))
    a2 = device.service.create_account(draft("Bank", password=password))
    return a1.id, a2.id


# --------------------------------------------------------------- first sync
def test_first_sync_uploads_only_ciphertext(tmp_path, cleanup):
    secret_pw = "S3cret-" + make_master_password()
    gw = RecordingGateway()
    gw.add_sheet(FILE_TARGET)
    a = _add(cleanup, make_device(tmp_path))
    _seed_two_accounts(a, secret_pw)

    result = a.sync(gw)
    assert result.created_file is True
    assert result.pushed == 2 and result.pulled == 0 and result.conflicts == 0
    assert result.file_title == "Personal Vault"

    sheet = gw.sheet(FILE_TARGET)
    rows = sheet.records()
    assert len(rows) == 2
    for row in rows:
        assert len(row) == 11
        assert row[1] == "account" and row[2] == "1" and row[4] == "AES-256-GCM"
        assert row[7] == "0"
        assert row[5] and row[6]  # nonce and ciphertext present

    config = parse_config_rows(gw.read_values(FILE_TARGET, RANGE_CONFIG))
    assert set(config) == {
        CONFIG_VAULT_ID,
        CONFIG_KEY_WRAPPER,
        CONFIG_WRAPPER_VERSION,
        CONFIG_SCHEMA_VERSION,
    }
    assert config[CONFIG_SCHEMA_VERSION][0] == "1"
    sync_rows = gw.read_values(FILE_TARGET, "SyncMetadata!A:E")
    assert len(sync_rows) == 2
    assert sync_rows[1][0] and sync_rows[1][1] and sync_rows[1][3] == "test"

    # No plaintext credential may appear in any cell or in anything sent.
    everything = sheet.all_text() + "\n" + "\n".join(gw.written_values)
    for secret in ("GitHub", "Bank", "secret-note-one", secret_pw, "user-GitHub"):
        assert secret not in everything

    # Local rows are now clean with a recorded baseline.
    for row in a.service.sync_state().records:
        assert row.dirty is False
        assert row.base_revision == 1 and len(row.base_digest) == 64
    assert all(r.deleted is False for r in a.service.sync_state().records)
    assert a.service.sync_get_setting("sync_remote_key") is None  # engine does not link


def test_second_sync_is_a_noop(tmp_path, cleanup):
    gw = FakeVaultGateway()
    gw.add_sheet(FILE_TARGET)
    a = _add(cleanup, make_device(tmp_path))
    _seed_two_accounts(a, make_master_password())
    a.sync(gw)
    batches_before = len(gw.batches)
    records_before = gw.sheet(FILE_TARGET).records()

    result = a.sync(gw)
    assert (result.pushed, result.pulled, result.conflicts, result.created_file) == (
        0,
        0,
        0,
        False,
    )
    assert result.summary() == "Everything is already in sync."
    assert gw.sheet(FILE_TARGET).records() == records_before
    # Only the SyncMetadata bookkeeping write happened; records are untouched.
    assert len(gw.batches) == batches_before + 1
    ranges = [r for r, _ in gw.batches[-1]]
    assert all(r.startswith("SyncMetadata!") for r in ranges)


# ------------------------------------------------------------- second device
def test_restore_then_pull_and_push_between_devices(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    _seed_two_accounts(a, make_master_password())
    a.sync(gateway)

    b, vault_id_b = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)
    assert b.accounts() == a.accounts()
    assert b.service.sync_get_setting("sync_remote_key") == FILE_TARGET
    for row in b.service.sync_state().records:
        assert row.dirty is False and row.base_revision == 1
    assert vault_id_b == a.service.sync_state().vault_id

    # B creates a record; A pulls it after B pushes.
    b.service.create_account(draft("NewOnB"))
    result_b = b.sync(gateway)
    assert result_b.pushed == 1 and result_b.pulled == 0

    result_a = a.sync(gateway)
    assert result_a.pulled == 1 and result_a.pushed == 0
    assert a.accounts() == b.accounts()
    assert "NewOnB" in a.titles()


def test_updates_and_deletes_propagate_both_ways(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    gh_id, bank_id = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    # A edits GitHub, then pushes.
    a.service.update_account(gh_id, draft("GitHub", notes="updated-on-a"))
    r = a.sync(gateway)
    assert r.pushed == 1
    # B pulls the edit.
    r = b.sync(gateway)
    assert r.pulled == 1
    assert b.service.get_account(gh_id).notes == "updated-on-a"

    # B deletes Bank and edits GitHub; both push to A.
    b.service.delete_account(bank_id)
    b.service.update_account(gh_id, draft("GitHub", notes="updated-on-b"))
    r = b.sync(gateway)
    assert r.pushed == 2 and r.pulled == 0
    assert gw_deleted_row(gateway, bank_id)[7] == "1"
    assert gw_deleted_row(gateway, bank_id)[5] == "" and gw_deleted_row(gateway, bank_id)[6] == ""

    r = a.sync(gateway)
    assert r.pulled == 2
    assert bank_id not in [acct.id for acct in a.service.list_accounts()]
    assert a.service.get_account(gh_id).notes == "updated-on-b"
    assert a.accounts() == b.accounts()
    # Tombstone is clean locally after pulling.
    tomb = [row for row in a.service.sync_state().records if row.id == bank_id][0]
    assert tomb.deleted is True and tomb.dirty is False and tomb.ciphertext == b""

    # Another full round trip changes nothing.
    for device in (a, b):
        res = device.sync(gateway)
        assert (res.pushed, res.pulled, res.conflicts) == (0, 0, 0)


def gw_deleted_row(gateway, record_id):
    row = gateway.sheet(FILE_TARGET).record_by_id(record_id)
    assert row is not None
    return row


# ----------------------------------------------------------------- conflicts
def test_conflicting_edits_keep_both_versions(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    (gh_id, _bank_id) = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    a.service.update_account(gh_id, draft("GitHub", notes="edit-from-a"))
    a.sync(gateway)

    b.service.update_account(gh_id, draft("GitHub", notes="edit-from-b"))
    r = b.sync(gateway)
    assert r.conflicts == 1 and r.conflict_copies == 1 and r.pushed == 2

    # Local version keeps the original record ID; the remote version is kept
    # as a new local account with a conflict-copy title.
    assert b.service.get_account(gh_id).notes == "edit-from-b"
    titles = b.titles()
    assert "GitHub" in titles
    assert "GitHub (conflict copy)" in titles
    copy = [x for x in b.service.list_accounts() if x.title == "GitHub (conflict copy)"][0]
    assert copy.notes == "edit-from-a" and copy.id != gh_id
    assert copy.id == gw_deleted_row(gateway, copy.id)[0]

    # A pulls both: the original becomes B's edit and A's edit arrives as copy.
    r_a = a.sync(gateway)
    assert r_a.pulled == 2 and r_a.conflicts == 0
    assert a.service.get_account(gh_id).notes == "edit-from-b"
    assert a.accounts() == b.accounts()
    assert sorted(a.titles()) == ["Bank", "GitHub", "GitHub (conflict copy)"]

    # Both devices are now converged.
    for device in (a, b):
        res = device.sync(gateway)
        assert (res.pushed, res.pulled, res.conflicts) == (0, 0, 0)


def test_identical_edit_on_both_devices_does_not_conflict(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    (gh_id, _) = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    same = draft("GitHub", username="shared-user", password="shared-pw-value", notes="same")
    a.service.update_account(gh_id, same)
    a.sync(gateway)
    b.service.update_account(gh_id, same)
    r = b.sync(gateway)
    assert r.conflicts == 0 and r.conflict_copies == 0 and r.pushed == 0
    assert b.titles() == ["Bank", "GitHub"]
    row = [x for x in b.service.sync_state().records if x.id == gh_id][0]
    assert row.dirty is False and row.base_revision == 2


def test_remote_edit_wins_over_local_delete_but_keeps_copy(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    (gh_id, _) = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    a.service.update_account(gh_id, draft("GitHub", notes="edit-from-a"))
    a.sync(gateway)
    b.service.delete_account(gh_id)
    r = b.sync(gateway)
    assert r.conflicts == 1 and r.conflict_copies == 1
    # Deletion of the original is propagated; A's edited content is kept.
    assert gh_id not in [x.id for x in b.service.list_accounts()]
    assert gw_deleted_row(gateway, gh_id)[7] == "1"
    assert "GitHub (conflict copy)" in b.titles()

    r_a = a.sync(gateway)
    assert r_a.pulled == 2
    assert gh_id not in [x.id for x in a.service.list_accounts()]
    assert a.accounts() == b.accounts()


def test_local_edit_wins_over_remote_delete(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    (gh_id, _) = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    a.service.delete_account(gh_id)
    a.sync(gateway)
    b.service.update_account(gh_id, draft("GitHub", notes="local-edit-wins"))
    r = b.sync(gateway)
    assert r.conflicts == 1 and r.conflict_copies == 0 and r.pushed == 1
    assert b.service.get_account(gh_id).notes == "local-edit-wins"
    assert b.titles() == ["Bank", "GitHub"]
    row = gw_deleted_row(gateway, gh_id)
    assert row[7] == "0" and row[3] == "3"

    r_a = a.sync(gateway)
    assert r_a.pulled == 1
    assert a.service.get_account(gh_id).notes == "local-edit-wins"
    assert a.accounts() == b.accounts()


def test_delete_on_both_devices_converges_without_conflict(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    (gh_id, _) = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    a.service.delete_account(gh_id)
    a.sync(gateway)
    b.service.delete_account(gh_id)
    r = b.sync(gateway)
    assert r.conflicts == 0 and r.conflict_copies == 0 and r.pushed == 0
    tomb = [x for x in b.service.sync_state().records if x.id == gh_id][0]
    assert tomb.deleted is True and tomb.dirty is False and tomb.base_revision == 2


# ---------------------------------------------------- missing / remote only
def test_remote_row_missing_is_uploaded_again(tmp_path, gateway, cleanup):
    a = _add(cleanup, make_device(tmp_path, "a"))
    gh_id, bank_id = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    before = a.accounts()

    # Someone deletes one row straight from the sheet.
    sheet = gateway.sheet(FILE_TARGET)
    grid = sheet.grid(TAB_RECORDS)
    grid[:] = [line for line in grid if not line or line[0] != bank_id]

    r = a.sync(gateway)
    assert r.pushed == 1 and r.pulled == 0
    assert sheet.record_by_id(bank_id) is not None
    assert a.accounts() == before
    assert sheet.record_by_id(bank_id)[3] == "2"  # revision continues forward


def test_remote_only_record_is_pulled_and_tombstone_skipped(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    (gh_id, bank_id) = _seed_two_accounts(a, make_master_password())
    a.service.delete_account(bank_id)
    a.sync(gateway)  # bank is a tombstone; github is live

    # Simulate a local row going missing without a sync (e.g. restored backup).
    db_path = a.service.db_path
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DELETE FROM accounts WHERE id = ?", (gh_id,))
        conn.commit()
    finally:
        conn.close()

    r = a.sync(gateway)
    assert r.pulled == 1 and r.pushed == 0
    assert a.titles() == ["GitHub"]

    # A brand-new device restores only live records; the tombstone is skipped.
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)
    assert b.titles() == ["GitHub"]
    assert all(not row.deleted for row in b.service.sync_state().records)


def test_remote_only_tombstone_is_ignored(tmp_path, gateway, cleanup):
    a = _add(cleanup, make_device(tmp_path, "a"))
    gh_id, _ = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    # Add a tombstone row for an account this device never knew.
    sheet = gateway.sheet(FILE_TARGET)
    sheet.grid(TAB_RECORDS).append(
        ["deadbeef" * 4, "account", "1", "1", "AES-256-GCM", "", "", "1", "", "", "other-device"]
    )
    r = a.sync(gateway)
    assert r.pulled == 0 and r.pushed == 0
    assert gh_id in [x.id for x in a.service.list_accounts()]
    assert len(a.service.sync_state().records) == 2  # not stored locally


def test_legacy_local_records_without_baseline_are_uploaded(tmp_path, gateway, cleanup):
    a = _add(cleanup, make_device(tmp_path, "a"))
    a.service.create_account(draft("LegacyOne"))
    a.service.create_account(draft("LegacyTwo"))
    # Simulate a pre-Phase-3 database: no baseline recorded.
    conn = sqlite3.connect(a.service.db_path)
    try:
        conn.execute("UPDATE accounts SET dirty = 0, base_revision = 0, base_digest = ''")
        conn.commit()
    finally:
        conn.close()
    r = a.sync(gateway)
    assert r.pushed == 2 and r.pulled == 0 and r.created_file is True
    assert sorted(row[0] for row in gateway.sheet(FILE_TARGET).records()) == sorted(
        x.id for x in a.service.sync_state().records
    )
    assert len(gateway.sheet(FILE_TARGET).records()) == 2


# ------------------------------------------------------------ tamper/schema
def _setup_synced(tmp_path, gateway, cleanup, name="a"):
    device = _add(cleanup, make_device(tmp_path, name))
    ids = _seed_two_accounts(device, make_master_password())
    device.sync(gateway)
    return device, ids


def test_tampered_ciphertext_aborts_sync_without_side_effects(tmp_path, gateway, cleanup):
    a, (gh_id, bank_id) = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    row_number = next(
        i + 1 for i, line in enumerate(sheet.grid(TAB_RECORDS)) if i and line and line[0] == gh_id
    )
    original = sheet.cell(TAB_RECORDS, row_number, 7)
    # Flip the first character of the base64 ciphertext.
    replacement = ("A" if original[0] != "A" else "B") + original[1:]
    sheet.set_cell(TAB_RECORDS, row_number, 7, replacement)

    a.service.create_account(draft("PendingLocal"))
    before_grid = [list(line) for line in sheet.grid(TAB_RECORDS)]
    batches_before = len(gateway.batches)
    with pytest.raises(SyncTamperError) as excinfo:
        a.sync(gateway)
    assert "integrity" in str(excinfo.value).lower()
    assert "PendingLocal" not in gateway.sheet(FILE_TARGET).all_text()
    assert [list(line) for line in sheet.grid(TAB_RECORDS)] == before_grid
    assert len(gateway.batches) == batches_before
    # Pending local record is still dirty and nothing was marked clean.
    pending = [r for r in a.service.sync_state().records if r.dirty]
    assert [r.id for r in pending] == [
        x.id for x in a.service.list_accounts() if x.title == "PendingLocal"
    ]


@pytest.mark.parametrize(
    "column,value,error",
    [
        (5, "not-base64!!", SyncTamperError),
        (6, "", SyncTamperError),
        (7, "maybe", SyncTamperError),
        (3, "0", SyncSchemaError),
        (3, "abc", SyncTamperError),
        (4, "chacha20-poly1305", SyncTamperError),
        (2, "note", SyncSchemaError),
        (1, "", SyncSchemaError),
        (1, "x" * 10, SyncTamperError),
        (2, "2", SyncSchemaError),
    ],
)
def test_malformed_remote_rows_are_rejected(tmp_path, gateway, cleanup, column, value, error):
    a, (gh_id, _) = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    row_number = next(
        i + 1
        for i, line in enumerate(sheet.grid(TAB_RECORDS))
        if i and line and line[0] == gh_id
    )
    sheet.set_cell(TAB_RECORDS, row_number, column, value)
    batches_before = len(gateway.batches)
    with pytest.raises(error):
        a.sync(gateway)
    assert len(gateway.batches) == batches_before


def test_duplicate_record_ids_are_rejected(tmp_path, gateway, cleanup):
    a, _ = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    grid = sheet.grid(TAB_RECORDS)
    grid.append(list(grid[1]))
    with pytest.raises(SyncSchemaError):
        a.sync(gateway)


def test_wrong_header_or_missing_tab_is_a_schema_error(tmp_path, gateway, cleanup):
    a, _ = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    sheet.set_cell(TAB_RECORDS, 1, 4, "rev")
    with pytest.raises(SyncSchemaError):
        a.sync(gateway)

    gw2 = FakeVaultGateway()
    gw2.add_sheet("othersheet0001abcdef")
    sheet2 = gw2.sheet("othersheet0001abcdef")
    del sheet2.tabs["RecoveryMetadata"]
    with pytest.raises(SyncSchemaError) as excinfo:
        a.sync(gw2, "othersheet0001abcdef")
    assert "RecoveryMetadata" in str(excinfo.value)


def test_remote_with_different_vault_id_is_refused(tmp_path, gateway, cleanup):
    a, _ = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    cfg_row = next(
        i + 1
        for i, line in enumerate(sheet.grid(TAB_CONFIG))
        if i and line and line[0] == CONFIG_VAULT_ID
    )
    sheet.set_cell(TAB_CONFIG, cfg_row, 2, "another-vault-id")
    a.service.create_account(draft("PendingLocal"))
    batches_before = len(gateway.batches)
    with pytest.raises(SyncRemoteVaultError):
        a.sync(gateway)
    assert len(gateway.batches) == batches_before
    assert any(r.dirty for r in a.service.sync_state().records)


def test_empty_config_with_existing_records_is_refused(tmp_path, gateway, cleanup):
    a, _ = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    sheet.grid(TAB_CONFIG)[:] = [list(sheet.grid(TAB_CONFIG)[0])]
    batches_before = len(gateway.batches)
    with pytest.raises(SyncSchemaError):
        a.sync(gateway)
    assert len(gateway.batches) == batches_before


def test_remote_schema_version_mismatch_is_refused(tmp_path, gateway, cleanup):
    a, _ = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    cfg_row = next(
        i + 1
        for i, line in enumerate(sheet.grid(TAB_CONFIG))
        if i and line and line[0] == CONFIG_SCHEMA_VERSION
    )
    sheet.set_cell(TAB_CONFIG, cfg_row, 2, "2")
    with pytest.raises(SyncSchemaError):
        a.sync(gateway)


def test_corrupted_remote_wrapper_is_rejected(tmp_path, gateway, cleanup):
    a, _ = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    cfg_row = next(
        i + 1
        for i, line in enumerate(sheet.grid(TAB_CONFIG))
        if i and line and line[0] == CONFIG_KEY_WRAPPER
    )
    sheet.set_cell(TAB_CONFIG, cfg_row, 2, "{not json")
    with pytest.raises(SyncTamperError):
        a.sync(gateway)


def test_inconsistent_wrapper_version_is_rejected(tmp_path, gateway, cleanup):
    a, _ = _setup_synced(tmp_path, gateway, cleanup)
    sheet = gateway.sheet(FILE_TARGET)
    cfg_row = next(
        i + 1
        for i, line in enumerate(sheet.grid(TAB_CONFIG))
        if i and line and line[0] == CONFIG_WRAPPER_VERSION
    )
    sheet.set_cell(TAB_CONFIG, cfg_row, 2, "99")
    with pytest.raises(SyncTamperError):
        a.sync(gateway)


# ----------------------------------------------------------------- wrappers
def test_changed_master_password_wrapper_is_pushed_and_installed(tmp_path, gateway, cleanup):
    password = make_master_password()
    new_password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    _seed_two_accounts(a, make_master_password())
    a.sync(gateway)

    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    a.service.change_master_password(password, new_password)
    r = a.sync(gateway)
    assert r.wrapper_pushed is True and r.pushed == 0 and r.created_file is False
    assert "new master-password wrapper was saved to the vault file" in r.summary()
    cfg = parse_config_rows(gateway.read_values(FILE_TARGET, RANGE_CONFIG))
    assert cfg[CONFIG_WRAPPER_VERSION][0] == "2"

    # B currently has the old wrapper: it pulls the new wrapper and all data
    # stays decryptable in the open session (DEK unchanged).
    b.service.create_account(draft("BeforeWrapperUpdate"))
    r_b = b.sync(gateway)
    assert r_b.wrapper_updated is True
    assert "master password was changed on another device" in r_b.summary()
    assert b.service.sync_state().wrapper.version == 2
    assert "BeforeWrapperUpdate" in b.titles()
    # A does not have the record B created yet; everything else is identical.
    assert a.accounts() == {
        title: value for title, value in b.accounts().items() if title != "BeforeWrapperUpdate"
    }
    # A pulls the record B created before the wrapper update.
    a.sync(gateway)
    assert a.accounts() == b.accounts()


def test_newer_wrapper_requires_the_other_devices_password(tmp_path, gateway, cleanup):
    password = make_master_password()
    new_password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    a.service.change_master_password(password, new_password)
    a.sync(gateway)

    r_b = b.sync(gateway)
    assert r_b.wrapper_updated is True
    assert b.service.sync_state().wrapper.version == 2
    from pvault.core.errors import InvalidCredentialsError, TooManyAttemptsError

    b.service.lock()
    try:
        b.service.unlock(password)
    except InvalidCredentialsError:
        pass
    except TooManyAttemptsError:  # pragma: no cover - not expected on first try
        pytest.fail("unexpected throttle")
    else:  # pragma: no cover
        pytest.fail("old password should no longer unlock")
    b.service.unlock(new_password)
    assert b.accounts() == a.accounts()


def test_same_version_different_wrapper_is_a_conflict(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    # Both devices independently change the master password: both produce
    # wrapper version 2, with different salts, wrapping the same DEK.
    a.service.change_master_password(password, make_master_password())
    a.sync(gateway)
    b.service.change_master_password(password, make_master_password())
    batches_before = len(gateway.batches)
    with pytest.raises(SyncConflictError):
        b.sync(gateway)
    assert len(gateway.batches) == batches_before
    assert b.service.sync_state().wrapper.version == 2


# --------------------------------------------------------- failed uploads
def test_failed_upload_keeps_pending_changes_for_next_sync(tmp_path, cleanup):
    gw = FakeVaultGateway()
    gw.add_sheet(FILE_TARGET)
    a = _add(cleanup, make_device(tmp_path, "a"))
    (gh_id, bank_id) = _seed_two_accounts(a, make_master_password())
    a.sync(gw)
    a.service.update_account(gh_id, draft("GitHub", notes="offline-edit"))
    a.service.create_account(draft("OfflineNew"))
    a.service.delete_account(bank_id)

    before_grid = [list(line) for line in gw.sheet(FILE_TARGET).grid(TAB_RECORDS)]
    dirty_before = {
        r.id: (r.revision, r.base_revision, r.base_digest)
        for r in a.service.sync_state().records
        if r.dirty
    }
    assert len(dirty_before) == 3
    last_sync_before = a.service.sync_get_setting("sync_last_at")

    gw.fail_batch_on = len(gw.batches) + 1
    with pytest.raises(CloudNetworkError):
        a.sync(gw)
    # Nothing reached the sheet and every pending change is still pending.
    assert [list(line) for line in gw.sheet(FILE_TARGET).grid(TAB_RECORDS)] == before_grid
    after_rows = {r.id: r for r in a.service.sync_state().records}
    still_dirty = {rid for rid, row in after_rows.items() if row.dirty}
    assert still_dirty == set(dirty_before)
    for rid, (revision, base_revision, base_digest) in dirty_before.items():
        assert after_rows[rid].revision == revision
        assert after_rows[rid].base_revision == base_revision
        assert after_rows[rid].base_digest == base_digest
    assert a.service.sync_get_setting("sync_last_at") == last_sync_before

    # Next sync (network back) uploads everything.
    r = a.sync(gw)
    assert r.pushed == 3 and r.pulled == 0 and r.conflicts == 0
    assert not any(row.dirty for row in a.service.sync_state().records)
    sheet = gw.sheet(FILE_TARGET)
    assert sheet.record_by_id(gh_id)[9] != ""
    assert sheet.record_by_id(bank_id)[7] == "1"
    titles = {row[0]: row for row in sheet.records()}
    assert len(titles) == 3


def test_failed_conflict_upload_leaves_no_stray_copy(tmp_path, gateway, cleanup):
    password = make_master_password()
    a = _add(cleanup, make_device(tmp_path, "a", password))
    (gh_id, _) = _seed_two_accounts(a, make_master_password())
    a.sync(gateway)
    b, _ = restore_device(gateway, tmp_path, "b", password)
    _add(cleanup, b)

    a.service.update_account(gh_id, draft("GitHub", notes="edit-from-a"))
    a.sync(gateway)
    b.service.update_account(gh_id, draft("GitHub", notes="edit-from-b"))

    gateway.fail_batch_on = len(gateway.batches) + 1
    with pytest.raises(CloudNetworkError):
        b.sync(gateway)
    # No "(conflict copy)" account was stored and the edit is still dirty.
    assert "GitHub (conflict copy)" not in b.titles()
    row = [r for r in b.service.sync_state().records if r.id == gh_id][0]
    assert row.dirty is True

    r = b.sync(gateway)
    assert r.conflicts == 1 and r.conflict_copies == 1
    assert "GitHub (conflict copy)" in b.titles()


# -------------------------------------------------------- CAS / stale edits
def test_mark_synced_keeps_row_dirty_if_edited_mid_sync(tmp_path, cleanup):
    a = _add(cleanup, make_device(tmp_path, "a"))
    account = a.service.create_account(draft("GitHub"))
    snapshot = [r for r in a.service.sync_state().records if r.id == account.id][0]
    assert snapshot.revision == 1 and snapshot.dirty is True

    # User edits the record while an upload of revision 1 is in flight.
    a.service.update_account(account.id, draft("GitHub", notes="newer-edit"))
    a.service.sync_mark_synced(
        [
            SyncMark(
                record_id=account.id,
                expected_revision=snapshot.revision,
                remote_revision=1,
                digest="d" * 64,
            )
        ]
    )
    current = [r for r in a.service.sync_state().records if r.id == account.id][0]
    assert current.revision == 2
    assert current.dirty is True  # still pending: the newer edit is not lost
    assert current.base_revision == 1 and current.base_digest == "d" * 64

    # A remote pull planned against the stale snapshot must be refused, so the
    # newer local edit is not overwritten mid-sync.
    remote_row = _local_row_from_remote(
        type(
            "R",
            (),
            {
                "record_id": account.id,
                "revision": 2,
                "schema_version": 1,
                "alg": "AES-256-GCM",
                "nonce": snapshot.nonce,
                "ciphertext": snapshot.ciphertext,
                "deleted": True,
                "created_at": "",
                "updated_at": "",
                "digest": "d" * 64,
            },
        )(),
        snapshot,
        fallback_time="2026-01-01T00:00:00Z",
    )
    assert a.service.sync_pull_record(remote_row, expected_local=snapshot) is False
    assert a.service.get_account(account.id).notes == "newer-edit"


def test_sync_rejects_blank_or_foreign_spreadsheet_setting(tmp_path, cleanup):
    gw = FakeVaultGateway()
    gw.add_sheet(FILE_TARGET)
    a = _add(cleanup, make_device(tmp_path, "a"))
    with pytest.raises(SyncError):
        a.sync(gw, "   ")
    a.service.sync_set_setting("sync_remote_key", "othersheet0001abcdef")
    with pytest.raises(SyncError):
        a.sync(gw, FILE_TARGET)


def test_dirty_corrupted_local_row_is_skipped_not_uploaded(tmp_path, gateway, cleanup):
    a, (gh_id, bank_id) = _setup_synced(tmp_path, gateway, cleanup)
    a.service.update_account(gh_id, draft("GitHub", notes="about-to-corrupt"))
    conn = sqlite3.connect(a.service.db_path)
    try:
        conn.execute(
            "UPDATE accounts SET ciphertext = ? WHERE id = ?",
            (b"x" * 40, gh_id),
        )
        conn.commit()
    finally:
        conn.close()
    r = a.sync(gateway)
    assert r.skipped == 1 and r.pushed == 0
    # The previously uploaded ciphertext is untouched remotely.
    assert gateway.sheet(FILE_TARGET).record_by_id(gh_id)[6] != ""
