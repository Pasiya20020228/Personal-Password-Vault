"""End-to-end tests for VaultService: setup, unlock, CRUD, encryption at rest."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from pvault.core.errors import (
    AccountNotFoundError,
    InvalidCredentialsError,
    TooManyAttemptsError,
    ValidationError,
    VaultAlreadyExistsError,
    VaultCorruptionError,
    VaultLockedError,
    VaultNotInitializedError,
)
from pvault.core.models import AccountDraft
from pvault.core.vault import (
    BACKOFF_BASE_SECONDS,
    CFG_AUTO_LOCK_SECONDS,
    CFG_WRAPPER_VERSION,
    MAX_FAILED_ATTEMPTS,
    VaultService,
)
from pvault.database.database import Database
from pvault.security.crypto import KdfParams
from pvault.security.session import SessionLockedError

from conftest import TEST_KDF, make_secret

FAST_KDF = TEST_KDF


class FakeClock:
    def __init__(self, start: float = 10_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _draft(**overrides) -> AccountDraft:
    data = dict(
        title=make_secret(6),
        username=make_secret(5),
        password=make_secret(12),
        url="https://example.com/login",
        notes="some private note " + make_secret(6),
        category="Work",
        favorite=False,
    )
    data.update(overrides)
    return AccountDraft(**data)


def _db_fingerprint(path: Path) -> bytes:
    """All bytes SQLite stores for the database (main file + WAL)."""
    chunks = []
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(path) + suffix)
        if candidate.exists():
            chunks.append(candidate.read_bytes())
    return b"".join(chunks)


def _make_service(db: Database, **kwargs) -> VaultService:
    kwargs.setdefault("kdf_params", FAST_KDF)
    return VaultService(db, **kwargs)


# ============================================================== setup / unlock
def test_new_database_is_not_initialized(service, master_password):
    assert service.is_initialized() is False
    assert service.is_locked is True
    with pytest.raises(VaultNotInitializedError):
        service.unlock(master_password)


def test_create_vault_initialises_but_stays_locked(service, master_password):
    service.create_vault(master_password)
    assert service.is_initialized() is True
    assert service.is_locked is True
    with pytest.raises(VaultLockedError):
        service.list_accounts()


def test_create_vault_rejects_a_second_vault(service, master_password):
    service.create_vault(master_password)
    with pytest.raises(VaultAlreadyExistsError):
        service.create_vault(master_password)


@pytest.mark.parametrize("weak", ["short", "password12345", "          ", "abcabcabcabc"])
def test_create_vault_enforces_password_policy(service, weak):
    with pytest.raises(ValidationError) as info:
        service.create_vault(weak)
    assert "master_password" in info.value.errors
    assert service.is_initialized() is False


def test_unlock_with_correct_password_succeeds(service, master_password):
    service.create_vault(master_password)
    session = service.unlock(master_password)
    assert service.is_locked is False
    assert service.session is session
    assert len(session.key) == 32
    assert "password" not in repr(session).lower()


def test_unlock_with_wrong_password_fails(service, master_password):
    service.create_vault(master_password)
    with pytest.raises(InvalidCredentialsError):
        service.unlock("definitely not the right password 42")
    assert service.is_locked is True


def test_lock_zeroises_the_session_key(service, master_password):
    service.create_vault(master_password)
    session = service.unlock(master_password)
    key_view = session.key
    service.lock()

    assert service.is_locked is True
    assert service.session is None
    assert session.locked is True
    assert bytes(key_view) == b"\x00" * 32
    with pytest.raises(SessionLockedError):
        _ = session.key
    # Locking again is harmless.
    service.lock()


def test_unlock_replaces_an_existing_session(service, master_password):
    service.create_vault(master_password)
    first = service.unlock(master_password)
    second = service.unlock(master_password)
    assert first is not second
    assert first.locked is True
    assert service.session is second


# ==================================================== brute-force protection
def test_repeated_failures_trigger_lockout(db, master_password):
    clock = FakeClock()
    svc = _make_service(db, wall_clock=clock)
    svc.create_vault(master_password)

    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        with pytest.raises(InvalidCredentialsError):
            svc.unlock("wrong password attempt")
    # The attempt that reaches the threshold fails and arms the lockout.
    with pytest.raises(InvalidCredentialsError):
        svc.unlock("wrong password attempt")

    with pytest.raises(TooManyAttemptsError) as info:
        svc.unlock(master_password)  # even the correct password is refused for now
    assert info.value.retry_after_seconds == int(BACKOFF_BASE_SECONDS)
    assert svc.is_locked is True

    clock.advance(BACKOFF_BASE_SECONDS - 1)
    with pytest.raises(TooManyAttemptsError):
        svc.unlock(master_password)

    clock.advance(2)
    svc.unlock(master_password)  # lockout expired
    assert svc.is_locked is False


def test_lockout_backs_off_exponentially_and_resets_on_success(db, master_password):
    clock = FakeClock()
    svc = _make_service(db, wall_clock=clock)
    svc.create_vault(master_password)

    for _ in range(MAX_FAILED_ATTEMPTS):
        with pytest.raises(InvalidCredentialsError):
            svc.unlock("wrong password attempt")
    clock.advance(BACKOFF_BASE_SECONDS + 1)

    # Another failure after the first lockout doubles the delay.
    with pytest.raises(InvalidCredentialsError):
        svc.unlock("wrong password attempt")
    with pytest.raises(TooManyAttemptsError) as info:
        svc.unlock(master_password)
    assert info.value.retry_after_seconds == int(BACKOFF_BASE_SECONDS * 2)

    clock.advance(BACKOFF_BASE_SECONDS * 2 + 1)
    svc.unlock(master_password)
    assert svc.lockout_seconds_remaining() == 0

    # A fresh failure streak starts again from one attempt.
    svc.lock()
    with pytest.raises(InvalidCredentialsError):
        svc.unlock("wrong password attempt")
    with pytest.raises(InvalidCredentialsError):
        svc.unlock("wrong password attempt")
    assert svc.lockout_seconds_remaining() == 0


# ======================================================================= CRUD
def test_account_crud_roundtrip(unlocked):
    draft = _draft(favorite=True, category="Banking")
    created = unlocked.create_account(draft)

    assert created.id and created.created_at.endswith("Z")
    assert created.title == draft.title
    assert created.password == draft.password
    assert created.favorite is True

    fetched = unlocked.get_account(created.id)
    assert fetched == created
    assert "password" not in repr(fetched)

    updated = unlocked.update_account(
        created.id,
        _draft(title=draft.title + " edited", category="Banking", favorite=False),
    )
    assert updated.id == created.id
    assert updated.created_at == created.created_at
    assert updated.title.endswith(" edited")
    assert unlocked.get_account(created.id) == updated

    unlocked.delete_account(created.id)
    with pytest.raises(AccountNotFoundError):
        unlocked.get_account(created.id)
    with pytest.raises(AccountNotFoundError):
        unlocked.delete_account(created.id)
    assert unlocked.list_accounts() == []


def test_operations_require_an_unlocked_vault(service, master_password):
    service.create_vault(master_password)
    draft = _draft()
    with pytest.raises(VaultLockedError):
        service.create_account(draft)
    with pytest.raises(VaultLockedError):
        service.list_accounts()
    with pytest.raises(VaultLockedError):
        service.get_account("missing")
    with pytest.raises(VaultLockedError):
        service.update_account("missing", draft)
    with pytest.raises(VaultLockedError):
        service.delete_account("missing")
    with pytest.raises(VaultLockedError):
        service.set_auto_lock_seconds(60)
    with pytest.raises(VaultLockedError):
        service.change_master_password("x", "y")


def test_missing_accounts_raise_not_found(unlocked):
    with pytest.raises(AccountNotFoundError):
        unlocked.get_account("does-not-exist")
    with pytest.raises(AccountNotFoundError):
        unlocked.update_account("does-not-exist", _draft())
    with pytest.raises(AccountNotFoundError):
        unlocked.delete_account("does-not-exist")


def test_create_account_validates_input(unlocked):
    before = unlocked.stats().total
    with pytest.raises(ValidationError) as info:
        unlocked.create_account(AccountDraft(title="", url="ftp://nope", category="Nope"))
    assert set(info.value.errors) == {"title", "url", "category"}
    assert unlocked.stats().total == before


def test_list_accounts_search_filters_and_sorting(unlocked):
    alpha = unlocked.create_account(_draft(title="Alpha Mail", username="zoe", category="Social Media"))
    beta = unlocked.create_account(_draft(title="beta bank", username="alan", category="Banking", favorite=True))
    gamma = unlocked.create_account(_draft(title="Gamma Shop", username="zoe", category="Shopping", favorite=True))

    titles = [a.title for a in unlocked.list_accounts()]
    assert titles == ["Alpha Mail", "beta bank", "Gamma Shop"]

    # Case-insensitive search across title/username/url/notes/category.
    assert [a.id for a in unlocked.list_accounts(query="ALPHA")] == [alpha.id]
    assert {a.id for a in unlocked.list_accounts(query="zoe")} == {alpha.id, gamma.id}
    assert [a.id for a in unlocked.list_accounts(query="shopping")] == [gamma.id]
    assert [a.id for a in unlocked.list_accounts(query="no-such-thing")] == []

    # Passwords are never searchable.
    assert unlocked.list_accounts(query=beta.password) == []

    assert {a.id for a in unlocked.list_accounts(category="Banking")} == {beta.id}
    assert {a.id for a in unlocked.list_accounts(favorites_only=True)} == {beta.id, gamma.id}
    assert {a.id for a in unlocked.list_accounts(category="Shopping", favorites_only=True)} == {gamma.id}
    assert [a.id for a in unlocked.list_accounts(query="bank", category="Banking")] == [beta.id]


def test_stats(unlocked):
    unlocked.create_account(_draft(category="Work", favorite=True))
    unlocked.create_account(_draft(category="Work"))
    unlocked.create_account(_draft(category="Gaming"))
    stats = unlocked.stats()
    assert stats.total == 3
    assert stats.favorites == 1
    assert stats.categories == {"Work": 2, "Gaming": 1}
    assert stats.corrupted == 0


# =========================================================== encryption at rest
def test_no_plaintext_is_written_to_database_files(db, master_password):
    svc = _make_service(db)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    draft = _draft()
    account = svc.create_account(draft)
    svc.update_account(account.id, AccountDraft(
        title=draft.title, username=draft.username, password=make_secret(12) + "UPDATED",
        url=draft.url, notes=draft.notes, category=draft.category, favorite=True,
    ))
    updated = svc.get_account(account.id)
    svc.create_account(_draft())
    svc.delete_account(account.id)

    raw = _db_fingerprint(db.path)
    expected_secrets = [
        master_password, draft.title, draft.username, draft.password, draft.notes,
        updated.password, draft.url,
    ]
    for value in expected_secrets:
        assert value.encode("utf-8") not in raw, f"plaintext leaked to disk: {value[:8]}..."
        assert value.encode("utf-16-le") not in raw, "plaintext leaked as UTF-16"


def test_account_rows_hold_only_ciphertext(db, unlocked):
    draft = _draft()
    account = unlocked.create_account(draft)
    row = db.query_one("SELECT * FROM accounts WHERE id = ?", (account.id,))

    assert row["alg"] == "AES-256-GCM"
    assert len(row["nonce"]) == 12
    # Ciphertext = encrypted JSON payload + 16-byte GCM tag, never the bare password.
    assert len(row["ciphertext"]) > len(draft.password) + 16
    assert draft.password.encode() not in row["ciphertext"]
    assert draft.title.encode() not in row["ciphertext"]
    assert draft.username.encode() not in row["ciphertext"]
    assert row["revision"] == 1
    assert row["dirty"] == 1
    assert row["deleted"] == 0


def test_every_encryption_uses_a_fresh_nonce(db, unlocked):
    account = unlocked.create_account(_draft())
    seen_nonces = {bytes(db.query_one("SELECT nonce FROM accounts WHERE id = ?", (account.id,))["nonce"])}
    for _ in range(5):
        unlocked.update_account(account.id, _draft())
        nonce = bytes(db.query_one("SELECT nonce FROM accounts WHERE id = ?", (account.id,))["nonce"])
        assert nonce not in seen_nonces, "an update reused a previous nonce"
        seen_nonces.add(nonce)
    other = unlocked.create_account(_draft())
    other_nonce = bytes(db.query_one("SELECT nonce FROM accounts WHERE id = ?", (other.id,))["nonce"])
    assert other_nonce not in seen_nonces

    # The registry remembers every nonce ever issued (including replaced ones):
    # 1 for the setup wrapper + 1 create + 5 updates + 1 other record = 8.
    registered = db.query_one("SELECT COUNT(*) AS n FROM nonce_registry")["n"]
    assert registered == 8
    assert registered == len(seen_nonces) + 1 + 1  # 6 account nonces seen + other + wrapper


def test_revision_and_dirty_flags_advance(db, unlocked):
    account = unlocked.create_account(_draft())
    row = db.query_one("SELECT revision, dirty FROM accounts WHERE id = ?", (account.id,))
    assert (row["revision"], row["dirty"]) == (1, 1)

    unlocked.update_account(account.id, _draft())
    row = db.query_one("SELECT revision, dirty FROM accounts WHERE id = ?", (account.id,))
    assert (row["revision"], row["dirty"]) == (2, 1)

    unlocked.delete_account(account.id)
    row = db.query_one("SELECT revision, dirty, deleted, ciphertext, nonce FROM accounts WHERE id = ?", (account.id,))
    assert (row["revision"], row["dirty"], row["deleted"]) == (3, 1, 1)
    assert bytes(row["ciphertext"]) == b"" and bytes(row["nonce"]) == b""

    dirty = db.query_all("SELECT id FROM accounts WHERE dirty = 1")
    assert len(dirty) == 1  # tombstone is pending sync
    db.execute("UPDATE accounts SET dirty = 0 WHERE id = ?", (account.id,))
    assert db.query_all("SELECT id FROM accounts WHERE dirty = 1") == []


# ================================================================ tamper tests
def test_modified_ciphertext_is_detected(db, unlocked):
    account = unlocked.create_account(_draft())
    row = db.query_one("SELECT ciphertext FROM accounts WHERE id = ?", (account.id,))
    tampered = bytearray(row["ciphertext"])
    tampered[3] ^= 0x40
    db.execute("UPDATE accounts SET ciphertext = ? WHERE id = ?", (bytes(tampered), account.id))

    with pytest.raises(VaultCorruptionError):
        unlocked.get_account(account.id)
    assert unlocked.list_accounts() == []
    assert account.id in unlocked.session.corrupted_ids
    assert unlocked.stats().corrupted == 1


def test_modified_nonce_is_detected(db, unlocked):
    account = unlocked.create_account(_draft())
    row = db.query_one("SELECT nonce FROM accounts WHERE id = ?", (account.id,))
    tampered = bytearray(row["nonce"])
    tampered[0] ^= 0x01
    db.execute("UPDATE accounts SET nonce = ? WHERE id = ?", (bytes(tampered), account.id))

    with pytest.raises(VaultCorruptionError):
        unlocked.get_account(account.id)


def test_ciphertext_cannot_be_moved_to_another_record(db, unlocked):
    """AAD binds ciphertext to its record ID, so swapping rows is detected."""
    first = unlocked.create_account(_draft())
    second = unlocked.create_account(_draft())
    row_a = db.query_one("SELECT ciphertext, nonce FROM accounts WHERE id = ?", (first.id,))
    db.execute(
        "UPDATE accounts SET ciphertext = ?, nonce = ? WHERE id = ?",
        (bytes(row_a["ciphertext"]), bytes(row_a["nonce"]), second.id),
    )
    with pytest.raises(VaultCorruptionError):
        unlocked.get_account(second.id)
    # The untouched record still opens.
    assert unlocked.get_account(first.id).id == first.id


def test_one_corrupted_record_does_not_hide_the_others(db, unlocked):
    good = unlocked.create_account(_draft())
    bad = unlocked.create_account(_draft())
    row = db.query_one("SELECT ciphertext FROM accounts WHERE id = ?", (bad.id,))
    tampered = bytearray(row["ciphertext"])
    tampered[-1] ^= 0x01
    db.execute("UPDATE accounts SET ciphertext = ? WHERE id = ?", (bytes(tampered), bad.id))

    accounts = unlocked.list_accounts()
    assert [a.id for a in accounts] == [good.id]
    assert unlocked.session.corrupted_ids == {bad.id}


# =========================================================== changing password
def test_change_master_password_rewraps_without_touching_records(db, master_password):
    svc = _make_service(db)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    accounts = [svc.create_account(_draft()) for _ in range(3)]
    rows_before = [dict(r) for r in db.query_all("SELECT * FROM accounts ORDER BY id")]

    new_password = "New-" + make_secret(16) + "-7Q!"
    svc.change_master_password(master_password, new_password)

    # Account rows are byte-for-byte unchanged: nothing was re-encrypted.
    rows_after = [dict(r) for r in db.query_all("SELECT * FROM accounts ORDER BY id")]
    assert rows_after == rows_before

    # A single new wrapper exists, version bumped, fresh salt.
    wrappers = db.query_all("SELECT * FROM key_wrappers")
    assert len(wrappers) == 1
    assert wrappers[0]["version"] == 2
    assert int(db.query_one("SELECT value FROM vault_config WHERE key = ?", (CFG_WRAPPER_VERSION,))["value"]) == 2
    assert svc.session.wrapper_version == 2

    # Everything is still readable with the open session.
    assert {a.id for a in svc.list_accounts()} == {a.id for a in accounts}

    # After locking, the old password no longer works and the new one does.
    svc.lock()
    with pytest.raises(InvalidCredentialsError):
        svc.unlock(master_password)
    svc.unlock(new_password)
    assert {a.id for a in svc.list_accounts()} == {a.id for a in accounts}
    for account in accounts:
        assert svc.get_account(account.id) == account


def test_change_master_password_requires_current_password(db, master_password):
    svc = _make_service(db)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    wrapper_before = dict(db.query_one("SELECT * FROM key_wrappers"))

    with pytest.raises(InvalidCredentialsError):
        svc.change_master_password("not the current password", "Another-" + make_secret(16) + "-3Z!")
    assert dict(db.query_one("SELECT * FROM key_wrappers")) == wrapper_before
    assert svc.is_locked is False  # still unlocked


def test_change_master_password_validates_new_password(db, master_password):
    svc = _make_service(db)
    svc.create_vault(master_password)
    svc.unlock(master_password)

    with pytest.raises(ValidationError) as info:
        svc.change_master_password(master_password, "password12345")
    assert "new_password" in info.value.errors
    with pytest.raises(ValidationError):
        svc.change_master_password(master_password, master_password)
    assert db.query_one("SELECT version FROM key_wrappers")["version"] == 1


def test_repeated_password_changes_increment_wrapper_version(db, master_password):
    svc = _make_service(db)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    account = svc.create_account(_draft())
    current = master_password
    for expected_version in (2, 3, 4):
        following = f"V{expected_version}-" + make_secret(16) + "-8K!"
        svc.change_master_password(current, following)
        current = following
        assert db.query_one("SELECT version FROM key_wrappers")["version"] == expected_version
        assert db.query_one("SELECT COUNT(*) AS n FROM key_wrappers")["n"] == 1
    svc.lock()
    svc.unlock(current)
    assert svc.get_account(account.id) == account


# ================================================================ persistence
def test_vault_survives_restart(tmp_path, master_password):
    path = tmp_path / "vault.db"
    db1 = Database(path)
    db1.migrate()
    svc1 = _make_service(db1)
    svc1.create_vault(master_password)
    svc1.unlock(master_password)
    created = svc1.create_account(_draft(favorite=True))
    svc1.close()

    db2 = Database(path)
    db2.migrate()
    svc2 = _make_service(db2)
    try:
        assert svc2.is_initialized() is True
        assert svc2.is_locked is True
        svc2.unlock(master_password)
        assert svc2.get_account(created.id) == created
    finally:
        svc2.close()


# ================================================================== auto-lock
def test_auto_lock_after_inactivity(db, master_password):
    clock = FakeClock()
    svc = _make_service(db, monotonic=clock)
    svc.create_vault(master_password)
    svc.unlock(master_password)

    assert svc.auto_lock_seconds == 300
    svc.set_auto_lock_seconds(60)
    svc.touch()

    clock.advance(59)
    assert svc.check_auto_lock() is False
    assert svc.is_locked is False

    clock.advance(2)
    assert svc.check_auto_lock() is True
    assert svc.is_locked is True
    # Once locked, further checks are no-ops and key operations are refused.
    assert svc.check_auto_lock() is False
    with pytest.raises(VaultLockedError):
        svc.list_accounts()


def test_activity_defers_auto_lock(db, master_password):
    clock = FakeClock()
    svc = _make_service(db, monotonic=clock)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    svc.set_auto_lock_seconds(60)

    clock.advance(50)
    svc.touch()
    clock.advance(50)
    assert svc.check_auto_lock() is False
    clock.advance(11)
    assert svc.check_auto_lock() is True


def test_auto_lock_setting_persists_and_zero_disables(db, master_password):
    clock = FakeClock()
    svc = _make_service(db, monotonic=clock)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    svc.set_auto_lock_seconds(0)
    clock.advance(10**6)
    assert svc.check_auto_lock() is False
    assert svc.is_locked is False

    # Simulate a restart: the preference is stored in the database.
    svc.lock()
    svc.unlock(master_password)
    assert svc.auto_lock_seconds == 0
    assert db.query_one("SELECT value FROM vault_config WHERE key = ?", (CFG_AUTO_LOCK_SECONDS,))["value"] == "0"

    with pytest.raises(ValidationError):
        svc.set_auto_lock_seconds(-1)
    with pytest.raises(ValidationError):
        svc.set_auto_lock_seconds(10**9)


# ================================================================ preferences
def test_theme_mode_preference(db):
    svc = _make_service(db)
    assert svc.theme_mode == "system"
    svc.set_theme_mode("dark")
    assert svc.theme_mode == "dark"
    svc.set_theme_mode("light")
    assert svc.theme_mode == "light"
    with pytest.raises(ValidationError):
        svc.set_theme_mode("neon")


def test_service_repr_contains_no_secrets(db, master_password):
    svc = _make_service(db)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    text = repr(svc)
    assert master_password not in text
    assert "VaultService" in text


# ====================================================== offline by construction
def test_core_operations_never_touch_the_network(unlocked, monkeypatch):
    """Phase 1 is fully offline: creating and reading records needs no sockets."""
    import socket

    def _blocked(*args, **kwargs):
        raise AssertionError("network access attempted during local vault operation")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)

    account = unlocked.create_account(_draft())
    assert unlocked.get_account(account.id) == account
    assert [a.id for a in unlocked.list_accounts(query=account.title)] == [account.id]


def test_timestamps_are_utc_iso(db, master_password):
    from datetime import datetime, timezone

    fixed = 1_797_000_000.0
    expected = (
        datetime.fromtimestamp(fixed, tz=timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    svc = _make_service(db, wall_clock=lambda: fixed)
    svc.create_vault(master_password)
    svc.unlock(master_password)
    account = svc.create_account(_draft())
    assert account.created_at == expected
    assert account.updated_at == account.created_at
    # Timing sanity: a fast KDF keeps the test suite quick.
    started = time.perf_counter()
    svc.unlock(master_password)
    assert time.perf_counter() - started < 2.0
