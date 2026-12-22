"""VaultService — the application-facing façade over crypto and local storage.

Responsibilities:
* create the vault (DEK + first key wrapper) during initial setup
* unlock / lock, with brute-force throttling
* change the master password by issuing a new wrapper version (no account
  record is ever re-encrypted for a password change)
* create, read, update, delete, search and list encrypted account records
* auto-lock bookkeeping and small app preferences

The service never stores the master password. The only plaintext copy of the
DEK lives inside the :class:`UnlockedVault` session while the vault is open and
is overwritten when it locks.
"""

from __future__ import annotations

import hmac
import json
import threading
import time
import uuid
from dataclasses import replace
from typing import Callable, Iterable

from pvault.core import validators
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
from pvault.core.models import Account, AccountDraft, SyncLocalState, SyncMark, VaultStats
from pvault.database.account_repo import AccountRepo, AccountRow
from pvault.database.config_repo import ConfigRepo
from pvault.database.database import Database
from pvault.database.key_wrapper_repo import KeyWrapperRepo
from pvault.database.nonce_repo import SqliteNonceStore
from pvault.security.aad import account_aad, sync_secret_aad
from pvault.security.crypto import (
    AEAD_ALG,
    KEY_SIZE,
    DecryptionError,
    KdfParams,
    open_sealed,
    random_bytes,
    seal,
    wipe,
)
from pvault.security.encoding import b64d, b64e, canonical_json, utc_now_iso
from pvault.security.key_wrappers import (
    KeyUnwrapError,
    KeyWrapper,
    create_key_wrapper,
    unwrap_dek,
)
from pvault.security.nonces import NonceRegistry, NonceStore
from pvault.security.session import UnlockedVault

# ---------------------------------------------------------------- config keys
CFG_VAULT_ID = "vault_id"
CFG_WRAPPER_VERSION = "wrapper_version"
CFG_AUTO_LOCK_SECONDS = "auto_lock_seconds"
CFG_THEME_MODE = "theme_mode"
CFG_FAILED_ATTEMPTS = "failed_attempts"
CFG_LOCKOUT_UNTIL = "lockout_until"
CFG_SYNC_KIND = "sync_kind"  # "file" or "webdav"
CFG_SYNC_FILE_PATH = "sync_file_path"
CFG_SYNC_WEBDAV_URL = "sync_webdav_url"
CFG_SYNC_WEBDAV_USERNAME = "sync_webdav_username"
CFG_SYNC_REMOTE_KEY = "sync_remote_key"  # target string of the linked vault file
CFG_SYNC_DEVICE_ID = "sync_device_id"
CFG_SYNC_DEVICE_NAME = "sync_device_name"
CFG_SYNC_LAST_AT = "sync_last_at"

#: Non-secret. Settings the sync layer may read or write through the service.
SYNC_SETTING_KEYS = frozenset(
    {
        CFG_SYNC_KIND,
        CFG_SYNC_FILE_PATH,
        CFG_SYNC_WEBDAV_URL,
        CFG_SYNC_WEBDAV_USERNAME,
        CFG_SYNC_REMOTE_KEY,
        CFG_SYNC_DEVICE_ID,
        CFG_SYNC_DEVICE_NAME,
        CFG_SYNC_LAST_AT,
    }
)

# Sync secrets (currently only the WebDAV app password) are encrypted under the
# vault DEK before being stored, so they are never kept in plaintext on disk.
SYNC_SECRET_WEBDAV_PASSWORD = "webdav_password"
SYNC_SECRET_CONFIG_KEYS = {
    SYNC_SECRET_WEBDAV_PASSWORD: "sync_secret_webdav_password",
}

# ------------------------------------------------------------------- constants
ACCOUNT_SCHEMA_VERSION = 1
ACCOUNT_PAYLOAD_VERSION = 1

DEFAULT_AUTO_LOCK_SECONDS = 300
MAX_AUTO_LOCK_SECONDS = 86400
DEFAULT_THEME_MODE = "system"
THEME_MODES = ("system", "light", "dark")

MAX_FAILED_ATTEMPTS = 5
BACKOFF_BASE_SECONDS = 30.0
BACKOFF_MAX_SECONDS = 900.0

DEFAULT_KDF_PARAMS = KdfParams()


class VaultService:
    def __init__(
        self,
        db: Database,
        *,
        kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
        monotonic: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        nonce_store: NonceStore | None = None,
        nonce_generator: Callable[[], bytes] | None = None,
    ) -> None:
        self._db = db
        self._config = ConfigRepo(db)
        self._wrappers = KeyWrapperRepo(db)
        self._accounts = AccountRepo(db)
        self._kdf_params = kdf_params
        self._monotonic = monotonic
        self._wall_clock = wall_clock
        registry_kwargs = {}
        store = nonce_store if nonce_store is not None else SqliteNonceStore(db)
        self._nonces = NonceRegistry(store, **({"generator": nonce_generator} if nonce_generator else {}))
        self._session: UnlockedVault | None = None
        # Serialises operations that use key material (e.g. auto-lock firing
        # while a worker thread is decrypting a record).
        self._op_lock = threading.RLock()

    # ================================================================ lifecycle
    @property
    def db_path(self):
        """Path of the local SQLite database (used to locate sibling files)."""
        return self._db.path

    def is_initialized(self) -> bool:
        """True when a vault has been created on this device."""
        return bool(self._config.get(CFG_VAULT_ID))

    @property
    def is_locked(self) -> bool:
        return self._session is None

    @property
    def session(self) -> UnlockedVault | None:
        return self._session

    def close(self) -> None:
        """Lock the vault and close the database."""
        with self._op_lock:
            self.lock()
            self._db.close()

    # ------------------------------------------------------------------ create
    def create_vault(self, master_password: str) -> None:
        """Initial setup: generate the DEK and seal it under the master password.

        No recovery wrapper is created here yet: the two-email recovery
        enrolment arrives in Phase 5. The DEK is generated once and can be
        wrapped for recovery later without touching account records.
        """
        with self._op_lock:
            if self.is_initialized():
                raise VaultAlreadyExistsError("A vault already exists on this device.")
            problems = validators.master_password_problems(master_password)
            if problems:
                raise ValidationError({"master_password": " ".join(problems)})

            vault_id = uuid.uuid4().hex
            dek = bytearray(random_bytes(KEY_SIZE))
            now = utc_now_iso(self._wall_clock())
            try:
                wrapper = create_key_wrapper(
                    dek=dek,
                    password=master_password,
                    vault_id=vault_id,
                    version=1,
                    created_at=now,
                    kdf_params=self._kdf_params,
                    nonce=self._nonces.unique_nonce(f"key_wrapper:{vault_id}:1"),
                )
                with self._db.transaction():
                    self._config.set(CFG_VAULT_ID, vault_id)
                    self._config.set(CFG_WRAPPER_VERSION, "1")
                    self._wrappers.replace_active(wrapper)
            finally:
                wipe(dek)

    # ------------------------------------------------------------------ unlock
    def lockout_seconds_remaining(self) -> float:
        """Seconds until another unlock attempt is allowed (0 when not blocked)."""
        lockout_until = self._config.get_float(CFG_LOCKOUT_UNTIL, 0.0)
        return max(0.0, lockout_until - self._wall_clock())

    def unlock(self, master_password: str) -> UnlockedVault:
        """Verify the master password by unwrapping the DEK and open a session."""
        with self._op_lock:
            if not self.is_initialized():
                raise VaultNotInitializedError("No vault exists on this device yet.")

            remaining = self.lockout_seconds_remaining()
            if remaining > 0:
                raise TooManyAttemptsError(remaining)

            wrapper = self._wrappers.get_active()
            if wrapper is None:
                raise VaultCorruptionError("The vault key wrapper is missing.")

            try:
                dek = unwrap_dek(wrapper, master_password)
            except KeyUnwrapError:
                self._record_failed_attempt()
                raise InvalidCredentialsError("Incorrect master password.") from None

            self._clear_failed_attempts()
            if self._session is not None:  # replace any previous session
                self.lock()
            now = self._monotonic()
            session = UnlockedVault(
                vault_id=wrapper.vault_id,
                dek=dek,
                wrapper_version=wrapper.version,
                now=now,
            )
            wipe(dek)
            self._session = session
            return session

    def lock(self) -> None:
        """Lock the vault and zero the in-memory DEK. Safe to call repeatedly."""
        with self._op_lock:
            if self._session is not None:
                self._session.lock()
                self._session = None

    def _record_failed_attempt(self) -> None:
        attempts = self._config.get_int(CFG_FAILED_ATTEMPTS, 0) + 1
        self._config.set(CFG_FAILED_ATTEMPTS, str(attempts))
        if attempts >= MAX_FAILED_ATTEMPTS:
            over = attempts - MAX_FAILED_ATTEMPTS
            delay = min(BACKOFF_BASE_SECONDS * (2**over), BACKOFF_MAX_SECONDS)
            self._config.set(CFG_LOCKOUT_UNTIL, repr(self._wall_clock() + delay))

    def _clear_failed_attempts(self) -> None:
        if self._config.get(CFG_FAILED_ATTEMPTS) is not None or self._config.get(CFG_LOCKOUT_UNTIL) is not None:
            with self._db.transaction():
                self._config.delete(CFG_FAILED_ATTEMPTS)
                self._config.delete(CFG_LOCKOUT_UNTIL)

    def _require_session(self) -> UnlockedVault:
        session = self._session
        if session is None or session.locked:
            raise VaultLockedError("The vault is locked.")
        return session

    # ------------------------------------------------------ master password
    def change_master_password(self, current_password: str, new_password: str) -> None:
        """Re-wrap the DEK under a new master password (new wrapper version).

        Account records stay untouched: they are encrypted with the DEK, which
        does not change. The old wrapper is removed so the previous master
        password stops working immediately.
        """
        with self._op_lock:
            session = self._require_session()

            problems = validators.master_password_problems(new_password)
            if problems:
                raise ValidationError({"new_password": " ".join(problems)})
            if new_password == current_password:
                raise ValidationError(
                    {"new_password": "Choose a master password that is different from the current one."}
                )

            wrapper = self._wrappers.get_active()
            if wrapper is None:
                raise VaultCorruptionError("The vault key wrapper is missing.")
            try:
                dek = unwrap_dek(wrapper, current_password)
            except KeyUnwrapError:
                raise InvalidCredentialsError("Current master password is incorrect.") from None
            try:
                if not hmac.compare_digest(bytes(dek), bytes(session.key)):
                    raise VaultCorruptionError("The supplied password does not match the open vault.")
                next_version = self._config.get_int(CFG_WRAPPER_VERSION, wrapper.version) + 1
                new_wrapper = create_key_wrapper(
                    dek=dek,
                    password=new_password,
                    vault_id=wrapper.vault_id,
                    version=next_version,
                    created_at=utc_now_iso(self._wall_clock()),
                    kdf_params=self._kdf_params,
                    nonce=self._nonces.unique_nonce(f"key_wrapper:{wrapper.vault_id}:{next_version}"),
                )
                with self._db.transaction():
                    self._wrappers.replace_active(new_wrapper)
                    self._config.set(CFG_WRAPPER_VERSION, str(next_version))
                session.wrapper_version = next_version
            finally:
                wipe(dek)
            self._touch_unlocked(session)

    # ================================================================ accounts
    def create_account(self, draft: AccountDraft) -> Account:
        with self._op_lock:
            session = self._require_session()
            clean = validators.validate_account_draft(draft)
            now = utc_now_iso(self._wall_clock())
            account = Account(
                id=uuid.uuid4().hex,
                title=clean.title,
                username=clean.username,
                password=clean.password,
                url=clean.url,
                notes=clean.notes,
                category=clean.category,
                favorite=clean.favorite,
                created_at=now,
                updated_at=now,
            )
            row = self._seal_account(session, account, revision=1, dirty=True)
            with self._db.transaction():
                self._accounts.upsert(row)
            self._touch_unlocked(session)
            return account

    def update_account(self, account_id: str, draft: AccountDraft) -> Account:
        with self._op_lock:
            session = self._require_session()
            clean = validators.validate_account_draft(draft)
            existing = self._accounts.get(account_id)
            if existing is None or existing.deleted:
                raise AccountNotFoundError("Account not found.")
            previous = self._open_account(session, existing)
            now = utc_now_iso(self._wall_clock())
            updated = Account(
                id=account_id,
                title=clean.title,
                username=clean.username,
                password=clean.password,
                url=clean.url,
                notes=clean.notes,
                category=clean.category,
                favorite=clean.favorite,
                created_at=previous.created_at,
                updated_at=now,
            )
            row = replace(
                self._seal_account(
                    session, updated, revision=existing.revision + 1, dirty=True
                ),
                # An edit keeps the last-synced baseline so cloud sync can tell
                # "local change only" apart from a conflict with another device.
                base_revision=existing.base_revision,
                base_digest=existing.base_digest,
            )
            with self._db.transaction():
                self._accounts.upsert(row)
            self._touch_unlocked(session)
            return updated

    def delete_account(self, account_id: str) -> None:
        with self._op_lock:
            session = self._require_session()
            now = utc_now_iso(self._wall_clock())
            with self._db.transaction():
                deleted = self._accounts.tombstone(account_id, now)
            if not deleted:
                raise AccountNotFoundError("Account not found.")
            session.corrupted_ids.discard(account_id)
            self._touch_unlocked(session)

    def get_account(self, account_id: str) -> Account:
        with self._op_lock:
            session = self._require_session()
            row = self._accounts.get(account_id)
            if row is None or row.deleted:
                raise AccountNotFoundError("Account not found.")
            account = self._open_account(session, row)
            self._touch_unlocked(session)
            return account

    def list_accounts(
        self,
        *,
        query: str = "",
        category: str | None = None,
        favorites_only: bool = False,
    ) -> list[Account]:
        """Decrypt, filter and sort accounts in memory.

        Records that fail their integrity check are skipped and their IDs are
        exposed through ``session.corrupted_ids`` so the UI can warn the user
        without hiding the rest of the vault.
        """
        with self._op_lock:
            session = self._require_session()
            rows = self._accounts.list_active()
            session.corrupted_ids.clear()
            accounts: list[Account] = []
            for row in rows:
                try:
                    accounts.append(self._open_account(session, row))
                except VaultCorruptionError:
                    session.corrupted_ids.add(row.id)

            needle = query.strip().casefold()
            if needle:
                accounts = [a for a in accounts if needle in self._search_text(a)]
            if category:
                accounts = [a for a in accounts if a.category == category]
            if favorites_only:
                accounts = [a for a in accounts if a.favorite]

            accounts.sort(key=lambda a: (a.title.casefold(), a.username.casefold()))
            self._touch_unlocked(session)
            return accounts

    def stats(self) -> VaultStats:
        with self._op_lock:
            session = self._require_session()
            accounts = self.list_accounts()
            categories: dict[str, int] = {}
            for account in accounts:
                categories[account.category] = categories.get(account.category, 0) + 1
            return VaultStats(
                total=len(accounts),
                favorites=sum(1 for a in accounts if a.favorite),
                categories=categories,
                corrupted=len(session.corrupted_ids),
            )

    @staticmethod
    def _search_text(account: Account) -> str:
        # Passwords are deliberately excluded from search.
        return "\n".join(
            (account.title, account.username, account.url, account.notes, account.category)
        ).casefold()

    # ------------------------------------------------------------ crypto glue
    def _seal_account(
        self, session: UnlockedVault, account: Account, *, revision: int, dirty: bool
    ) -> AccountRow:
        payload = canonical_json(
            {
                "v": ACCOUNT_PAYLOAD_VERSION,
                "title": account.title,
                "username": account.username,
                "password": account.password,
                "url": account.url,
                "notes": account.notes,
                "category": account.category,
                "favorite": account.favorite,
                "created_at": account.created_at,
                "updated_at": account.updated_at,
            }
        )
        nonce = self._nonces.unique_nonce(f"dek:{session.vault_id}")
        sealed = seal(
            session.key,
            payload,
            account_aad(account.id, ACCOUNT_SCHEMA_VERSION),
            nonce=nonce,
        )
        return AccountRow(
            id=account.id,
            ciphertext=sealed.ciphertext,
            nonce=sealed.nonce,
            alg=AEAD_ALG,
            schema_version=ACCOUNT_SCHEMA_VERSION,
            revision=revision,
            dirty=dirty,
            deleted=False,
            created_at=account.created_at,
            updated_at=account.updated_at,
        )

    def _open_account(self, session: UnlockedVault, row: AccountRow) -> Account:
        if row.alg != AEAD_ALG or row.schema_version != ACCOUNT_SCHEMA_VERSION:
            raise VaultCorruptionError(f"Account record {row.id} uses an unsupported format.")
        try:
            plaintext = open_sealed(
                session.key,
                row.nonce,
                row.ciphertext,
                account_aad(row.id, row.schema_version),
            )
            data = json.loads(plaintext.decode("utf-8"))
            if not isinstance(data, dict) or data.get("v") != ACCOUNT_PAYLOAD_VERSION:
                raise ValueError("unsupported account payload")
            return Account(
                id=row.id,
                title=_as_str(data["title"]),
                username=_as_str(data.get("username")),
                password=_as_str(data.get("password")),
                url=_as_str(data.get("url")),
                notes=_as_str(data.get("notes")),
                category=_as_str(data.get("category")) or "Other",
                favorite=bool(data.get("favorite", False)),
                created_at=_as_str(data.get("created_at")) or row.created_at,
                updated_at=_as_str(data.get("updated_at")) or row.updated_at,
            )
        except (DecryptionError, ValueError, KeyError, TypeError, UnicodeDecodeError):
            raise VaultCorruptionError(
                f"Account record {row.id} failed its integrity check."
            ) from None

    # ====================================================== cloud sync support
    # These methods only ever hand ciphertext (and the wrapped key) to the
    # cloud layer. The sync engine lives in ``pvault.cloud`` and calls them.

    def sync_get_setting(self, key: str) -> str | None:
        if key not in SYNC_SETTING_KEYS:
            raise ValueError(f"Unknown sync setting: {key!r}")
        return self._config.get(key)

    def sync_set_setting(self, key: str, value: str) -> None:
        if key not in SYNC_SETTING_KEYS:
            raise ValueError(f"Unknown sync setting: {key!r}")
        if not isinstance(value, str):
            raise ValueError("Sync settings must be text")
        self._config.set(key, value)

    def sync_clear_setting(self, key: str) -> None:
        if key not in SYNC_SETTING_KEYS:
            raise ValueError(f"Unknown sync setting: {key!r}")
        self._config.delete(key)

    # ----------------------------------------------------------- sync secrets
    def _sync_secret_key(self, name: str) -> str:
        key = SYNC_SECRET_CONFIG_KEYS.get(name)
        if key is None:
            raise ValueError(f"Unknown sync secret: {name!r}")
        return key

    def sync_has_secret(self, name: str) -> bool:
        """True when a secret is stored (without decrypting it)."""
        return self._config.get(self._sync_secret_key(name)) is not None

    def sync_set_secret(self, name: str, value: str) -> None:
        """Encrypt ``value`` under the vault DEK and store it in local config.

        Used for the WebDAV app password. The plaintext is never written to the
        database, and each stored secret is bound to its purpose by AAD.
        """
        key = self._sync_secret_key(name)
        if not isinstance(value, str) or not value:
            raise ValueError("Sync secrets must be non-empty text.")
        with self._op_lock:
            session = self._require_session()
            payload = canonical_json({"v": 1, "value": value})
            nonce = self._nonces.unique_nonce(f"dek:{session.vault_id}")
            sealed = seal(session.key, payload, sync_secret_aad(name), nonce=nonce)
            envelope = canonical_json(
                {
                    "v": 1,
                    "alg": AEAD_ALG,
                    "nonce": b64e(nonce),
                    "ciphertext": b64e(sealed.ciphertext),
                }
            ).decode("utf-8")
            self._config.set(key, envelope)
            self._touch_unlocked(session)

    def sync_get_secret(self, name: str) -> str | None:
        """Decrypt a stored sync secret. ``None`` when nothing is stored."""
        key = self._sync_secret_key(name)
        raw = self._config.get(key)
        if raw is None:
            return None
        with self._op_lock:
            session = self._require_session()
            try:
                data = json.loads(raw)
                if (
                    not isinstance(data, dict)
                    or data.get("v") != 1
                    or data.get("alg") != AEAD_ALG
                ):
                    raise ValueError("unsupported secret envelope")
                plaintext = open_sealed(
                    session.key,
                    b64d(data["nonce"]),
                    b64d(data["ciphertext"]),
                    sync_secret_aad(name),
                )
                payload = json.loads(plaintext.decode("utf-8"))
                if not isinstance(payload, dict) or payload.get("v") != 1:
                    raise ValueError("unsupported secret payload")
                value = payload["value"]
                if not isinstance(value, str) or not value:
                    raise ValueError("empty secret")
                return value
            except (ValueError, KeyError, TypeError, DecryptionError, UnicodeDecodeError):
                raise VaultCorruptionError(
                    "The stored sync credentials could not be decrypted."
                ) from None

    def sync_clear_secret(self, name: str) -> None:
        self._config.delete(self._sync_secret_key(name))

    def sync_reset_baselines(self) -> None:
        """Forget per-record remote baselines after switching sync targets.

        Every record is marked dirty with an empty baseline. The next sync then
        merges by content: records that are identical on both sides converge, and
        records that differ keep both versions (the remote one as a conflict copy).
        """
        with self._op_lock:
            session = self._require_session()
            with self._db.transaction():
                self._db.execute(
                    "UPDATE accounts SET dirty = 1, base_revision = 0, base_digest = ''"
                )
            self._touch_unlocked(session)

    def sync_state(self) -> SyncLocalState:
        """Return everything the sync engine needs: ciphertext rows and the wrapper."""
        with self._op_lock:
            session = self._require_session()
            wrapper = self._wrappers.get_active()
            if wrapper is None:
                raise VaultCorruptionError("The vault key wrapper is missing.")
            configured_id = self._config.get(CFG_VAULT_ID)
            if wrapper.vault_id != session.vault_id or configured_id != session.vault_id:
                raise VaultCorruptionError(
                    "The vault identifier does not match the open session."
                )
            return SyncLocalState(
                vault_id=session.vault_id,
                wrapper=wrapper,
                wrapper_version=wrapper.version,
                records=tuple(self._accounts.list_all()),
            )

    def sync_open_remote(
        self,
        *,
        record_id: str,
        ciphertext: bytes,
        nonce: bytes,
        alg: str,
        schema_version: int,
    ) -> Account:
        """Authenticate and decrypt one remote record without storing it.

        Raises :class:`VaultCorruptionError` when the ciphertext, nonce, AAD,
        algorithm or payload fail validation (tampered or misdirected data).
        """
        with self._op_lock:
            session = self._require_session()
            row = AccountRow(
                id=record_id,
                ciphertext=bytes(ciphertext),
                nonce=bytes(nonce),
                alg=alg,
                schema_version=schema_version,
                revision=1,
                dirty=False,
                deleted=False,
                created_at="",
                updated_at="",
            )
            return self._open_account(session, row)

    def sync_prepare_conflict_copy(self, source: Account) -> AccountRow:
        """Seal a decrypted remote account as a new, not-yet-stored record.

        Used when both sides changed: the local version keeps the original
        record ID and the other side's version is kept under a new ID with a
        "(conflict copy)" title, so no edit is silently lost. The row is only
        written to the local database by :meth:`sync_commit_sync_result` after
        the upload succeeded, so a failed upload never leaves stray copies.
        """
        with self._op_lock:
            session = self._require_session()
            suffix = " (conflict copy)"
            base = (source.title or "Untitled").strip() or "Untitled"
            if len(base) + len(suffix) > validators.TITLE_MAX:
                base = base[: validators.TITLE_MAX - len(suffix)].rstrip() or "Untitled"
            draft = AccountDraft(
                title=base + suffix,
                username=source.username,
                password=source.password,
                url=source.url,
                notes=source.notes,
                category=source.category,
                favorite=source.favorite,
            )
            clean = validators.validate_account_draft(draft)
            now = utc_now_iso(self._wall_clock())
            account = Account(
                id=uuid.uuid4().hex,
                title=clean.title,
                username=clean.username,
                password=clean.password,
                url=clean.url,
                notes=clean.notes,
                category=clean.category,
                favorite=clean.favorite,
                created_at=now,
                updated_at=now,
            )
            return self._seal_account(session, account, revision=1, dirty=True)

    def sync_commit_sync_result(
        self,
        *,
        copies: Iterable[AccountRow] = (),
        marks: Iterable[SyncMark] = (),
    ) -> None:
        """Store new conflict copies and remote baselines in one transaction."""
        with self._op_lock:
            session = self._require_session()
            with self._db.transaction():
                for row in copies:
                    self._accounts.upsert(row)
                for mark in marks:
                    self._accounts.mark_synced(
                        mark.record_id,
                        expected_revision=mark.expected_revision,
                        remote_revision=mark.remote_revision,
                        digest=mark.digest,
                    )
            self._touch_unlocked(session)

    def sync_pull_record(
        self, remote_row: AccountRow, *, expected_local: AccountRow | None
    ) -> bool:
        """Store a validated remote record locally.

        The local row is only replaced when it is still exactly in the state
        the sync engine observed (``expected_local``; ``None`` means "no local
        row"). If the user changed it in the meantime the pull is skipped and
        the next sync resolves it. Returns True when the row was applied.
        """
        with self._op_lock:
            session = self._require_session()
            if not remote_row.deleted:
                # Never store a remote record that does not authenticate.
                self._open_account(session, remote_row)
            with self._db.transaction():
                current = self._accounts.get(remote_row.id)
                if expected_local is None:
                    if current is not None:
                        return False
                else:
                    if current is None or (
                        current.revision != expected_local.revision
                        or current.dirty != expected_local.dirty
                        or current.deleted != expected_local.deleted
                        or current.base_revision != expected_local.base_revision
                        or current.base_digest != expected_local.base_digest
                        or current.ciphertext != expected_local.ciphertext
                        or current.nonce != expected_local.nonce
                    ):
                        return False
                self._accounts.upsert(remote_row)
                session.corrupted_ids.discard(remote_row.id)
            self._touch_unlocked(session)
            return True

    def sync_mark_synced(self, marks: Iterable[SyncMark]) -> None:
        """Record remote baselines after rows were written to (or matched) the sheet."""
        with self._op_lock:
            session = self._require_session()
            with self._db.transaction():
                for mark in marks:
                    self._accounts.mark_synced(
                        mark.record_id,
                        expected_revision=mark.expected_revision,
                        remote_revision=mark.remote_revision,
                        digest=mark.digest,
                    )
            self._touch_unlocked(session)

    def sync_install_remote_wrapper(self, wrapper: KeyWrapper) -> None:
        """Adopt a newer key wrapper issued by another device.

        A master-password change on another device creates wrapper version N+1
        that wraps the same DEK. Installing it here makes the new master
        password authoritative on this device too. The open session (and every
        account record) is unaffected because the DEK does not change.
        Downgrades and replacements with the same version are refused.
        """
        with self._op_lock:
            session = self._require_session()
            if wrapper.vault_id != session.vault_id:
                raise VaultCorruptionError(
                    "The remote key wrapper belongs to a different vault."
                )
            current = self._wrappers.get_active()
            if current is None:
                raise VaultCorruptionError("The vault key wrapper is missing.")
            if wrapper.version == current.version and canonical_json(
                wrapper.to_dict()
            ) == canonical_json(current.to_dict()):
                return  # identical wrapper: nothing to do
            if wrapper.version <= current.version:
                raise VaultCorruptionError(
                    "The remote key wrapper is not newer than the local one."
                )
            with self._db.transaction():
                self._wrappers.replace_active(wrapper)
                self._config.set(CFG_WRAPPER_VERSION, str(wrapper.version))
            session.wrapper_version = wrapper.version
            self._touch_unlocked(session)

    def sync_restore_vault(
        self,
        *,
        vault_id: str,
        wrapper: KeyWrapper,
        records: Iterable[AccountRow],
        remote_key: str,
        synced_at: str,
    ) -> int:
        """Install a downloaded vault on a device that has none yet.

        Only ciphertext is written: the vault stays locked and the user must
        unlock it with the master password (verified against ``wrapper``).
        Tombstones from the file are skipped. Returns the number of active
        records restored.
        """
        if not isinstance(vault_id, str) or not vault_id:
            raise ValueError("vault_id is required")
        if wrapper.vault_id != vault_id:
            raise ValueError("The key wrapper does not belong to this vault.")
        if not isinstance(remote_key, str) or not remote_key:
            raise ValueError("remote_key is required")
        rows = [row for row in records if not row.deleted]
        with self._op_lock:
            if self.is_initialized():
                raise VaultAlreadyExistsError("A vault already exists on this device.")
            with self._db.transaction():
                self._config.set(CFG_VAULT_ID, vault_id)
                self._config.set(CFG_WRAPPER_VERSION, str(wrapper.version))
                self._config.set(CFG_SYNC_REMOTE_KEY, remote_key)
                self._config.set(CFG_SYNC_LAST_AT, synced_at)
                self._wrappers.replace_active(wrapper)
                for row in rows:
                    self._accounts.upsert(row)
            return len(rows)

    # ============================================================ auto-lock
    def touch(self) -> None:
        """Record user activity (no-op while locked)."""
        session = self._session
        if session is not None and not session.locked:
            session.touch(self._monotonic())

    def _touch_unlocked(self, session: UnlockedVault) -> None:
        session.touch(self._monotonic())

    @property
    def auto_lock_seconds(self) -> int:
        return self._config.get_int(CFG_AUTO_LOCK_SECONDS, DEFAULT_AUTO_LOCK_SECONDS)

    def set_auto_lock_seconds(self, seconds: int) -> None:
        with self._op_lock:
            session = self._require_session()
            if isinstance(seconds, bool) or not isinstance(seconds, int):
                raise ValidationError({"auto_lock": "Auto-lock timeout must be a whole number of seconds."})
            if not 0 <= seconds <= MAX_AUTO_LOCK_SECONDS:
                raise ValidationError({"auto_lock": "Auto-lock timeout is out of range."})
            self._config.set(CFG_AUTO_LOCK_SECONDS, str(seconds))
            self._touch_unlocked(session)

    def check_auto_lock(self) -> bool:
        """Lock the vault if it has been idle longer than the configured timeout.

        Returns True when this call locked the vault.
        """
        with self._op_lock:
            session = self._session
            if session is None or session.locked:
                return False
            timeout = self.auto_lock_seconds
            if timeout > 0 and session.is_idle_for(self._monotonic(), timeout):
                self.lock()
                return True
            return False

    # ============================================================= preferences
    @property
    def theme_mode(self) -> str:
        value = self._config.get(CFG_THEME_MODE, DEFAULT_THEME_MODE)
        return value if value in THEME_MODES else DEFAULT_THEME_MODE

    def set_theme_mode(self, mode: str) -> None:
        if mode not in THEME_MODES:
            raise ValidationError({"theme": "Unknown theme mode."})
        self._config.set(CFG_THEME_MODE, mode)

    # ================================================================== debug
    def __repr__(self) -> str:  # never include key material or password data
        return (
            f"VaultService(initialized={self.is_initialized()!r}, "
            f"locked={self.is_locked!r})"
        )


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""
