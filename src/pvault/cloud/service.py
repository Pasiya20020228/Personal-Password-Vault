"""CloudService — application-facing orchestration for encrypted vault file sync.

The UI talks only to this class (plus the models in :mod:`pvault.cloud.models`).
A sync target is either:

* a local JSON vault file, typically inside a folder synced by OneDrive, Google
  Drive, Dropbox or a network share, or
* the same JSON vault file on an HTTPS WebDAV server, which works identically on
  Windows and Android.

No Google OAuth client or developer project is involved. The vault file holds
only ciphertext and public key-wrapper data; WebDAV credentials are stored
encrypted under the vault DEK. :class:`SyncEngine` runs in a worker thread and
handles new-device restore before any master password is known.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from pvault import __version__
from pvault.cloud.errors import (
    CloudConfigError,
    CloudError,
    SyncError,
    SyncSchemaError,
    SyncTamperError,
)
from pvault.cloud.models import (
    CONFIG_HEADER,
    CONFIG_KEY_WRAPPER,
    CONFIG_SCHEMA_VERSION,
    CONFIG_VAULT_ID,
    CONFIG_WRAPPER_VERSION,
    RANGE_CONFIG,
    RANGE_RECORDS,
    RECORDS_HEADER,
    REMOTE_SCHEMA_VERSION,
    SYNC_HEADER,
    TAB_CONFIG,
    TAB_RECORDS,
    TAB_SYNC,
    VAULT_FILE_TITLE,
    CloudStatus,
    RemoteFileInfo,
    RemoteRecord,
    RemoteVaultPreview,
    RestoreOutcome,
    SyncResult,
)
from pvault.cloud.stores import (
    LocalFileStore,
    VaultFileStore,
    WebDavStore,
    normalize_webdav_url,
)
from pvault.cloud.sync import (
    CONFLICT_COPY_SUFFIX,
    DEFAULT_DEVICE_NAME,
    MAX_DEVICE_NAME_LENGTH,
    SyncEngine,
    _local_row_from_remote,
    parse_config_rows,
    parse_remote_records,
    record_row_values,
    verify_layout,
)
from pvault.cloud.vault_file import (
    MemoryStore,
    VaultDocument,
    VaultFileGateway,
    fresh_tabs,
)
from pvault.core.errors import VaultCorruptionError, VaultLockedError
from pvault.core.vault import (
    CFG_SYNC_DEVICE_ID,
    CFG_SYNC_DEVICE_NAME,
    CFG_SYNC_FILE_PATH,
    CFG_SYNC_KIND,
    CFG_SYNC_LAST_AT,
    CFG_SYNC_REMOTE_KEY,
    CFG_SYNC_WEBDAV_URL,
    CFG_SYNC_WEBDAV_USERNAME,
    SYNC_SECRET_WEBDAV_PASSWORD,
    VaultService,
)
from pvault.security.encoding import canonical_json, utc_now_iso
from pvault.security.key_wrappers import KeyWrapper

TARGET_KIND_FILE = "file"
TARGET_KIND_WEBDAV = "webdav"

_REQUIRED_CONFIG_KEYS = (
    CONFIG_VAULT_ID,
    CONFIG_SCHEMA_VERSION,
    CONFIG_KEY_WRAPPER,
    CONFIG_WRAPPER_VERSION,
)

_RESTORE_ALREADY_INITIALIZED = (
    "A vault already exists on this device. Unlock it and open Sync & Backup instead."
)


class CloudService:
    """High-level sync operations used by the Sync & Backup and restore screens."""

    def __init__(
        self,
        service: VaultService,
        *,
        store_factory: Callable[[dict[str, Any]], VaultFileStore] | None = None,
        http_session_factory: Callable[[], Any] | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        max_attempts: int = 3,
        backoff_base: float = 0.4,
        max_backoff: float = 4.0,
    ) -> None:
        self._service = service
        self._store_factory = store_factory
        self._http_session_factory = http_session_factory
        self._clock = clock
        self._sleep = sleep
        self._max_attempts = max_attempts
        self._backoff_base = backoff_base
        self._max_backoff = max_backoff
        # A WebDAV app password typed on the restore screen is kept in memory
        # only until the restored vault is unlocked; then it is stored encrypted.
        self._pending_webdav: tuple[str, str, str] | None = None

    # ------------------------------------------------------------- factories
    def _make_store(self, params: dict[str, Any]) -> VaultFileStore:
        if self._store_factory is not None:
            return self._store_factory(dict(params))
        kind = params.get("kind")
        if kind == TARGET_KIND_FILE:
            return LocalFileStore(params["path"])
        if kind == TARGET_KIND_WEBDAV:
            session = (
                self._http_session_factory() if self._http_session_factory is not None else None
            )
            return WebDavStore(
                params["url"],
                params["username"],
                params["password"],
                http_session=session,
                max_attempts=self._max_attempts,
                backoff_base=self._backoff_base,
                max_backoff=self._max_backoff,
                sleep=self._sleep,
            )
        raise CloudConfigError("Unknown sync target type.")

    @staticmethod
    def _close_store(store: Any) -> None:
        close = getattr(store, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    def _run_with_gateway(self, params: dict[str, Any], work: Callable[[VaultFileGateway], Any]) -> Any:
        store = self._make_store(params)
        try:
            return work(VaultFileGateway(store))
        finally:
            self._close_store(store)

    # --------------------------------------------------------------- settings
    def _setting(self, key: str) -> str | None:
        try:
            return self._service.sync_get_setting(key)
        except Exception:
            return None

    def _persist_pending_webdav(self) -> None:
        pending = self._pending_webdav
        if pending is None:
            return
        url, username, password = pending
        try:
            if self._service.is_locked or not self._service.is_initialized():
                return
            if (
                self._service.sync_get_setting(CFG_SYNC_WEBDAV_URL) != url
                or self._service.sync_get_setting(CFG_SYNC_WEBDAV_USERNAME) != username
            ):
                self._pending_webdav = None
                return
            if not self._service.sync_has_secret(SYNC_SECRET_WEBDAV_PASSWORD):
                self._service.sync_set_secret(SYNC_SECRET_WEBDAV_PASSWORD, password)
            self._pending_webdav = None
        except (VaultLockedError, VaultCorruptionError, ValueError, CloudError):
            return
        except Exception:
            return

    def status(self) -> CloudStatus:
        """Return a non-secret snapshot for the UI (never raises)."""
        self._persist_pending_webdav()
        try:
            has_password = self._service.sync_has_secret(SYNC_SECRET_WEBDAV_PASSWORD)
        except Exception:
            has_password = False
        return CloudStatus(
            target_kind=self._setting(CFG_SYNC_KIND),
            file_path=self._setting(CFG_SYNC_FILE_PATH) or "",
            webdav_url=self._setting(CFG_SYNC_WEBDAV_URL) or "",
            webdav_username=self._setting(CFG_SYNC_WEBDAV_USERNAME) or "",
            has_webdav_password=has_password,
            last_sync_at=self._setting(CFG_SYNC_LAST_AT),
            device_name=self._setting(CFG_SYNC_DEVICE_NAME) or "",
        )

    def set_device_name(self, name: str) -> None:
        if not isinstance(name, str):
            raise CloudConfigError("Device name must be text.")
        clean = " ".join(name.split())
        if len(clean) > MAX_DEVICE_NAME_LENGTH:
            raise CloudConfigError(
                f"Device name must be {MAX_DEVICE_NAME_LENGTH} characters or fewer."
            )
        if clean:
            self._service.sync_set_setting(CFG_SYNC_DEVICE_NAME, clean)
        else:
            self._service.sync_clear_setting(CFG_SYNC_DEVICE_NAME)

    def _note_target_change(self, new_key: str) -> None:
        """Remember the linked target; reset baselines when it changes.

        Per-record sync baselines belong to one vault file. Switching to another
        target resets them so the next sync merges by content (identical records
        converge, differing ones keep a conflict copy) instead of treating the
        new file as if it were the old one.
        """
        current = self._service.sync_get_setting(CFG_SYNC_REMOTE_KEY)
        if current == new_key:
            return
        if current is not None:
            self._service.sync_reset_baselines()
        if self._service.sync_get_setting(CFG_SYNC_LAST_AT) is not None:
            self._service.sync_clear_setting(CFG_SYNC_LAST_AT)
        self._service.sync_set_setting(CFG_SYNC_REMOTE_KEY, new_key)

    # ------------------------------------------------------------- file target
    @staticmethod
    def _resolve_file_path(path: str) -> Path:
        if not isinstance(path, str) or not path.strip():
            raise CloudConfigError("Enter the path of the encrypted vault file.")
        raw = path.strip().strip('"')
        if not raw:
            raise CloudConfigError("Enter the path of the encrypted vault file.")
        try:
            candidate = Path(raw).expanduser()
            if not candidate.is_absolute():
                candidate = Path.home() / candidate
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            raise CloudConfigError("That file path is not valid.") from None
        if resolved.exists() and not resolved.is_file():
            raise CloudConfigError(
                "That path is a folder. Choose a file name for the encrypted vault file, "
                f"for example {resolved / 'PersonalVault.vault.json'}."
            )
        if not resolved.parent.is_dir():
            raise CloudConfigError(
                f"The folder for the vault file does not exist: {resolved.parent}"
            )
        return resolved

    def save_file_target(self, path: str) -> CloudStatus:
        """Use a local JSON vault file (for example in a cloud-synced folder)."""
        resolved = self._resolve_file_path(path)
        key = str(resolved)
        self._note_target_change(key)
        self._service.sync_set_setting(CFG_SYNC_KIND, TARGET_KIND_FILE)
        self._service.sync_set_setting(CFG_SYNC_FILE_PATH, key)
        return self.status()

    # ------------------------------------------------------------ WebDAV target
    def save_webdav_target(self, url: str, username: str, password: str) -> CloudStatus:
        """Use a JSON vault file on an HTTPS WebDAV server."""
        normalized = normalize_webdav_url(url)
        if not isinstance(username, str) or not username.strip():
            raise CloudConfigError("Enter the WebDAV username.")
        clean_user = username.strip()
        if len(clean_user) > 200:
            raise CloudConfigError("The WebDAV username is too long.")
        if not isinstance(password, str):
            raise CloudConfigError("Enter the WebDAV app password.")
        has_saved = self._service.sync_has_secret(SYNC_SECRET_WEBDAV_PASSWORD)
        same_user = (self._service.sync_get_setting(CFG_SYNC_WEBDAV_USERNAME) or "") == clean_user
        if not password:
            if not (has_saved and same_user):
                raise CloudConfigError("Enter the WebDAV app password.")
        else:
            if len(password) > 1024:
                raise CloudConfigError("The WebDAV app password is too long.")
            self._service.sync_set_secret(SYNC_SECRET_WEBDAV_PASSWORD, password)
        self._pending_webdav = None
        self._note_target_change(normalized)
        self._service.sync_set_setting(CFG_SYNC_KIND, TARGET_KIND_WEBDAV)
        self._service.sync_set_setting(CFG_SYNC_WEBDAV_URL, normalized)
        self._service.sync_set_setting(CFG_SYNC_WEBDAV_USERNAME, clean_user)
        return self.status()

    def _webdav_password(self) -> str:
        saved = self._service.sync_has_secret(SYNC_SECRET_WEBDAV_PASSWORD)
        pending = self._pending_webdav
        if pending is not None:
            url = self._service.sync_get_setting(CFG_SYNC_WEBDAV_URL) or ""
            username = self._service.sync_get_setting(CFG_SYNC_WEBDAV_USERNAME) or ""
            if pending[0] == url and pending[1] == username:
                if not saved:
                    self._persist_pending_webdav()
                    saved = self._service.sync_has_secret(SYNC_SECRET_WEBDAV_PASSWORD)
                if not saved:
                    return pending[2]
        if not saved:
            raise CloudConfigError(
                "Enter your WebDAV app password and save the WebDAV settings first."
            )
        try:
            password = self._service.sync_get_secret(SYNC_SECRET_WEBDAV_PASSWORD)
        except VaultCorruptionError:
            raise CloudConfigError(
                "The saved WebDAV password could not be read. Enter it again and save the "
                "WebDAV settings."
            ) from None
        if not password:
            raise CloudConfigError(
                "Enter your WebDAV app password and save the WebDAV settings first."
            )
        return password

    def remove_target(self) -> CloudStatus:
        """Stop syncing on this device and forget saved sync settings.

        The vault file itself (local or on WebDAV) is never deleted, and the
        local vault is untouched. Baselines are reset so a later target merges
        by content.
        """
        if not self._service.is_locked:
            self._service.sync_reset_baselines()
        for key in (
            CFG_SYNC_KIND,
            CFG_SYNC_FILE_PATH,
            CFG_SYNC_WEBDAV_URL,
            CFG_SYNC_WEBDAV_USERNAME,
            CFG_SYNC_REMOTE_KEY,
            CFG_SYNC_LAST_AT,
        ):
            self._service.sync_clear_setting(key)
        self._service.sync_clear_secret(SYNC_SECRET_WEBDAV_PASSWORD)
        self._pending_webdav = None
        return self.status()

    # ------------------------------------------------------------------- sync
    def _current_params(self) -> tuple[dict[str, Any], str]:
        kind = self._service.sync_get_setting(CFG_SYNC_KIND)
        if kind == TARGET_KIND_FILE:
            resolved = self._resolve_file_path(
                self._service.sync_get_setting(CFG_SYNC_FILE_PATH) or ""
            )
            target = str(resolved)
            return {"kind": TARGET_KIND_FILE, "path": target}, target
        if kind == TARGET_KIND_WEBDAV:
            url = self._service.sync_get_setting(CFG_SYNC_WEBDAV_URL) or ""
            username = self._service.sync_get_setting(CFG_SYNC_WEBDAV_USERNAME) or ""
            if not url or not username:
                raise CloudConfigError(
                    "Enter your WebDAV address, username and app password first."
                )
            normalized = normalize_webdav_url(url)
            password = self._webdav_password()
            return (
                {
                    "kind": TARGET_KIND_WEBDAV,
                    "url": normalized,
                    "username": username,
                    "password": password,
                },
                normalized,
            )
        raise CloudConfigError("Choose an encrypted vault file or WebDAV sync first.")

    def sync_now(self) -> SyncResult:
        """Create the vault file if needed, or merge local and remote changes."""
        params, target = self._current_params()

        def work(gateway: VaultFileGateway) -> SyncResult:
            engine = SyncEngine(self._service, gateway, clock=self._clock)
            return engine.sync(target)

        return self._run_with_gateway(params, work)

    # ------------------------------------------------------------- export copy
    def _device_id(self) -> str:
        existing = self._service.sync_get_setting(CFG_SYNC_DEVICE_ID)
        if isinstance(existing, str) and existing.strip():
            return existing.strip()
        new_id = uuid.uuid4().hex
        self._service.sync_set_setting(CFG_SYNC_DEVICE_ID, new_id)
        return new_id

    def _device_name(self) -> str:
        raw = self._service.sync_get_setting(CFG_SYNC_DEVICE_NAME) or ""
        name = raw.strip() or DEFAULT_DEVICE_NAME
        return name[:MAX_DEVICE_NAME_LENGTH]

    def export_bytes(self) -> bytes:
        """Build an encrypted vault file snapshot of this device.

        This does not change any sync baseline and does not read or write a
        remote file: it is a portable backup / transfer copy of the vault.
        """
        state = self._service.sync_state()  # requires an unlocked vault
        synced_at = utc_now_iso(self._clock())
        device_id = self._device_id()
        device_name = self._device_name()
        wrapper_text = canonical_json(state.wrapper.to_dict()).decode("utf-8")
        tabs = fresh_tabs()
        tabs[TAB_CONFIG] = [
            list(CONFIG_HEADER),
            [CONFIG_VAULT_ID, state.vault_id, synced_at],
            [CONFIG_SCHEMA_VERSION, str(REMOTE_SCHEMA_VERSION), synced_at],
            [CONFIG_KEY_WRAPPER, wrapper_text, synced_at],
            [CONFIG_WRAPPER_VERSION, str(state.wrapper.version), synced_at],
        ]
        record_rows: list[list[str]] = [list(RECORDS_HEADER)]
        for row in state.records:
            record_rows.append(
                record_row_values(
                    row, revision=max(int(row.revision), 1), device_id=device_id
                )
            )
        tabs[TAB_RECORDS] = record_rows
        tabs[TAB_SYNC] = [
            list(SYNC_HEADER),
            [
                device_id,
                device_name,
                synced_at,
                __version__,
                str(REMOTE_SCHEMA_VERSION),
            ],
        ]
        return VaultDocument(title=VAULT_FILE_TITLE, tabs=tabs).to_bytes()

    # -------------------------------------------------------- new-device restore
    def _fetch_remote_vault(
        self, gateway: VaultFileGateway, target: str
    ) -> tuple[RemoteFileInfo, str, KeyWrapper, dict[str, RemoteRecord]]:
        info = gateway.get_info(target)
        verify_layout(gateway, target, info)
        config = parse_config_rows(gateway.read_values(target, RANGE_CONFIG))
        if not any(key in config for key in _REQUIRED_CONFIG_KEYS):
            raise SyncSchemaError(
                "This vault file has not been initialised yet. Sync a vault to it from "
                "another device first."
            )
        if any(key not in config for key in _REQUIRED_CONFIG_KEYS):
            raise SyncSchemaError(
                "The VaultConfig section of this vault file is incomplete, so it "
                "cannot be restored."
            )
        vault_id = config[CONFIG_VAULT_ID][0].strip()
        if not vault_id:
            raise SyncSchemaError("The VaultConfig section has no vault identifier.")
        if config[CONFIG_SCHEMA_VERSION][0].strip() != str(REMOTE_SCHEMA_VERSION):
            raise SyncSchemaError(
                "This vault file uses a different sync format than this version of "
                "Personal Vault can read."
            )
        try:
            wrapper = KeyWrapper.from_dict(json.loads(config[CONFIG_KEY_WRAPPER][0]))
        except (ValueError, TypeError, json.JSONDecodeError):
            raise SyncTamperError(
                "The key wrapper in the vault file is invalid or has been tampered with."
            ) from None
        version_text = config[CONFIG_WRAPPER_VERSION][0].strip()
        if (
            not re.fullmatch(r"[0-9]{1,9}", version_text)
            or int(version_text) != wrapper.version
            or wrapper.vault_id != vault_id
        ):
            raise SyncTamperError(
                "The key wrapper in the vault file is inconsistent with its metadata."
            )
        records_rows = gateway.read_values(target, RANGE_RECORDS)
        remote = parse_remote_records(records_rows[1:] if records_rows else [])
        return info, vault_id, wrapper, remote

    def _fetch_existing(
        self, params: dict[str, Any], target: str, missing_message: str
    ) -> tuple[RemoteFileInfo, str, KeyWrapper, dict[str, RemoteRecord]]:
        def work(gateway: VaultFileGateway):
            gateway.load()
            if not gateway.exists:
                raise CloudConfigError(missing_message)
            return self._fetch_remote_vault(gateway, target)

        return self._run_with_gateway(params, work)

    @staticmethod
    def _preview_from(
        target: str,
        vault_id: str,
        wrapper: KeyWrapper,
        remote: dict[str, RemoteRecord],
    ) -> RemoteVaultPreview:
        active = sum(1 for record in remote.values() if not record.deleted)
        return RemoteVaultPreview(
            source=target,
            vault_id=vault_id,
            wrapper_version=wrapper.version,
            active_records=active,
            total_records=len(remote),
        )

    @staticmethod
    def _ensure_uninitialized(service: VaultService) -> None:
        if service.is_initialized():
            raise SyncError(_RESTORE_ALREADY_INITIALIZED)

    @staticmethod
    def _restore_params_from_webdav(
        url: str, username: str, password: str
    ) -> dict[str, Any]:
        normalized = normalize_webdav_url(url)
        if not isinstance(username, str) or not username.strip():
            raise CloudConfigError("Enter the WebDAV username.")
        if not isinstance(password, str) or not password:
            raise CloudConfigError("Enter the WebDAV app password.")
        return {
            "kind": TARGET_KIND_WEBDAV,
            "url": normalized,
            "username": username.strip(),
            "password": password,
        }

    # ---- previews
    def restore_preview_file(self, path: str) -> RemoteVaultPreview:
        """Inspect a local vault file before restoring it onto this device."""
        resolved = self._resolve_file_path(path)
        target = str(resolved)
        params = {"kind": TARGET_KIND_FILE, "path": target}
        _, vault_id, wrapper, remote = self._fetch_existing(
            params, target, "No vault file exists at that path."
        )
        return self._preview_from(target, vault_id, wrapper, remote)

    def restore_preview_webdav(
        self, url: str, username: str, password: str
    ) -> RemoteVaultPreview:
        """Inspect a WebDAV vault file before restoring it onto this device."""
        params = self._restore_params_from_webdav(url, username, password)
        _, vault_id, wrapper, remote = self._fetch_existing(
            params,
            params["url"],
            "No vault file was found at that WebDAV address.",
        )
        return self._preview_from(params["url"], vault_id, wrapper, remote)

    def restore_preview_bytes(
        self, data: bytes, label: str = "Selected file"
    ) -> RemoteVaultPreview:
        """Inspect vault file bytes (for example from a mobile file picker)."""
        if not isinstance(data, (bytes, bytearray)):
            raise SyncSchemaError("The vault file could not be read.")
        target = label.strip() if isinstance(label, str) and label.strip() else "Selected file"
        gateway = VaultFileGateway(MemoryStore(data))
        gateway.load()
        _, vault_id, wrapper, remote = self._fetch_remote_vault(gateway, target)
        return self._preview_from(target, vault_id, wrapper, remote)

    # ---- restore
    def _finish_restore(
        self,
        *,
        vault_id: str,
        wrapper: KeyWrapper,
        remote: dict[str, RemoteRecord],
        target: str,
        target_params: dict[str, Any] | None,
    ) -> RestoreOutcome:
        synced_at = utc_now_iso(self._clock())
        rows = [
            _local_row_from_remote(record, None, fallback_time=synced_at)
            for record in remote.values()
            if not record.deleted
        ]
        restored = self._service.sync_restore_vault(
            vault_id=vault_id,
            wrapper=wrapper,
            records=rows,
            remote_key=target,
            synced_at=synced_at,
        )
        if target_params is not None:
            kind = target_params["kind"]
            if kind == TARGET_KIND_FILE:
                self._service.sync_set_setting(CFG_SYNC_KIND, TARGET_KIND_FILE)
                self._service.sync_set_setting(CFG_SYNC_FILE_PATH, target_params["path"])
            else:
                self._service.sync_set_setting(CFG_SYNC_KIND, TARGET_KIND_WEBDAV)
                self._service.sync_set_setting(CFG_SYNC_WEBDAV_URL, target_params["url"])
                self._service.sync_set_setting(
                    CFG_SYNC_WEBDAV_USERNAME, target_params["username"]
                )
                self._pending_webdav = (
                    target_params["url"],
                    target_params["username"],
                    target_params["password"],
                )
        return RestoreOutcome(
            vault_id=vault_id,
            wrapper_version=wrapper.version,
            restored_records=restored,
            source=target,
            synced_at=synced_at,
        )

    def restore_vault_file(self, path: str) -> RestoreOutcome:
        """Restore a local vault file onto a device that has no vault yet."""
        self._ensure_uninitialized(self._service)
        resolved = self._resolve_file_path(path)
        target = str(resolved)
        params = {"kind": TARGET_KIND_FILE, "path": target}
        _, vault_id, wrapper, remote = self._fetch_existing(
            params, target, "No vault file exists at that path."
        )
        return self._finish_restore(
            vault_id=vault_id,
            wrapper=wrapper,
            remote=remote,
            target=target,
            target_params=params,
        )

    def restore_vault_webdav(
        self, url: str, username: str, password: str
    ) -> RestoreOutcome:
        """Restore a WebDAV vault file onto a device that has no vault yet."""
        self._ensure_uninitialized(self._service)
        params = self._restore_params_from_webdav(url, username, password)
        _, vault_id, wrapper, remote = self._fetch_existing(
            params,
            params["url"],
            "No vault file was found at that WebDAV address.",
        )
        return self._finish_restore(
            vault_id=vault_id,
            wrapper=wrapper,
            remote=remote,
            target=params["url"],
            target_params=params,
        )

    def restore_vault_bytes(
        self, data: bytes, label: str = "Selected file"
    ) -> RestoreOutcome:
        """Restore vault file bytes onto a device that has no vault yet."""
        self._ensure_uninitialized(self._service)
        if not isinstance(data, (bytes, bytearray)):
            raise SyncSchemaError("The vault file could not be read.")
        target = label.strip() if isinstance(label, str) and label.strip() else "Selected file"
        gateway = VaultFileGateway(MemoryStore(data))
        gateway.load()
        _, vault_id, wrapper, remote = self._fetch_remote_vault(gateway, target)
        return self._finish_restore(
            vault_id=vault_id,
            wrapper=wrapper,
            remote=remote,
            target=target,
            target_params=None,
        )
