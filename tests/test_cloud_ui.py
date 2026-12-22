"""Sync & Backup UI tests for file/WebDAV targets and new-device restore.

The real App, VaultService, CloudService and SyncEngine run. Storage is local
or fake in-memory in these tests; no network access is used.
"""

from __future__ import annotations

from pathlib import Path

import msgpack
import pytest
from flet.controls.base_control import BaseControl
from flet.messaging.protocol import configure_encode_object_for_msgpack

from cloud_fakes import MovingClock
from conftest import TEST_KDF, make_master_password, make_secret
from pvault.cloud.models import VAULT_FILE_NAME
from pvault.cloud.service import CloudService
from pvault.cloud.stores import LocalFileStore
from pvault.core.models import AccountDraft
from pvault.core.vault import VaultService
from pvault.database.database import Database
from pvault.ui.app import App
from pvault.ui.views.auth import LoginView, SetupView
from pvault.ui.views.backup import BackupView
from pvault.ui.views.cloud import CloudRestoreView, CloudSyncView
from pvault.ui.views.dashboard import DashboardView
from pvault.ui.views.settings import SettingsView
from ui_fakes import FakePage, all_text, click, find_key, has_key


class Device:
    """One simulated device: database + VaultService + CloudService + App."""

    def __init__(
        self,
        tmp_path: Path,
        name: str,
        *,
        initialized: bool = True,
        unlocked: bool = True,
        password: str | None = None,
    ) -> None:
        directory = tmp_path / name
        directory.mkdir(parents=True, exist_ok=True)
        database = Database(directory / "vault.db")
        database.migrate()
        self.directory = directory
        self.database = database
        self.service = VaultService(database, kdf_params=TEST_KDF, wall_clock=MovingClock())
        self.password = password
        if initialized:
            self.password = password or make_master_password()
            self.service.create_vault(self.password)
            if unlocked:
                self.service.unlock(self.password)
        self.page = FakePage(width=1200)
        self.cloud = CloudService(
            self.service,
            store_factory=lambda params: LocalFileStore(params["path"]),
            clock=MovingClock(),
        )
        self.app = App(
            self.page,
            service=self.service,
            db_path=database.path,
            cloud=self.cloud,
            auto_lock_tick=False,
        )
        self.app.start()
        self._closed = False

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self.app.close()


@pytest.fixture
def devices(tmp_path):
    created: list[Device] = []

    def make(name: str, **kwargs) -> Device:
        device = Device(tmp_path, name, **kwargs)
        created.append(device)
        return device

    yield make
    for device in created:
        device.close()


def draft(title: str) -> AccountDraft:
    return AccountDraft(
        title=title,
        username=make_secret(5),
        password=make_secret(12),
        notes="note-" + make_secret(4),
        category="Work",
    )


async def click_and_wait(device: Device, key: str):
    before = len(device.page.tasks)
    await click(find_key(device.app.root.content, key))
    assert len(device.page.tasks) == before + 1, f"{key} did not start a background task"
    await device.page.tasks[-1]


# ------------------------------------------------ settings / dashboard wiring
async def test_settings_and_dashboard_expose_sync_backup(devices, tmp_path):
    d = devices("a")

    d.app.navigate("dashboard")
    quick = find_key(d.app.root.content, "quick_sync")
    assert "Sync & backup" in all_text(quick)

    d.app.navigate("settings")
    tile = find_key(d.app.root.content, "settings_cloud_sync")
    assert tile is not None
    assert "Phase" not in all_text(tile)

    d.app.navigate("sync")
    view = d.app.view
    assert isinstance(view, CloudSyncView)
    tree = all_text(d.app.root.content)
    for snippet in (
        "Sync & Backup",
        "Synced folder or local file",
        "WebDAV server",
        "AES-256-GCM",
        "encrypted JSON",
        "ciphertext",
    ):
        assert snippet in tree

    assert has_key(d.app.root.content, "cloud_file_path")
    assert has_key(d.app.root.content, "cloud_webdav_url")
    assert has_key(d.app.root.content, "cloud_save_file")
    assert has_key(d.app.root.content, "cloud_save_webdav")
    assert find_key(d.app.root.content, "cloud_sync_now").disabled is True

    await click(find_key(d.app.root.content, "cloud_back"))
    assert isinstance(d.app.view, SettingsView)


# ------------------------------------------------ file target workflow
async def test_file_target_save_sync_and_disconnect(devices, tmp_path):
    d = devices("a")
    d.app.navigate("sync")
    view = d.app.view
    assert isinstance(view, CloudSyncView)

    target = tmp_path / VAULT_FILE_NAME
    view.file_field.value = str(target)
    await click(find_key(d.app.root.content, "cloud_save_file"))
    assert view.status.target_kind == "file"
    assert view.status.file_path == str(target.resolve())
    assert find_key(d.app.root.content, "cloud_sync_now").disabled is False

    d.service.create_account(draft("GitHub"))
    await click_and_wait(d, "cloud_sync_now")
    assert target.exists()
    assert "1 saved" in view.feedback_text

    await click(find_key(d.app.root.content, "cloud_disconnect"))
    confirm = d.page.dialogs[-1]
    assert confirm is not None
    ok = find_key(confirm, "confirm_ok")
    assert ok is not None
    await click(ok)
    await d.page.tasks[-1]
    assert view.status.target_kind is None


# ------------------------------------------------ WebDAV settings UI
async def test_webdav_save_validation_and_secret_status(devices):
    d = devices("a")
    d.app.navigate("sync")
    view = d.app.view

    view.webdav_url_field.value = "https://dav.example.com/files/"
    view.webdav_user_field.value = "vault-user"
    view.webdav_password_field.value = "app-password-123"
    await click(find_key(d.app.root.content, "cloud_save_webdav"))

    assert view.status.target_kind == "webdav"
    assert view.status.webdav_username == "vault-user"
    assert view.status.has_webdav_password is True
    assert view.status.configured is True
    assert d.service.sync_get_secret("webdav_password") == "app-password-123"

    view.webdav_password_field.value = ""
    await click(find_key(d.app.root.content, "cloud_save_webdav"))
    assert view.status.has_webdav_password is True


# ------------------------------------------------ new-device restore UI
async def test_restore_from_exported_file_on_new_device(devices, tmp_path):
    source = devices("source")
    source.service.create_account(draft("GitHub"))
    source.service.create_account(draft("Bank"))
    password = source.password

    backup = source.cloud.export_bytes()
    assert len(backup) > 100

    fresh = devices("new", initialized=False)
    assert isinstance(fresh.app.view, SetupView)
    await click(find_key(fresh.app.root.content, "setup_restore_link"))
    view = fresh.app.view
    assert isinstance(view, CloudRestoreView)

    tree = all_text(fresh.app.root.content)
    assert "Restore your vault" in tree
    assert "encrypted vault file" in tree
    assert has_key(fresh.app.root.content, "restore_file_path")
    assert has_key(fresh.app.root.content, "restore_webdav_url")
    assert has_key(fresh.app.root.content, "restore_restore")
    assert has_key(fresh.app.root.content, "restore_preview")

    backup_path = tmp_path / VAULT_FILE_NAME
    backup_path.write_bytes(backup)
    view.file_field.value = str(backup_path)

    await click_and_wait(fresh, "restore_preview")
    assert view.feedback_kind == "success"
    assert "Found “Personal Vault” with 2 active account record(s)" in view.feedback_text

    await click_and_wait(fresh, "restore_restore")
    assert fresh.service.is_initialized() is True
    assert fresh.service.is_locked is True
    assert isinstance(fresh.app.view, LoginView)

    login = fresh.app.view
    login.pw.value = password
    await login._unlock()
    assert isinstance(fresh.app.view, DashboardView)
    assert sorted(acc.title for acc in fresh.service.list_accounts()) == ["Bank", "GitHub"]


async def test_restore_rejects_missing_file(devices, tmp_path):
    fresh = devices("fresh", initialized=False)
    await click(find_key(fresh.app.root.content, "setup_restore_link"))
    view = fresh.app.view
    view.file_field.value = str(tmp_path / "missing.json")
    await click_and_wait(fresh, "restore_preview")
    assert view.feedback_kind == "error"
    assert fresh.service.is_initialized() is False


# ----------------------------------------------------- default wiring + serialisation
def test_app_builds_default_cloud_service(tmp_path):
    db = Database(tmp_path / "vault.db")
    db.migrate()
    try:
        service = VaultService(db, kdf_params=TEST_KDF)
        password = make_master_password()
        service.create_vault(password)
        service.unlock(password)
        page = FakePage()
        app = App(page, service=service, db_path=db.path, auto_lock_tick=False)
        try:
            assert isinstance(app.cloud, CloudService)
            status = app.cloud.status()
            assert status.target_kind is None
            assert status.configured is False
        finally:
            app.close()
    finally:
        db.close()


def test_cloud_views_serialise_for_flet_transport(devices, tmp_path):
    d = devices("a")
    d.app.navigate("sync")
    assert isinstance(d.app.view, CloudSyncView)
    packer = configure_encode_object_for_msgpack(BaseControl)
    first = msgpack.packb(d.app.root.content, default=packer)
    second = msgpack.packb(d.app.root.content, default=packer)
    assert first and len(first) > 200
    assert second and len(second) > 200

    fresh = devices("fresh", initialized=False)
    fresh.app.navigate("cloud_restore")
    assert isinstance(fresh.app.view, CloudRestoreView)
    packed = msgpack.packb(fresh.app.root.content, default=packer)
    assert packed and len(packed) > 200


async def test_backup_download_uses_picker_and_exports_ciphertext(devices):
    d = devices("backup")
    d.service.create_account(draft("Private Title"))
    d.app.navigate("backup")
    view = d.app.view
    assert isinstance(view, BackupView)

    class Picker:
        async def save_file(self, **kwargs):
            self.kwargs = kwargs
            return "C:/Users/test/PersonalVault.vault.json"

    picker = Picker()
    view._picker = picker
    await click(find_key(d.app.root.content, "backup_download"))

    assert picker.kwargs["file_name"] == VAULT_FILE_NAME
    assert picker.kwargs["src_bytes"]
    assert "Private Title" not in picker.kwargs["src_bytes"].decode("utf-8")
    assert view.feedback_kind == "success"
    assert "downloaded" in view.feedback_text.lower()
