"""CloudService orchestration tests: file and WebDAV targets, sync, export and restore.

Every test drives real encrypted vaults against :class:`FakeVaultGateway` and
:class:`FakeWebDavServer`. No network access is used.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from cloud_fakes import FakeVaultGateway, FakeWebDavServer, MovingClock
from conftest import TEST_KDF, make_master_password, make_secret
from pvault.cloud.errors import (
    CloudAuthError,
    CloudConfigError,
    CloudError,
    SyncSchemaError,
)
from pvault.cloud.models import VAULT_FILE_NAME
from pvault.cloud.service import CloudService
from pvault.cloud.stores import LocalFileStore
from pvault.core.models import AccountDraft
from pvault.core.vault import VaultService
from pvault.database.database import Database


class Rig:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.gateway = FakeVaultGateway()
        self.clock = MovingClock()
        self._services: list[VaultService] = []

    def new_service(
        self,
        name: str,
        *,
        vault_password: str | None = None,
        initialized: bool = True,
        unlocked: bool = True,
    ) -> tuple[VaultService, CloudService]:
        directory = self.tmp_path / name
        directory.mkdir(parents=True, exist_ok=True)
        db = Database(directory / "vault.db")
        db.migrate()
        clock = MovingClock(self.clock.now)
        vs = VaultService(db, kdf_params=TEST_KDF, wall_clock=clock)
        password = vault_password or make_master_password()
        if initialized:
            vs.create_vault(password)
            if unlocked:
                vs.unlock(password)
        self._services.append(vs)
        svc = CloudService(
            vs,
            store_factory=self._make_store,
            clock=clock,
        )
        svc._vault_password = password  # type: ignore[attr-defined]
        return vs, svc

    def _make_store(self, params: dict[str, Any]) -> Any:
        kind = params.get("kind")
        if kind == "file":
            return LocalFileStore(params["path"])
        raise CloudConfigError("Unknown kind")

    def close(self) -> None:
        for vs in self._services:
            vs.close()


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    yield r
    r.close()


def draft(title: str) -> AccountDraft:
    return AccountDraft(
        title=title,
        username=make_secret(5),
        password=make_secret(12),
        notes="note-" + make_secret(4),
        category="Work",
    )


def test_initial_status_is_empty(rig):
    _, svc = rig.new_service("a")
    status = svc.status()
    assert status.target_kind is None
    assert status.file_path == ""
    assert status.webdav_url == ""
    assert status.webdav_username == ""
    assert status.has_webdav_password is False
    assert status.last_sync_at is None
    assert status.device_name == ""
    assert status.configured is False
    assert status.target_label == ""


def test_device_name_validation_and_clearing(rig):
    _, svc = rig.new_service("a")
    svc.set_device_name("  Work Laptop  ")
    assert svc.status().device_name == "Work Laptop"

    svc.set_device_name("")
    assert svc.status().device_name == ""

    with pytest.raises(CloudConfigError):
        svc.set_device_name("x" * 101)


def test_save_file_target_validates_path(rig, tmp_path):
    _, svc = rig.new_service("a")
    target_path = tmp_path / "vault.json"
    status = svc.save_file_target(str(target_path))
    assert status.target_kind == "file"
    assert status.file_path == str(target_path.resolve())
    assert status.configured is True

    with pytest.raises(CloudConfigError):
        svc.save_file_target("   ")
    with pytest.raises(CloudConfigError):
        svc.save_file_target(str(tmp_path))  # folder, not file


def test_save_webdav_target_validates_and_encrypts_password(rig):
    vs, svc = rig.new_service("a")
    url = "https://dav.example.com/files/"
    status = svc.save_webdav_target(url, "user1", "app-pw-secret")
    assert status.target_kind == "webdav"
    assert status.webdav_url.endswith(VAULT_FILE_NAME)
    assert status.webdav_username == "user1"
    assert status.has_webdav_password is True
    assert status.configured is True

    # Password is encrypted in local db, can be retrieved when unlocked.
    assert vs.sync_get_secret("webdav_password") == "app-pw-secret"

    # Saving again with blank password keeps the stored one if username matches.
    svc.save_webdav_target(url, "user1", "")
    assert svc.status().has_webdav_password is True

    # Blank password with different username fails.
    with pytest.raises(CloudConfigError):
        svc.save_webdav_target(url, "user2", "")


def test_remove_target_resets_settings_and_secret(rig, tmp_path):
    vs, svc = rig.new_service("a")
    target = tmp_path / "vault.json"
    svc.save_file_target(str(target))
    assert svc.status().configured is True

    status = svc.remove_target()
    assert status.target_kind is None
    assert status.configured is False
    assert vs.sync_get_setting("sync_kind") is None


def test_sync_file_target_creates_and_merges(rig, tmp_path):
    vs, svc = rig.new_service("a")
    target = tmp_path / "vault.json"
    svc.save_file_target(str(target))
    svc.set_device_name("Desktop")

    res = svc.sync_now()
    assert res.created_file is True
    assert res.pushed == 0
    assert target.exists()

    vs.create_account(draft("GitHub"))
    res_sync = svc.sync_now()
    assert res_sync.pushed == 1

    _, svc2 = rig.new_service("b", initialized=False)
    svc2.restore_vault_file(str(target))
    vs2 = svc2._service
    vs2.unlock(svc._vault_password)  # type: ignore[attr-defined]
    assert len(vs2.list_accounts()) == 1
    assert vs2.list_accounts()[0].title == "GitHub"

    # Sync device b pushes a new account
    vs2.create_account(draft("Bank"))
    res_b = svc2.sync_now()
    assert res_b.pushed == 1

    # Device a pulls it
    res_a = svc.sync_now()
    assert res_a.pulled == 1
    assert len(vs.list_accounts()) == 2
    assert sorted(acc.title for acc in vs.list_accounts()) == ["Bank", "GitHub"]


def test_export_bytes_and_restore_workflow(rig, tmp_path):
    vs, svc = rig.new_service("a")
    vs.create_account(draft("Email"))
    data = svc.export_bytes()
    assert len(data) > 100

    _, restore_svc = rig.new_service("b", initialized=False)
    preview = restore_svc.restore_preview_bytes(data, "Backup")
    assert preview.active_records == 1
    assert preview.total_records == 1

    outcome = restore_svc.restore_vault_bytes(data, "Backup")
    assert outcome.restored_records == 1
    assert restore_svc._service.is_initialized() is True
    assert restore_svc._service.is_locked is True

    restore_svc._service.unlock(svc._vault_password)  # type: ignore[attr-defined]
    assert len(restore_svc._service.list_accounts()) == 1
    assert restore_svc._service.list_accounts()[0].title == "Email"


def test_restore_file_workflow(rig, tmp_path):
    vs, svc = rig.new_service("a")
    vs.create_account(draft("Server"))
    target = tmp_path / "vault.json"
    svc.save_file_target(str(target))
    svc.sync_now()

    _, restore_svc = rig.new_service("b", initialized=False)
    preview = restore_svc.restore_preview_file(str(target))
    assert preview.active_records == 1

    outcome = restore_svc.restore_vault_file(str(target))
    assert outcome.restored_records == 1
    restore_svc._service.unlock(svc._vault_password)  # type: ignore[attr-defined]
    assert restore_svc._service.list_accounts()[0].title == "Server"


def test_restore_rejects_already_initialized_vault(rig, tmp_path):
    _, svc1 = rig.new_service("a")
    target = tmp_path / "vault.json"
    svc1.save_file_target(str(target))
    svc1.sync_now()

    _, svc2 = rig.new_service("b", initialized=True)
    with pytest.raises(CloudError):
        svc2.restore_vault_file(str(target))
