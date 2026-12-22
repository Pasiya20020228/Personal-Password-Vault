"""Sync & Backup and new-device restore screens backed by :class:`CloudService`.

Everything slow (file or WebDAV sync, restore) runs in a worker thread started
through ``page.run_task`` so the window stays responsive. While a task is
running the screen shows a progress indicator and the relevant buttons are
disabled.

The vault is stored in a single encrypted JSON file. The user chooses where
that file lives: a local path (typically inside a folder synced by OneDrive,
Google Drive, Dropbox or a network share) or an HTTPS WebDAV server. There is
no OAuth sign-in and no developer project to configure.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Callable

import flet as ft

from pvault.cloud.errors import CloudError
from pvault.cloud.models import (
    VAULT_FILE_MAX_BYTES,
    VAULT_FILE_NAME,
    CloudStatus,
    RemoteVaultPreview,
    RestoreOutcome,
    SyncResult,
)
from pvault.core.errors import VaultLockedError
from pvault.ui.components import (
    card,
    format_timestamp,
    icon_badge,
    info_banner,
    page_header,
    pill,
)
from pvault.ui.theme import success_color
from pvault.ui.views.auth import _auth_layout
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT
_GENERIC_ERROR = "Something went wrong. Please try again."


def _feedback_banner(text: str, kind: str) -> ft.Control:
    if kind == "error":
        return info_banner(text, icon=ft.Icons.ERROR_OUTLINE, is_error=True)
    if kind == "success":
        return info_banner(text, icon=ft.Icons.CHECK_CIRCLE, color=success_color())
    return info_banner(text, icon=ft.Icons.INFO_OUTLINE)


def _busy_row(text: str) -> ft.Control:
    return ft.Row(
        [
            ft.ProgressRing(width=16, height=16, stroke_width=2),
            ft.Text(text, size=13, color=_MUTED, expand=True),
        ],
        spacing=8,
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
    )


def _status_pill(status: CloudStatus) -> ft.Control:
    if status.configured and status.last_sync_at:
        return pill("Synced", icon=ft.Icons.CLOUD_DONE, color=success_color())
    if status.configured:
        return pill("Ready to sync", icon=ft.Icons.CLOUD_QUEUE, color="#2563EB")
    return pill("Not set up", icon=ft.Icons.CLOUD_OFF, color="#64748B")


def _section_title(icon: ft.IconData, color: str, title: str, subtitle: str) -> ft.Control:
    return ft.Row(
        [
            icon_badge(icon, color, size=40),
            ft.Column(
                [
                    ft.Text(title, size=15, weight=ft.FontWeight.W_600),
                    ft.Text(subtitle, size=12, color=_MUTED),
                ],
                spacing=2,
                tight=True,
                expand=True,
            ),
        ],
        spacing=12,
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
    )


def _info_row(label: str, value: str, *, key: str | None = None) -> ft.Control:
    return ft.Row(
        [
            ft.Text(label, size=12, color=_MUTED, width=110),
            ft.Text(
                value,
                key=key,
                size=13,
                color=ft.Colors.ON_SURFACE,
                selectable=True,
                expand=True,
            ),
        ],
        spacing=8,
        vertical_alignment=ft.CrossAxisAlignment.START,
    )


# =============================================================== shared base
class _CloudOperationView(BaseView):
    """Background-operation plumbing shared by the two vault-file screens."""

    nav = None

    def __init__(self, app) -> None:
        super().__init__(app)
        self.cloud = app.cloud
        self.busy: str | None = None
        self._task: Any = None
        self._picker: Any = None
        self.feedback_text = ""
        self.feedback_kind = "info"

    # ------------------------------------------------------------- feedback
    def _set_feedback(self, text: str, kind: str = "info") -> None:
        self.feedback_text = text
        self.feedback_kind = kind

    # ------------------------------------------------------------- lifecycle
    def cancel_pending(self) -> None:
        """Stop waiting for background work when the app closes."""
        task, self._task = self._task, None
        if task is not None:
            try:
                task.cancel()
            except Exception:
                pass

    # ------------------------------------------------------------ file dialog
    def _ensure_picker(self):
        """Return a FilePicker registered with the page, or ``None``."""
        if self._picker is None:
            try:
                self._picker = ft.FilePicker()
                services = getattr(self.app.page, "services", None)
                if isinstance(services, list):
                    services.append(self._picker)
            except Exception:
                return None
        return self._picker

    # ------------------------------------------------------ background work
    def _start(self, kind: str, work: Callable[[], Any], *, feedback: str = "") -> None:
        if self.busy is not None:
            return
        self.app.touch()
        self.busy = kind
        self._set_feedback(feedback, "info")
        self.app.render()
        self._task = self.app.page.run_task(self._run_operation, kind, work)

    async def _run_operation(self, kind: str, work: Callable[[], Any]) -> None:
        try:
            result = await asyncio.to_thread(work)
        except asyncio.CancelledError:
            self._task = None
            self.busy = None
            raise
        except VaultLockedError:
            self._task = None
            self.busy = None
            await self.app.on_locked_error()
        except CloudError as exc:
            self._finish_failure(kind, "error", str(exc) or "The request failed.")
        except Exception:
            self._finish_failure(kind, "error", _GENERIC_ERROR)
        else:
            self._task = None
            self.busy = None
            self._handle_result(kind, result)

    def _finish_failure(self, kind: str, feedback_kind: str, text: str) -> None:
        self._task = None
        self.busy = None
        self._handle_failure(kind, feedback_kind, text)

    def _handle_failure(self, kind: str, feedback_kind: str, text: str) -> None:
        self._set_feedback(text, feedback_kind)
        self.app.render()

    def _handle_result(self, kind: str, result: Any) -> None:  # pragma: no cover
        raise NotImplementedError


# ================================================================== Sync view
class CloudSyncView(_CloudOperationView):
    """Sync & Backup settings, target configuration and manual sync."""

    def __init__(self, app) -> None:
        super().__init__(app)
        self.status: CloudStatus = self.cloud.status()
        self.file_field = ft.TextField(
            key="cloud_file_path",
            label="Vault file path on this device",
            hint_text=r"C:\Users\you\OneDrive\PersonalVault\PersonalVault.vault.json",
            value=self.status.file_path if self.status.target_kind == "file" else "",
            prefix_icon=ft.Icons.DESCRIPTION,
        )
        self.webdav_url_field = ft.TextField(
            key="cloud_webdav_url",
            label="WebDAV address",
            hint_text="https://cloud.example.com/remote.php/dav/files/you/PersonalVault/",
            value=self.status.webdav_url,
            prefix_icon=ft.Icons.LINK,
        )
        self.webdav_user_field = ft.TextField(
            key="cloud_webdav_username",
            label="WebDAV username",
            value=self.status.webdav_username,
            prefix_icon=ft.Icons.PERSON,
        )
        self.webdav_password_field = ft.TextField(
            key="cloud_webdav_password",
            label="WebDAV app password",
            hint_text=self._password_hint(self.status),
            value="",
            password=True,
            can_reveal_password=True,
            prefix_icon=ft.Icons.KEY,
        )
        self.device_field = ft.TextField(
            key="cloud_device_name",
            label="Device name (optional)",
            hint_text="e.g. Work laptop",
            value=self.status.device_name,
            prefix_icon=ft.Icons.COMPUTER,
        )

    @staticmethod
    def _password_hint(status: CloudStatus) -> str:
        if status.has_webdav_password:
            return "Saved encrypted — leave blank to keep it"
        return "App password from your WebDAV provider"

    def _refresh_status(self) -> CloudStatus:
        self.status = self.cloud.status()
        self.webdav_password_field.hint_text = self._password_hint(self.status)
        return self.status

    # ------------------------------------------------------------- results
    def _handle_result(self, kind: str, result: Any) -> None:
        if kind == "save_file":
            status = self._refresh_status()
            self.file_field.value = status.file_path
            self.webdav_password_field.value = ""
            self._set_feedback(
                "Saved. Sync now will create the encrypted vault file or merge with it.",
                "success",
            )
        elif kind == "save_webdav":
            status = self._refresh_status()
            self.webdav_url_field.value = status.webdav_url
            self.webdav_user_field.value = status.webdav_username
            self.webdav_password_field.value = ""
            self._set_feedback(
                "WebDAV settings saved. The app password is encrypted under your vault key "
                "before it is stored. Press Sync now to create or merge the vault file.",
                "success",
            )
        elif kind == "sync":
            self._refresh_status()
            assert isinstance(result, SyncResult)
            self._set_feedback(
                result.summary(),
                "success" if result.skipped == 0 and result.conflicts == 0 else "info",
            )
        elif kind == "disconnect":
            self._refresh_status()
            self.webdav_password_field.value = ""
            self._set_feedback(
                "Stopped syncing on this device. The vault file and your local vault are "
                "unchanged.",
                "success",
            )
        self.app.render()

    # ------------------------------------------------------------ handlers
    def _on_back(self, e=None) -> None:
        self.app.touch()
        self.app.navigate("settings")

    def _on_save_file(self, e=None) -> None:
        if self.busy is not None:
            return
        self.app.touch()
        try:
            self.cloud.save_file_target(self.file_field.value or "")
        except CloudError as exc:
            self._set_feedback(str(exc), "error")
            self.app.render()
            return
        self._handle_result("save_file", None)

    def _on_save_webdav(self, e=None) -> None:
        if self.busy is not None:
            return
        self.app.touch()
        try:
            self.cloud.save_webdav_target(
                self.webdav_url_field.value or "",
                self.webdav_user_field.value or "",
                self.webdav_password_field.value or "",
            )
        except CloudError as exc:
            self._set_feedback(str(exc), "error")
            self.app.render()
            return
        self._handle_result("save_webdav", None)

    def _on_save_device(self, e=None) -> None:
        if self.busy is not None:
            return
        self.app.touch()
        try:
            self.cloud.set_device_name(self.device_field.value or "")
        except CloudError as exc:
            self._set_feedback(str(exc), "error")
            self.app.render()
            return
        status = self._refresh_status()
        self.device_field.value = status.device_name
        self._set_feedback(
            "Device name saved." if status.device_name else "Device name cleared.",
            "success",
        )
        self.app.render()

    def _on_sync_now(self, e=None) -> None:
        if self.busy is not None:
            return
        status = self._refresh_status()
        if not status.configured:
            self._set_feedback(
                "Choose a vault file or save WebDAV settings first.", "error"
            )
            self.app.render()
            return
        self._start("sync", self.cloud.sync_now)

    def _on_disconnect(self, e=None) -> None:
        if self.busy is not None:
            return
        self.app.touch()
        self.app.confirm(
            title="Stop syncing on this device?",
            message=(
                "Personal Vault will forget the sync target and remove the stored WebDAV "
                "app password from this device. The vault file on your drive or WebDAV "
                "server and your local vault are not deleted."
            ),
            confirm_label="Stop syncing",
            destructive=True,
            on_confirm=self._disconnect_confirmed,
        )

    def _disconnect_confirmed(self) -> None:
        if self.busy is not None:
            return
        self._start("disconnect", self.cloud.remove_target)

    async def _on_export(self, e=None) -> None:
        if self.busy is not None:
            return
        self.app.touch()
        try:
            data = self.cloud.export_bytes()
        except VaultLockedError:
            await self.app.on_locked_error()
            return
        except CloudError as exc:
            self._set_feedback(str(exc), "error")
            self.app.render()
            return
        picker = self._ensure_picker()
        if picker is None:
            self._set_feedback(
                "The file dialog is not available on this device. Use WebDAV sync or copy "
                "the vault file from its folder instead.",
                "error",
            )
            self.app.render()
            return
        try:
            path = await picker.save_file(
                dialog_title="Save encrypted vault copy",
                file_name=VAULT_FILE_NAME,
                file_type=ft.FilePickerFileType.CUSTOM,
                allowed_extensions=["json"],
                src_bytes=data,
            )
        except Exception:
            self._set_feedback(
                "Could not open the save dialog. Enter a folder path instead.", "error"
            )
            self.app.render()
            return
        if not path:
            self._set_feedback("Export cancelled. Nothing was saved.", "info")
        else:
            self._set_feedback(
                "Encrypted vault copy saved. It stays protected by your master password.",
                "success",
            )
        self.app.render()

    # ------------------------------------------------------------ fragments
    def _status_card(self, status: CloudStatus) -> ft.Control:
        target = status.target_label or "Not chosen yet"
        last_sync = (
            format_timestamp(status.last_sync_at) if status.last_sync_at else "Never"
        )
        is_file = status.target_kind == "file"
        kind_label = (
            "Synced folder / local file"
            if is_file
            else ("WebDAV" if status.target_kind == "webdav" else "Not set up")
        )
        return card(
            ft.Column(
                [
                    ft.Row(
                        [
                            _section_title(
                                ft.Icons.CLOUD_SYNC,
                                "#0EA5E9",
                                "Sync status",
                                "Encrypted JSON vault file — ciphertext only.",
                            ),
                            _status_pill(status),
                        ],
                        spacing=8,
                        wrap=True,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                    _info_row("Target type", kind_label),
                    _info_row("Target", target, key="cloud_target_label"),
                    _info_row(
                        "Last sync",
                        last_sync,
                        key="cloud_last_sync",
                    ),
                ],
                spacing=10,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

    def _target_card(self, status: CloudStatus) -> ft.Control:
        busy = self.busy is not None
        file_section = [
            _section_title(
                ft.Icons.FOLDER_SHARED,
                "#0D9488",
                "Synced folder or local file",
                "A folder replicated by OneDrive, Google Drive, Dropbox or a network share.",
            ),
            ft.Text(
                "Enter a JSON file path on this PC. Sync now creates the encrypted file if it "
                "does not exist yet, or merges with the existing vault file.",
                size=12,
                color=_MUTED,
            ),
            self.file_field,
            ft.Row(
                [
                    ft.FilledTonalButton(
                        key="cloud_save_file",
                        content="Use this file",
                        icon=ft.Icons.SAVE,
                        disabled=busy,
                        on_click=self._on_save_file,
                    )
                ],
                wrap=True,
            ),
        ]
        webdav_section = [
            _section_title(
                ft.Icons.CLOUD,
                "#6366F1",
                "WebDAV server",
                "Works the same on Windows and Android. No OAuth account is needed.",
            ),
            ft.Text(
                "Paste the WebDAV address of the folder (a trailing / appends "
                f"{VAULT_FILE_NAME}) or of the vault file itself. Use an https:// address "
                "and an app password from your provider (Nextcloud, pCloud, Koofr, "
                "InfiniCLOUD and similar).",
                size=12,
                color=_MUTED,
            ),
            self.webdav_url_field,
            self.webdav_user_field,
            self.webdav_password_field,
            ft.Row(
                [
                    ft.FilledTonalButton(
                        key="cloud_save_webdav",
                        content="Save WebDAV settings",
                        icon=ft.Icons.SAVE,
                        disabled=busy,
                        on_click=self._on_save_webdav,
                    )
                ],
                wrap=True,
            ),
        ]
        return card(
            ft.Column(
                [
                    *file_section,
                    ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                    *webdav_section,
                    ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                    _section_title(
                        ft.Icons.COMPUTER,
                        "#8B5CF6",
                        "Device name",
                        "Used to show which device last wrote to the vault file.",
                    ),
                    self.device_field,
                    ft.Row(
                        [
                            ft.OutlinedButton(
                                key="cloud_save_device",
                                content="Save name",
                                icon=ft.Icons.SAVE,
                                disabled=busy,
                                on_click=self._on_save_device,
                            )
                        ],
                        wrap=True,
                    ),
                ],
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

    def _actions_card(self, status: CloudStatus) -> ft.Control:
        busy = self.busy is not None
        controls: list[ft.Control] = [
            ft.Row(
                [
                    ft.FilledButton(
                        key="cloud_sync_now",
                        content="Sync now",
                        icon=ft.Icons.SYNC,
                        disabled=not status.configured or busy,
                        on_click=self._on_sync_now,
                    ),
                    ft.FilledTonalButton(
                        key="cloud_export",
                        content="Save a copy…",
                        icon=ft.Icons.SAVE_ALT,
                        disabled=busy,
                        on_click=self._on_export,
                    ),
                ],
                spacing=8,
                run_spacing=8,
                wrap=True,
            )
        ]
        if status.configured:
            controls.append(
                ft.Row(
                    [
                        ft.OutlinedButton(
                            key="cloud_disconnect",
                            content="Stop syncing on this device",
                            icon=ft.Icons.LINK_OFF,
                            disabled=busy,
                            on_click=self._on_disconnect,
                        )
                    ],
                    wrap=True,
                )
            )
        busy_labels = {
            "sync": "Syncing encrypted records with the vault file…",
            "disconnect": "Stopping sync on this device…",
        }
        if self.busy in busy_labels:
            controls.append(_busy_row(busy_labels[self.busy]))
        if not status.configured:
            controls.append(
                info_banner(
                    "Choose a vault file or save WebDAV settings to enable Sync now. You "
                    "can still save an encrypted copy at any time.",
                    icon=ft.Icons.INFO_OUTLINE,
                )
            )
        return card(
            ft.Column(
                controls,
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

    def _notes_card(self) -> ft.Control:
        points = [
            "Only ciphertext is written to the vault file: every account is encrypted on "
            "this device with AES-256-GCM. Titles, usernames, passwords and notes never "
            "appear in readable form.",
            "The file also holds the password-wrapped vault key (Argon2id + AES-256-GCM) "
            "and bookkeeping metadata, so a new device can restore the vault and unlock it "
            "with your master password. Your master password is never stored or sent "
            "anywhere.",
            "Your synced folder or WebDAV server only ever receives that encrypted JSON "
            "file. There is no OAuth app or developer project to configure.",
            "If you use WebDAV, the app password is encrypted under your vault key before "
            "it is stored on this device, and it is only sent to the WebDAV server over "
            "HTTPS.",
            "Changing your master password only re-wraps the vault key. Existing encrypted "
            "account records are not re-encrypted or re-uploaded.",
            "Conflicts are never silent: the version on this device keeps the record ID, "
            "and the other version is kept as a separate “(conflict copy)” account.",
        ]
        return card(
            ft.Column(
                [
                    _section_title(
                        ft.Icons.ENHANCED_ENCRYPTION,
                        "#0D9488",
                        "How your data stays private",
                        "What the vault file and your sync provider can and cannot see.",
                    ),
                    ft.Column(
                        [
                            ft.Row(
                                [
                                    ft.Icon(
                                        ft.Icons.CHECK_CIRCLE,
                                        size=16,
                                        color=success_color(),
                                    ),
                                    ft.Text(point, size=13, expand=True, color=_MUTED),
                                ],
                                spacing=8,
                                vertical_alignment=ft.CrossAxisAlignment.START,
                            )
                            for point in points
                        ],
                        spacing=10,
                        tight=True,
                    ),
                ],
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

    # --------------------------------------------------------------- build
    def build(self) -> ft.Control:
        status = self._refresh_status()
        back = ft.IconButton(
            key="cloud_back",
            icon=ft.Icons.ARROW_BACK,
            tooltip="Back to settings",
            on_click=self._on_back,
        )
        header = page_header(
            "Sync & Backup",
            "Encrypted JSON vault file in a synced folder or on WebDAV. Only ciphertext "
            "leaves this device.",
            leading=back,
        )
        children: list[ft.Control] = [header]
        if self.feedback_text:
            children.append(_feedback_banner(self.feedback_text, self.feedback_kind))
        children.append(self._status_card(status))
        children.append(self._target_card(status))
        children.append(self._actions_card(status))
        children.append(self._notes_card())
        return ft.Column(
            children,
            spacing=16,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        )


# =========================================================== Cloud restore
class CloudRestoreView(_CloudOperationView):
    """New-device restore: load the encrypted vault before any password is known."""

    def __init__(self, app) -> None:
        super().__init__(app)
        self.webdav_url_field = ft.TextField(
            key="restore_webdav_url",
            label="WebDAV address",
            hint_text="https://cloud.example.com/remote.php/dav/files/you/PersonalVault/",
            prefix_icon=ft.Icons.LINK,
        )
        self.webdav_user_field = ft.TextField(
            key="restore_webdav_username",
            label="WebDAV username",
            prefix_icon=ft.Icons.PERSON,
        )
        self.webdav_password_field = ft.TextField(
            key="restore_webdav_password",
            label="WebDAV app password",
            value="",
            password=True,
            can_reveal_password=True,
            prefix_icon=ft.Icons.KEY,
        )
        self.file_field = ft.TextField(
            key="restore_file_path",
            label="Vault file path on this device",
            hint_text=r"C:\Users\you\Downloads\PersonalVault.vault.json",
            prefix_icon=ft.Icons.DESCRIPTION,
        )
        self._picked_bytes: bytes | None = None
        self._picked_name = ""
        self.picked_label = ft.Text("", size=12, color=_MUTED, visible=False)

    # ------------------------------------------------------------- results
    def _handle_result(self, kind: str, result: Any) -> None:
        if kind == "preview":
            assert isinstance(result, RemoteVaultPreview)
            self._set_feedback(
                f"Found “Personal Vault” with {result.active_records} active account "
                f"record(s) (key wrapper version {result.wrapper_version}). Restoring copies "
                "the encrypted records to this device; you will still need the master "
                "password used on your other device.",
                "success",
            )
            self.app.render()
        elif kind == "restore":
            assert isinstance(result, RestoreOutcome)
            self._set_feedback("", "info")
            self.app.navigate("login", notice=self._restored_notice(result))

    @staticmethod
    def _restored_notice(outcome: RestoreOutcome) -> str:
        return (
            f"Vault restored from “{outcome.source}” with {outcome.restored_records} "
            "account record(s). Unlock it with the current master password for that vault "
            "(if you changed it on another device, use the new one)."
        )

    # ------------------------------------------------------------ handlers
    def _on_back(self, e=None) -> None:
        self.app.navigate("setup")

    # ---- WebDAV
    def _on_webdav_preview(self, e=None) -> None:
        if self.busy is not None:
            return
        url = self.webdav_url_field.value or ""
        username = self.webdav_user_field.value or ""
        password = self.webdav_password_field.value or ""
        self._start(
            "preview",
            lambda: self.cloud.restore_preview_webdav(url, username, password),
            feedback="Checking the vault file on the WebDAV server…",
        )

    def _on_webdav_restore(self, e=None) -> None:
        if self.busy is not None:
            return
        url = self.webdav_url_field.value or ""
        username = self.webdav_user_field.value or ""
        password = self.webdav_password_field.value or ""
        self._start(
            "restore",
            lambda: self.cloud.restore_vault_webdav(url, username, password),
            feedback="Downloading and installing the encrypted vault…",
        )

    # ---- local file or picked bytes
    def _file_source(self) -> tuple[str, Any] | None:
        path_text = (self.file_field.value or "").strip()
        if path_text:
            return ("path", path_text)
        if self._picked_bytes is not None:
            return ("bytes", (self._picked_bytes, self._picked_name))
        return None

    def _on_preview_file(self, e=None) -> None:
        if self.busy is not None:
            return
        source = self._file_source()
        if source is None:
            self._set_feedback(
                "Choose a vault file or enter its path on this device first.", "error"
            )
            self.app.render()
            return
        kind, value = source
        if kind == "path":
            work = lambda: self.cloud.restore_preview_file(value)
        else:
            data, label = value
            work = lambda: self.cloud.restore_preview_bytes(data, label)
        self._start("preview", work, feedback="Checking the vault file…")

    def _on_restore_file(self, e=None) -> None:
        if self.busy is not None:
            return
        source = self._file_source()
        if source is None:
            self._set_feedback(
                "Choose a vault file or enter its path on this device first.", "error"
            )
            self.app.render()
            return
        kind, value = source
        if kind == "path":
            work = lambda: self.cloud.restore_vault_file(value)
        else:
            data, label = value
            work = lambda: self.cloud.restore_vault_bytes(data, label)
        self._start("restore", work, feedback="Installing the encrypted vault…")

    async def _on_pick_file(self, e=None) -> None:
        if self.busy is not None:
            return
        self.app.touch()
        picker = self._ensure_picker()
        if picker is None:
            self._set_feedback(
                "The file picker is not available here. Enter the vault file path instead.",
                "error",
            )
            self.app.render()
            return
        try:
            files = await picker.pick_files(
                dialog_title="Choose an encrypted Personal Vault file",
                file_type=ft.FilePickerFileType.CUSTOM,
                allowed_extensions=["json"],
                allow_multiple=False,
                with_data=True,
            )
        except Exception:
            self._set_feedback(
                "Could not open the file picker. Enter the vault file path instead.",
                "error",
            )
            self.app.render()
            return
        if not files:
            self._set_feedback("No file selected.", "info")
            self.app.render()
            return
        chosen = files[0]
        data = getattr(chosen, "bytes", None)
        name = getattr(chosen, "name", None) or "Selected file"
        path = getattr(chosen, "path", None)
        if data is None and path:
            try:
                candidate = Path(path)
                if candidate.stat().st_size > VAULT_FILE_MAX_BYTES:
                    data = None
                else:
                    data = candidate.read_bytes()
            except (OSError, ValueError):
                data = None
        if not data:
            self._set_feedback("The selected file could not be read.", "error")
            self.app.render()
            return
        self._picked_bytes = bytes(data)
        self._picked_name = name
        self.file_field.value = ""
        self.picked_label.value = f"Selected file: {name}"
        self.picked_label.visible = True
        self._set_feedback(
            f"Selected “{name}”. Choose Check file or Restore vault.", "info"
        )
        self.app.render()

    # --------------------------------------------------------------- build
    def _steps(self) -> list[ft.Control]:
        busy = self.busy is not None
        controls: list[ft.Control] = [
            ft.Row(
                [
                    icon_badge(ft.Icons.CLOUD_DOWNLOAD, "#0EA5E9", size=46),
                    ft.Column(
                        [
                            ft.Text(
                                "Restore your vault",
                                size=18,
                                weight=ft.FontWeight.W_600,
                            ),
                            ft.Text(
                                "Already use Personal Vault on another device? Load the "
                                "encrypted vault file from WebDAV or from a file on this "
                                "device. Only ciphertext is copied; nothing can be read until "
                                "you enter the master password used on the other device.",
                                size=13,
                                color=_MUTED,
                            ),
                        ],
                        spacing=2,
                        tight=True,
                        expand=True,
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.START,
            ),
            ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
            ft.Text("1. From a WebDAV server", size=14, weight=ft.FontWeight.W_600),
            ft.Text(
                "Works the same on Windows and Android. Use the same WebDAV address, "
                "username and app password you configured on your other device.",
                size=12,
                color=_MUTED,
            ),
            self.webdav_url_field,
            self.webdav_user_field,
            self.webdav_password_field,
            ft.Row(
                [
                    ft.FilledButton(
                        key="restore_webdav_restore",
                        content="Restore vault",
                        icon=ft.Icons.CLOUD_DOWNLOAD,
                        disabled=busy,
                        on_click=self._on_webdav_restore,
                    ),
                    ft.OutlinedButton(
                        key="restore_webdav_preview",
                        content="Check backup",
                        icon=ft.Icons.SEARCH,
                        disabled=busy,
                        on_click=self._on_webdav_preview,
                    ),
                ],
                spacing=8,
                run_spacing=8,
                wrap=True,
            ),
            ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
            ft.Text("2. From a vault file on this device", size=14, weight=ft.FontWeight.W_600),
            ft.Text(
                "Pick an exported or synced PersonalVault.vault.json file (for example "
                "received by email or stored in Downloads), or enter its path on Windows.",
                size=12,
                color=_MUTED,
            ),
            self.file_field,
            self.picked_label,
            ft.Row(
                [
                    ft.FilledButton(
                        key="restore_restore",
                        content="Restore vault",
                        icon=ft.Icons.CLOUD_DOWNLOAD,
                        disabled=busy,
                        on_click=self._on_restore_file,
                    ),
                    ft.OutlinedButton(
                        key="restore_preview",
                        content="Check file",
                        icon=ft.Icons.SEARCH,
                        disabled=busy,
                        on_click=self._on_preview_file,
                    ),
                    ft.FilledTonalButton(
                        key="restore_pick_file",
                        content="Choose a file…",
                        icon=ft.Icons.FILE_OPEN,
                        disabled=busy,
                        on_click=self._on_pick_file,
                    ),
                ],
                spacing=8,
                run_spacing=8,
                wrap=True,
            ),
        ]
        busy_labels = {
            "preview": "Checking the encrypted vault file…",
            "restore": "Installing the encrypted vault…",
        }
        if self.busy in busy_labels:
            controls.append(_busy_row(busy_labels[self.busy]))
        return controls

    def build(self) -> ft.Control:
        children: list[ft.Control] = []
        if self.feedback_text:
            children.append(_feedback_banner(self.feedback_text, self.feedback_kind))
        children.extend(self._steps())
        children.append(
            ft.Text(
                "The restored vault stays locked. The vault file only holds encrypted "
                "account records and the password-wrapped vault key; your master password "
                "is never stored or sent anywhere.",
                size=12,
                color=_MUTED,
            )
        )
        form = card(
            ft.Column(
                children,
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )
        return _auth_layout(
            self.app,
            heading="Restore your vault",
            subheading="Set up this device from the encrypted vault file you already use.",
            card_control=form,
        )
