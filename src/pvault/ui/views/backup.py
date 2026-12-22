"""Encrypted vault backup and restore UI."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import flet as ft

from pvault.cloud.errors import CloudError
from pvault.cloud.models import VAULT_FILE_NAME
from pvault.core.errors import VaultLockedError
from pvault.ui.components import card, icon_badge, info_banner, page_header
from pvault.ui.theme import success_color
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT


class BackupView(BaseView):
    nav = None

    def __init__(self, app) -> None:
        super().__init__(app)
        self.feedback_text = ""
        self.feedback_kind = "info"
        self.busy = False
        self.file_field = ft.TextField(
            key="backup_restore_path",
            label="Encrypted vault file to restore",
            hint_text=r"C:\Users\you\Downloads\PersonalVault.vault.json",
            prefix_icon=ft.Icons.DESCRIPTION,
        )
        self.picked_name = ""
        self.picked_bytes: bytes | None = None
        self.picked_label = ft.Text("", size=12, color=_MUTED, visible=False)
        self._picker = None

    def _back(self, e=None) -> None:
        self.app.navigate("settings")

    def _set_feedback(self, text: str, kind: str = "info") -> None:
        self.feedback_text = text
        self.feedback_kind = kind

    def _ensure_picker(self):
        if self._picker is None:
            try:
                self._picker = ft.FilePicker()
                services = getattr(self.app.page, "services", None)
                if isinstance(services, list):
                    services.append(self._picker)
            except Exception:
                return None
        return self._picker

    async def _download_backup(self, e=None) -> None:
        if self.busy:
            return
        self.app.touch()
        try:
            data = self.app.cloud.export_bytes()
        except VaultLockedError:
            await self.app.on_locked_error()
            return
        except CloudError as exc:
            self._set_feedback(str(exc), "error")
            self.app.render()
            return

        picker = self._ensure_picker()
        if picker is None:
            self._set_feedback("File dialog is not available on this device.", "error")
            self.app.render()
            return
        try:
            path = await picker.save_file(
                dialog_title="Download encrypted vault backup",
                file_name=VAULT_FILE_NAME,
                file_type=ft.FilePickerFileType.CUSTOM,
                allowed_extensions=["json"],
                src_bytes=data,
            )
        except Exception:
            self._set_feedback("Could not open the download/save dialog.", "error")
            self.app.render()
            return
        if path:
            self._set_feedback(f"Encrypted backup downloaded to: {path}", "success")
        else:
            self._set_feedback("Download cancelled.", "info")
        self.app.render()

    async def _pick_backup(self, e=None) -> None:
        picker = self._ensure_picker()
        if picker is None:
            self._set_feedback("File dialog is not available on this device.", "error")
            self.app.render()
            return
        try:
            files = await picker.pick_files(
                dialog_title="Choose an encrypted vault backup",
                file_type=ft.FilePickerFileType.CUSTOM,
                allowed_extensions=["json"],
                allow_multiple=False,
                with_data=True,
            )
        except Exception:
            self._set_feedback("Could not open the file picker.", "error")
            self.app.render()
            return
        if not files:
            return
        chosen = files[0]
        data = getattr(chosen, "bytes", None)
        name = getattr(chosen, "name", None) or "Selected backup"
        path = getattr(chosen, "path", None)
        if data is None and path:
            try:
                data = Path(path).read_bytes()
            except OSError:
                data = None
        if not data:
            self._set_feedback("The selected backup could not be read.", "error")
            self.app.render()
            return
        self.picked_bytes = bytes(data)
        self.picked_name = name
        self.file_field.value = ""
        self.picked_label.value = f"Selected backup: {name}"
        self.picked_label.visible = True
        self._set_feedback("Backup selected. Preview or restore it below.", "info")
        self.app.render()

    def _source(self) -> tuple[str, Any] | None:
        text = (self.file_field.value or "").strip()
        if text:
            return "path", text
        if self.picked_bytes:
            return "bytes", (self.picked_bytes, self.picked_name)
        return None

    async def _run_preview_restore(self, kind: str) -> None:
        if self.busy:
            return
        source = self._source()
        if source is None:
            self._set_feedback("Choose or enter a backup file first.", "error")
            self.app.render()
            return
        source_kind, value = source
        self.busy = True
        self._set_feedback(
            "Checking backup…" if kind == "preview" else "Restoring backup…",
            "info",
        )
        self.app.render()

        def work():
            if source_kind == "path":
                if kind == "preview":
                    return self.app.cloud.restore_preview_file(value)
                return self.app.cloud.restore_vault_file(value)
            data, label = value
            if kind == "preview":
                return self.app.cloud.restore_preview_bytes(data, label)
            return self.app.cloud.restore_vault_bytes(data, label)

        try:
            result = await asyncio.to_thread(work)
        except VaultLockedError:
            await self.app.on_locked_error()
            return
        except CloudError as exc:
            self._set_feedback(str(exc), "error")
        except Exception:
            self._set_feedback("The backup could not be read or restored.", "error")
        else:
            if kind == "preview":
                self._set_feedback(
                    f"Backup found: {result.active_records} account record(s), "
                    f"key wrapper version {result.wrapper_version}.",
                    "success",
                )
            else:
                self.app.navigate(
                    "login",
                    notice=(
                        f"Vault restored from {result.source} with "
                        f"{result.restored_records} account record(s). Unlock it with "
                        "the master password used by the backed-up vault."
                    ),
                )
                return
        finally:
            self.busy = False
            self.app.render()

    def _preview(self, e=None) -> None:
        self.app.page.run_task(self._run_preview_restore, "preview")

    def _restore(self, e=None) -> None:
        self.app.page.run_task(self._run_preview_restore, "restore")

    def build(self) -> ft.Control:
        back = ft.IconButton(
            key="backup_back",
            icon=ft.Icons.ARROW_BACK,
            tooltip="Back to settings",
            on_click=self._back,
        )
        header = page_header(
            "Backup & Restore",
            "Encrypted JSON vault backup: ciphertext, wrapped key and metadata only.",
            leading=back,
        )
        children: list[ft.Control] = [header]
        if self.feedback_text:
            color = success_color() if self.feedback_kind == "success" else None
            is_error = self.feedback_kind == "error"
            children.append(
                info_banner(
                    self.feedback_text,
                    icon=ft.Icons.ERROR_OUTLINE if is_error else ft.Icons.INFO_OUTLINE,
                    is_error=is_error,
                    color=color,
                )
            )

        children.append(card(ft.Column([
            ft.Row([
                icon_badge(ft.Icons.DOWNLOAD, "#F59E0B", size=42),
                ft.Column([
                    ft.Text("Download backup", size=15, weight=ft.FontWeight.W_600),
                    ft.Text(
                        "Save an encrypted copy of the current unlocked vault.",
                        size=12,
                        color=_MUTED,
                    ),
                ], spacing=2, tight=True, expand=True),
            ], spacing=12, vertical_alignment=ft.CrossAxisAlignment.CENTER),
            ft.FilledButton(
                key="backup_download",
                content="Download backup…",
                icon=ft.Icons.SAVE_ALT,
                disabled=self.busy,
                on_click=self._download_backup,
            ),
        ], spacing=12, tight=True)))

        children.append(card(ft.Column([
            ft.Row([
                icon_badge(ft.Icons.UPLOAD_FILE, "#0EA5E9", size=42),
                ft.Column([
                    ft.Text("View or restore a backup", size=15, weight=ft.FontWeight.W_600),
                    ft.Text(
                        "Choose a file or enter a Windows path. Restore is only allowed on a fresh device.",
                        size=12,
                        color=_MUTED,
                    ),
                ], spacing=2, tight=True, expand=True),
            ], spacing=12, vertical_alignment=ft.CrossAxisAlignment.CENTER),
            self.file_field,
            self.picked_label,
            ft.Row([
                ft.OutlinedButton(
                    key="backup_preview",
                    content="View backup",
                    icon=ft.Icons.SEARCH,
                    disabled=self.busy,
                    on_click=self._preview,
                ),
                ft.FilledTonalButton(
                    key="backup_pick_file",
                    content="Choose backup…",
                    icon=ft.Icons.FILE_OPEN,
                    disabled=self.busy,
                    on_click=self._pick_backup,
                ),
                ft.FilledButton(
                    key="backup_restore",
                    content="Restore",
                    icon=ft.Icons.RESTORE,
                    disabled=self.busy,
                    on_click=self._restore,
                ),
            ], spacing=8, run_spacing=8, wrap=True),
        ], spacing=12, tight=True)))

        children.append(info_banner(
            "Backups use the existing master-password-wrapped vault key. Your master password is not stored in the backup; restore it only onto a device that does not already contain another vault.",
            icon=ft.Icons.ENHANCED_ENCRYPTION,
            color="#0D9488",
        ))
        return ft.Column(children, spacing=16, horizontal_alignment=ft.CrossAxisAlignment.STRETCH)
