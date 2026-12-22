"""Settings: appearance, security (auto-lock / lock / change password), roadmap links, about."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import flet as ft

from pvault import __version__
from pvault.core.errors import InvalidCredentialsError, ValidationError, VaultCorruptionError
from pvault.core.paths import migrate_database_to_directory
from pvault.core.validators import (
    MIN_MASTER_PASSWORD_LENGTH,
    MIN_MASTER_PASSWORD_SCORE,
    master_password_problems,
)
from pvault.security.passwords import estimate_strength
from pvault.ui.components import (
    RequirementRow,
    StrengthMeter,
    card,
    format_duration,
    icon_badge,
    info_banner,
    page_header,
    pill,
)
from pvault.ui.theme import theme_mode_from_str
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT

# (seconds, label). 0 disables auto-lock entirely.
AUTO_LOCK_CHOICES: tuple[tuple[int, str], ...] = (
    (60, "1 minute"),
    (300, "5 minutes"),
    (900, "15 minutes"),
    (1800, "30 minutes"),
    (3600, "1 hour"),
    (0, "Never (not recommended)"),
)

_THEME_VALUES = ("system", "light", "dark")


class ChangeMasterPasswordDialog:
    """Modal dialog that re-wraps the vault key under a new master password."""

    def __init__(self, app) -> None:
        self.app = app
        self.busy = False

        self.current = ft.TextField(
            key="change_current",
            label="Current master password",
            password=True,
            can_reveal_password=True,
            autofocus=True,
        )
        self.new = ft.TextField(
            key="change_new",
            label="New master password",
            password=True,
            can_reveal_password=True,
            on_change=self._on_new_change,
        )
        self.confirm = ft.TextField(
            key="change_confirm",
            label="Confirm new master password",
            password=True,
            can_reveal_password=True,
            on_submit=self._submit,
        )
        self.strength = StrengthMeter()
        self.strength.update("")
        self.rule_length = RequirementRow(f"At least {MIN_MASTER_PASSWORD_LENGTH} characters")
        self.rule_strength = RequirementRow("Not a commonly used or easily guessed password")
        self.error = ft.Text("", size=13, color=ft.Colors.ERROR, visible=False)
        self.cancel_btn = ft.TextButton(
            key="change_cancel", content="Cancel", on_click=self._cancel, disabled=False
        )
        self.save_btn = ft.FilledButton(
            key="change_save", content="Change password", icon=ft.Icons.LOCK_RESET, on_click=self._submit
        )

        self.dialog = ft.AlertDialog(
            modal=True,
            icon=ft.Icon(ft.Icons.LOCK_RESET, color=ft.Colors.PRIMARY),
            title=ft.Text("Change master password"),
            content=ft.Container(
                width=440,
                content=ft.Column(
                    [
                        ft.Text(
                            "Only the key that protects your vault is re-wrapped. Existing accounts "
                            "stay encrypted exactly as they are and do not need to be changed.",
                            size=12,
                            color=_MUTED,
                        ),
                        self.current,
                        self.new,
                        self.strength.control,
                        ft.Column(
                            [self.rule_length.control, self.rule_strength.control],
                            spacing=4,
                            tight=True,
                            horizontal_alignment=ft.CrossAxisAlignment.START,
                        ),
                        self.confirm,
                        self.error,
                    ],
                    spacing=10,
                    tight=True,
                    horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                    scroll=ft.ScrollMode.AUTO,
                ),
            ),
            actions=[self.cancel_btn, self.save_btn],
            actions_alignment=ft.MainAxisAlignment.END,
        )

    # ------------------------------------------------------------- helpers
    def _set_error(self, message: str) -> None:
        self.error.value = message
        self.error.visible = bool(message)
        self.app.page.update()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.current.disabled = busy
        self.new.disabled = busy
        self.confirm.disabled = busy
        self.cancel_btn.disabled = busy
        self.save_btn.disabled = busy
        if busy:
            self.save_btn.content = ft.Row(
                [
                    ft.ProgressRing(width=16, height=16, stroke_width=2, color=ft.Colors.ON_PRIMARY),
                    ft.Text("Re-wrapping key…"),
                ],
                tight=True,
                spacing=8,
                alignment=ft.MainAxisAlignment.CENTER,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
        else:
            self.save_btn.content = "Change password"
        self.app.page.update()

    def open(self) -> None:
        self.app.page.show_dialog(self.dialog)

    def _close(self) -> None:
        # Drop every typed secret from the controls as soon as the dialog closes.
        self.current.value = ""
        self.new.value = ""
        self.confirm.value = ""
        self.app.page.pop_dialog()

    # ------------------------------------------------------------ handlers
    def _on_new_change(self, e=None) -> None:
        if self.busy:
            return
        value = self.new.value or ""
        self.rule_length.set(len(value) >= MIN_MASTER_PASSWORD_LENGTH)
        self.rule_strength.set(
            bool(value)
            and len(value) >= MIN_MASTER_PASSWORD_LENGTH
            and estimate_strength(value).score >= MIN_MASTER_PASSWORD_SCORE
        )
        self.strength.update(value)
        self.error.visible = False
        self.app.page.update()

    def _cancel(self, e=None) -> None:
        if self.busy:
            return
        self._close()
        self.app.page.update()

    async def _submit(self, e=None) -> None:
        if self.busy:
            return
        current = self.current.value or ""
        new = self.new.value or ""
        confirm = self.confirm.value or ""
        if not current:
            self._set_error("Enter your current master password.")
            return
        problems = master_password_problems(new)
        if problems:
            self._set_error(problems[0])
            return
        if new != confirm:
            self._set_error("The new master passwords do not match.")
            return
        if new == current:
            self._set_error("Choose a master password that is different from the current one.")
            return

        self._set_busy(True)
        service = self.app.service
        try:
            await asyncio.to_thread(service.change_master_password, current, new)
        except ValidationError as exc:
            self._set_busy(False)
            self._set_error(exc.errors.get("new_password", str(exc)))
            return
        except InvalidCredentialsError as exc:
            self._set_busy(False)
            self._set_error(str(exc))
            return
        except VaultCorruptionError:
            await self.app.on_locked_error()
            return
        except Exception:
            self._set_busy(False)
            self._set_error("Could not change the master password. Please try again.")
            return
        self.busy = False
        self._close()
        self.app.page.update()
        self.app.toast(
            "Master password changed. Use the new password the next time you unlock.",
            icon=ft.Icons.CHECK_CIRCLE,
        )


class SettingsView(BaseView):
    """Settings."""

    nav = 3

    def __init__(self, app) -> None:
        super().__init__(app)
        service = app.service
        self.auto_lock_seconds = service.auto_lock_seconds

        # NOTE: ``selected`` must be a list of strings (Flet's SegmentedButton
        # serialises it as a JSON array; a Python set would fail to serialise).
        mode = service.theme_mode if service.theme_mode in _THEME_VALUES else "system"
        self.theme_seg = ft.SegmentedButton(
            key="settings_theme",
            selected=[mode],
            allow_empty_selection=False,
            allow_multiple_selection=False,
            on_change=self._on_theme,
            segments=[
                ft.Segment(value=name, label=name.title()) for name in _THEME_VALUES
            ],
        )

        # If the stored timeout is not one of the preset choices, add it so the
        # dropdown always reflects the real setting.
        choices = list(AUTO_LOCK_CHOICES)
        if self.auto_lock_seconds not in [value for value, _ in choices]:
            choices.insert(0, (self.auto_lock_seconds, format_duration(self.auto_lock_seconds).title()))
        self.auto_lock_dd = ft.Dropdown(
            key="settings_auto_lock",
            label="Lock after inactivity",
            value=str(self.auto_lock_seconds),
            options=[ft.DropdownOption(key=str(value), text=label) for value, label in choices],
            on_select=self._on_auto_lock,
        )

    # ------------------------------------------------------------ handlers
    def _on_theme(self, e) -> None:
        # Flet delivers the chosen segment values in ``e.data``; fall back to
        # the control's ``selected`` list (used by tests and older clients).
        selected = getattr(e, "data", None)
        if not isinstance(selected, (list, tuple, set)) or not selected:
            selected = getattr(e.control, "selected", None) or []
        mode = next((value for value in selected if value in _THEME_VALUES), "system")
        self.theme_seg.selected = [mode]
        self.app.touch()
        self.app.set_theme(mode)

    def _on_auto_lock(self, e) -> None:
        raw = e.control.value
        try:
            seconds = int(raw)
        except (TypeError, ValueError):
            return
        self.app.touch()
        try:
            self.app.service.set_auto_lock_seconds(seconds)
        except ValidationError as exc:
            self.app.toast(exc.errors.get("auto_lock", str(exc)), error=True)
            return
        self.auto_lock_seconds = seconds
        self.app.render()
        if seconds > 0:
            self.app.toast(f"Vault will lock after {format_duration(seconds)} of inactivity.")
        else:
            self.app.toast(
                "Automatic locking is off. Your vault stays unlocked until you lock it or close the app.",
                error=True,
                icon=ft.Icons.WARNING_AMBER,
            )

    def _change_password(self, e=None) -> None:
        self.app.touch()
        ChangeMasterPasswordDialog(self.app).open()

    def _lock_now(self, e=None) -> None:
        self.app.lock_now()

    def _open_data_folder(self, e=None) -> None:
        app = self.app
        if app.db_path is None:
            app.toast("No local database path is configured.", error=True)
            return
        folder = app.db_path.parent
        try:
            folder.mkdir(parents=True, exist_ok=True)
            if sys.platform == "win32":
                os.startfile(str(folder))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(folder)])
            else:
                subprocess.Popen(["xdg-open", str(folder)])
        except Exception:
            app.toast("Could not open the local data folder.", error=True)

    def _choose_data_folder(self, e=None) -> None:
        async def choose() -> None:
            picker = ft.FilePicker()
            services = getattr(self.app.page, "services", None)
            if isinstance(services, list):
                services.append(picker)
            try:
                folder = await picker.get_directory_path(
                    dialog_title="Choose Personal Vault local data folder"
                )
            except Exception:
                self.app.toast("Folder selection is not available on this device.", error=True)
                return
            if not folder:
                return
            destination = Path(folder)
            if self.app.db_path is None:
                self.app.toast("Local database migration is unavailable in this session.", error=True)
                return
            source = self.app.db_path
            if source.parent.resolve(strict=False) == destination.resolve(strict=False):
                self.app.toast("The vault is already saved in that folder.")
                return

            def migrate() -> Path:
                return migrate_database_to_directory(source, destination)

            try:
                target = await asyncio.to_thread(migrate)
            except Exception as exc:
                self.app.toast(f"Could not move the local data: {exc}", error=True)
                return
            self.app.close()
            if getattr(sys, "frozen", False):
                try:
                    subprocess.Popen([sys.executable], cwd=str(target.parent))
                except OSError:
                    # The old process is already closed to avoid writes to the
                    # old database. The location marker ensures a manual relaunch
                    # opens the copied database.
                    pass
            close_window = getattr(self.app.page.window, "close", None)
            if callable(close_window):
                result = close_window()
                if asyncio.iscoroutine(result):
                    await result

        self.app.page.run_task(choose)

    # --------------------------------------------------------------- build
    def _feature_tile(
        self,
        *,
        key: str,
        icon: ft.IconData,
        icon_color: str,
        title: str,
        subtitle: str,
        phase: int | None,
        on_click,
    ) -> ft.Control:
        trailing: list[ft.Control] = []
        if phase is not None:
            trailing.append(pill(f"Phase {phase}", color=icon_color))
        trailing.append(ft.Icon(ft.Icons.CHEVRON_RIGHT, color=_MUTED, size=20))
        return ft.Container(
            key=key,
            content=ft.Row(
                [
                    icon_badge(icon, icon_color, size=40),
                    ft.Column(
                        [
                            ft.Text(title, size=14, weight=ft.FontWeight.W_600),
                            ft.Text(subtitle, size=12, color=_MUTED),
                        ],
                        spacing=2,
                        expand=True,
                        tight=True,
                    ),
                    *trailing,
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            padding=ft.Padding.symmetric(horizontal=12, vertical=10),
            border_radius=12,
            ink=True,
            on_click=on_click,
        )

    def build(self) -> ft.Control:
        app = self.app
        header = page_header("Settings", "Appearance, security, sync & backup and features on the way.")

        # Keep the controls in step with the service, even when the screen is
        # re-rendered after a change made somewhere else (or restored on start).
        current_mode = app.service.theme_mode
        self.theme_seg.selected = [current_mode if current_mode in _THEME_VALUES else "system"]
        seconds = app.service.auto_lock_seconds
        self.auto_lock_dd.value = str(seconds)

        # ------------------------------------------------------- appearance
        appearance = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(ft.Icons.COLOR_LENS, "#8B5CF6", size=38),
                            ft.Column(
                                [
                                    ft.Text("Appearance", size=15, weight=ft.FontWeight.W_600),
                                    ft.Text("Choose how Personal Vault looks on this device.", size=12, color=_MUTED),
                                ],
                                spacing=1,
                                tight=True,
                                expand=True,
                            ),
                        ],
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self.theme_seg,
                ],
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        # --------------------------------------------------------- security
        change_row = ft.Container(
            key="settings_change_password",
            content=ft.Row(
                [
                    icon_badge(ft.Icons.KEY, "#2563EB", size=40),
                    ft.Column(
                        [
                            ft.Text("Change master password", size=14, weight=ft.FontWeight.W_600),
                            ft.Text(
                                "Re-wraps your vault key. Existing accounts are not re-encrypted.",
                                size=12,
                                color=_MUTED,
                            ),
                        ],
                        spacing=2,
                        expand=True,
                        tight=True,
                    ),
                    ft.Icon(ft.Icons.CHEVRON_RIGHT, color=_MUTED, size=20),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            padding=ft.Padding.symmetric(horizontal=4, vertical=6),
            border_radius=12,
            ink=True,
            on_click=self._change_password,
        )

        security = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(ft.Icons.SHIELD, "#0D9488", size=38),
                            ft.Column(
                                [
                                    ft.Text("Security", size=15, weight=ft.FontWeight.W_600),
                                    ft.Text(
                                        "Your master password and decrypted data live only in memory "
                                        "while the vault is unlocked.",
                                        size=12,
                                        color=_MUTED,
                                    ),
                                ],
                                spacing=1,
                                tight=True,
                                expand=True,
                            ),
                        ],
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self.auto_lock_dd,
                    ft.Text(
                        "Inactivity is measured from your last action in the app. Closing the app "
                        "always locks the vault.",
                        size=12,
                        color=_MUTED,
                    ),
                    ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                    change_row,
                    ft.Row(
                        [
                            ft.FilledTonalButton(
                                key="settings_lock_now",
                                content="Lock vault now",
                                icon=ft.Icons.LOCK,
                                on_click=self._lock_now,
                            )
                        ]
                    ),
                ],
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        # --------------------------------------------------- local data location
        db_path_text = str(app.db_path) if app.db_path is not None else "In-memory test database"
        local_data_card = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(ft.Icons.FOLDER, "#14B8A6", size=38),
                            ft.Column(
                                [
                                    ft.Text("Local data location", size=15, weight=ft.FontWeight.W_600),
                                    ft.Text(
                                        "Choose where the encrypted local SQLite vault database is stored.",
                                        size=12,
                                        color=_MUTED,
                                    ),
                                ],
                                spacing=1,
                                tight=True,
                                expand=True,
                            ),
                        ],
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Column(
                        [
                            ft.Text("Current database", size=11, color=_MUTED),
                            ft.Text(db_path_text, size=12, selectable=True),
                        ],
                        spacing=2,
                        tight=True,
                    ),
                    ft.Row(
                        [
                            ft.OutlinedButton(
                                key="settings_open_data_folder",
                                content="View folder",
                                icon=ft.Icons.FOLDER_OPEN,
                                on_click=self._open_data_folder,
                            ),
                            ft.FilledTonalButton(
                                key="settings_change_data_folder",
                                content="Change folder…",
                                icon=ft.Icons.DRIVE_FILE_MOVE,
                                on_click=self._choose_data_folder,
                            ),
                        ],
                        spacing=8,
                        run_spacing=8,
                        wrap=True,
                    ),
                ],
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        # ------------------------------------------------------------ cloud
        cloud_card = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(ft.Icons.CLOUD_SYNC, "#0EA5E9", size=38),
                            ft.Column(
                                [
                                    ft.Text("Sync & Backup", size=15, weight=ft.FontWeight.W_600),
                                    ft.Text(
                                        "Encrypted JSON vault file in a synced folder or on WebDAV — ciphertext only, no OAuth.",
                                        size=12,
                                        color=_MUTED,
                                    ),
                                ],
                                spacing=1,
                                tight=True,
                                expand=True,
                            ),
                        ],
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self._feature_tile(
                        key="settings_cloud_sync",
                        icon=ft.Icons.CLOUD_SYNC,
                        icon_color="#0EA5E9",
                        title="Sync & Backup",
                        subtitle="Encrypted vault file · synced folder or WebDAV",
                        phase=None,
                        on_click=lambda e: app.navigate("sync"),
                    ),
                ],
                spacing=6,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        # ---------------------------------------------------- coming phases
        features = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(ft.Icons.AUTO_AWESOME, "#F59E0B", size=38),
                            ft.Column(
                                [
                                    ft.Text("Features in development", size=15, weight=ft.FontWeight.W_600),
                                    ft.Text(
                                        "These screens are previews. They are not active in this build.",
                                        size=12,
                                        color=_MUTED,
                                    ),
                                ],
                                spacing=1,
                                tight=True,
                                expand=True,
                            ),
                        ],
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self._feature_tile(
                        key="settings_biometrics",
                        icon=ft.Icons.FINGERPRINT,
                        icon_color="#14B8A6",
                        title="Biometric unlock",
                        subtitle="Fingerprint / face unlock backed by the platform keystore",
                        phase=4,
                        on_click=lambda e: app.toast(
                            "Biometric unlock arrives in Phase 4 and is not active in this build."
                        ),
                    ),
                    self._feature_tile(
                        key="settings_recovery",
                        icon=ft.Icons.EMAIL,
                        icon_color="#8B5CF6",
                        title="Recovery key & recovery emails",
                        subtitle="Two-email OTP + offline recovery key",
                        phase=5,
                        on_click=lambda e: app.navigate("recovery_setup"),
                    ),
                    self._feature_tile(
                        key="settings_backup",
                        icon=ft.Icons.BACKUP,
                        icon_color="#F59E0B",
                        title="Backup & Restore",
                        subtitle="Download or restore an encrypted vault backup",
                        phase=None,
                        on_click=lambda e: app.navigate("backup"),
                    ),
                ],
                spacing=6,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        # ------------------------------------------------------------ about
        db_path_text = str(app.db_path) if app.db_path is not None else "In-memory test database"
        about = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(ft.Icons.INFO_OUTLINE, "#64748B", size=38),
                            ft.Column(
                                [
                                    ft.Text("About Personal Vault", size=15, weight=ft.FontWeight.W_600),
                                    ft.Text(
                                        f"Version {__version__} · Local vault + encrypted vault file sync",
                                        size=12,
                                        color=_MUTED,
                                    ),
                                ],
                                spacing=1,
                                tight=True,
                                expand=True,
                            ),
                        ],
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    info_banner(
                        "Encryption: AES-256-GCM (96-bit random nonces, per-purpose AAD) · "
                        "Key derivation: Argon2id (64 MiB, 3 passes, 4 lanes) · "
                        "Storage: local SQLite with WAL and secure_delete. Nothing leaves this device "
                        "unless you set up Sync & Backup.",
                        icon=ft.Icons.ENHANCED_ENCRYPTION,
                        color="#0D9488",
                    ),
                    ft.Column(
                        [
                            ft.Text("Local database", size=11, color=_MUTED),
                            ft.Text(db_path_text, size=12, selectable=True),
                        ],
                        spacing=2,
                        tight=True,
                    ),
                ],
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        return ft.Column(
            [header, appearance, security, local_data_card, cloud_card, features, about],
            spacing=16,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        )
