"""Honest previews of screens whose features arrive in later phases."""

from __future__ import annotations

from typing import Callable, Sequence

import flet as ft

from pvault.ui.components import card, icon_badge, info_banner, page_header, pill
from pvault.ui.theme import success_color
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT


class PlaceholderView(BaseView):
    """Explains what a not-yet-implemented feature will do. Nothing is faked."""

    nav = None

    def __init__(
        self,
        app,
        *,
        key: str,
        title: str,
        icon: ft.IconData,
        phase: int,
        color: str,
        summary: str,
        points: Sequence[str],
        on_back: Callable[[], None],
        back_label: str = "Back",
        standalone: bool = False,
    ) -> None:
        super().__init__(app)
        self.key = key
        self.title = title
        self.icon = icon
        self.phase = phase
        self.color = color
        self.summary = summary
        self.points = tuple(points)
        self.on_back = on_back
        self.back_label = back_label
        self.standalone = standalone

    def build(self) -> ft.Control:
        back_icon = ft.IconButton(
            icon=ft.Icons.ARROW_BACK,
            tooltip="Back",
            on_click=lambda e: self.on_back(),
        )
        header = page_header(
            self.title, f"Planned for Phase {self.phase}", leading=back_icon
        )
        body = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(self.icon, self.color, size=54),
                            ft.Column(
                                [
                                    pill(f"Phase {self.phase}", color=self.color),
                                    ft.Text(self.summary, size=14, color=ft.Colors.ON_SURFACE),
                                ],
                                spacing=8,
                                expand=True,
                                tight=True,
                            ),
                        ],
                        spacing=14,
                        vertical_alignment=ft.CrossAxisAlignment.START,
                    ),
                    ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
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
                            for point in self.points
                        ],
                        spacing=10,
                        tight=True,
                    ),
                    info_banner(
                        "This screen is a preview of the planned feature. It is not available "
                        "in this build yet, and nothing here is simulated."
                    ),
                ],
                spacing=14,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )
        content = ft.Column(
            [
                header,
                body,
                ft.Row(
                    [
                        ft.FilledTonalButton(
                            content=self.back_label,
                            icon=ft.Icons.ARROW_BACK,
                            on_click=lambda e: self.on_back(),
                        )
                    ]
                ),
            ],
            spacing=18,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        )
        if self.standalone:
            return ft.Container(
                content=content,
                expand=True,
                padding=ft.Padding.symmetric(horizontal=16, vertical=14),
            )
        return content


# ------------------------------------------------------------------ factories
def backup_view(app) -> PlaceholderView:
    return PlaceholderView(
        app,
        key="placeholder_backup",
        title="Backup & Restore",
        icon=ft.Icons.BACKUP,
        phase=6,
        color="#F59E0B",
        summary=(
            "Encrypted .vaultbackup files, protected by a separate backup password and "
            "independent of your Google account."
        ),
        points=(
            "AES-256-GCM with a key derived from the backup password using Argon2id (fresh salt and nonce every time).",
            "The file records its schema version, KDF parameters and an integrity check before anything is restored.",
            "Restores onto any device, including a brand-new installation on another computer or phone.",
            "No plaintext export by default; any optional plaintext export would require an explicit warning and confirmation.",
        ),
        on_back=lambda: app.navigate("settings"),
    )


def recovery_setup_view(app) -> PlaceholderView:
    return PlaceholderView(
        app,
        key="placeholder_recovery_setup",
        title="Recovery Emails",
        icon=ft.Icons.EMAIL,
        phase=5,
        color="#8B5CF6",
        summary=(
            "Recovery lets you regain access with your offline recovery key plus two email "
            "OTPs. It needs the trusted recovery backend (Phase 5) before it can be enrolled safely."
        ),
        points=(
            "Two different recovery email addresses, both verified before recovery is enabled.",
            "A one-time recovery key, shown once and confirmed as saved offline.",
            "Email addresses are encrypted on this device before they reach Google Sheets; settings only ever show masked forms.",
            "Changing recovery emails requires re-authentication and verification of the new addresses.",
        ),
        on_back=lambda: app.navigate("settings"),
    )


def forgot_view(app) -> PlaceholderView:
    return PlaceholderView(
        app,
        key="placeholder_forgot",
        title="Forgot master password",
        icon=ft.Icons.LOCK_RESET,
        phase=5,
        color="#DC2626",
        summary=(
            "Master password recovery is not available in this build yet. There is "
            "deliberately no way to bypass your master password on this device."
        ),
        points=(
            "Phase 5 adds two-email OTP verification together with your offline recovery key.",
            "Email OTPs only authorize the recovery session — they can never decrypt your data.",
            "Without your recovery key (or a device that is already unlocked), nobody can recover the encrypted vault.",
            "Resetting the master password keeps every existing encrypted account record; nothing is deleted or reset.",
        ),
        on_back=lambda: app.show_login(),
        back_label="Back to login",
        standalone=True,
    )
