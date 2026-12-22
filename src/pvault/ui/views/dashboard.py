"""Dashboard: vault overview, quick actions and recent accounts."""

from __future__ import annotations

import flet as ft

from pvault.ui.components import (
    account_tile,
    card,
    empty_state,
    format_duration,
    icon_badge,
    info_banner,
    page_header,
)
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT


def _stat_card(icon: ft.IconData, label: str, value: str, color: str) -> ft.Control:
    content = ft.Container(
        col={"xs": 6, "md": 3},
        content=ft.Row(
            [
                icon_badge(icon, color, size=42),
                ft.Column(
                    [
                        ft.Text(value, size=22, weight=ft.FontWeight.W_700, max_lines=1),
                        ft.Text(label, size=12, color=_MUTED, max_lines=2),
                    ],
                    spacing=1,
                    tight=True,
                    expand=True,
                ),
            ],
            spacing=12,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        ),
        bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
        border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
        border_radius=16,
        padding=ft.Padding.symmetric(horizontal=14, vertical=14),
    )
    return content


def _action_card(
    icon: ft.IconData,
    title: str,
    subtitle: str,
    color: str,
    on_click,
    *,
    key: str | None = None,
) -> ft.Control:
    return ft.Container(
        col={"xs": 12, "sm": 6, "md": 3},
        content=ft.Container(
            key=key,
            content=ft.Column(
                [
                    icon_badge(icon, color, size=42),
                    ft.Text(title, size=14, weight=ft.FontWeight.W_600),
                    ft.Text(subtitle, size=12, color=_MUTED),
                ],
                spacing=8,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.START,
            ),
            padding=16,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
            border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
            border_radius=16,
            ink=True,
            on_click=on_click,
        ),
    )


class DashboardView(BaseView):
    nav = 0

    def build(self) -> ft.Control:
        app = self.app
        service = app.service
        accounts = service.list_accounts()
        stats = service.stats()

        header = page_header(
            "Dashboard",
            "Welcome back. Your vault is unlocked and encrypted on this device.",
            actions=[
                ft.FilledButton(
                    key="dashboard_add",
                    content="Add account",
                    icon=ft.Icons.ADD,
                    on_click=lambda e: app.navigate("account_form"),
                )
            ],
        )

        children: list[ft.Control] = [header]

        if stats.corrupted:
            children.append(
                info_banner(
                    f"{stats.corrupted} account record(s) failed their integrity check and are "
                    "hidden. They may have been modified outside the app.",
                    icon=ft.Icons.WARNING_AMBER,
                    is_error=True,
                )
            )

        children.append(
            ft.ResponsiveRow(
                spacing=12,
                run_spacing=12,
                controls=[
                    _stat_card(ft.Icons.KEY, "Accounts in vault", str(stats.total), "#2563EB"),
                    _stat_card(ft.Icons.STAR, "Favourites", str(stats.favorites), "#F59E0B"),
                    _stat_card(ft.Icons.CATEGORY, "Categories in use", str(len(stats.categories)), "#8B5CF6"),
                    _stat_card(ft.Icons.SHIELD, "Record encryption", "AES-256", "#0D9488"),
                ],
            )
        )

        children.append(
            ft.Text("Quick actions", size=15, weight=ft.FontWeight.W_600)
        )
        children.append(
            ft.ResponsiveRow(
                spacing=12,
                run_spacing=12,
                controls=[
                    _action_card(
                        ft.Icons.ADD, "Add account", "Save a new login securely",
                        "#2563EB", lambda e: app.navigate("account_form"), key="quick_add",
                    ),
                    _action_card(
                        ft.Icons.AUTO_AWESOME, "Password generator", "Create a strong random password",
                        "#8B5CF6", lambda e: app.navigate("generator"), key="quick_generator",
                    ),
                    _action_card(
                        ft.Icons.CLOUD_SYNC, "Sync & backup", "Encrypted vault file or WebDAV",
                        "#0EA5E9", lambda e: app.navigate("sync"), key="quick_sync",
                    ),
                    _action_card(
                        ft.Icons.BACKUP, "Backup & restore", ".vaultbackup · Phase 6",
                        "#F59E0B", lambda e: app.navigate("backup"), key="quick_backup",
                    ),
                ],
            )
        )

        # ------------------------------------------------------ recent accounts
        recent = sorted(accounts, key=lambda a: (a.updated_at, a.created_at), reverse=True)[:5]
        recent_block: list[ft.Control] = [
            ft.Row(
                [
                    ft.Text("Recently updated", size=15, weight=ft.FontWeight.W_600, expand=True),
                ] + (
                    [
                        ft.TextButton(
                            content="View all",
                            on_click=lambda e: app.navigate("accounts"),
                        )
                    ]
                    if accounts
                    else []
                ),
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
        ]
        if recent:
            recent_block.extend(account_tile(app, account) for account in recent)
        else:
            recent_block.append(
                empty_state(
                    ft.Icons.KEY,
                    "No accounts yet",
                    "Add your first account. It is encrypted with AES-256-GCM before it "
                    "touches the disk.",
                    action=ft.FilledButton(
                        content="Add your first account",
                        icon=ft.Icons.ADD,
                        on_click=lambda e: app.navigate("account_form"),
                    ),
                )
            )
        children.append(card(ft.Column(recent_block, spacing=10, tight=True)))

        # ------------------------------------------------------------- security
        timeout = format_duration(service.auto_lock_seconds)
        autolock_text = (
            "The vault locks itself automatically after "
            f"{timeout} of inactivity."
            if service.auto_lock_seconds > 0
            else "Automatic locking is currently switched off. Turning it on is recommended."
        )
        children.append(
            card(
                ft.Column(
                    [
                        ft.Row(
                            [
                                icon_badge(ft.Icons.TIMER, "#0D9488", size=42),
                                ft.Column(
                                    [
                                        ft.Text("Auto-lock protection", size=15, weight=ft.FontWeight.W_600),
                                        ft.Text(autolock_text, size=12, color=_MUTED),
                                    ],
                                    spacing=2,
                                    tight=True,
                                    expand=True,
                                ),
                            ],
                            spacing=12,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                        ft.TextButton(
                            content="Open security settings",
                            icon=ft.Icons.SHIELD,
                            on_click=lambda e: app.navigate("settings"),
                        ),
                    ],
                    spacing=6,
                    tight=True,
                    horizontal_alignment=ft.CrossAxisAlignment.START,
                )
            )
        )
        return ft.Column(children, spacing=18, horizontal_alignment=ft.CrossAxisAlignment.STRETCH)
