"""Reusable UI building blocks shared by the views."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Sequence

import flet as ft

from pvault.core.models import Account
from pvault.security.passwords import STRENGTH_LABELS, estimate_strength
from pvault.ui.theme import BRAND_GRADIENT, category_style, strength_color, success_color

if TYPE_CHECKING:  # pragma: no cover
    from pvault.ui.app import App


# ----------------------------------------------------------------- primitives
def card(
    content: ft.Control,
    *,
    padding: int | ft.Padding = 20,
    col: dict[str, int] | int | None = None,
    expand: bool = False,
    on_click=None,
    bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
) -> ft.Container:
    """A softly outlined surface used for every panel in the app."""
    container = ft.Container(
        content=content,
        padding=padding,
        bgcolor=bgcolor,
        border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
        border_radius=16,
        expand=expand,
        on_click=on_click,
    )
    if col is not None:
        container.col = col
    return container


def pill(text: str, *, icon: ft.IconData | None = None, color: str | None = None) -> ft.Container:
    """Small rounded status label."""
    tint = color or "#2563EB"
    children: list[ft.Control] = []
    if icon is not None:
        children.append(ft.Icon(icon, size=13, color=tint))
    children.append(ft.Text(text, size=11, weight=ft.FontWeight.W_600, color=tint))
    return ft.Container(
        content=ft.Row(children, spacing=4, tight=True, vertical_alignment=ft.CrossAxisAlignment.CENTER),
        bgcolor=ft.Colors.with_opacity(0.12, tint),
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=10, vertical=4),
    )


def checkbox_with_text(
    checkbox: ft.Checkbox,
    text: str,
    *,
    on_text_click=None,
) -> ft.Control:
    """Checkbox followed by wrapping label text.

    Flet's built-in ``Checkbox.label`` is a single line that clips on narrow
    screens, so longer labels are rendered as a separate wrapping ``Text``.
    """
    label = ft.Text(text, size=13, color=ft.Colors.ON_SURFACE, expand=True)
    label_box = ft.Container(content=label, expand=True)
    if on_text_click is not None:
        label_box.on_click = on_text_click
        label_box.ink = True
        label_box.border_radius = 8
        label_box.padding = ft.Padding.symmetric(horizontal=4, vertical=2)
    return ft.Row(
        [checkbox, label_box],
        spacing=6,
        vertical_alignment=ft.CrossAxisAlignment.START,
        tight=True,
    )


def icon_badge(icon: ft.IconData, color: str, *, size: int = 40) -> ft.Container:
    return ft.Container(
        width=size,
        height=size,
        border_radius=size * 0.3,
        bgcolor=ft.Colors.with_opacity(0.14, color),
        alignment=ft.Alignment.CENTER,
        content=ft.Icon(icon, color=color, size=size * 0.52),
    )


def category_avatar(category: str, *, size: int = 42) -> ft.Container:
    icon, color = category_style(category)
    return icon_badge(icon, color, size=size)


def brand_mark(size: int = 60) -> ft.Container:
    return ft.Container(
        width=size,
        height=size,
        border_radius=size * 0.28,
        gradient=ft.LinearGradient(
            begin=ft.Alignment.TOP_LEFT, end=ft.Alignment.BOTTOM_RIGHT, colors=list(BRAND_GRADIENT)
        ),
        alignment=ft.Alignment.CENTER,
        content=ft.Icon(ft.Icons.SHIELD, color="#FFFFFF", size=size * 0.52),
    )


def info_banner(
    text: str,
    *,
    icon: ft.IconData = ft.Icons.INFO_OUTLINE,
    color: str | None = None,
    is_error: bool = False,
) -> ft.Container:
    tint = color or (ft.Colors.ERROR if is_error else "#2563EB")
    return ft.Container(
        content=ft.Row(
            [
                ft.Icon(icon, color=tint, size=18),
                ft.Text(text, size=13, color=ft.Colors.ON_SURFACE, expand=True),
            ],
            spacing=10,
            vertical_alignment=ft.CrossAxisAlignment.START,
        ),
        bgcolor=ft.Colors.with_opacity(0.10, tint),
        border=ft.Border.all(1, ft.Colors.with_opacity(0.25, tint)),
        border_radius=12,
        padding=ft.Padding.symmetric(horizontal=14, vertical=12),
    )


def page_header(
    title: str,
    subtitle: str | None = None,
    *,
    actions: Sequence[ft.Control] | None = None,
    leading: ft.Control | None = None,
) -> ft.Control:
    title_block: list[ft.Control] = [
        ft.Text(title, size=26, weight=ft.FontWeight.BOLD, color=ft.Colors.ON_SURFACE)
    ]
    if subtitle:
        title_block.append(
            ft.Text(subtitle, size=13, color=ft.Colors.ON_SURFACE_VARIANT)
        )
    left: list[ft.Control] = []
    if leading is not None:
        left.append(leading)
    left.append(ft.Column(title_block, spacing=2, tight=True, expand=True))

    controls: list[ft.Control] = [ft.Row(left, spacing=8, vertical_alignment=ft.CrossAxisAlignment.CENTER, expand=True)]
    if actions:
        controls.append(ft.Row(list(actions), spacing=8, wrap=True, run_spacing=8))
    return ft.Column(controls, spacing=12)


def empty_state(
    icon: ft.IconData,
    title: str,
    message: str,
    *,
    action: ft.Control | None = None,
) -> ft.Container:
    children: list[ft.Control] = [
        ft.Container(
            width=64,
            height=64,
            border_radius=20,
            bgcolor=ft.Colors.with_opacity(0.10, ft.Colors.PRIMARY),
            alignment=ft.Alignment.CENTER,
            content=ft.Icon(icon, size=30, color=ft.Colors.PRIMARY),
        ),
        ft.Text(title, size=17, weight=ft.FontWeight.W_600, text_align=ft.TextAlign.CENTER),
        ft.Text(
            message,
            size=13,
            color=ft.Colors.ON_SURFACE_VARIANT,
            text_align=ft.TextAlign.CENTER,
        ),
    ]
    if action is not None:
        children.append(action)
    return ft.Container(
        content=ft.Column(
            children,
            spacing=10,
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
        ),
        padding=ft.Padding.symmetric(horizontal=20, vertical=36),
        alignment=ft.Alignment.CENTER,
    )


# -------------------------------------------------------------- strength meter
class StrengthMeter:
    """Progress bar + label that follows a password's estimated strength."""

    def __init__(self) -> None:
        self.bar = ft.ProgressBar(
            value=0, bar_height=6, border_radius=3, color=ft.Colors.OUTLINE_VARIANT,
            bgcolor=ft.Colors.OUTLINE_VARIANT,
        )
        self.label = ft.Text("", size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        self.column = ft.Column([self.bar, self.label], spacing=4, tight=True)

    @property
    def control(self) -> ft.Control:
        return self.column

    def update(self, password: str) -> None:
        if not password:
            self.bar.value = 0
            self.bar.color = ft.Colors.OUTLINE_VARIANT
            self.label.value = "Strength will appear as you type"
            return
        result = estimate_strength(password)
        self.bar.value = (result.score + 1) / 5
        self.bar.color = strength_color(result.score)
        self.label.value = (
            f"{result.label} · about {int(result.entropy_bits)} bits of estimated entropy"
        )


class RequirementRow:
    """Checklist item that turns green when its rule is satisfied."""

    def __init__(self, label: str) -> None:
        self.label = label
        self.icon = ft.Icon(ft.Icons.RADIO_BUTTON_UNCHECKED, size=16, color=ft.Colors.OUTLINE)
        self.text = ft.Text(label, size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        self.row = ft.Row([self.icon, self.text], spacing=6, tight=True)

    @property
    def control(self) -> ft.Control:
        return self.row

    def set(self, ok: bool) -> None:
        self.icon.icon = ft.Icons.CHECK_CIRCLE if ok else ft.Icons.RADIO_BUTTON_UNCHECKED
        self.icon.color = success_color() if ok else ft.Colors.OUTLINE
        self.text.color = ft.Colors.ON_SURFACE if ok else ft.Colors.ON_SURFACE_VARIANT


# -------------------------------------------------------------------- helpers
def format_timestamp(value: str) -> str:
    """Format a stored ISO-8601 UTC timestamp for display."""
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
        return parsed.strftime("%d %b %Y, %H:%M UTC")
    except ValueError:
        return value


def format_duration(seconds: int) -> str:
    if seconds <= 0:
        return "never"
    if seconds < 60:
        return f"{seconds} second{'s' if seconds != 1 else ''}"
    if seconds < 3600:
        minutes = seconds // 60
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    hours = seconds // 3600
    return f"{hours} hour{'s' if hours != 1 else ''}"


def theme_toggle_button(app: "App") -> ft.Control:
    """Cycles System -> Light -> Dark. Icon reflects the current preference."""
    mode = app.service.theme_mode
    icon = {
        "system": ft.Icons.BRIGHTNESS_AUTO,
        "light": ft.Icons.LIGHT_MODE,
        "dark": ft.Icons.DARK_MODE,
    }.get(mode, ft.Icons.BRIGHTNESS_AUTO)
    return ft.IconButton(
        key="theme_toggle",
        icon=icon,
        tooltip=f"Theme: {mode.title()} (click to change)",
        on_click=lambda e: app.cycle_theme(),
    )


# --------------------------------------------------------------- account tile
def account_tile(app: "App", account: Account) -> ft.Control:
    """A row card for an account in list views."""

    async def copy_username(e: ft.Event) -> None:
        await app.copy_secret(account.username, "Username")

    async def copy_password(e: ft.Event) -> None:
        await app.copy_secret(account.password, "Password")

    subtitle_parts = [account.category]
    if account.username:
        subtitle_parts.append(account.username)
    elif account.url:
        subtitle_parts.append(account.url.split("://", 1)[-1].split("/", 1)[0])

    title_row: list[ft.Control] = [
        ft.Text(
            account.title,
            size=15,
            weight=ft.FontWeight.W_600,
            overflow=ft.TextOverflow.ELLIPSIS,
            max_lines=1,
            expand=True,
        )
    ]
    if account.favorite:
        title_row.append(ft.Icon(ft.Icons.STAR, size=16, color="#F59E0B"))

    return ft.Container(
        key=f"account_tile_{account.id}",
        content=ft.Row(
            [
                category_avatar(account.category),
                ft.Column(
                    [
                        ft.Row(title_row, spacing=6, vertical_alignment=ft.CrossAxisAlignment.CENTER),
                        ft.Text(
                            " · ".join(subtitle_parts),
                            size=12,
                            color=ft.Colors.ON_SURFACE_VARIANT,
                            overflow=ft.TextOverflow.ELLIPSIS,
                            max_lines=1,
                        ),
                    ],
                    spacing=2,
                    expand=True,
                    tight=True,
                ),
                ft.IconButton(
                    key=f"copy_username_{account.id}",
                    icon=ft.Icons.PERSON,
                    icon_size=18,
                    tooltip="Copy username",
                    on_click=copy_username,
                ),
                ft.IconButton(
                    key=f"copy_password_{account.id}",
                    icon=ft.Icons.KEY,
                    icon_size=18,
                    tooltip="Copy password",
                    on_click=copy_password,
                ),
            ],
            spacing=8,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        ),
        bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
        border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
        border_radius=14,
        padding=ft.Padding.symmetric(horizontal=12, vertical=8),
        ink=True,
        on_click=lambda e: app.navigate("account_detail", account_id=account.id),
    )
