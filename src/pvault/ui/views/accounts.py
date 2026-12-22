"""Account list (search, category filter, favourites) and account details."""

from __future__ import annotations

import asyncio
from dataclasses import replace

import flet as ft

from pvault.core.errors import AccountNotFoundError, VaultError, VaultLockedError
from pvault.core.models import CATEGORIES, Account
from pvault.ui.components import (
    account_tile,
    card,
    category_avatar,
    empty_state,
    format_timestamp,
    icon_badge,
    info_banner,
    page_header,
    pill,
)
from pvault.ui.theme import category_style
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT


def _copy_button(key: str, tooltip: str, on_click, *, disabled: bool = False) -> ft.IconButton:
    return ft.IconButton(
        key=key,
        icon=ft.Icons.CONTENT_COPY,
        icon_size=18,
        tooltip=tooltip,
        on_click=on_click,
        disabled=disabled,
    )


class AccountsView(BaseView):
    """Account List."""

    nav = 1
    _ALL = "__all__"

    def __init__(self, app) -> None:
        super().__init__(app)
        self.query = ""
        self.category: str | None = None
        self.favorites_only = False

        self.search = ft.TextField(
            key="accounts_search",
            hint_text="Search title, username, website or notes",
            prefix_icon=ft.Icons.SEARCH,
            on_change=self._on_search,
            border_radius=12,
            filled=True,
        )
        self.category_dd = ft.Dropdown(
            key="accounts_category",
            label="Category",
            value=self._ALL,
            options=[ft.DropdownOption(key=self._ALL, text="All categories")]
            + [ft.DropdownOption(key=name, text=name) for name in CATEGORIES],
            on_select=self._on_category,
            border_radius=12,
        )
        self.fav_check = ft.Checkbox(
            key="accounts_favorites",
            label="Favourites only",
            value=False,
            on_change=self._on_fav,
        )
        self.count_text = ft.Text("", size=13, color=_MUTED)
        self.list_column = ft.Column(spacing=10, tight=True, controls=[])

    # ------------------------------------------------------------- filters
    def _has_filters(self) -> bool:
        return bool(self.query.strip() or self.category or self.favorites_only)

    def _on_search(self, e) -> None:
        self.query = e.control.value or ""
        self.app.touch()
        self._refresh_list()
        self.app.page.update()

    def _on_category(self, e) -> None:
        value = e.control.value
        self.category = None if value in (None, self._ALL, "") else value
        self.app.touch()
        self._refresh_list()
        self.app.page.update()

    def _on_fav(self, e) -> None:
        self.favorites_only = bool(e.control.value)
        self.app.touch()
        self._refresh_list()
        self.app.page.update()

    def _clear_filters(self, e=None) -> None:
        self.query = ""
        self.category = None
        self.favorites_only = False
        self.search.value = ""
        self.category_dd.value = self._ALL
        self.fav_check.value = False
        self.app.touch()
        self._refresh_list()
        self.app.page.update()

    def _refresh_list(self) -> None:
        service = self.app.service
        try:
            accounts = service.list_accounts(
                query=self.query,
                category=self.category,
                favorites_only=self.favorites_only,
            )
        except VaultLockedError:
            return
        session = service.session
        corrupted = sorted(session.corrupted_ids) if session is not None else []

        if self._has_filters():
            self.count_text.value = f"Showing {len(accounts)} of {service.stats().total} accounts"
        else:
            suffix = "account" if len(accounts) == 1 else "accounts"
            self.count_text.value = f"{len(accounts)} {suffix} · encrypted at rest"

        controls: list[ft.Control] = []
        if corrupted:
            controls.append(
                info_banner(
                    f"{len(corrupted)} record(s) could not be decrypted and were skipped because "
                    "their integrity check failed.",
                    icon=ft.Icons.WARNING_AMBER,
                    is_error=True,
                )
            )
        if accounts:
            controls.extend(account_tile(self.app, account) for account in accounts)
        elif self._has_filters():
            controls.append(
                empty_state(
                    ft.Icons.SEARCH_OFF,
                    "No matching accounts",
                    "No accounts match your search or filters.",
                    action=ft.TextButton(
                        key="accounts_clear_filters",
                        content="Clear filters",
                        on_click=self._clear_filters,
                    ),
                )
            )
        else:
            controls.append(
                empty_state(
                    ft.Icons.KEY,
                    "No accounts yet",
                    "Add your first account. It is encrypted with AES-256-GCM before it touches the disk.",
                    action=ft.FilledButton(
                        content="Add account",
                        icon=ft.Icons.ADD,
                        on_click=lambda e: self.app.navigate("account_form"),
                    ),
                )
            )
        self.list_column.controls = controls

    # --------------------------------------------------------------- build
    def build(self) -> ft.Control:
        self._refresh_list()
        app = self.app
        header = page_header(
            "Accounts",
            "Search, filter and manage every saved login.",
            actions=[
                ft.FilledButton(
                    key="accounts_add",
                    content="Add account",
                    icon=ft.Icons.ADD,
                    on_click=lambda e: app.navigate("account_form"),
                )
            ],
        )
        filters = card(
            ft.ResponsiveRow(
                spacing=12,
                run_spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.Container(col={"xs": 12, "md": 6}, content=self.search),
                    ft.Container(col={"xs": 12, "sm": 6, "md": 3}, content=self.category_dd),
                    ft.Container(
                        col={"xs": 12, "sm": 6, "md": 3},
                        content=self.fav_check,
                        alignment=ft.Alignment.CENTER_LEFT,
                    ),
                ],
            ),
            padding=16,
        )
        return ft.Column(
            [header, filters, self.count_text, self.list_column],
            spacing=14,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        )


class AccountDetailView(BaseView):
    """Account Details: reveal/copy secrets, favourite, edit, delete."""

    nav = 1

    def __init__(self, app, account_id: str) -> None:
        super().__init__(app)
        self.account_id = account_id
        self.account: Account | None = None
        self.missing = False
        self.revealed = False
        self.pw_text: ft.Text | None = None
        self.reveal_btn: ft.IconButton | None = None
        try:
            self.account = app.service.get_account(account_id)
        except AccountNotFoundError:
            self.missing = True
        except VaultLockedError:
            self.missing = False

    # -------------------------------------------------------------- helpers
    def _masked(self) -> str:
        assert self.account is not None
        return "•" * 12 if self.account.password else "(no password saved)"

    def _back(self, e=None) -> None:
        self.app.touch()
        self.app.navigate("accounts")

    def _info_row(
        self,
        icon: ft.IconData,
        label: str,
        value: ft.Control,
        actions: list[ft.Control] | None = None,
    ) -> ft.Control:
        return ft.Container(
            content=ft.Row(
                [
                    icon_badge(icon, "#2563EB", size=36),
                    ft.Column(
                        [
                            ft.Text(label, size=11, color=_MUTED),
                            value,
                        ],
                        spacing=2,
                        expand=True,
                        tight=True,
                    ),
                    *(actions or []),
                ],
                spacing=10,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            padding=ft.Padding.symmetric(vertical=8),
        )

    async def _copy(self, value: str, label: str) -> None:
        await self.app.copy_secret(value, label)

    def _toggle_reveal(self, e=None) -> None:
        if self.account is None or self.pw_text is None or self.reveal_btn is None:
            return
        self.app.touch()
        self.revealed = not self.revealed
        self.pw_text.value = self.account.password if self.revealed else self._masked()
        self.pw_text.selectable = self.revealed
        self.reveal_btn.icon = ft.Icons.VISIBILITY_OFF if self.revealed else ft.Icons.VISIBILITY
        self.reveal_btn.tooltip = "Hide password" if self.revealed else "Show password"
        self.app.page.update()

    def _toggle_favorite(self, e=None) -> None:
        if self.account is None:
            return
        try:
            draft = replace(self.account.to_draft(), favorite=not self.account.favorite)
            self.account = self.app.service.update_account(self.account.id, draft)
        except VaultLockedError:
            self.app.page.run_task(self.app.on_locked_error)
            return
        except VaultError as exc:
            self.app.toast(str(exc), error=True)
            return
        was_favorite = self.account.favorite
        self.app.render()
        self.app.toast(
            "Added to favourites." if was_favorite else "Removed from favourites."
        )

    def _confirm_delete(self, e=None) -> None:
        if self.account is None:
            return
        title = self.account.title
        self.app.confirm(
            title="Delete this account?",
            message=(
                f"“{title}” will be removed from this vault and its encrypted data erased. "
                "Once cloud sync is available the deletion will also be propagated to your "
                "other devices. This cannot be undone."
            ),
            confirm_label="Delete",
            destructive=True,
            on_confirm=self._do_delete,
        )

    async def _do_delete(self) -> None:
        if self.account is None:
            return
        title = self.account.title
        try:
            await asyncio.to_thread(self.app.service.delete_account, self.account.id)
        except VaultLockedError:
            await self.app.on_locked_error()
            return
        except VaultError as exc:
            self.app.toast(str(exc), error=True)
            return
        self.account = None
        self.app.navigate("accounts", flash=f"“{title}” was deleted.")

    # ------------------------------------------------------------------ build
    def build(self) -> ft.Control:
        app = self.app
        back = ft.IconButton(
            key="detail_back",
            icon=ft.Icons.ARROW_BACK,
            tooltip="Back to accounts",
            on_click=self._back,
        )
        if self.account is None:
            return ft.Column(
                [
                    page_header("Account details", leading=back),
                    card(
                        empty_state(
                            ft.Icons.KEY_OFF,
                            "This account is no longer available",
                            "It may have been deleted, or the vault was locked.",
                            action=ft.FilledTonalButton(
                                content="Back to accounts",
                                icon=ft.Icons.ARROW_BACK,
                                on_click=self._back,
                            ),
                        )
                    ),
                ],
                spacing=18,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )

        account = self.account
        _, accent = category_style(account.category)

        actions = [
            ft.IconButton(
                key="detail_favorite",
                icon=ft.Icons.STAR if account.favorite else ft.Icons.STAR_BORDER,
                icon_color="#F59E0B" if account.favorite else None,
                tooltip="Remove from favourites" if account.favorite else "Add to favourites",
                on_click=self._toggle_favorite,
            ),
            ft.FilledTonalButton(
                key="detail_edit",
                content="Edit",
                icon=ft.Icons.EDIT,
                on_click=lambda e: app.navigate("account_form", account_id=account.id),
            ),
            ft.TextButton(
                key="detail_delete",
                content="Delete",
                icon=ft.Icons.DELETE,
                icon_color=ft.Colors.ERROR,
                style=ft.ButtonStyle(color=ft.Colors.ERROR),
                on_click=self._confirm_delete,
            ),
        ]
        header = page_header("Account details", leading=back, actions=actions)

        # ------------------------------------------------------------ identity
        badges: list[ft.Control] = [
            pill(account.category, icon=category_style(account.category)[0], color=accent)
        ]
        if account.favorite:
            badges.append(pill("Favourite", icon=ft.Icons.STAR, color="#F59E0B"))
        identity = card(
            ft.Row(
                [
                    category_avatar(account.category, size=56),
                    ft.Column(
                        [
                            ft.Text(account.title, size=20, weight=ft.FontWeight.W_700),
                            ft.Row(badges, spacing=8, run_spacing=6, wrap=True),
                        ],
                        spacing=8,
                        expand=True,
                        tight=True,
                        horizontal_alignment=ft.CrossAxisAlignment.START,
                    ),
                ],
                spacing=14,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
        )

        # ------------------------------------------------------------- details
        self.pw_text = ft.Text(
            account.password if self.revealed else self._masked(),
            size=15,
            weight=ft.FontWeight.W_500,
            selectable=self.revealed,
        )
        self.reveal_btn = ft.IconButton(
            key="detail_reveal",
            icon=ft.Icons.VISIBILITY_OFF if self.revealed else ft.Icons.VISIBILITY,
            icon_size=20,
            tooltip="Hide password" if self.revealed else "Show password",
            on_click=self._toggle_reveal,
            disabled=not account.password,
        )

        rows: list[ft.Control] = [
            self._info_row(
                ft.Icons.PERSON,
                "Username",
                ft.Text(account.username or "—", size=15, selectable=True),
                [
                    _copy_button(
                        "detail_copy_username",
                        "Copy username",
                        lambda e: self._copy(account.username, "Username"),
                        disabled=not account.username,
                    )
                ],
            ),
            ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
            self._info_row(
                ft.Icons.KEY,
                "Password",
                self.pw_text,
                [
                    self.reveal_btn,
                    _copy_button(
                        "detail_copy_password",
                        "Copy password",
                        lambda e: self._copy(account.password, "Password"),
                        disabled=not account.password,
                    ),
                ],
            ),
        ]
        if account.url:
            rows.extend(
                [
                    ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                    self._info_row(
                        ft.Icons.LANGUAGE,
                        "Website",
                        ft.Text(account.url, size=14, selectable=True, color=ft.Colors.PRIMARY),
                        [
                            _copy_button(
                                "detail_copy_url",
                                "Copy website address",
                                lambda e: self._copy(account.url, "Website address"),
                            )
                        ],
                    ),
                ]
            )
        if account.notes:
            rows.extend(
                [
                    ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                    self._info_row(
                        ft.Icons.NOTES,
                        "Notes",
                        ft.Text(account.notes, size=14, selectable=True),
                    ),
                ]
            )

        timestamps = ft.Column(
            [
                ft.Row(
                    [
                        ft.Column(
                            [
                                ft.Text("Created", size=11, color=_MUTED),
                                ft.Text(format_timestamp(account.created_at), size=12),
                            ],
                            spacing=1,
                            tight=True,
                        ),
                        ft.Column(
                            [
                                ft.Text("Last updated", size=11, color=_MUTED),
                                ft.Text(format_timestamp(account.updated_at), size=12),
                            ],
                            spacing=1,
                            tight=True,
                        ),
                    ],
                    spacing=24,
                    wrap=True,
                    run_spacing=10,
                )
            ]
        )
        details = card(
            ft.Column(
                [*rows, ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT), timestamps],
                spacing=4,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )
        return ft.Column(
            [header, identity, details],
            spacing=16,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        )
