"""Add / Edit Account form."""

from __future__ import annotations

import flet as ft

from pvault.core.errors import AccountNotFoundError, ValidationError, VaultError, VaultLockedError
from pvault.core.models import CATEGORIES, DEFAULT_CATEGORY, AccountDraft
from pvault.security.passwords import generate_password
from pvault.ui.components import (
    StrengthMeter,
    card,
    empty_state,
    icon_badge,
    page_header,
)
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT


class AccountFormView(BaseView):
    """Add/Edit Account. The password is never logged or placed in error text."""

    nav = 1

    def __init__(
        self,
        app,
        account_id: str | None = None,
        preset_password: str | None = None,
    ) -> None:
        super().__init__(app)
        self.account_id = account_id
        self.editing = account_id is not None
        self.missing = False
        self._account = None
        if self.editing:
            try:
                self._account = app.service.get_account(account_id)
            except AccountNotFoundError:
                self.missing = True
            except VaultLockedError:
                pass

        seed = (
            self._account.to_draft()
            if self._account is not None
            else AccountDraft(title="", password=preset_password or "")
        )

        self.title_f = ft.TextField(
            key="form_title",
            label="Title *",
            hint_text="e.g. GitHub, HDFC Bank, Office VPN",
            value=seed.title,
            prefix_icon=ft.Icons.LABEL,
            autofocus=not self.editing,
            on_change=self._on_any,
        )
        self.username_f = ft.TextField(
            key="form_username",
            label="Username or email",
            value=seed.username,
            prefix_icon=ft.Icons.PERSON,
            on_change=self._on_any,
        )
        self.password_f = ft.TextField(
            key="form_password",
            label="Password",
            value=seed.password,
            password=True,
            can_reveal_password=True,
            prefix_icon=ft.Icons.KEY,
            on_change=self._on_password_change,
        )
        self.strength = StrengthMeter()
        self.strength.update(seed.password)
        self.url_f = ft.TextField(
            key="form_url",
            label="Website URL",
            hint_text="example.com",
            value=seed.url,
            prefix_icon=ft.Icons.LANGUAGE,
            keyboard_type=ft.KeyboardType.URL,
            on_change=self._on_any,
        )
        self.category_dd = ft.Dropdown(
            key="form_category",
            label="Category",
            value=seed.category,
            options=[ft.DropdownOption(key=name, text=name) for name in CATEGORIES],
            on_select=self._on_any,
            expand=True,
        )
        self.fav_switch = ft.Switch(
            key="form_favorite",
            label="Favourite",
            value=seed.favorite,
            on_change=self._on_any,
        )
        self.notes_f = ft.TextField(
            key="form_notes",
            label="Notes",
            hint_text="Recovery codes, security answers, extra details…",
            value=seed.notes,
            multiline=True,
            min_lines=3,
            max_lines=8,
            on_change=self._on_any,
        )
        self.error = ft.Text("", size=13, color=ft.Colors.ERROR, visible=False)
        self.save_btn = ft.FilledButton(
            key="form_save",
            content="Save changes" if self.editing else "Save account",
            icon=ft.Icons.SAVE,
            on_click=self._save,
        )

        self._fields: dict[str, ft.TextField] = {
            "title": self.title_f,
            "username": self.username_f,
            "password": self.password_f,
            "url": self.url_f,
            "notes": self.notes_f,
        }

    # -------------------------------------------------------------- handlers
    def _on_any(self, e=None) -> None:
        self.app.touch()

    def _on_password_change(self, e=None) -> None:
        self.app.touch()
        self.strength.update(self.password_f.value or "")
        self.app.page.update()

    def _generate(self, e=None) -> None:
        self.app.touch()
        password = generate_password()
        self.password_f.value = password
        self.strength.update(password)
        self.app.page.update()

    def _cancel(self, e=None) -> None:
        self.app.touch()
        if self.editing and self.account_id and self._account is not None:
            self.app.navigate("account_detail", account_id=self.account_id)
        else:
            self.app.navigate("accounts")

    def _apply_errors(self, errors: dict[str, str]) -> None:
        for name, field in self._fields.items():
            field.error = errors.get(name)
        category_error = errors.get("category")
        self.category_dd.error_text = category_error
        self.error.value = "Please fix the highlighted fields." if errors else ""
        self.error.visible = bool(errors)

    def _draft_from_form(self) -> AccountDraft:
        return AccountDraft(
            title=self.title_f.value or "",
            username=self.username_f.value or "",
            password=self.password_f.value or "",
            url=self.url_f.value or "",
            notes=self.notes_f.value or "",
            category=self.category_dd.value or DEFAULT_CATEGORY,
            favorite=bool(self.fav_switch.value),
        )

    def _duplicate_reasons(self, draft: AccountDraft) -> list[str]:
        """Return safe, non-secret reasons this new account may be a duplicate."""
        title = " ".join(draft.title.split()).casefold()
        username = draft.username.strip().casefold()
        for existing in self.app.service.list_accounts():
            reasons: list[str] = []
            if title and " ".join(existing.title.split()).casefold() == title:
                reasons.append("an account with the same title")
            if (
                username
                and draft.password
                and existing.username.strip().casefold() == username
                and existing.password == draft.password
            ):
                reasons.append("the same username and password")
            if reasons:
                return reasons
        return []

    def _save(self, e=None) -> None:
        self.app.touch()
        if self.missing:
            return
        draft = self._draft_from_form()

        # Editing an existing record is allowed to retain its own title and
        # credentials. Duplicate checks apply to new records only.
        if not self.editing:
            try:
                reasons = self._duplicate_reasons(draft)
            except VaultLockedError:
                self.app.page.run_task(self.app.on_locked_error)
                return
            if reasons:
                reason_text = " and ".join(reasons)
                self.app.confirm(
                    title="Possible duplicate account",
                    message=(
                        f"A saved account has {reason_text}. Save this account anyway? "
                        "Your username and password are not shown in this warning."
                    ),
                    confirm_label="Save anyway",
                    on_confirm=lambda: self._save_draft(draft),
                )
                return

        self._save_draft(draft)

    def _save_draft(self, draft: AccountDraft) -> None:
        service = self.app.service
        try:
            if self.editing and self.account_id:
                saved = service.update_account(self.account_id, draft)
                message = "Changes saved."
            else:
                saved = service.create_account(draft)
                message = "Account added to your vault."
        except ValidationError as exc:
            self._apply_errors(exc.errors)
            self.app.page.update()
            return
        except VaultLockedError:
            self.app.page.run_task(self.app.on_locked_error)
            return
        except VaultError as exc:
            self.error.value = str(exc)
            self.error.visible = True
            self.app.page.update()
            return
        # Clear the password from the form controls before leaving the screen.
        self.password_f.value = ""
        self.app.navigate("account_detail", account_id=saved.id, flash=message)

    # ----------------------------------------------------------------- build
    def build(self) -> ft.Control:
        app = self.app
        back = ft.IconButton(
            key="form_back",
            icon=ft.Icons.ARROW_BACK,
            tooltip="Cancel",
            on_click=self._cancel,
        )
        title = "Edit account" if self.editing else "Add account"
        subtitle = (
            "Update this login. Only the changed record is re-encrypted."
            if self.editing
            else "Everything you enter is encrypted with AES-256-GCM before it is stored."
        )
        header = page_header(title, subtitle, leading=back)

        if self.missing:
            return ft.Column(
                [
                    header,
                    card(
                        empty_state(
                            ft.Icons.KEY_OFF,
                            "This account no longer exists",
                            "It may have been deleted, or the vault was locked.",
                            action=ft.FilledTonalButton(
                                content="Back to accounts",
                                icon=ft.Icons.ARROW_BACK,
                                on_click=lambda e: app.navigate("accounts"),
                            ),
                        )
                    ),
                ],
                spacing=18,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )

        form = card(
            ft.Column(
                [
                    self.title_f,
                    ft.ResponsiveRow(
                        spacing=12,
                        run_spacing=12,
                        controls=[
                            ft.Container(col={"xs": 12, "md": 6}, content=self.username_f),
                            ft.Container(col={"xs": 12, "md": 6}, content=self.url_f),
                        ],
                    ),
                    self.password_f,
                    ft.Row(
                        [
                            ft.Container(content=self.strength.control, expand=True),
                            ft.TextButton(
                                key="form_generate",
                                content="Generate",
                                icon=ft.Icons.AUTO_AWESOME,
                                tooltip="Generate a strong random password",
                                on_click=self._generate,
                            ),
                        ],
                        spacing=10,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.ResponsiveRow(
                        spacing=12,
                        run_spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        controls=[
                            ft.Container(col={"xs": 12, "sm": 6}, content=self.category_dd),
                            ft.Container(
                                col={"xs": 12, "sm": 6},
                                content=self.fav_switch,
                                alignment=ft.Alignment.CENTER_LEFT,
                            ),
                        ],
                    ),
                    self.notes_f,
                    self.error,
                    ft.Row(
                        [
                            ft.OutlinedButton(
                                key="form_cancel",
                                content="Cancel",
                                on_click=self._cancel,
                            ),
                            self.save_btn,
                        ],
                        alignment=ft.MainAxisAlignment.END,
                        spacing=10,
                        wrap=True,
                        run_spacing=8,
                    ),
                ],
                spacing=14,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )
        return ft.Column(
            [
                header,
                form,
                ft.Row(
                    [
                        icon_badge(ft.Icons.SHIELD, "#0D9488", size=34),
                        ft.Text(
                            "This record is encrypted on this device before storage. Your password is "
                            "never logged, never sent in plaintext, and never included in error messages.",
                            size=12,
                            color=_MUTED,
                            expand=True,
                        ),
                    ],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
            ],
            spacing=16,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        )
