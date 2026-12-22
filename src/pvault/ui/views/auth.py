"""Setup and login screens (shown while no vault is open)."""

from __future__ import annotations

import asyncio

import flet as ft

from pvault.core.errors import (
    InvalidCredentialsError,
    TooManyAttemptsError,
    ValidationError,
    VaultNotInitializedError,
)
from pvault.core.validators import (
    MIN_MASTER_PASSWORD_LENGTH,
    MIN_MASTER_PASSWORD_SCORE,
    master_password_problems,
)
from pvault.security.passwords import estimate_strength
from pvault.ui.components import (
    RequirementRow,
    StrengthMeter,
    brand_mark,
    card,
    checkbox_with_text,
    icon_badge,
    info_banner,
    theme_toggle_button,
)
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT


def _auth_layout(app, *, heading: str, subheading: str, card_control: ft.Control) -> ft.Control:
    """Shared responsive frame for the setup and login screens."""
    top_bar = ft.Row(
        [
            ft.Row(
                [
                    brand_mark(36),
                    ft.Text("Personal Vault", size=17, weight=ft.FontWeight.W_700),
                ],
                spacing=10,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            ft.Container(expand=True),
            theme_toggle_button(app),
        ],
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
    )
    hero = ft.Column(
        [
            ft.Text(heading, size=26, weight=ft.FontWeight.BOLD, text_align=ft.TextAlign.CENTER),
            ft.Text(subheading, size=14, color=_MUTED, text_align=ft.TextAlign.CENTER),
        ],
        spacing=6,
        horizontal_alignment=ft.CrossAxisAlignment.CENTER,
        tight=True,
    )
    return ft.Container(
        expand=True,
        padding=ft.Padding.symmetric(horizontal=16, vertical=14),
        content=ft.Column(
            expand=True,
            scroll=ft.ScrollMode.AUTO,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            spacing=16,
            controls=[
                top_bar,
                ft.Container(content=hero, padding=ft.Padding.only(top=6, bottom=2)),
                ft.ResponsiveRow(
                    alignment=ft.MainAxisAlignment.CENTER,
                    run_spacing=16,
                    controls=[
                        ft.Container(
                            col={"xs": 12, "sm": 10, "md": 8, "lg": 5, "xl": 4},
                            content=card_control,
                        )
                    ],
                ),
                ft.Text(
                    "AES-256-GCM · Argon2id · Local-first. Your secrets are never stored in plaintext.",
                    size=11,
                    color=_MUTED,
                    text_align=ft.TextAlign.CENTER,
                ),
            ],
        ),
    )


class SetupView(BaseView):
    """Welcome / Setup: create the vault and its master password."""

    def __init__(self, app) -> None:
        super().__init__(app)
        self.busy = False
        self.pw = ft.TextField(
            key="setup_password",
            label="Master password",
            hint_text="A long passphrase works best",
            password=True,
            can_reveal_password=True,
            autofocus=True,
            on_change=self._on_change,
        )
        self.confirm = ft.TextField(
            key="setup_confirm",
            label="Confirm master password",
            password=True,
            can_reveal_password=True,
            on_change=self._on_change,
            on_submit=self._submit,
        )
        self.strength = StrengthMeter()
        self.strength.update("")
        self.rule_length = RequirementRow(f"At least {MIN_MASTER_PASSWORD_LENGTH} characters")
        self.rule_strength = RequirementRow("Not a commonly used or easily guessed password")
        # The warning label is rendered separately so that it can wrap onto
        # multiple lines instead of clipping (Checkbox.label does not wrap).
        self.ack = ft.Checkbox(
            key="setup_ack",
            value=False,
            on_change=self._on_change,
        )
        self.ack_label = checkbox_with_text(
            self.ack,
            "I understand that if I forget my master password and have no recovery key, "
            "my vault cannot be recovered by anyone — including the developers of this app.",
            on_text_click=self._toggle_ack,
        )
        self.error = ft.Text("", color=ft.Colors.ERROR, size=13, visible=False)
        self.submit_btn = ft.FilledButton(
            key="setup_submit",
            content="Create vault",
            icon=ft.Icons.SHIELD,
            on_click=self._submit,
            disabled=True,
        )
        self.restore_btn = ft.TextButton(
            key="setup_restore_link",
            content="Restore from a backup",
            icon=ft.Icons.CLOUD_DOWNLOAD,
            on_click=self._open_restore,
        )

    # ------------------------------------------------------------- helpers
    def _ready(self) -> bool:
        pw = self.pw.value or ""
        return (
            not master_password_problems(pw)
            and (self.confirm.value or "") == pw
            and bool(self.ack.value)
        )

    def _set_error(self, message: str) -> None:
        self.error.value = message
        self.error.visible = bool(message)

    def _toggle_ack(self, e=None) -> None:
        if self.busy:
            return
        self.ack.value = not bool(self.ack.value)
        self._on_change()

    def _on_change(self, e=None) -> None:
        pw = self.pw.value or ""
        if self.busy:
            return
        self.rule_length.set(len(pw) >= MIN_MASTER_PASSWORD_LENGTH)
        self.rule_strength.set(
            bool(pw)
            and len(pw) >= MIN_MASTER_PASSWORD_LENGTH
            and estimate_strength(pw).score >= MIN_MASTER_PASSWORD_SCORE
        )
        self.strength.update(pw)
        confirm = self.confirm.value or ""
        self.confirm.error = "Passwords do not match." if confirm and confirm != pw else None
        self._set_error("")
        self.submit_btn.disabled = not self._ready()
        self.app.page.update()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.pw.disabled = busy
        self.confirm.disabled = busy
        self.ack.disabled = busy
        self.restore_btn.disabled = busy
        self.submit_btn.disabled = busy or not self._ready()
        if busy:
            self.submit_btn.content = ft.Row(
                [
                    ft.ProgressRing(width=16, height=16, stroke_width=2, color=ft.Colors.ON_PRIMARY),
                    ft.Text("Creating your vault…"),
                ],
                tight=True,
                spacing=8,
                alignment=ft.MainAxisAlignment.CENTER,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
        else:
            self.submit_btn.content = "Create vault"
        self.app.page.update()

    # ------------------------------------------------------------- actions
    def _open_restore(self, e=None) -> None:
        if self.busy:
            return
        self.app.navigate("cloud_restore")

    async def _submit(self, e=None) -> None:
        if self.busy:
            return
        password = self.pw.value or ""
        confirm = self.confirm.value or ""
        problems = master_password_problems(password)
        if problems:
            self._set_error(problems[0])
            self.app.page.update()
            return
        if password != confirm:
            self.confirm.error = "Passwords do not match."
            self._set_error("The master passwords do not match.")
            self.app.page.update()
            return
        if not self.ack.value:
            self._set_error("Please confirm that you understand the recovery warning.")
            self.app.page.update()
            return

        self._set_busy(True)
        service = self.app.service
        try:
            await asyncio.to_thread(service.create_vault, password)
        except ValidationError as exc:
            self._set_error(exc.errors.get("master_password", str(exc)))
        except Exception:
            self._set_error("Could not create the vault. Check that the storage folder is writable.")
        else:
            try:
                await asyncio.to_thread(service.unlock, password)
            except Exception:
                self._set_error("The vault was created, but it could not be unlocked. Please try again.")
            else:
                # Never keep the password in the UI after setup.
                self.pw.value = ""
                self.confirm.value = ""
                self.app.on_vault_unlocked(first_run=True)
                return
        self._set_busy(False)

    # --------------------------------------------------------------- build
    def build(self) -> ft.Control:
        form = card(
            ft.Column(
                [
                    ft.Text("Create your master password", size=18, weight=ft.FontWeight.W_600),
                    ft.Text(
                        "This password encrypts your vault. It is never stored or sent anywhere, "
                        "so nobody — including this app — can reveal it to you.",
                        size=13,
                        color=_MUTED,
                    ),
                    ft.Container(height=2),
                    self.pw,
                    self.strength.control,
                    ft.Column(
                        [self.rule_length.control, self.rule_strength.control],
                        spacing=6,
                        tight=True,
                        horizontal_alignment=ft.CrossAxisAlignment.START,
                    ),
                    self.confirm,
                    self.ack_label,
                    self.error,
                    self.submit_btn,
                    ft.Row(
                        [
                            ft.Text(
                                "Already have an encrypted vault file?",
                                size=12,
                                color=_MUTED,
                            ),
                            self.restore_btn,
                        ],
                        alignment=ft.MainAxisAlignment.CENTER,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        wrap=True,
                        spacing=2,
                        run_spacing=0,
                    ),
                ],
                spacing=12,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )
        return _auth_layout(
            self.app,
            heading="Welcome to Personal Vault",
            subheading="Set up your encrypted vault. It stays on this device, protected by your master password.",
            card_control=form,
        )


class LoginView(BaseView):
    """Master Password Login: shown whenever the vault is locked."""

    def __init__(self, app, notice: str | None = None) -> None:
        super().__init__(app)
        self.notice = notice
        self.busy = False
        self.pw = ft.TextField(
            key="login_password",
            label="Master password",
            password=True,
            can_reveal_password=True,
            autofocus=True,
            on_change=self._on_change,
            on_submit=self._unlock,
        )
        self.error = ft.Text("", color=ft.Colors.ERROR, size=13, visible=False)
        self.unlock_btn = ft.FilledButton(
            key="login_submit",
            content="Unlock vault",
            icon=ft.Icons.LOCK_OPEN,
            on_click=self._unlock,
        )

    def _set_error(self, message: str) -> None:
        self.error.value = message
        self.error.visible = bool(message)

    def _on_change(self, e=None) -> None:
        if not self.busy and self.error.visible:
            self._set_error("")
            self.app.page.update()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.pw.disabled = busy
        self.unlock_btn.disabled = busy
        if busy:
            self.unlock_btn.content = ft.Row(
                [
                    ft.ProgressRing(width=16, height=16, stroke_width=2, color=ft.Colors.ON_PRIMARY),
                    ft.Text("Unlocking…"),
                ],
                tight=True,
                spacing=8,
                alignment=ft.MainAxisAlignment.CENTER,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
        else:
            self.unlock_btn.content = "Unlock vault"
        self.app.page.update()

    async def _unlock(self, e=None) -> None:
        if self.busy:
            return
        password = self.pw.value or ""
        if not password:
            self._set_error("Enter your master password.")
            self.app.page.update()
            return

        self._set_error("")
        self._set_busy(True)
        service = self.app.service
        try:
            await asyncio.to_thread(service.unlock, password)
        except ValidationError as exc:
            self._set_error(str(exc))
        except InvalidCredentialsError as exc:
            self.pw.value = ""
            self._set_error(str(exc))
        except TooManyAttemptsError as exc:
            self.pw.value = ""
            self._set_error(
                "Too many failed attempts. "
                f"Try again in {exc.retry_after_seconds} seconds."
            )
        except VaultNotInitializedError:
            self.pw.value = ""
            self.app.render()
            return
        except Exception:
            self._set_error("Could not unlock the vault. Please try again.")
        else:
            self.pw.value = ""
            self.app.on_vault_unlocked()
            return
        self._set_busy(False)

    def _forgot(self, e=None) -> None:
        self.app.show_forgot()

    def build(self) -> ft.Control:
        children: list[ft.Control] = [
            ft.Row(
                [
                    icon_badge(ft.Icons.LOCK, "#2563EB", size=46),
                    ft.Column(
                        [
                            ft.Text("Welcome back", size=18, weight=ft.FontWeight.W_600),
                            ft.Text("Enter your master password to unlock.", size=13, color=_MUTED),
                        ],
                        spacing=2,
                        tight=True,
                        expand=True,
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
        ]
        if self.notice:
            children.append(
                info_banner(self.notice, icon=ft.Icons.LOCK, color="#2563EB")
            )
        children.extend(
            [
                self.pw,
                self.error,
                self.unlock_btn,
                ft.Row(
                    [
                        ft.Text("Forgot your master password?", size=12, color=_MUTED),
                        ft.TextButton(
                            key="forgot_link",
                            content="Recover access",
                            on_click=self._forgot,
                        ),
                    ],
                    alignment=ft.MainAxisAlignment.CENTER,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    wrap=True,
                    spacing=2,
                    run_spacing=0,
                ),
            ]
        )
        form = card(
            ft.Column(
                children,
                spacing=14,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )
        return _auth_layout(
            self.app,
            heading="Your vault is locked",
            subheading="Unlock with your master password. Everything you save stays encrypted at rest.",
            card_control=form,
        )
