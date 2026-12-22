"""Password Generator screen."""

from __future__ import annotations

import flet as ft

from pvault.security.passwords import (
    MAX_LENGTH,
    MIN_LENGTH,
    GeneratorOptions,
    generate_password,
)
from pvault.ui.components import (
    StrengthMeter,
    card,
    checkbox_with_text,
    icon_badge,
    page_header,
)
from pvault.ui.views.base import BaseView

_MUTED = ft.Colors.ON_SURFACE_VARIANT


class GeneratorView(BaseView):
    """Generates passwords locally with the OS CSPRNG. Nothing leaves the device."""

    nav = 2

    def __init__(self, app) -> None:
        super().__init__(app)
        self.options = GeneratorOptions()
        self.password = generate_password(self.options)
        self.strength = StrengthMeter()
        self.strength.update(self.password)

        self.display = ft.Text(
            self.password,
            key="generator_password",
            size=22,
            weight=ft.FontWeight.W_600,
            selectable=True,
            text_align=ft.TextAlign.CENTER,
        )
        self.length_text = ft.Text(f"Length: {self.options.length} characters", size=13, weight=ft.FontWeight.W_500)
        self.slider = ft.Slider(
            key="generator_length",
            min=MIN_LENGTH,
            max=MAX_LENGTH,
            divisions=MAX_LENGTH - MIN_LENGTH,
            value=self.options.length,
            label="{value}",
            on_change=self._on_length,
        )
        self.cb_lower = ft.Checkbox(value=True, on_change=self._on_options, key="generator_lower")
        self.cb_upper = ft.Checkbox(value=True, on_change=self._on_options, key="generator_upper")
        self.cb_digits = ft.Checkbox(value=True, on_change=self._on_options, key="generator_digits")
        self.cb_symbols = ft.Checkbox(value=True, on_change=self._on_options, key="generator_symbols")
        self.cb_avoid = ft.Checkbox(value=False, on_change=self._on_options, key="generator_avoid")
        self.error = ft.Text("", size=13, color=ft.Colors.ERROR, visible=False)

    def _toggle(self, checkbox: ft.Checkbox, e=None) -> None:
        """Toggle a checkbox when its text label is tapped."""
        self.app.touch()
        checkbox.value = not bool(checkbox.value)
        self._on_options()

    # -------------------------------------------------------------- handlers
    def _read_options(self, length: int | None = None) -> GeneratorOptions:
        return GeneratorOptions(
            length=self.options.length if length is None else length,
            use_lower=bool(self.cb_lower.value),
            use_upper=bool(self.cb_upper.value),
            use_digits=bool(self.cb_digits.value),
            use_symbols=bool(self.cb_symbols.value),
            avoid_ambiguous=bool(self.cb_avoid.value),
        )

    def _apply(self, options: GeneratorOptions) -> None:
        self.options = options
        self.password = generate_password(options)
        self.display.value = self.password
        self.strength.update(self.password)
        self.error.value = ""
        self.error.visible = False

    def _on_length(self, e) -> None:
        self.app.touch()
        length = int(e.control.value)
        self.length_text.value = f"Length: {length} characters"
        try:
            self._apply(self._read_options(length=length))
        except ValueError as exc:
            self.error.value = str(exc)
            self.error.visible = True
        self.app.page.update()

    def _on_options(self, e=None) -> None:
        self.app.touch()
        try:
            options = self._read_options()
            options.validate()
        except ValueError as exc:
            self.error.value = str(exc)
            self.error.visible = True
            self.app.page.update()
            return
        self._apply(options)
        self.app.page.update()

    def _regenerate(self, e=None) -> None:
        self.app.touch()
        try:
            self._apply(self._read_options())
        except ValueError as exc:
            self.error.value = str(exc)
            self.error.visible = True
        self.app.page.update()

    async def _copy(self, e=None) -> None:
        await self.app.copy_secret(self.password, "Generated password")

    def _use_in_new_account(self, e=None) -> None:
        self.app.touch()
        self.app.navigate("account_form", preset_password=self.password)

    # ------------------------------------------------------------------ build
    def build(self) -> ft.Control:
        app = self.app
        header = page_header(
            "Password generator",
            "Create strong, unique passwords using your device's secure random number generator.",
        )

        result_card = card(
            ft.Column(
                [
                    ft.Row(
                        [
                            icon_badge(ft.Icons.AUTO_AWESOME, "#8B5CF6", size=42),
                            ft.Text("Your generated password", size=15, weight=ft.FontWeight.W_600, expand=True),
                        ],
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Container(
                        content=self.display,
                        alignment=ft.Alignment.CENTER,
                        bgcolor=ft.Colors.with_opacity(0.06, ft.Colors.PRIMARY),
                        border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                        border_radius=12,
                        padding=ft.Padding.symmetric(horizontal=16, vertical=20),
                    ),
                    self.strength.control,
                    ft.Row(
                        [
                            ft.FilledButton(
                                key="generator_copy",
                                content="Copy password",
                                icon=ft.Icons.CONTENT_COPY,
                                on_click=self._copy,
                            ),
                            ft.OutlinedButton(
                                key="generator_regenerate",
                                content="Regenerate",
                                icon=ft.Icons.REFRESH,
                                on_click=self._regenerate,
                            ),
                            ft.TextButton(
                                key="generator_use",
                                content="Use in new account",
                                icon=ft.Icons.ADD,
                                on_click=self._use_in_new_account,
                            ),
                        ],
                        spacing=10,
                        run_spacing=8,
                        wrap=True,
                    ),
                ],
                spacing=14,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        options_card = card(
            ft.Column(
                [
                    ft.Text("Options", size=15, weight=ft.FontWeight.W_600),
                    self.length_text,
                    self.slider,
                    ft.Text("Character types", size=13, color=_MUTED),
                    ft.ResponsiveRow(
                        spacing=8,
                        run_spacing=2,
                        controls=[
                            ft.Container(
                                col={"xs": 12, "sm": 6},
                                content=checkbox_with_text(
                                    self.cb_lower, "Lowercase (a–z)", on_text_click=lambda e: self._toggle(self.cb_lower)
                                ),
                            ),
                            ft.Container(
                                col={"xs": 12, "sm": 6},
                                content=checkbox_with_text(
                                    self.cb_upper, "Uppercase (A–Z)", on_text_click=lambda e: self._toggle(self.cb_upper)
                                ),
                            ),
                            ft.Container(
                                col={"xs": 12, "sm": 6},
                                content=checkbox_with_text(
                                    self.cb_digits, "Digits (0–9)", on_text_click=lambda e: self._toggle(self.cb_digits)
                                ),
                            ),
                            ft.Container(
                                col={"xs": 12, "sm": 6},
                                content=checkbox_with_text(
                                    self.cb_symbols, "Symbols (!@#$…)", on_text_click=lambda e: self._toggle(self.cb_symbols)
                                ),
                            ),
                        ],
                    ),
                    checkbox_with_text(
                        self.cb_avoid,
                        "Avoid ambiguous characters (0, O, o, 1, l, I, …)",
                        on_text_click=lambda e: self._toggle(self.cb_avoid),
                    ),
                    self.error,
                ],
                spacing=8,
                tight=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        )

        tips = card(
            ft.Row(
                [
                    icon_badge(ft.Icons.SHIELD, "#0D9488", size=36),
                    ft.Text(
                        "Generated locally with secrets.SystemRandom (the OS CSPRNG). Use at least "
                        "16 characters for important accounts, never reuse a password, and let Personal Vault "
                        "clear the clipboard 30 seconds after copying.",
                        size=12,
                        color=_MUTED,
                        expand=True,
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.START,
            ),
            padding=16,
        )

        return ft.Column(
            [header, result_card, options_card, tips],
            spacing=16,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
        )
