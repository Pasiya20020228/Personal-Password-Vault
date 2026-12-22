"""Personal Vault entry point.

Run with ``flet run`` (development) or bundle into a desktop / Android build
with the Flet CLI. Both platforms execute this same module.
"""

from __future__ import annotations

import flet as ft

from pvault.ui.app import App


def main(page: ft.Page) -> None:
    try:
        app = App(page)
    except Exception:
        # The database could not be opened (for example a read-only or full
        # disk). Show a clear message instead of a blank window.
        page.padding = 24
        page.add(
            ft.Column(
                [
                    ft.Icon(ft.Icons.ERROR_OUTLINE, size=48, color=ft.Colors.ERROR),
                    ft.Text(
                        "Personal Vault could not open its local database",
                        size=20,
                        weight=ft.FontWeight.BOLD,
                        text_align=ft.TextAlign.CENTER,
                    ),
                    ft.Text(
                        "Check that your user data folder is writable and has free space, "
                        "then restart the app.",
                        text_align=ft.TextAlign.CENTER,
                        color=ft.Colors.ON_SURFACE_VARIANT,
                    ),
                ],
                spacing=12,
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                alignment=ft.MainAxisAlignment.CENTER,
                expand=True,
            )
        )
        return

    app.start()


if __name__ == "__main__":
    ft.run(main)
