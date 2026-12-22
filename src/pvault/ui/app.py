"""Application controller: owns the service, navigation, theming, auto-lock and clipboard hygiene."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
from typing import Any, Callable

import flet as ft

from pvault.cloud.service import CloudService
from pvault.core.paths import default_database_path
from pvault.core.vault import VaultService
from pvault.database.database import Database
from pvault.ui.components import brand_mark
from pvault.ui.theme import (
    build_dark_theme,
    build_light_theme,
    theme_mode_from_str,
)
from pvault.ui.views.account_form import AccountFormView
from pvault.ui.views.accounts import AccountDetailView, AccountsView
from pvault.ui.views.auth import LoginView, SetupView
from pvault.ui.views.base import BaseView
from pvault.ui.views.cloud import CloudRestoreView, CloudSyncView
from pvault.ui.views.backup import BackupView
from pvault.ui.views.dashboard import DashboardView
from pvault.ui.views.generator import GeneratorView
from pvault.ui.views.placeholders import (
    PlaceholderView,
    forgot_view,
    recovery_setup_view,
)
from pvault.ui.views.settings import SettingsView

#: Seconds before a copied secret is removed from the clipboard.
CLIPBOARD_CLEAR_SECONDS = 30.0
#: Below this window width the app switches from NavigationRail to NavigationBar.
WIDE_BREAKPOINT = 760
#: How often the auto-lock watchdog wakes up while the vault is unlocked.
AUTO_LOCK_POLL_SECONDS = 1.0

#: Main navigation destinations: (view name, label, icon, selected icon).
NAV_ITEMS: tuple[tuple[str, str, ft.IconData, ft.IconData], ...] = (
    ("dashboard", "Dashboard", ft.Icons.DASHBOARD, ft.Icons.DASHBOARD),
    ("accounts", "Accounts", ft.Icons.KEY, ft.Icons.KEY),
    ("generator", "Generator", ft.Icons.AUTO_AWESOME, ft.Icons.AUTO_AWESOME),
    ("settings", "Settings", ft.Icons.SETTINGS, ft.Icons.SETTINGS),
)

_THEME_ORDER = ("system", "light", "dark")


class App:
    """Owns the Flet page, the :class:`VaultService` and everything in between."""

    def __init__(
        self,
        page: ft.Page,
        *,
        db_path: Path | None = None,
        service: VaultService | None = None,
        cloud: CloudService | None = None,
        auto_lock_tick: bool = True,
        clipboard_clear_seconds: float = CLIPBOARD_CLEAR_SECONDS,
        auto_lock_poll_seconds: float = AUTO_LOCK_POLL_SECONDS,
    ) -> None:
        self.page = page
        self._owns_service = service is None
        if service is None:
            path = Path(db_path) if db_path is not None else default_database_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            database = Database(path)
            database.migrate()
            service = VaultService(database)
            self.db_path: Path | None = path
        else:
            self.db_path = db_path
        self.service = service
        # Sync & Backup uses the local vault database for its settings and stores
        # WebDAV passwords encrypted under the vault key; tests may inject a
        # service built with fake storage backends.
        self.cloud = cloud if cloud is not None else CloudService(service)

        self.view: BaseView | None = None
        self.nav_index = 0
        self.root = ft.Container(expand=True)
        self._wide = True
        self._closed = False
        self._auto_lock_tick = auto_lock_tick
        self._auto_lock_poll_seconds = auto_lock_poll_seconds
        self._tick_task: Any = None

        self.clipboard_clear_seconds = clipboard_clear_seconds
        self._clipboard: Any = None
        self._clipboard_secret: str | None = None
        self._clipboard_task: Any = None
        self._clipboard_generation = 0

    # ================================================================ start-up
    def start(self) -> None:
        """Wire up the page and show the first screen."""
        page = self.page
        page.title = "Personal Vault"
        page.theme = build_light_theme()
        page.dark_theme = build_dark_theme()
        page.theme_mode = theme_mode_from_str(self.service.theme_mode)
        page.padding = 0
        page.on_resize = self._on_resize
        page.on_app_lifecycle_state_change = self._on_lifecycle
        page.on_close = self._on_close
        self._configure_window()

        # Created here so it auto-registers with the current page; may be None
        # in contexts without a page (e.g. unit tests), in which case a later
        # attempt happens on first use.
        if self._clipboard is None:
            try:
                self._clipboard = ft.Clipboard()
            except Exception:
                self._clipboard = None

        self._wide = self._is_wide()
        page.add(self.root)
        self.render()
        if self._auto_lock_tick:
            self._tick_task = page.run_task(self._auto_lock_loop)

    def _configure_window(self) -> None:
        window = getattr(self.page, "window", None)
        if window is None:
            return
        platform = getattr(self.page, "platform", None)
        desktop = (None, ft.PagePlatform.WINDOWS, ft.PagePlatform.MACOS, ft.PagePlatform.LINUX)
        if platform not in desktop:
            return
        try:
            window.width = 1180
            window.height = 800
            window.min_width = 400
            window.min_height = 600
            center = getattr(window, "center", None)
            if callable(center):
                outcome = center()
                if inspect.isawaitable(outcome):
                    # In Flet 1.1.x Window.center() is a coroutine.
                    async def _finish_centering(awaitable=outcome) -> None:
                        try:
                            await awaitable
                        except Exception:
                            pass

                    try:
                        self.page.run_task(_finish_centering)
                    except Exception:
                        pass
        except Exception:
            # Window sizing is a convenience; never block start-up over it.
            pass

    # ================================================================ layout
    def _is_wide(self) -> bool:
        width = getattr(self.page, "width", None)
        if not isinstance(width, (int, float)) or width <= 0:
            return True
        return width >= WIDE_BREAKPOINT

    def _is_forgot_view(self) -> bool:
        return isinstance(self.view, PlaceholderView) and self.view.key == "placeholder_forgot"

    def _build_shell(self, content: ft.Control) -> ft.Control:
        wide = self._is_wide()
        self._wide = wide
        horizontal = 28 if wide else 14
        vertical = 22 if wide else 14
        page_content = ft.Container(
            expand=True,
            padding=ft.Padding.symmetric(horizontal=horizontal, vertical=vertical),
            content=ft.Column(
                [content],
                scroll=ft.ScrollMode.AUTO,
                expand=True,
                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            ),
        )
        if wide:
            rail = ft.NavigationRail(
                key="nav_rail",
                selected_index=self.nav_index,
                label_type=ft.NavigationRailLabelType.ALL,
                min_width=88,
                bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
                on_change=self._on_nav_change,
                leading=ft.Container(content=brand_mark(40), padding=ft.Padding.only(top=8, bottom=4)),
                destinations=[
                    ft.NavigationRailDestination(
                        icon=icon, selected_icon=selected_icon, label=label
                    )
                    for _name, label, icon, selected_icon in NAV_ITEMS
                ],
            )
            return ft.Row(
                [rail, ft.VerticalDivider(width=1, color=ft.Colors.OUTLINE_VARIANT), page_content],
                spacing=0,
                expand=True,
                vertical_alignment=ft.CrossAxisAlignment.STRETCH,
            )
        bar = ft.NavigationBar(
            key="nav_bar",
            selected_index=self.nav_index,
            on_change=self._on_nav_change,
            label_behavior=ft.NavigationBarLabelBehavior.ALWAYS_SHOW,
            destinations=[
                ft.NavigationBarDestination(
                    icon=icon, selected_icon=selected_icon, label=label
                )
                for _name, label, icon, selected_icon in NAV_ITEMS
            ],
        )
        return ft.Column([page_content, bar], spacing=0, expand=True)

    # ================================================================ rendering
    def render(self) -> None:
        """Swap the screen to match the vault state; never touches the page if closed."""
        if self._closed:
            return
        service = self.service
        if not service.is_initialized():
            # A fresh device shows Welcome/Setup, unless the user explicitly
            # opened the restore-from-backup screen from there.
            if not isinstance(self.view, (SetupView, CloudRestoreView)):
                self.view = SetupView(self)
            self.nav_index = 0
            self.root.content = self.view.build()
            self._update_page()
            return

        if service.is_locked:
            if not (isinstance(self.view, LoginView) or self._is_forgot_view()):
                self.view = LoginView(self)
            self.nav_index = 0
            self.root.content = self.view.build()
            self._update_page()
            return

        # Unlocked: the vault dashboard is the home screen.
        if (
            self.view is None
            or isinstance(self.view, (SetupView, LoginView))
            or self._is_forgot_view()
        ):
            self.nav_index = 0
            self.view = DashboardView(self)
        content = self.view.build()
        self.root.content = self._build_shell(content)
        self._update_page()

    def _update_page(self) -> None:
        try:
            self.page.update()
        except Exception:
            # The page can disappear while a background task is finishing
            # (for example when the window is closed mid-operation).
            if not self._closed:
                raise

    def navigate(self, name: str, **params: Any) -> None:
        """Open a named view. ``flash`` is shown as a toast after rendering."""
        flash = params.pop("flash", None)
        self.view = self._make_view(name, **params)
        if self.view.nav is not None:
            self.nav_index = self.view.nav
        self.render()
        if flash:
            self.toast(flash)

    def _make_view(self, name: str, **params: Any) -> BaseView:
        if name == "setup":
            return SetupView(self)
        if name == "login":
            return LoginView(self, notice=params.get("notice"))
        if name == "dashboard":
            return DashboardView(self)
        if name == "accounts":
            return AccountsView(self)
        if name == "account_form":
            return AccountFormView(
                self,
                account_id=params.get("account_id"),
                preset_password=params.get("preset_password"),
            )
        if name == "account_detail":
            return AccountDetailView(self, account_id=params["account_id"])
        if name == "generator":
            return GeneratorView(self)
        if name == "settings":
            return SettingsView(self)
        if name == "sync":
            return CloudSyncView(self)
        if name == "cloud_restore":
            return CloudRestoreView(self)
        if name == "backup":
            return BackupView(self)
        if name == "recovery_setup":
            return recovery_setup_view(self)
        if name == "forgot":
            return forgot_view(self)
        raise ValueError(f"Unknown view: {name!r}")

    # ================================================================ navigation
    def _on_nav_change(self, e) -> None:
        index = getattr(e.control, "selected_index", None)
        if not isinstance(index, int) or not 0 <= index < len(NAV_ITEMS):
            return
        if self.service.is_locked:
            if self.service.is_initialized():
                self.render()
            return
        # Tapping the current destination simply refreshes it, which also
        # brings the user back from a detail/form/placeholder screen.
        self.navigate(NAV_ITEMS[index][0])

    def _on_resize(self, e=None) -> None:
        if self._is_wide() != self._wide:
            self.render()

    # ================================================================ auth flow
    def on_vault_unlocked(self, *, first_run: bool = False) -> None:
        self.nav_index = 0
        self.view = DashboardView(self)
        self.render()
        if first_run:
            self.toast(
                "Your vault is ready. Add your first account to get started.",
                icon=ft.Icons.CHECK_CIRCLE,
            )

    def on_locked(self, notice: str | None = None) -> None:
        """Show the login screen, drop secrets from memory and clear the clipboard."""
        self._cancel_clipboard_task()
        self._clear_clipboard_on_lock()
        self.nav_index = 0
        self.view = LoginView(self, notice=notice)
        self.render()

    async def on_locked_error(self) -> None:
        """Called when an operation failed because the vault locked underneath it."""
        if self.service.is_locked:
            self.on_locked("Your vault was locked. Unlock it to continue.")
        else:
            self.toast("The vault is busy. Please try again.", error=True)

    def lock_now(self) -> None:
        self.service.lock()
        self.on_locked("Vault locked. Enter your master password to unlock it again.")

    def show_login(self) -> None:
        self.navigate("login")

    def show_forgot(self) -> None:
        self.navigate("forgot")

    # ================================================================ theming
    def set_theme(self, mode: str) -> None:
        self.service.set_theme_mode(mode)
        self.page.theme_mode = theme_mode_from_str(mode)
        if self._closed or self.view is None:
            self._update_page()
            return
        # Re-render with the same view instance so that theme-dependent
        # controls (icons, segmented button) refresh without losing input.
        self.render()

    def cycle_theme(self) -> None:
        current = self.service.theme_mode
        if current not in _THEME_ORDER:
            current = "system"
        mode = _THEME_ORDER[(_THEME_ORDER.index(current) + 1) % len(_THEME_ORDER)]
        self.set_theme(mode)

    # ================================================================ auto-lock
    def touch(self) -> None:
        """Record user activity so the idle timer restarts."""
        if not self.service.is_locked:
            self.service.touch()

    def check_auto_lock(self) -> bool:
        """Lock the vault now if it has been idle for too long. Returns True if it locked."""
        if self.service.is_locked:
            return False
        locked = self.service.check_auto_lock()
        if locked:
            self.on_locked("Vault locked automatically after a period of inactivity.")
        return locked

    async def _auto_lock_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(self._auto_lock_poll_seconds)
                if self._closed:
                    break
                self.check_auto_lock()
        except asyncio.CancelledError:
            return

    def _on_lifecycle(self, e) -> None:
        if getattr(e, "state", None) != ft.AppLifecycleState.RESUME:
            return
        if not self.service.is_initialized():
            return
        if self.service.is_locked:
            self.on_locked()
            return
        self.check_auto_lock()

    def _on_close(self, e=None) -> None:
        self.close()

    def close(self) -> None:
        """Shut down background work, wipe secrets and close the database."""
        if self._closed:
            return
        self._closed = True
        self._cancel_clipboard_task()
        self._cancel_tick_task()
        # Stop any sync operation the current screen is waiting for.
        cancel_pending = getattr(self.view, "cancel_pending", None)
        if callable(cancel_pending):
            try:
                cancel_pending()
            except Exception:
                pass
        try:
            self.service.close()
        except Exception:
            pass

    def _cancel_tick_task(self) -> None:
        task, self._tick_task = self._tick_task, None
        if task is not None:
            try:
                task.cancel()
            except Exception:
                pass

    # ================================================================ clipboard
    def _ensure_clipboard(self):
        if self._clipboard is None:
            try:
                self._clipboard = ft.Clipboard()
            except Exception:
                self._clipboard = None
        return self._clipboard

    async def copy_secret(self, value: str, label: str) -> None:
        """Copy a secret to the clipboard and schedule an automatic wipe."""
        if self.service.is_locked:
            await self.on_locked_error()
            return
        if not value:
            self.toast(f"There is no {label.lower()} to copy.")
            return
        self.touch()
        clipboard = self._ensure_clipboard()
        if clipboard is None:
            self.toast("The clipboard is not available on this device.", error=True)
            return
        try:
            await clipboard.set(value)
        except Exception:
            self.toast("Could not copy to the clipboard.", error=True)
            return

        self._cancel_clipboard_task()
        self._clipboard_generation += 1
        generation = self._clipboard_generation
        self._clipboard_secret = value
        self._clipboard_task = self.page.run_task(
            self._clear_clipboard_after, generation, value, self.clipboard_clear_seconds
        )
        self.toast(
            f"{label} copied. The clipboard will be cleared in {int(self.clipboard_clear_seconds)} seconds.",
            icon=ft.Icons.CONTENT_COPY,
        )

    def _cancel_clipboard_task(self) -> None:
        task, self._clipboard_task = self._clipboard_task, None
        if task is not None:
            try:
                task.cancel()
            except Exception:
                pass

    async def _clear_clipboard_after(self, generation: int, expected: str, delay: float) -> None:
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return
        if self._closed or generation != self._clipboard_generation:
            return
        clipboard = self._clipboard
        if clipboard is None:
            return
        self._clipboard_secret = None
        await self._wipe_if_unchanged(clipboard, expected)

    async def _wipe_if_unchanged(self, clipboard, expected: str) -> None:
        """Clear the clipboard only if it still holds the value we copied."""
        try:
            current = await clipboard.get()
        except asyncio.CancelledError:
            raise
        except Exception:
            # Cannot read the clipboard: clearing our own secret is the safer choice.
            current = expected
        # None means "empty/unreadable"; never overwrite unrelated user content.
        if current is None or current == "" or current == expected:
            try:
                await clipboard.set("")
            except Exception:
                pass

    def _clear_clipboard_on_lock(self) -> None:
        """Best-effort immediate wipe of a copied secret when the vault locks."""
        expected, self._clipboard_secret = self._clipboard_secret, None
        self._clipboard_generation += 1
        clipboard = self._clipboard
        if expected is None or clipboard is None:
            return
        try:
            self.page.run_task(self._wipe_if_unchanged, clipboard, expected)
        except Exception:
            pass

    # ================================================================ dialogs
    def toast(
        self,
        message: str,
        *,
        error: bool = False,
        icon: ft.IconData | None = None,
        duration: int = 3200,
    ) -> None:
        if icon is None:
            icon = ft.Icons.ERROR_OUTLINE if error else ft.Icons.CHECK_CIRCLE
        snack = ft.SnackBar(
            behavior=ft.SnackBarBehavior.FLOATING,
            duration=duration,
            show_close_icon=True,
            bgcolor=ft.Colors.INVERSE_SURFACE,
            content=ft.Row(
                [
                    ft.Icon(icon, size=18, color=ft.Colors.ERROR if error else "#34D399"),
                    ft.Text(message, size=13, color=ft.Colors.ON_INVERSE_SURFACE, expand=True),
                ],
                spacing=8,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                tight=True,
            ),
        )
        self.page.show_dialog(snack)

    def confirm(
        self,
        *,
        title: str,
        message: str,
        on_confirm: Callable[[], Any],
        confirm_label: str = "Confirm",
        cancel_label: str = "Cancel",
        destructive: bool = False,
    ) -> None:
        """Show a modal confirmation dialog, then run ``on_confirm`` (sync or async)."""
        page = self.page

        async def _ok(e=None) -> None:
            page.pop_dialog()
            page.update()
            result = on_confirm()
            if inspect.isawaitable(result):
                await result

        def _cancel(e=None) -> None:
            page.pop_dialog()
            page.update()

        ok_button = ft.FilledButton(
            key="confirm_ok", content=confirm_label, on_click=_ok
        )
        if destructive:
            ok_button.style = ft.ButtonStyle(
                bgcolor=ft.Colors.ERROR, color=ft.Colors.ON_ERROR
            )
        dialog = ft.AlertDialog(
            modal=True,
            icon=ft.Icon(
                ft.Icons.WARNING_AMBER if destructive else ft.Icons.INFO_OUTLINE,
                color=ft.Colors.ERROR if destructive else ft.Colors.PRIMARY,
            ),
            title=ft.Text(title),
            content=ft.Container(
                width=420,
                content=ft.Text(message, size=13, color=ft.Colors.ON_SURFACE_VARIANT),
            ),
            actions=[
                ft.TextButton(key="confirm_cancel", content=cancel_label, on_click=_cancel),
                ok_button,
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        page.show_dialog(dialog)
