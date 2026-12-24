"""UI smoke and behaviour tests.

These tests drive the real views, the real App controller and the real
VaultService/SQLite stack through a fake page (see ``ui_fakes.py``). They do
not need the Flutter desktop host, so they run in any headless environment.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import flet as ft
import pytest

from conftest import TEST_KDF, make_secret
from ui_fakes import (
    FakeClipboard,
    FakePage,
    all_text,
    click,
    collect_keys,
    event,
    find_key,
    has_key,
    texts,
    walk,
)
from pvault.core.models import AccountDraft
from pvault.core.vault import VaultService
from pvault.database.database import Database
from pvault.security.passwords import AMBIGUOUS_CHARS, SYMBOLS
from pvault.ui.app import App
from pvault.ui.views.account_form import AccountFormView
from pvault.ui.views.accounts import AccountDetailView, AccountsView
from pvault.ui.views.auth import LoginView, SetupView
from pvault.ui.views.cloud import CloudSyncView
from pvault.ui.views.dashboard import DashboardView
from pvault.ui.views.generator import GeneratorView
from pvault.ui.views.placeholders import PlaceholderView
from pvault.ui.views.settings import AUTO_LOCK_CHOICES, SettingsView


class FakeClock:
    def __init__(self, start: float = 50_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_app(
    db,
    *,
    clock: FakeClock | None = None,
    width: int = 1200,
    auto_lock_tick: bool = False,
    poll: float = 0.01,
    clipboard=None,
):
    # The fake clock drives both the idle timer and the lockout wall clock.
    kwargs = {"monotonic": clock, "wall_clock": clock} if clock is not None else {}
    service = VaultService(db, kdf_params=TEST_KDF, **kwargs)
    page = FakePage(width=width)
    app = App(
        page,
        service=service,
        db_path=db.path,
        auto_lock_tick=auto_lock_tick,
        clipboard_clear_seconds=0.02,
        auto_lock_poll_seconds=poll,
    )
    if clipboard is not None:
        app._clipboard = clipboard
    return app, page


def start_unlocked(db, master_password: str, **kwargs):
    app, page = make_app(db, **kwargs)
    app.service.create_vault(master_password)
    app.service.unlock(master_password)
    app.start()
    return app, page


def _draft(**overrides) -> AccountDraft:
    data = dict(
        title=make_secret(6),
        username=make_secret(5),
        password=make_secret(12),
        url="https://example.com/login",
        notes="note " + make_secret(5),
        category="Work",
        favorite=False,
    )
    data.update(overrides)
    return AccountDraft(**data)


# =================================================================== start-up
def test_fresh_database_shows_setup_and_configures_page(db):
    app, page = make_app(db)
    app.start()

    assert isinstance(app.view, SetupView)
    assert page.title == "Personal Vault"
    assert page.theme is not None and page.dark_theme is not None
    assert page.theme_mode == ft.ThemeMode.SYSTEM
    assert page.padding == 0
    assert (page.window.width, page.window.height) == (1180, 800)
    assert (page.window.min_width, page.window.min_height) == (400, 600)
    assert page.window.centered is True
    assert page.controls and page.controls[0] is app.root
    assert page.on_resize is not None
    assert page.on_app_lifecycle_state_change is not None
    assert page.on_close is not None
    assert has_key(app.root.content, "setup_password")
    assert has_key(app.root.content, "setup_submit")
    assert "Welcome to Personal Vault" in all_text(app.root.content)
    # Setup is blocked until the form is valid.
    assert app.view.submit_btn.disabled is True
    app.close()


async def test_setup_flow_validates_then_creates_and_unlocks(db, master_password):
    app, page = make_app(db)
    app.start()
    view = app.view
    assert isinstance(view, SetupView)

    # Weak password -> cannot submit.
    view.pw.value = "short"
    view._on_change()
    assert view.submit_btn.disabled is True
    await view._submit()
    assert app.service.is_initialized() is False
    assert view.error.visible and view.error.value

    # Strong password but mismatched confirmation -> blocked before any KDF work.
    view.pw.value = master_password
    view._on_change()
    view.confirm.value = master_password + "-different"
    view._on_change()
    assert view.confirm.error == "Passwords do not match."
    assert view.submit_btn.disabled is True
    await view._submit()
    assert app.service.is_initialized() is False
    assert app.service.is_locked is True

    # Matching confirmation, acknowledgement still missing -> still blocked.
    view.confirm.value = master_password
    view._on_change()
    assert view.confirm.error is None
    assert view.submit_btn.disabled is True

    view.ack.value = True
    view._on_change()
    assert view.submit_btn.disabled is False

    await view._submit()

    assert app.service.is_initialized() is True
    assert app.service.is_locked is False
    assert isinstance(app.view, DashboardView)
    # The setup view no longer holds the password.
    assert view.pw.value == "" and view.confirm.value == ""
    # Toast announcing the new vault.
    assert isinstance(page.dialogs[-1], ft.SnackBar)
    assert "ready" in all_text(page.dialogs[-1])
    # The unlocked shell shows the dashboard with navigation.
    tree = all_text(app.root.content)
    assert "Dashboard" in tree
    assert "No accounts yet" in tree
    assert has_key(app.root.content, "quick_add")
    assert has_key(app.root.content, "quick_generator")
    assert has_key(app.root.content, "quick_sync")
    assert has_key(app.root.content, "quick_backup")
    app.close()


async def test_login_rejects_wrong_password_and_accepts_correct(db, master_password):
    app, page = make_app(db)
    app.service.create_vault(master_password)
    app.start()

    view = app.view
    assert isinstance(view, LoginView)
    assert has_key(app.root.content, "login_password")
    assert "Forgot your master password?" in all_text(app.root.content)

    # Empty submit shows a validation hint.
    await view._unlock()
    assert view.error.visible and "Enter your master password" in view.error.value

    view.pw.value = "certainly-the-wrong-password"
    await view._unlock()
    assert isinstance(app.view, LoginView)
    assert app.service.is_locked is True
    assert view.error.visible
    assert "Incorrect master password" in view.error.value
    assert view.pw.value == ""  # cleared after a failed attempt
    assert view.busy is False
    assert view.unlock_btn.disabled is False

    view.pw.value = master_password
    await view._unlock()
    assert app.service.is_locked is False
    assert isinstance(app.view, DashboardView)
    assert view.pw.value == ""
    app.close()


async def test_lockout_is_reported_on_login_screen(db, master_password):
    clock = FakeClock()
    app, page = make_app(db, clock=clock)
    app.service.create_vault(master_password)
    app.start()
    view = app.view
    assert isinstance(view, LoginView)

    for _ in range(5):
        view.pw.value = "wrong password attempt"
        await view._unlock()
    assert app.service.lockout_seconds_remaining() > 0

    view.pw.value = master_password  # even the right password is refused for now
    await view._unlock()
    assert app.service.is_locked is True
    assert view.error.visible
    assert "Too many failed attempts" in view.error.value
    assert "30 seconds" in view.error.value

    clock.advance(31)
    view.pw.value = master_password
    await view._unlock()
    assert app.service.is_locked is False
    assert isinstance(app.view, DashboardView)
    app.close()


# ============================================================== navigation
async def test_navigation_rail_and_views(db, master_password):
    app, page = start_unlocked(db, master_password)

    rail = find_key(app.root.content, "nav_rail")
    assert rail is not None and rail.selected_index == 0
    assert len(rail.destinations) == 4

    app._on_nav_change(event(SimpleNamespace(selected_index=1)))
    assert isinstance(app.view, AccountsView)
    assert find_key(app.root.content, "nav_rail").selected_index == 1

    app._on_nav_change(event(SimpleNamespace(selected_index=2)))
    assert isinstance(app.view, GeneratorView)

    app._on_nav_change(event(SimpleNamespace(selected_index=3)))
    assert isinstance(app.view, SettingsView)

    app._on_nav_change(event(SimpleNamespace(selected_index=0)))
    assert isinstance(app.view, DashboardView)

    # Out-of-range or malformed indices are ignored.
    app._on_nav_change(event(SimpleNamespace(selected_index=99)))
    assert isinstance(app.view, DashboardView)
    app._on_nav_change(event(SimpleNamespace(selected_index=None)))
    assert isinstance(app.view, DashboardView)

    with pytest.raises(ValueError):
        app.navigate("no-such-screen")
    app.close()


def test_responsive_shell_switches_between_rail_and_bar(db, master_password):
    app, page = start_unlocked(db, master_password, width=1200)
    assert has_key(app.root.content, "nav_rail")
    assert not has_key(app.root.content, "nav_bar")

    page.width = 500
    app._on_resize()
    assert has_key(app.root.content, "nav_bar")
    assert not has_key(app.root.content, "nav_rail")
    assert "Dashboard" in all_text(app.root.content)

    # Same width bucket -> no rebuild needed; still narrow.
    app._on_resize()
    assert has_key(app.root.content, "nav_bar")

    page.width = 1400
    app._on_resize()
    assert has_key(app.root.content, "nav_rail")

    # Width unknown (e.g. first desktop frame) is treated as wide.
    page.width = None
    app._on_resize()
    assert has_key(app.root.content, "nav_rail")
    app.close()


# ============================================================== account flow
async def test_add_account_through_form_then_view_masked_detail(db, master_password):
    app, page = start_unlocked(db, master_password)
    app.navigate("accounts")
    view = app.view
    assert isinstance(view, AccountsView)
    assert "No accounts yet" in all_text(app.root.content)

    await click(find_key(app.root.content, "accounts_add"))
    form = app.view
    assert isinstance(form, AccountFormView)
    assert form.editing is False
    assert "Add account" in all_text(app.root.content)

    # Saving an empty form highlights the title and keeps the user on the form.
    await click(find_key(app.root.content, "form_save"))
    assert app.view is form
    assert form.title_f.error == "Title is required."
    assert form.error.visible
    assert app.service.list_accounts() == []

    secret_pw = make_secret(14)
    form.title_f.value = "Example Mail"
    form.username_f.value = "alice@example.com"
    form.password_f.value = secret_pw
    form.url_f.value = "example.com"
    form.category_dd.value = "Work"
    form.notes_f.value = "Recovery codes are elsewhere."
    form.fav_switch.value = True

    await click(find_key(app.root.content, "form_save"))

    detail = app.view
    assert isinstance(detail, AccountDetailView)
    account = app.service.get_account(detail.account_id)
    assert account.title == "Example Mail"
    assert account.username == "alice@example.com"
    assert account.password == secret_pw
    assert account.url == "https://example.com"
    assert account.category == "Work"
    assert account.favorite is True
    # The submitted password was cleared from the form after saving.
    assert form.password_f.value == ""
    # Flash message was shown.
    assert isinstance(page.dialogs[-1], ft.SnackBar)
    assert "Account added" in all_text(page.dialogs[-1])

    # The detail screen masks the password by default.
    page_text = all_text(app.root.content)
    assert "Example Mail" in page_text
    assert "alice@example.com" in page_text
    assert "https://example.com" in page_text
    assert secret_pw not in page_text
    assert "•" in page_text

    reveal_btn = find_key(app.root.content, "detail_reveal")
    await click(reveal_btn)
    assert detail.pw_text.value == secret_pw
    assert reveal_btn.icon == ft.Icons.VISIBILITY_OFF
    await click(reveal_btn)
    assert detail.pw_text.value != secret_pw
    assert secret_pw not in all_text(app.root.content)
    assert reveal_btn.icon == ft.Icons.VISIBILITY

    await click(find_key(app.root.content, "detail_back"))
    assert isinstance(app.view, AccountsView)
    tiles = collect_keys(app.root.content, "account_tile_")
    assert len(tiles) == 1
    assert "Example Mail" in all_text(tiles[0])
    app.close()


async def test_accounts_view_search_filters_and_clear(db, master_password):
    app, page = start_unlocked(db, master_password)
    service = app.service
    service.create_account(_draft(title="Alpha Mail", username="zoe", category="Social Media"))
    service.create_account(_draft(title="Beta Bank", username="alan", category="Banking", favorite=True))
    service.create_account(_draft(title="Gamma Shop", username="zoe", category="Shopping"))

    app.navigate("accounts")
    view = app.view
    assert isinstance(view, AccountsView)
    assert len(collect_keys(view.list_column, "account_tile_")) == 3
    assert view.count_text.value == "3 accounts · encrypted at rest"

    view.search.value = "bank"
    view._on_search(event(view.search))
    tiles = collect_keys(view.list_column, "account_tile_")
    assert len(tiles) == 1
    assert "Beta Bank" in all_text(tiles[0])
    assert view.count_text.value == "Showing 1 of 3 accounts"

    view.fav_check.value = True
    view._on_fav(event(view.fav_check))
    assert len(collect_keys(view.list_column, "account_tile_")) == 1
    assert view.count_text.value == "Showing 1 of 3 accounts"

    view._clear_filters()
    assert view.search.value == "" and view.fav_check.value is False
    assert view.category_dd.value == view._ALL
    assert len(collect_keys(view.list_column, "account_tile_")) == 3

    view.category_dd.value = "Shopping"
    view._on_category(event(view.category_dd))
    assert len(collect_keys(view.list_column, "account_tile_")) == 1
    assert "Gamma Shop" in all_text(view.list_column)

    view.search.value = "nothing-matches-this"
    view._on_search(event(view.search))
    assert collect_keys(view.list_column, "account_tile_") == []
    assert "No matching accounts" in all_text(view.list_column)
    clear = find_key(view.list_column, "accounts_clear_filters")
    assert clear is not None
    view._clear_filters(event(clear))
    assert len(collect_keys(view.list_column, "account_tile_")) == 3
    assert view.category_dd.value == view._ALL
    app.close()


async def test_edit_account_and_favourite_toggle(db, master_password):
    app, page = start_unlocked(db, master_password)
    account = app.service.create_account(_draft(title="Old Name", username="user1", password="old-secret", category="Work"))
    app.navigate("account_detail", account_id=account.id)
    detail = app.view
    assert isinstance(detail, AccountDetailView)

    await click(find_key(app.root.content, "detail_favorite"))
    assert app.service.get_account(account.id).favorite is True
    assert isinstance(app.view, AccountDetailView)
    assert app.view.account.favorite is True
    assert "Added to favourites." in all_text(page.dialogs[-1])

    await click(find_key(app.root.content, "detail_edit"))
    form = app.view
    assert isinstance(form, AccountFormView)
    assert form.editing is True
    assert form.title_f.value == "Old Name"
    assert form.username_f.value == "user1"
    assert form.password_f.value == "old-secret"
    assert find_key(app.root.content, "form_save").content == "Save changes"

    form.title_f.value = "New Name"
    form.password_f.value = "new-secret-value"
    await click(find_key(app.root.content, "form_save"))
    assert isinstance(app.view, AccountDetailView)
    updated = app.service.get_account(account.id)
    assert updated.title == "New Name"
    assert updated.password == "new-secret-value"
    assert updated.favorite is True
    assert updated.created_at == account.created_at

    # Cancel from the edit form returns to the detail view.
    app.navigate("account_form", account_id=account.id)
    form = app.view
    assert isinstance(form, AccountFormView)
    await click(find_key(app.root.content, "form_cancel"))
    assert isinstance(app.view, AccountDetailView)
    app.close()


async def test_new_account_warns_on_duplicate_username_password_pair(db, master_password):
    app, page = start_unlocked(db, master_password)
    app.service.create_account(
        _draft(title="Mail service", username="alice@example.com", password="same-secret")
    )
    app.navigate("account_form")
    form = app.view
    form.title_f.value = "Another service"
    form.username_f.value = " ALICE@example.com "
    form.password_f.value = "same-secret"

    await click(find_key(app.root.content, "form_save"))
    dialog = page.dialogs[-1]
    assert isinstance(dialog, ft.AlertDialog)
    warning = all_text(dialog)
    assert "same username and password" in warning
    assert "same-secret" not in warning
    assert len(app.service.list_accounts()) == 1

    await click(find_key(dialog, "confirm_cancel"))
    assert len(app.service.list_accounts()) == 1
    assert isinstance(app.view, AccountFormView)

    # Reusing only the username is not considered the same credential pair.
    form.password_f.value = "a-different-secret"
    await click(find_key(app.root.content, "form_save"))
    assert isinstance(app.view, AccountDetailView)
    assert len(app.service.list_accounts()) == 2
    app.close()


async def test_new_account_warns_on_duplicate_title_case_insensitively(db, master_password):
    app, page = start_unlocked(db, master_password)
    app.service.create_account(_draft(title="  Work VPN  ", username="first-user"))
    app.navigate("account_form")
    form = app.view
    form.title_f.value = "work vpn"
    form.username_f.value = "second-user"
    form.password_f.value = "different-secret"

    await click(find_key(app.root.content, "form_save"))
    dialog = page.dialogs[-1]
    assert "same title" in all_text(dialog)
    assert len(app.service.list_accounts()) == 1

    await click(find_key(dialog, "confirm_ok"))
    assert len(app.service.list_accounts()) == 2
    assert isinstance(app.view, AccountDetailView)
    app.close()


async def test_delete_account_requires_confirmation(db, master_password):
    app, page = start_unlocked(db, master_password)
    account = app.service.create_account(_draft(title="Disposable Login"))
    app.navigate("account_detail", account_id=account.id)

    await click(find_key(app.root.content, "detail_delete"))
    dialog = page.dialogs[-1]
    assert isinstance(dialog, ft.AlertDialog)
    assert "Delete this account?" in all_text(dialog)

    # Cancelling keeps the account.
    await click(find_key(dialog, "confirm_cancel"))
    assert app.service.get_account(account.id).id == account.id
    assert dialog not in page.dialogs
    assert isinstance(app.view, AccountDetailView)

    # Confirming removes it and returns to the list.
    await click(find_key(app.root.content, "detail_delete"))
    dialog = page.dialogs[-1]
    await click(find_key(dialog, "confirm_ok"))
    assert app.service.list_accounts() == []
    assert dialog not in page.dialogs
    assert isinstance(app.view, AccountsView)
    assert isinstance(page.dialogs[-1], ft.SnackBar)
    assert "was deleted" in all_text(page.dialogs[-1])
    assert "No accounts yet" in all_text(app.root.content)
    app.close()


async def test_missing_accounts_are_handled_gracefully(db, master_password):
    app, page = start_unlocked(db, master_password)

    app.navigate("account_detail", account_id="does-not-exist")
    assert isinstance(app.view, AccountDetailView)
    assert "no longer available" in all_text(app.root.content)

    app.navigate("account_form", account_id="does-not-exist")
    form = app.view
    assert isinstance(form, AccountFormView)
    assert "no longer exists" in all_text(app.root.content)
    form._save()
    assert app.view is form  # nothing was created
    assert app.service.list_accounts() == []
    app.close()


async def test_dashboard_shows_stats_and_recent_accounts(db, master_password):
    app, page = start_unlocked(db, master_password)
    service = app.service
    service.create_account(_draft(title="Bank Login", category="Banking", favorite=True))
    service.create_account(_draft(title="Work VPN", category="Work"))
    app.navigate("dashboard")
    tree = all_text(app.root.content)
    assert "Bank Login" in tree and "Work VPN" in tree
    assert "2" in tree
    assert "Accounts in vault" in tree
    assert "Favourites" in tree
    assert "AES-256" in tree
    assert "locks itself automatically after 5 minutes" in tree
    app.close()


# ================================================================== clipboard
async def test_copy_buttons_copy_and_auto_clear_the_clipboard(db, master_password):
    clipboard = FakeClipboard("unrelated user content")
    app, page = start_unlocked(db, master_password, clipboard=clipboard)
    account = app.service.create_account(_draft(title="Mail", username="alice", password=make_secret(15)))
    app.navigate("accounts")

    password_btn = find_key(app.root.content, f"copy_password_{account.id}")
    username_btn = find_key(app.root.content, f"copy_username_{account.id}")
    assert password_btn is not None and username_btn is not None

    await click(username_btn)
    assert clipboard.value == account.username
    assert isinstance(page.dialogs[-1], ft.SnackBar)
    snack_text = all_text(page.dialogs[-1])
    assert "Username copied" in snack_text
    assert "cleared in" in snack_text
    first_task = app._clipboard_task
    await first_task

    await click(password_btn)
    assert clipboard.value == account.password
    assert "Password copied" in all_text(page.dialogs[-1])
    assert first_task.cancelled is True  # previous timer was cancelled
    await app._clipboard_task
    assert clipboard.value == ""
    assert clipboard.set_calls[-1] == ""
    app.close()


async def test_clipboard_wipe_preserves_unrelated_content_and_cancel(db, master_password):
    clipboard = FakeClipboard("start")
    app, page = start_unlocked(db, master_password, clipboard=clipboard)
    first_secret, second_secret = make_secret(12), make_secret(12)

    # Case 1: user copied something else in the meantime -> leave it alone.
    await app.copy_secret(first_secret, "Password")
    clipboard.value = "something the user copied later"
    await app._clipboard_task
    assert clipboard.value == "something the user copied later"

    # Case 2: copying again cancels the first timer; only the newest secret is cleared.
    clipboard.set_calls.clear()
    await app.copy_secret(first_secret, "Password")
    stale_task = app._clipboard_task
    await app.copy_secret(second_secret, "Password")
    assert stale_task.cancelled is True
    await app._clipboard_task
    assert clipboard.value == ""
    assert clipboard.set_calls == [first_secret, second_secret, ""]

    # Case 3: empty values are never copied.
    await app.copy_secret("", "Username")
    assert "no username to copy" in all_text(page.dialogs[-1]).lower()
    assert clipboard.value == ""
    app.close()


async def test_clipboard_is_wiped_immediately_on_lock(db, master_password):
    clipboard = FakeClipboard("unrelated")
    app, page = start_unlocked(db, master_password, clipboard=clipboard)
    secret = make_secret(16)

    await app.copy_secret(secret, "Password")
    assert clipboard.value == secret
    app.lock_now()
    await asyncio.sleep(0)
    assert clipboard.value == ""
    assert isinstance(app.view, LoginView)
    assert app.service.is_locked

    # Nothing is copied while the vault is locked.
    clipboard.value = "unrelated"
    await app.copy_secret(secret, "Password")
    assert clipboard.value == "unrelated"
    assert "locked" in (app.view.notice or "").lower()
    app.close()


async def test_copy_secret_when_clipboard_fails_shows_error(db, master_password):
    clipboard = FakeClipboard()
    clipboard.fail_set = True
    app, page = start_unlocked(db, master_password, clipboard=clipboard)
    await app.copy_secret("some-secret", "Password")
    assert clipboard.value is None
    assert isinstance(page.dialogs[-1], ft.SnackBar)
    assert "Could not copy" in all_text(page.dialogs[-1])
    app.close()


# ================================================================== auto-lock
def test_idle_auto_lock_returns_to_login_with_notice(db, master_password):
    clock = FakeClock()
    app, page = start_unlocked(db, master_password, clock=clock)
    app.service.set_auto_lock_seconds(60)
    app.navigate("settings")
    app.touch()

    clock.advance(30)
    assert app.check_auto_lock() is False
    assert isinstance(app.view, SettingsView)

    clock.advance(31)
    assert app.check_auto_lock() is True
    assert app.service.is_locked is True
    assert isinstance(app.view, LoginView)
    assert "inactivity" in (app.view.notice or "")
    assert "locked automatically" in all_text(app.root.content)
    # Further checks are harmless.
    assert app.check_auto_lock() is False
    app.close()


def test_activity_in_views_defers_auto_lock(db, master_password):
    clock = FakeClock()
    app, page = start_unlocked(db, master_password, clock=clock)
    app.service.set_auto_lock_seconds(60)
    app.touch()

    clock.advance(50)
    app._on_nav_change(event(SimpleNamespace(selected_index=1)))  # counts as activity
    clock.advance(50)
    assert app.check_auto_lock() is False
    clock.advance(11)
    assert app.check_auto_lock() is True
    app.close()


def test_auto_lock_disabled_never_locks(db, master_password):
    clock = FakeClock()
    app, page = start_unlocked(db, master_password, clock=clock)
    app.service.set_auto_lock_seconds(0)
    clock.advance(10**6)
    assert app.check_auto_lock() is False
    assert app.service.is_locked is False
    app.close()


def test_lifecycle_resume_checks_idle_timer(db, master_password):
    clock = FakeClock()
    app, page = start_unlocked(db, master_password, clock=clock)
    app.service.set_auto_lock_seconds(60)

    clock.advance(30)
    app._on_lifecycle(SimpleNamespace(state=ft.AppLifecycleState.RESUME))
    assert app.service.is_locked is False
    assert isinstance(app.view, DashboardView)

    clock.advance(61)  # idle for 91 s now
    app._on_lifecycle(SimpleNamespace(state=ft.AppLifecycleState.PAUSE))
    assert app.service.is_locked is False  # only RESUME triggers the check

    app._on_lifecycle(SimpleNamespace(state=ft.AppLifecycleState.RESUME))
    assert app.service.is_locked is True
    assert isinstance(app.view, LoginView)
    app.close()


async def test_background_watchdog_locks_idle_vault(db, master_password):
    clock = FakeClock()
    app, page = start_unlocked(db, master_password, clock=clock, auto_lock_tick=True, poll=0.005)
    assert app._tick_task is not None
    app.service.set_auto_lock_seconds(60)
    app.touch()
    clock.advance(61)

    for _ in range(100):
        if app.service.is_locked:
            break
        await asyncio.sleep(0.005)

    assert app.service.is_locked is True
    assert isinstance(app.view, LoginView)
    assert "inactivity" in (app.view.notice or "")

    app.close()
    await asyncio.sleep(0)
    assert app._closed is True
    assert app._tick_task is None
    # Rendering after close is a no-op instead of touching a dead page.
    updates_before = page.update_count
    app.render()
    assert page.update_count == updates_before


# ===================================================================== theming
def test_theme_cycle_and_set_theme(db):
    app, page = make_app(db)
    app.start()
    assert page.theme_mode == ft.ThemeMode.SYSTEM
    assert isinstance(app.view, SetupView)

    app.cycle_theme()
    assert app.service.theme_mode == "light"
    assert page.theme_mode == ft.ThemeMode.LIGHT
    app.cycle_theme()
    assert app.service.theme_mode == "dark"
    assert page.theme_mode == ft.ThemeMode.DARK
    app.cycle_theme()
    assert app.service.theme_mode == "system"
    assert page.theme_mode == ft.ThemeMode.SYSTEM

    app.set_theme("dark")
    btn = find_key(app.root.content, "theme_toggle")
    assert btn is not None and btn.icon == ft.Icons.DARK_MODE
    # The setup view instance is preserved across re-renders.
    app.set_theme("light")
    assert isinstance(app.view, SetupView)
    assert find_key(app.root.content, "theme_toggle").icon == ft.Icons.LIGHT_MODE

    # The choice is stored in the database and applied on next start.
    app.close()
    reopened = Database(db.path)
    reopened.migrate()
    service = VaultService(reopened, kdf_params=TEST_KDF)
    page3 = FakePage()
    app3 = App(page3, service=service, db_path=db.path, auto_lock_tick=False)
    app3.start()
    assert app3.service.theme_mode == "light"
    assert page3.theme_mode == ft.ThemeMode.LIGHT
    assert isinstance(app3.view, SetupView)  # vault was never created in this test
    app3.close()


def test_theme_toggle_on_setup_preserves_typed_input(db):
    app, page = make_app(db)
    app.start()
    view = app.view
    assert isinstance(view, SetupView)
    view.pw.value = "typed but not submitted"
    app.cycle_theme()
    assert app.view is view
    assert view.pw.value == "typed but not submitted"


# ==================================================================== settings
def test_settings_theme_and_auto_lock_controls(db, master_password):
    app, page = start_unlocked(db, master_password)
    app.navigate("settings")
    view = app.view
    assert isinstance(view, SettingsView)

    seg = find_key(app.root.content, "settings_theme")
    assert seg is not None and set(seg.selected) == {"system"}
    view._on_theme(event(SimpleNamespace(selected=["dark"])))
    assert app.service.theme_mode == "dark"
    assert page.theme_mode == ft.ThemeMode.DARK
    assert set(find_key(app.root.content, "settings_theme").selected) == {"dark"}

    dd = find_key(app.root.content, "settings_auto_lock")
    assert dd.value == "300"
    for seconds, _label in AUTO_LOCK_CHOICES:
        dd = find_key(app.root.content, "settings_auto_lock")
        dd.value = str(seconds)
        view._on_auto_lock(event(dd))
        assert app.service.auto_lock_seconds == seconds
        assert find_key(app.root.content, "settings_auto_lock").value == str(seconds)
    # Choosing "Never" shows a warning toast.
    assert "switched off" in all_text(page.dialogs[-1]).lower() or "off" in all_text(page.dialogs[-1]).lower()
    app.close()


async def test_settings_change_master_password_dialog(db, master_password):
    app, page = start_unlocked(db, master_password)
    app.navigate("settings")
    view = app.view
    assert isinstance(view, SettingsView)

    await click(find_key(app.root.content, "settings_change_password"))
    dialog_control = page.dialogs[-1]
    assert isinstance(dialog_control, ft.AlertDialog)
    assert "Change master password" in all_text(dialog_control)

    current_f = find_key(dialog_control, "change_current")
    new_f = find_key(dialog_control, "change_new")
    confirm_f = find_key(dialog_control, "change_confirm")
    save_btn = find_key(dialog_control, "change_save")
    assert all(x is not None for x in (current_f, new_f, confirm_f, save_btn))

    new_password = "Brand-New-" + make_secret(14) + "-7Q!"

    # Validation: blank current password.
    await click(save_btn)
    assert dialog_control in page.dialogs  # still open
    assert app.service.is_locked is False

    # Validation: weak new password.
    current_f.value = master_password
    new_f.value = "password12345"
    confirm_f.value = "password12345"
    await click(save_btn)
    assert dialog_control in page.dialogs

    # Validation: mismatch.
    new_f.value = new_password
    confirm_f.value = new_password + "!x"
    await click(save_btn)
    assert dialog_control in page.dialogs

    # Wrong current password is rejected; the dialog stays open.
    current_f.value = "not-the-current-password"
    new_f.value = new_password
    confirm_f.value = new_password
    await click(save_btn)
    assert dialog_control in page.dialogs
    assert app.service.is_locked is False
    assert "Current master password is incorrect." in all_text(dialog_control)

    # Correct current password succeeds.
    current_f.value = master_password
    await click(save_btn)
    assert dialog_control not in page.dialogs
    assert isinstance(page.dialogs[-1], ft.SnackBar)
    assert "Master password changed" in all_text(page.dialogs[-1])
    # Secrets were dropped from the dialog fields.
    assert current_f.value == "" and new_f.value == "" and confirm_f.value == ""

    # Old password no longer unlocks; the new one does.
    app.lock_now()
    login = app.view
    assert isinstance(login, LoginView)
    login.pw.value = master_password
    await login._unlock()
    assert app.service.is_locked is True
    login.pw.value = new_password
    await login._unlock()
    assert app.service.is_locked is False
    assert isinstance(app.view, DashboardView)
    app.close()


def test_settings_lock_now_and_roadmap_tiles(db, master_password):
    app, page = start_unlocked(db, master_password)
    app.navigate("settings")

    for key in (
        "settings_cloud_sync",
        "settings_biometrics",
        "settings_recovery",
        "settings_backup",
        "settings_open_data_folder",
        "settings_change_data_folder",
    ):
        assert find_key(app.root.content, key) is not None

    # Placeholder tiles that do not have a screen yet show an honest toast.
    tile = find_key(app.root.content, "settings_biometrics")
    tile.on_click(event(tile))
    assert isinstance(page.dialogs[-1], ft.SnackBar)
    assert "Phase 4" in all_text(page.dialogs[-1])

    tree = all_text(app.root.content)
    assert str(app.db_path) in tree
    assert "AES-256-GCM" in tree and "Argon2id" in tree

    lock_btn = find_key(app.root.content, "settings_lock_now")
    lock_btn.on_click(event(lock_btn))
    assert app.service.is_locked is True
    assert isinstance(app.view, LoginView)
    assert "Vault locked" in (app.view.notice or "")
    app.close()


# ================================================================== generator
async def test_generator_options_and_hand_off_to_new_account(db, master_password):
    app, page = start_unlocked(db, master_password)
    app.navigate("generator")
    view = app.view
    assert isinstance(view, GeneratorView)

    first = view.password
    assert len(first) == 20
    assert first in all_text(app.root.content)
    assert "Strong" in all_text(app.root.content) or "Very strong" in all_text(app.root.content)

    await click(find_key(app.root.content, "generator_regenerate"))
    assert view.password != first
    assert view.display.value == view.password
    assert view.password in all_text(app.root.content)

    view._on_length(event(SimpleNamespace(value=32)))
    assert len(view.password) == 32
    assert view.length_text.value == "Length: 32 characters"

    # Turn off symbols and avoid ambiguous characters.
    view.cb_symbols.value = False
    view.cb_avoid.value = True
    view._on_options()
    restricted = view.password
    assert len(restricted) == 32
    assert not any(ch in SYMBOLS for ch in restricted)
    assert not (set(restricted) & AMBIGUOUS_CHARS)

    # Turning every character class off is rejected and keeps the old password.
    for box in (view.cb_lower, view.cb_upper, view.cb_digits, view.cb_symbols):
        box.value = False
    view._on_options()
    assert view.error.visible
    assert view.password == restricted

    # Restore sensible options and hand the password to the Add Account form.
    for box in (view.cb_lower, view.cb_upper, view.cb_digits, view.cb_symbols):
        box.value = True
    view.cb_avoid.value = False
    view._on_options()
    assert not view.error.visible
    chosen = view.password

    await click(find_key(app.root.content, "generator_use"))
    form = app.view
    assert isinstance(form, AccountFormView)
    assert form.password_f.value == chosen
    assert form.editing is False

    # Copying from the generator uses the same clipboard hygiene.
    clipboard = FakeClipboard()
    app._clipboard = clipboard
    app.navigate("generator")
    gen = app.view
    assert isinstance(gen, GeneratorView)
    await click(find_key(app.root.content, "generator_copy"))
    assert clipboard.value == gen.password
    await app._clipboard_task
    assert clipboard.value == ""
    app.close()


# ================================================================ placeholders
async def test_placeholder_screens_are_honest_and_return_to_settings(db, master_password):
    app, page = start_unlocked(db, master_password)

    app.navigate("settings")
    app.navigate("recovery_setup")
    view = app.view
    assert isinstance(view, PlaceholderView)
    tree = all_text(app.root.content)
    assert "Phase 5" in tree
    assert "not available" in tree
    assert "nothing here is simulated" in tree.lower()
    assert find_key(app.root.content, "nav_rail").selected_index == 3
    view.on_back()
    assert isinstance(app.view, SettingsView)

    app.navigate("backup")
    tree = all_text(app.root.content)
    assert "Backup & Restore" in tree
    assert "Download backup" in tree
    for key in ("backup_download", "backup_preview", "backup_pick_file", "backup_restore"):
        assert find_key(app.root.content, key) is not None
    assert find_key(app.root.content, "nav_rail").selected_index == 3
    await click(find_key(app.root.content, "backup_back"))
    assert isinstance(app.view, SettingsView)

    # Quick link from the dashboard opens the real Cloud Sync screen under
    # Dashboard; its back button leads to Settings.
    app.navigate("dashboard")
    await click(find_key(app.root.content, "quick_sync"))
    assert isinstance(app.view, CloudSyncView)
    assert find_key(app.root.content, "nav_rail").selected_index == 0
    await click(find_key(app.root.content, "cloud_back"))
    assert isinstance(app.view, SettingsView)

    # While unlocked, the "forgot password" screen is never shown.
    app.navigate("dashboard")
    app.navigate("forgot")
    assert isinstance(app.view, DashboardView)
    app.close()


def test_forgot_password_placeholder_while_locked(db, master_password):
    app, page = make_app(db)
    app.service.create_vault(master_password)
    app.start()
    assert isinstance(app.view, LoginView)

    forgot = find_key(app.root.content, "forgot_link")
    assert forgot is not None
    forgot.on_click(event(forgot))
    view = app.view
    assert isinstance(view, PlaceholderView) and view.key == "placeholder_forgot"
    tree = all_text(app.root.content)
    assert "Phase 5" in tree
    assert "not available" in tree
    assert "never" in tree.lower()
    # No navigation shell is shown on the standalone forgot screen.
    assert not has_key(app.root.content, "nav_rail")

    view.on_back()
    assert isinstance(app.view, LoginView)
    app.close()


# ============================================================== app lifecycle
def test_close_wipes_keys_closes_database_and_is_idempotent(db, tmp_path, master_password):
    app, page = start_unlocked(db, master_password)
    session = app.service.session
    key_view = session.key

    app.close()
    assert app._closed is True
    assert app.service.is_locked is True
    assert bytes(key_view) == b"\x00" * 32
    # The database really is closed: reads are refused.
    with pytest.raises(Exception):
        app.service.is_initialized()
    updates = page.update_count
    app.render()
    assert page.update_count == updates
    # Closing again does nothing and never raises.
    app.close()

    # The close hook on the page runs the same shutdown path.
    second = Database(tmp_path / "second.db")
    second.migrate()
    app2, page2 = start_unlocked(second, master_password)
    page2.on_close(None)
    assert app2._closed is True and app2.service.is_locked is True
    # A late background callback cannot touch the page after close.
    updates2 = page2.update_count
    app2.on_vault_unlocked()
    app2.render()
    assert page2.update_count == updates2


def test_main_entry_point_reports_database_failure(monkeypatch):
    import main as entry

    class BrokenApp:
        def __init__(self, page):
            raise OSError("disk is full")

    monkeypatch.setattr(entry, "App", BrokenApp)
    page = FakePage()
    entry.main(page)
    assert page.controls
    assert "could not open its local database" in all_text(page.controls[0])
    assert "writable" in all_text(page.controls[0])


def test_main_entry_point_starts_app(monkeypatch):
    import main as entry

    started = []

    class StubApp:
        def __init__(self, page):
            self.page = page

        def start(self):
            started.append(self.page)

    monkeypatch.setattr(entry, "App", StubApp)
    page = FakePage()
    entry.main(page)
    assert started == [page]


def test_unknown_keys_do_not_crash_safe_helpers(db, master_password):
    """Sanity check for the test helpers themselves (guards false positives)."""
    app, page = start_unlocked(db, master_password)
    root = app.root.content
    assert find_key(root, "definitely-not-a-key") is None
    names = [type(c).__name__ for c in walk(root)]
    assert "NavigationRail" in names
    assert isinstance(texts(root), list)
    app.close()
