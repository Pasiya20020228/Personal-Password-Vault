"""Lightweight stand-ins for the Flet runtime used by UI tests.

The real Flet runtime needs the Flutter desktop host, which is not available in
CI/headless runs. These fakes record what the app asks the page to do (dialogs,
updates, content swaps) while every view, the controller and the real
``VaultService`` + SQLite database run unmodified.
"""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
from types import SimpleNamespace
from typing import Any, Iterator

import flet as ft


class FakeWindow:
    def __init__(self) -> None:
        self.width: int | None = None
        self.height: int | None = None
        self.min_width: int | None = None
        self.min_height: int | None = None
        self.centered = False

    def center(self) -> None:
        self.centered = True


class FakeTask:
    """Mimics ``flet.controls.page.TaskFuture`` around a real asyncio task."""

    def __init__(self, coro) -> None:
        self._task = asyncio.ensure_future(coro)
        self.cancelled = False

    def cancel(self) -> bool:
        self.cancelled = True
        return self._task.cancel()

    def __await__(self):
        return self._task.__await__()


class FakePage:
    """Just enough of ``ft.Page`` for the App controller."""

    def __init__(self, width: int = 1200, height: int = 800) -> None:
        self.title = ""
        self.theme: Any = None
        self.dark_theme: Any = None
        self.theme_mode: Any = None
        self.padding: Any = None
        self.width = width
        self.height = height
        self.platform = ft.PagePlatform.WINDOWS
        self.window = FakeWindow()
        self.on_resize = None
        self.on_app_lifecycle_state_change = None
        self.on_close = None
        self.controls: list[Any] = []
        self.services: list[Any] = []
        self.dialogs: list[Any] = []
        self.update_count = 0
        self.tasks: list[FakeTask] = []
        self.update_error: Exception | None = None

    def add(self, *controls) -> None:
        self.controls.extend(controls)

    def update(self, *controls) -> None:
        if self.update_error is not None:
            raise self.update_error
        self.update_count += 1

    def show_dialog(self, dialog) -> None:
        self.dialogs.append(dialog)

    def pop_dialog(self):
        if self.dialogs:
            return self.dialogs.pop()
        return None

    def run_task(self, handler, *args, **kwargs) -> FakeTask:
        future = FakeTask(handler(*args, **kwargs))
        self.tasks.append(future)
        return future


class FakeClipboard:
    def __init__(self, value: str | None = None) -> None:
        self.value = value
        self.set_calls: list[str] = []
        self.fail_set = False

    async def set(self, value: str) -> None:
        if self.fail_set:
            raise RuntimeError("clipboard unavailable")
        self.value = value
        self.set_calls.append(value)

    async def get(self) -> str | None:
        return self.value


# ----------------------------------------------------------------- inspection
def walk(control: Any, _seen: set[int] | None = None) -> Iterator[Any]:
    """Yield every control in the tree (dataclass fields, lists, tuples)."""
    if _seen is None:
        _seen = set()
    if not dataclasses.is_dataclass(control) or isinstance(control, type):
        return
    if id(control) in _seen:
        return
    _seen.add(id(control))
    yield control
    for field in dataclasses.fields(control):
        value = getattr(control, field.name, None)
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            yield from walk(value, _seen)
        elif isinstance(value, (list, tuple)):
            for item in value:
                if dataclasses.is_dataclass(item) and not isinstance(item, type):
                    yield from walk(item, _seen)


def find_key(root: Any, key: str) -> Any:
    for control in walk(root):
        if getattr(control, "key", None) == key:
            return control
    return None


def has_key(root: Any, key: str) -> bool:
    return find_key(root, key) is not None


def collect_keys(root: Any, prefix: str) -> list[Any]:
    return [c for c in walk(root) if isinstance(getattr(c, "key", None), str) and c.key.startswith(prefix)]


def texts(root: Any) -> list[str]:
    """All string values rendered by ``ft.Text`` controls in the tree."""
    values: list[str] = []
    for control in walk(root):
        if type(control).__name__ == "Text" and isinstance(getattr(control, "value", None), str):
            values.append(control.value)
    return values


def all_text(root: Any) -> str:
    return "\n".join(texts(root))


def event(control: Any = None, **extra: Any) -> SimpleNamespace:
    data = {"control": control, "name": "test", "data": None}
    data.update(extra)
    return SimpleNamespace(**data)


async def click(control: Any):
    """Invoke a control's ``on_click`` handler the way Flet would."""
    handler = getattr(control, "on_click", None)
    assert handler is not None, "control has no on_click handler"
    result = handler(event(control))
    if inspect.isawaitable(result):
        return await result
    return result
