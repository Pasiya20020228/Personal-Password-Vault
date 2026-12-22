"""Base class for views."""

from __future__ import annotations

from typing import TYPE_CHECKING

import flet as ft

if TYPE_CHECKING:  # pragma: no cover
    from pvault.ui.app import App


class BaseView:
    """A screen: builds its control tree from the app state on demand.

    Views keep their input controls as attributes so that re-rendering (for
    example after a resize or a theme change) preserves what the user typed.
    """

    #: Index of the navigation destination that should be highlighted.
    nav: int | None = None

    def __init__(self, app: "App") -> None:
        self.app = app

    def build(self) -> ft.Control:  # pragma: no cover - abstract
        raise NotImplementedError
