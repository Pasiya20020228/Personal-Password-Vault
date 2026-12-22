"""Flet user interface for Personal Vault (Phase 1: local vault screens).

Views never touch cryptography or SQLite directly; they call
:class:`pvault.core.vault.VaultService` through the :class:`~pvault.ui.app.App`
controller, which handles navigation, theming, auto-lock and clipboard clearing.
"""

from pvault.ui.app import App

__all__ = ["App"]
