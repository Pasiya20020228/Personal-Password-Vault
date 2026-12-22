"""Visual theme: Material 3 palettes for light and dark mode plus style maps."""

from __future__ import annotations

import flet as ft

LIGHT_SCHEME = ft.ColorScheme(
    primary="#2563EB",
    on_primary="#FFFFFF",
    primary_container="#DBEAFE",
    on_primary_container="#1E3A8A",
    secondary="#0D9488",
    on_secondary="#FFFFFF",
    secondary_container="#CCFBF1",
    on_secondary_container="#115E59",
    surface="#F8FAFC",
    on_surface="#0F172A",
    on_surface_variant="#475569",
    outline="#94A3B8",
    outline_variant="#E2E8F0",
    surface_container="#F1F5F9",
    surface_container_low="#FFFFFF",
    surface_container_lowest="#FFFFFF",
    surface_container_high="#F1F5F9",
    surface_container_highest="#E2E8F0",
    error="#DC2626",
    on_error="#FFFFFF",
    error_container="#FEE2E2",
    on_error_container="#7F1D1D",
    inverse_surface="#0F172A",
    on_inverse_surface="#F8FAFC",
)

DARK_SCHEME = ft.ColorScheme(
    primary="#60A5FA",
    on_primary="#0B1220",
    primary_container="#1E3A8A",
    on_primary_container="#DBEAFE",
    secondary="#2DD4BF",
    on_secondary="#042F2E",
    secondary_container="#134E4A",
    on_secondary_container="#CCFBF1",
    surface="#0B1220",
    on_surface="#E2E8F0",
    on_surface_variant="#94A3B8",
    outline="#64748B",
    outline_variant="#1E293B",
    surface_container="#111C2E",
    surface_container_low="#0F172A",
    surface_container_lowest="#0B1220",
    surface_container_high="#16233A",
    surface_container_highest="#1E293B",
    error="#F87171",
    on_error="#450A0A",
    error_container="#7F1D1D",
    on_error_container="#FEE2E2",
    inverse_surface="#E2E8F0",
    on_inverse_surface="#0F172A",
)

# Brand gradient used for the logo mark.
BRAND_GRADIENT = ("#2563EB", "#0D9488")

# Colours for the five strength scores (very weak .. very strong).
STRENGTH_COLORS = ("#DC2626", "#EA580C", "#CA8A04", "#16A34A", "#059669")

_SUCCESS_COLOR = "#16A34A"

_THEME_MODES = {
    "system": ft.ThemeMode.SYSTEM,
    "light": ft.ThemeMode.LIGHT,
    "dark": ft.ThemeMode.DARK,
}


def build_light_theme() -> ft.Theme:
    return ft.Theme(color_scheme=LIGHT_SCHEME, use_material3=True)


def build_dark_theme() -> ft.Theme:
    return ft.Theme(color_scheme=DARK_SCHEME, use_material3=True)


def theme_mode_from_str(mode: str) -> ft.ThemeMode:
    return _THEME_MODES.get(mode, ft.ThemeMode.SYSTEM)


# Category -> (icon, accent colour)
CATEGORY_STYLES: dict[str, tuple[ft.IconData, str]] = {
    "Social Media": (ft.Icons.SHARE, "#8B5CF6"),
    "Google Accounts": (ft.Icons.ACCOUNT_CIRCLE, "#EA4335"),
    "Banking": (ft.Icons.ACCOUNT_BALANCE, "#0EA5E9"),
    "Gaming": (ft.Icons.SPORTS_ESPORTS, "#F43F5E"),
    "Work": (ft.Icons.WORK, "#F59E0B"),
    "Education": (ft.Icons.SCHOOL, "#10B981"),
    "Shopping": (ft.Icons.SHOPPING_BAG, "#EC4899"),
    "Other": (ft.Icons.KEY, "#64748B"),
}

DEFAULT_CATEGORY_STYLE: tuple[ft.IconData, str] = (ft.Icons.KEY, "#64748B")


def category_style(category: str) -> tuple[ft.IconData, str]:
    return CATEGORY_STYLES.get(category, DEFAULT_CATEGORY_STYLE)


def strength_color(score: int) -> str:
    return STRENGTH_COLORS[max(0, min(4, score))]


def success_color() -> str:
    return _SUCCESS_COLOR
