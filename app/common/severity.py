"""Centralized definitions and utilities for vulnerability and finding severities."""

SEVERITY_ORDER = {
    "Info": 0,
    "Bajo": 1,
    "Medio": 2,
    "Alto": 3,
    "Critico": 4,
    "Crítico": 4,
}

SEVERITY_RANK_DESC = {
    "Critico": 0,
    "Crítico": 0,
    "Alto": 1,
    "Medio": 2,
    "Bajo": 3,
    "Info": 4,
}

VALID_SEVERITIES = {"Critico", "Alto", "Medio", "Bajo", "Info"}

SEVERITY_COLORS = {
    "Critico": "#dc2626",
    "Crítico": "#dc2626",
    "Alto": "#ea580c",
    "Medio": "#d97706",
    "Bajo": "#16a34a",
    "Info": "#2563eb",
}

SEVERITY_ICONS = {
    "Critico": "🔴",
    "Crítico": "🔴",
    "Alto": "🟠",
    "Medio": "🟡",
    "Bajo": "🟢",
    "Info": "🔵",
}


def severity_icon(level: str) -> str:
    """Returns the emoji icon for a severity level."""
    return SEVERITY_ICONS.get(level, "⚪")


def severity_color(level: str, default: str = "#334155") -> str:
    """Returns the hex color code for a severity level."""
    return SEVERITY_COLORS.get(level, default)


def normalize_severity(level: str) -> str:
    """Normalizes severity strings (e.g. 'crítico' -> 'Critico')."""
    cleaned = level.strip().capitalize()
    if cleaned == "Crítico":
        return "Critico"
    return cleaned
