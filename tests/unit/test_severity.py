from app.common.severity import (
    SEVERITY_COLORS,
    SEVERITY_ICONS,
    SEVERITY_ORDER,
    SEVERITY_RANK_DESC,
    VALID_SEVERITIES,
    normalize_severity,
    severity_color,
    severity_icon,
)


def test_severity_icon():
    assert severity_icon("Critico") == "🔴"
    assert severity_icon("Crítico") == "🔴"
    assert severity_icon("Alto") == "🟠"
    assert severity_icon("Medio") == "🟡"
    assert severity_icon("Bajo") == "🟢"
    assert severity_icon("Info") == "🔵"
    assert severity_icon("Desconocido") == "⚪"


def test_severity_color():
    assert severity_color("Critico") == "#dc2626"
    assert severity_color("Crítico") == "#dc2626"
    assert severity_color("Alto") == "#ea580c"
    assert severity_color("Medio") == "#d97706"
    assert severity_color("Bajo") == "#16a34a"
    assert severity_color("Info") == "#2563eb"
    assert severity_color("Otro", default="#000000") == "#000000"


def test_normalize_severity():
    assert normalize_severity("  crítico  ") == "Critico"
    assert normalize_severity("  critico  ") == "Critico"
    assert normalize_severity("alto") == "Alto"
    assert normalize_severity("MEDIO") == "Medio"
    assert normalize_severity("bajo") == "Bajo"
    assert normalize_severity("info") == "Info"


def test_severity_constants_structure():
    assert "Critico" in VALID_SEVERITIES
    assert SEVERITY_ORDER["Critico"] > SEVERITY_ORDER["Bajo"]
    assert SEVERITY_RANK_DESC["Critico"] < SEVERITY_RANK_DESC["Info"]
