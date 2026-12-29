"""
Pruebas unitarias para el Servicio de Reportes y Dashboards con Filtros de Tiempo (Año, Mes, Día)
(`app/dashboard/services/reportes_tiempo_service.py`) y su vista en `DashboardView.render_reportes_tiempo`.
"""

import datetime
from unittest.mock import MagicMock, patch

from app.dashboard.services.reportes_tiempo_service import ReportesTiempoService
from app.dashboard.views.dashboard_view import DashboardView


def test_catalogo_minimo_6_reportes():
    catalogo = ReportesTiempoService.obtener_catalogo_6_reportes_oficiales()
    assert len(catalogo) >= 6
    ids = [r["id_reporte"] for r in catalogo]
    assert "RPT-01" in ids
    assert "RPT-06" in ids
    assert "RPT-07" in ids


def test_filtrado_jerarquico_anio_mes_dia():
    paquete_global = ReportesTiempoService.generar_paquete_6_reportes(
        anio="Todos", mes="Todos", dia="Todos"
    )
    assert len(paquete_global["reportes"]) >= 6
    assert set(paquete_global["dimension_tiempo_opciones"]["anios"]) >= {2024, 2025, 2026}

    # Filtrar solo Año 2026
    paquete_2026 = ReportesTiempoService.generar_paquete_6_reportes(
        anio="2026", mes="Todos", dia="Todos"
    )
    assert paquete_2026["kpis_periodo"]["total_escaneos"] > 0
    assert paquete_2026["kpis_periodo"]["total_escaneos"] < paquete_global["kpis_periodo"]["total_escaneos"]
    for h in paquete_2026["hechos_hallazgos_filtrados"]:
        assert h["anio"] == 2026

    # Filtrar Año 2026, Mes 01 (Enero), Día 14
    paquete_dia = ReportesTiempoService.generar_paquete_6_reportes(
        anio=2026, mes="01 - Enero", dia=14
    )
    assert paquete_dia["kpis_periodo"]["total_escaneos"] == 1
    assert paquete_dia["hechos_escaneos_filtrados"][0]["fecha_iso"] == "2026-01-14"

    # Filtrar por rango de fechas exacto
    paquete_rango = ReportesTiempoService.generar_paquete_6_reportes(
        fecha_inicio=datetime.date(2025, 1, 1),
        fecha_fin=datetime.date(2025, 12, 31),
    )
    assert all(s["anio"] == 2025 for s in paquete_rango["hechos_escaneos_filtrados"])


def test_render_reportes_tiempo_dashboard_view():
    view = DashboardView()
    with patch("app.dashboard.views.dashboard_view.st") as mock_st:
        def fake_columns(spec, **kwargs):
            count = spec if isinstance(spec, int) else len(spec)
            return [MagicMock() for _ in range(count)]

        mock_st.columns.side_effect = fake_columns
        mock_st.tabs.return_value = [MagicMock() for _ in range(7)]
        mock_st.selectbox.side_effect = ["Todos", "Todos", "Todos", "Todos", "Todas"]

        view.render_reportes_tiempo()
        assert mock_st.metric.call_count == 4
        assert mock_st.plotly_chart.call_count == 7
        assert mock_st.dataframe.call_count >= 7
        assert mock_st.download_button.call_count == 7
