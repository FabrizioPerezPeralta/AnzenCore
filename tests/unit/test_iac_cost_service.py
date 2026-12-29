from app.dashboard.services.iac_cost_service import IaCCostService


def test_inspeccionar_archivos_terraform():
    res = IaCCostService.inspeccionar_archivos_terraform()
    assert res["total_recursos_hcl"] >= 6
    assert res["tiene_tags_finops"] is True
    assert "prod" in res["ambientes_configurados"]
    assert "staging" in res["ambientes_configurados"]
    assert "dev" in res["ambientes_configurados"]


def test_calcular_reporte_costos_ambientes():
    prod = IaCCostService.calcular_reporte_costos("prod")
    stg = IaCCostService.calcular_reporte_costos("staging")
    dev = IaCCostService.calcular_reporte_costos("dev")

    assert prod["subtotal_azure_mensual_usd"] == 34.85
    assert prod["subtotal_dwh_mensual_usd"] == 25.00
    assert prod["total_mensual_usd"] == 59.85
    assert prod["total_mensual_pen"] > prod["total_mensual_usd"]
    assert prod["total_mensual_usd"] > stg["total_mensual_usd"] > dev["total_mensual_usd"]
    assert len(prod["recursos"]) == 8
    assert prod["comparativa_finops"][0]["ahorro_vs_aks_pct"] > 50.0


def test_consolidar_y_generar_reportes_infracost():
    consolidado = IaCCostService.consolidar_todos_los_ambientes()
    assert consolidado["total_portafolio_mensual_usd"] > 70.0

    json_data = IaCCostService.generar_json_infracost()
    assert json_data["currency"] == "USD"
    assert len(json_data["projects"]) == 3

    md_text = IaCCostService.generar_markdown_reporte_costos()
    assert "infracost breakdown" in md_text
    assert "azurerm_container_app.dashboard" in md_text
    assert "CC-FINTECH-SEC-06" in md_text


def test_render_costos_iac_dashboard_view():
    from unittest.mock import MagicMock, patch
    from app.dashboard.views.dashboard_view import DashboardView

    view = DashboardView()
    with patch("app.dashboard.views.dashboard_view.st") as mock_st:
        def fake_columns(spec, **kwargs):
            count = spec if isinstance(spec, int) else len(spec)
            return [MagicMock() for _ in range(count)]

        mock_st.columns.side_effect = fake_columns
        mock_st.tabs.return_value = [MagicMock(), MagicMock(), MagicMock()]
        mock_st.selectbox.side_effect = ["prod", "PEN (S/.)", "Fintech"]
        mock_st.session_state = {}

        view.render_costos_iac()
        assert mock_st.metric.call_count >= 4
        assert mock_st.plotly_chart.call_count == 2
        assert mock_st.dataframe.call_count >= 4
        assert mock_st.download_button.call_count >= 5
        assert mock_st.image.call_count == 2
        assert mock_st.code.called


