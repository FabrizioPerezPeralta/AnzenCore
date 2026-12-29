import pytest
from unittest.mock import MagicMock, patch
from app.dashboard.views.dashboard_view import DashboardView


@pytest.fixture
def view():
    return DashboardView()


def _fake_columns(spec, *args, **kwargs):
    count = spec if isinstance(spec, int) else len(spec)
    return [MagicMock() for _ in range(count)]


@patch("app.dashboard.views.dashboard_view.st")
def test_render_login(mock_st, view):
    mock_st.columns.return_value = [MagicMock(), MagicMock()]
    mock_st.tabs.return_value = [MagicMock(), MagicMock()]
    mock_st.text_input.return_value = "test_val"
    mock_st.selectbox.return_value = "Todos"
    mock_st.button.return_value = True

    res = view.render_login()
    assert len(res) == 6
    assert mock_st.markdown.called
    assert mock_st.plotly_chart.called


@patch("app.dashboard.views.dashboard_view.st")
@patch("app.dashboard.views.dashboard_view.os.path.exists")
@patch("app.dashboard.views.dashboard_view.os.path.getsize")
@patch("app.dashboard.views.dashboard_view.pd.DataFrame")
def test_render_dashboard(mock_df, mock_getsize, mock_exists, mock_st, view):
    mock_exists.return_value = True
    mock_getsize.return_value = 100
    mock_df.return_value.columns = ["severity_max", "file_name", "id", "dispositivo"]
    mock_st.columns.side_effect = _fake_columns
    mock_st.sidebar = MagicMock()
    mock_st.tabs.return_value = [MagicMock(), MagicMock(), MagicMock()]
    mock_st.button.return_value = False

    mock_st.session_state = MagicMock()
    def session_state_get(key, default=None):
        data = {
            "nav_section": "inicio",
            "online_users": [],
            "scan_results": [],
            "ui_theme": "dark",
        }
        return data.get(key, default)
    mock_st.session_state.get.side_effect = session_state_get
    mock_st.session_state.ui_theme = "dark"

    controller = MagicMock()
    controller.create_apk_scan.return_value = (True, "Analysis Success", "scan-1")
    controller.fetch_apk_findings.return_value = []
    controller.fetch_apk_artifacts.return_value = []
    controller.build_report_export.return_value = ("report.csv", b"csv,data")

    user = {"username": "admin", "id": "user-123"}
    reports = [{"dispositivo": "Android", "vulnerabilidad": "SSL", "nivel": "Alto", "fecha": "2023-01-01"}]
    apk_scans = [{"id": 1, "file_name": "test.apk", "findings_count": 2, "severity_max": "Critico", "created_at": "2026-11-06"}]

    view.render_dashboard(user, reports, apk_scans, controller)
    assert mock_st.markdown.called
    assert mock_st.columns.called
    assert mock_st.dataframe.called
    # Verifica alerta SBS y barra de accesos rápidos
    all_html = " ".join(str(c.args[0]) for c in mock_st.markdown.call_args_list if c.args)
    assert "Alerta de Cumplimiento SBS" in all_html
    button_labels = [c.args[0] for c in mock_st.button.call_args_list if c.args]
    assert "📤 Escanear APK" in button_labels


@patch("app.dashboard.views.dashboard_view.st")
def test_render_sidebar_highlights_active_and_controls(mock_st, view):
    mock_st.sidebar = MagicMock()
    mock_st.session_state = MagicMock()
    mock_st.session_state.get.side_effect = lambda k, d=None: "historial" if k == "nav_section" else d
    mock_st.session_state.ui_theme = "dark"
    mock_st.toggle.return_value = False
    mock_st.button.return_value = False

    logout = view.render_sidebar({"username": "tester"})
    assert logout is False
    nav_calls = [c for c in mock_st.button.call_args_list if c.kwargs.get("key") == "nav_historial"]
    assert len(nav_calls) == 1
    assert nav_calls[0].kwargs.get("type") == "primary"


@patch("app.dashboard.views.dashboard_view.st")
def test_render_apk_scan_history_search_and_row_selection(mock_st, view):
    mock_st.columns.side_effect = _fake_columns
    mock_st.text_input.return_value = "Banca"
    mock_st.selectbox.side_effect = ["Todas", "Todos", "Todos", "Todos", "🔴  BancaMovil.apk  ·  3 hallazgos  ·  2026-11-06T10:00"]
    table_state = MagicMock()
    table_state.selection.rows = [0]
    mock_st.dataframe.return_value = table_state
    mock_st.tabs.return_value = [MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock()]

    controller = MagicMock()
    controller.fetch_apk_findings.return_value = []
    controller.fetch_apk_artifacts.return_value = []
    controller.build_report_export.return_value = ("report.pdf", b"%PDF-1.4")

    scans = [
        {"id": "s-1", "file_name": "BancaMovil.apk", "package_name": "pe.banca", "app_name": "Banca", "status": "completed", "severity_max": "Critico", "findings_count": 3, "created_at": "2026-11-06T10:00:00"},
        {"id": "s-2", "file_name": "EducaApp.apk", "package_name": "pe.educa", "app_name": "Educa", "status": "completed", "severity_max": "Bajo", "findings_count": 1, "created_at": "2026-11-05T10:00:00"},
    ]

    view.render_apk_scan_history({"id": "u1"}, scans, controller)
    controller.fetch_apk_findings.assert_called_once_with("s-1")
    # Verifica que on_select="rerun" se pasó a st.dataframe
    assert mock_st.dataframe.call_args.kwargs.get("on_select") == "rerun"


@patch("app.dashboard.views.dashboard_view.st")
def test_render_apk_download(mock_st, view):
    with patch("builtins.open", MagicMock()):
        view.render_apk_download("dummy.apk", "Anzen.apk")
        assert mock_st.download_button.called
        args, kwargs = mock_st.download_button.call_args
        assert kwargs['file_name'] == "Anzen.apk"
