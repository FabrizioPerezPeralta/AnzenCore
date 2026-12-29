from unittest.mock import MagicMock
from app.dashboard.services.mapeador_ods import (
    obtener_tabla_map_categoria_ods,
    evaluar_cumplimiento_masvs_l1_apk,
    calcular_indicador_ods_sector,
    generar_sql_map_categoria_ods,
)


def test_map_categoria_ods_fintech():
    registros = obtener_tabla_map_categoria_ods("Fintech")
    assert len(registros) > 0
    for r in registros:
        assert "ODS 9" in r["ods_primario"]
        assert "ODS 16" in r["ods_secundario"]
        assert "ODS 8" in r["ods_sectorial"]


def test_map_categoria_ods_salud_y_educacion():
    reg_salud = obtener_tabla_map_categoria_ods("Salud")
    assert all("ODS 3" in r["ods_sectorial"] for r in reg_salud)

    reg_edu = obtener_tabla_map_categoria_ods("Educacion")
    assert all("ODS 4" in r["ods_sectorial"] for r in reg_edu)


def test_evaluar_cumplimiento_masvs_l1_apk():
    # APK que cumple MASVS L1 (0 CRITICAL, 0 HIGH bloqueantes)
    cumple_res = evaluar_cumplimiento_masvs_l1_apk([
        {"severity": "low", "finding_type": "permissions", "title": "Permiso menor"},
    ])
    assert cumple_res["cumple_masvs_l1"] is True

    # APK que incumple MASVS L1 (1 CRITICAL)
    incumple_res = evaluar_cumplimiento_masvs_l1_apk([
        {"severity": "critical", "finding_type": "hardcoded_secret", "title": "API Key expuesta"},
    ])
    assert incumple_res["cumple_masvs_l1"] is False


def test_calcular_indicador_ods_sector():
    scans = [
        {"id": "1", "file_name": "app_segura.apk"},
        {"id": "2", "file_name": "app_riesgosa.apk"},
    ]
    mock_controller = MagicMock()
    mock_controller.fetch_apk_findings.side_effect = lambda scan_id: (
        [{"severity": "low", "finding_type": "permissions", "title": "Permiso menor"}]
        if scan_id == "1"
        else [{"severity": "critical", "finding_type": "hardcoded_secret", "title": "Secreto"}]
    )

    res = calcular_indicador_ods_sector(
        current_findings=[{"severity": "low", "finding_type": "permissions", "title": "Permiso menor"}],
        apk_scans=scans,
        controller=mock_controller,
        sector="Fintech",
    )
    assert res["total_apps_sector"] == 2
    assert res["apps_cumplen_count"] == 1
    assert res["pct_apps_cumplen_masvs_l1"] == 50.0
    assert res["config_sector"]["ods_codigo"] == "ODS 8"


def test_generar_sql_map_categoria_ods():
    sql = generar_sql_map_categoria_ods()
    assert "CREATE TABLE IF NOT EXISTS public.map_categoria_ods" in sql
    assert "INSERT INTO public.map_categoria_ods" in sql
