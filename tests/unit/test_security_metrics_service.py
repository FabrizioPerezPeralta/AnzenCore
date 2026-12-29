"""Pruebas unitarias para el Motor de Métricas Avanzadas de Seguridad (`SecurityMetricsService`)."""

from app.dashboard.services.reportes_tiempo_service import ReportesTiempoService
from app.dashboard.services.security_metrics_service import SecurityMetricsService


def test_calculate_findings_metrics_clean():
    res = SecurityMetricsService.calculate_findings_metrics([], file_size_bytes=2 * 1024 * 1024)
    assert res["security_score"] == 100.0
    assert res["calificacion"] == "A+"
    assert res["estado_postura"] == "Óptimo"
    assert res["total_hallazgos"] == 0
    assert res["densidad_por_mb"] == 0.0


def test_calculate_findings_metrics_with_vulnerabilities():
    findings = [
        {"finding_type": "hardcoded_secret", "severity": "Critico"},
        {"finding_type": "insecure_communication", "severity": "Alto"},
        {"finding_type": "lack_of_root_detection", "severity": "Medio"},
    ]
    res = SecurityMetricsService.calculate_findings_metrics(findings, file_size_bytes=4 * 1024 * 1024)
    assert res["total_hallazgos"] == 3
    assert res["conteo_severidad"]["Critico"] == 1
    assert res["conteo_severidad"]["Alto"] == 1
    assert res["conteo_severidad"]["Medio"] == 1
    assert res["security_score"] == 61.0
    assert res["calificacion"] == "C"
    assert res["estado_postura"] == "Crítico"
    assert res["cvss_promedio"] > 0
    assert res["cvss_maximo"] >= res["cvss_promedio"]
    assert res["indice_riesgo_ponderado"] == 21.0
    assert res["esfuerzo_sla_horas"] == 48.0
    assert res["densidad_por_mb"] == 0.75


def test_calculate_portfolio_metrics():
    scans = [
        {"id": "1", "findings_count": 3, "severity_max": "Critico"},
        {"id": "2", "findings_count": 0, "severity_max": "Info"},
    ]
    res = SecurityMetricsService.calculate_portfolio_metrics(scans, reports=[{"id": "r1"}])
    assert res["total_escaneos"] == 2
    assert res["total_hallazgos"] == 3
    assert res["escaneos_criticos"] == 1
    assert res["escaneos_limpios_pct"] == 50.0
    assert res["total_reportes_agente"] == 1
    assert 0 <= res["security_score_promedio"] <= 100


def test_reportes_tiempo_includes_enhanced_metrics():
    paquete = ReportesTiempoService.generar_paquete_6_reportes(anio="2026")
    kpis = paquete["kpis_periodo"]
    assert "security_score_periodo" in kpis
    assert "calificacion_periodo" in kpis
    assert "cvss_promedio_periodo" in kpis
    assert "indice_riesgo_ponderado" in kpis
    assert "densidad_hallazgos_por_app" in kpis
