"""
Pruebas unitarias para el Pipeline Medallon ETL y el Cliente DWH de AnzenCore.
"""

import os
import shutil
import tempfile
import pytest
from unittest.mock import MagicMock

from app.dwh.etl_pipeline import MedallionETLPipeline
from app.dashboard.services.dwh_client import DWHClient


@pytest.fixture
def temp_lake_dir():
    temp_dir = tempfile.mkdtemp()
    yield temp_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture
def mock_supabase_model():
    model = MagicMock()
    # Simular datos operacionales
    mock_scans = [
        {
            "id": "scan-1",
            "user_id": "usr-1",
            "file_name": "app-banco-v1.apk",
            "file_hash_sha256": "abc123sha256",
            "file_size_bytes": 15000000,
            "status": "completed",
            "severity_max": "CRITICAL",
            "findings_count": 3,
            "finished_at": "2026-11-06T12:00:00+00:00",
        }
    ]
    mock_findings = [
        {
            "id": "find-1",
            "scan_id": "scan-1",
            "title": "AWS Key hardcodeada en Strings.xml",
            "severity": "CRITICAL",
            "cwe": "CWE-798",
            "owasp_mobile": "M1",
            "evidence": "aws_key = AKIAIOSFODNN7EXAMPLE",
        },
        {
            "id": "find-2",
            "scan_id": "scan-1",
            "title": "TrustManager permisivo permite bypass de TLS",
            "severity": "HIGH",
            "cwe": "CWE-295",
            "owasp_mobile": "M5",
            "evidence": "checkServerTrusted() sin validacion",
        },
        {
            "id": "find-3",
            "scan_id": "scan-1",
            "title": "Inyeccion SQLite en DatabaseHelper",
            "severity": "MEDIUM",
            "cwe": "CWE-89",
            "owasp_mobile": "M4",
            "evidence": "db.rawQuery('SELECT * FROM users WHERE name = ' + input)",
        },
    ]
    mock_artifacts = []
    mock_users = [{"id": "usr-1", "username": "analista_seguridad"}]

    model.supabase.table.return_value.select.return_value.execute.side_effect = [
        MagicMock(data=mock_scans),
        MagicMock(data=mock_findings),
        MagicMock(data=mock_artifacts),
        MagicMock(data=mock_users),
    ]
    return model


def test_medallion_etl_full_pipeline(temp_lake_dir, mock_supabase_model):
    pipeline = MedallionETLPipeline(supabase_model=mock_supabase_model, base_lake_path=temp_lake_dir)
    
    # 1. Extracción
    raw = pipeline.extract_from_supabase()
    assert len(raw["scans"]) == 1
    assert len(raw["findings"]) == 3

    # 2. Bronze
    bronze_path = pipeline.process_bronze(raw)
    assert os.path.exists(bronze_path)

    # 3. Silver
    silver = pipeline.process_silver(raw)
    assert len(silver["findings"]) == 3
    # Verificar enriquecimiento
    crit_finding = next(f for f in silver["findings"] if f["severity"] == "CRITICAL")
    assert crit_finding["is_secret"] is True
    assert crit_finding["costo_remediacion"] == 2500.0

    tls_finding = next(f for f in silver["findings"] if f["severity"] == "HIGH")
    assert tls_finding["is_tls_evasion"] is True

    sqlite_finding = next(f for f in silver["findings"] if f["severity"] == "MEDIUM")
    assert sqlite_finding["is_sqlite"] is True

    # 4. Gold
    gold = pipeline.process_gold(silver)
    assert len(gold["fact_apk_findings"]) == 3
    assert len(gold["fact_rosi_simulation"]) == 1
    assert gold["fact_rosi_simulation"][0]["rosi_porcentaje"] > 0


def test_dwh_client_queries(temp_lake_dir, mock_supabase_model):
    pipeline = MedallionETLPipeline(supabase_model=mock_supabase_model, base_lake_path=temp_lake_dir)
    pipeline.run_full_pipeline()

    client = DWHClient(lake_path=temp_lake_dir)
    kpis = client.get_executive_kpis()

    assert kpis["total_aplicaciones_analizadas"] == 1
    assert kpis["total_vulnerabilidades_detectadas"] == 3
    assert kpis["total_criticas"] == 1
    assert kpis["total_altas"] == 1
    assert kpis["costo_total_remediacion_usd"] == (2500.0 + 1200.0 + 500.0)

    vectors = client.get_top_attack_vectors()
    assert vectors["secretos_hardcodeados"] == 1
    assert vectors["evasion_tls"] == 1
    assert vectors["inyeccion_sqlite"] == 1

    trends = client.get_monthly_trends()
    assert len(trends) > 0


def test_dwh_client_empty_graceful(temp_lake_dir):
    client = DWHClient(lake_path=temp_lake_dir)
    kpis = client.get_executive_kpis()
    assert kpis["total_aplicaciones_analizadas"] == 0
    assert kpis["total_vulnerabilidades_detectadas"] == 0
    assert kpis["promedio_cvss_global"] == 0.0


def test_dashboard_controller_dwh_integration():
    from app.dashboard.controllers.dashboard_controller import DashboardController
    mock_model = MagicMock()
    controller = DashboardController(mock_model)
    assert hasattr(controller, "dwh_client")

    kpis = controller.get_dwh_executive_kpis()
    assert isinstance(kpis, dict)

    trends = controller.get_dwh_monthly_trends()
    assert isinstance(trends, list)

    vectors = controller.get_dwh_top_vectors()
    assert isinstance(vectors, dict)
