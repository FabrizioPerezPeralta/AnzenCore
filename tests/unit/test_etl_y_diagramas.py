"""
Pruebas unitarias para el Motor de Procesos Automatizados de Carga Periódica ETL
(`app/dashboard/services/etl_automatizado.py`) y el Generador de Diagramas de Arquitectura
(`app/dashboard/services/generador_diagramas_arquitectura.py`).
"""

import os
from app.dashboard.services.etl_automatizado import ETLAutomatizadoService
from app.dashboard.services.generador_diagramas_arquitectura import (
    generar_diagrama_infraestructura_cloud,
    generar_diagrama_procesos_automatizados,
    generar_diagrama_rag_qdrant_mcp,
)


def test_especificacion_etapas_etl_completa():
    etapas = ETLAutomatizadoService.obtener_especificacion_etapas_etl()
    assert len(etapas) == 5
    codigos = [e["codigo_etapa"] for e in etapas]
    assert "TRIGGER_ORCHESTRATION" in codigos
    assert "EXTRACT_INGESTION" in codigos
    assert "TRANSFORM_ENRICHMENT" in codigos
    assert "LOAD_STAR_SCHEMA" in codigos
    assert "REFRESH_AUDIT_BI" in codigos


def test_inventario_infraestructura_cloud_por_capas():
    capas = ETLAutomatizadoService.obtener_inventario_infraestructura_cloud()
    assert len(capas) == 5
    textos = " ".join(c["tecnologia"] for c in capas)
    assert "Azure Container Apps" in textos
    assert "Supabase PostgreSQL" in textos
    assert "Infracost" in textos


def test_ejecucion_pipeline_etl_periodico_fintech(tmp_path):
    resultado = ETLAutomatizadoService.ejecutar_pipeline_etl_periodico(
        sector="Fintech",
        iteraciones_montecarlo=500,
        guardar_snapshot=True,
    )
    assert resultado["batch_id"].startswith("ETL-")
    assert resultado["cron_schedule"] == "0 2 * * *"
    assert resultado["metricas_calidad_datos"]["registros_nulos"] == 0
    assert resultado["metricas_calidad_datos"]["registros_duplicados"] == 0

    conteo = resultado["conteo_tablas_estrella"]
    assert conteo["dim_tiempo"] == 1
    assert conteo["dim_aplicacion_apk"] == 3
    assert conteo["dim_regla_fintech"] == 5
    assert conteo["map_categoria_ods"] == 7
    assert conteo["fact_hallazgos_financieros"] == 8

    kpis = resultado["kpis_consolidados_dwh"]
    assert kpis["ale_p50_portafolio_pen"] > 0
    assert kpis["ale_p90_portafolio_pen"] >= kpis["ale_p50_portafolio_pen"]
    assert kpis["perdida_evitada_total_pen"] > 0
    assert kpis["costo_mensual_cloud_iac_pen"] == 224.44


def test_generacion_diagramas_png(tmp_path):
    ruta_etl = str(tmp_path / "proceso_etl_automatizado.png")
    ruta_infra = str(tmp_path / "infrastructure.png")
    ruta_rag = str(tmp_path / "arquitectura_rag_qdrant_mcp.png")

    out_etl = generar_diagrama_procesos_automatizados(ruta_etl)
    out_infra = generar_diagrama_infraestructura_cloud(ruta_infra)
    out_rag = generar_diagrama_rag_qdrant_mcp(ruta_rag)

    assert os.path.exists(out_etl)
    assert os.path.getsize(out_etl) > 20_000
    assert os.path.exists(out_infra)
    assert os.path.getsize(out_infra) > 20_000
    assert os.path.exists(out_rag)
    assert os.path.getsize(out_rag) > 20_000
