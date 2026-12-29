"""Pruebas unitarias para el Asistente RAG Híbrido (`RagAssistantService`), Benchmark, Servidor MCP y vista Streamlit."""

import json
import os
from unittest.mock import MagicMock, patch

from app.dashboard.services.rag_assistant_service import (
    RagAssistantService,
    _chunk_markdown_hierarchical,
)
from app.dashboard.views.dashboard_view import DashboardView
from app.mcp.server import AnzenCoreMCPServer


def test_rag_assistant_answers_finops_and_fair_and_ods_queries():
    rag = RagAssistantService()
    assert len(rag.documents) > 60
    categories = {d.category for d in rag.documents}
    assert {"metricas", "escaneos", "hallazgos", "finops", "normativa", "ods", "reportes", "etl_dwh", "documentacion"}.issubset(
        categories
    )

    res_finops = rag.answer("¿Cuánto cuesta la infraestructura cloud en prod con Terraform e Infracost?")
    assert res_finops["intencion"] == "finops_costos"
    assert res_finops["filtros_detectados"].get("ambiente") == "prod"
    assert "59.85" in res_finops["respuesta"]
    assert len(res_finops["fuentes"]) > 0

    res_fair = rag.answer("¿Cuál es el riesgo financiero ALE y ROSI en enero 2026?")
    assert res_fair["intencion"] in ("financiero_rosi", "riesgo_fair")
    assert res_fair["filtros_detectados"].get("anio") == 2026
    assert res_fair["filtros_detectados"].get("mes") == 1
    assert "ALE P50" in res_fair["respuesta"]

    res_ods = rag.answer("¿Cómo aporta AnzenCore a los ODS en el sector Salud?")
    assert res_ods["intencion"] == "sostenibilidad_ods"
    assert res_ods["filtros_detectados"].get("sector") == "Salud"
    assert "ODS 3" in res_ods["respuesta"]

    res_sbs = rag.answer("¿Qué aplicaciones cumplen con la normativa SBS 504-2021?")
    assert res_sbs["intencion"] == "cumplimiento_sbs"
    assert "SBS" in res_sbs["respuesta"]

    res_empty = rag.answer("   ")
    assert res_empty["intencion"] == "vacia"


def test_rag_hybrid_multi_intent_filters_memory_and_streaming():
    rag = RagAssistantService(
        reports=[
            {
                "id": 99,
                "vulnerabilidad": "Token Firebase expuesto",
                "nivel": "Critico",
                "dispositivo": "Pixel 8 Pro",
                "detalle": "Clave API en strings.xml",
            }
        ]
    )
    assert any(d.doc_id == "agent-report-99" for d in rag.documents)

    # Multi-intención + filtros de app/severidad/CWE
    res_multi = rag.answer("Costos IaC en prod y riesgo ALE en 2026")
    assert "finops_costos" in res_multi["intenciones"]
    assert "riesgo_fair" in res_multi["intenciones"]
    assert "59.85" in res_multi["respuesta"]
    assert "ALE P50" in res_multi["respuesta"]

    res_filters = rag.answer("Muéstrame los hallazgos críticos con CWE-94 en BilleteraDigitalRapida")
    assert res_filters["filtros_detectados"].get("severidad") == "Critico"
    assert res_filters["filtros_detectados"].get("cwe_id") == "CWE-94"
    assert "BilleteraDigitalRapida" in res_filters["filtros_detectados"].get("aplicacion", "")

    # Memoria conversacional multi-turno
    history = [{"role": "user", "content": "¿Cuánto cuesta la infraestructura cloud en prod?"}]
    res_followup = rag.answer("¿y en dev?", history=history)
    assert res_followup["intencion"] == "finops_costos"
    assert res_followup["filtros_detectados"].get("ambiente") == "dev"
    assert res_followup["consulta_reescrita"] is not None

    # Consulta fuera de dominio no alucina
    res_oos = rag.answer("Receta de ceviche peruano con limón")
    assert res_oos["intencion"] == "fuera_de_dominio"

    # Streaming progresivo
    stream_meta = {}
    chunks = list(rag.stream_answer("Riesgo financiero ALE en 2026", top_k=3, result_out=stream_meta))
    assert len(chunks) >= 2
    assert stream_meta["intencion"] == "riesgo_fair"


def test_rag_hierarchical_chunking_and_eval_benchmark():
    sample_md = "# Titulo\n## Seccion A\n" + ("Texto tecnico sobre ETL Lakehouse y capa Gold. " * 25)
    chunks = _chunk_markdown_hierarchical(sample_md, max_chars=300, overlap_chars=60)
    assert len(chunks) >= 3
    assert all(sec_path == "Titulo > Seccion A" for sec_path, _ in chunks)

    rag = RagAssistantService()
    eval_path = os.path.join(rag.project_root, "tests", "eval", "rag_eval_cases.json")
    with open(eval_path, "r", encoding="utf-8") as fh:
        cases = json.load(fh)

    metrics = rag.evaluate_benchmark(cases, top_k=5)
    assert metrics["total_cases"] >= 10
    assert metrics["recall_at_k"] >= 0.85
    assert metrics["mrr"] >= 0.65
    assert metrics["intent_accuracy"] >= 0.90


def test_rag_agentic_llm_tool_calling_loop():
    rag = RagAssistantService()
    mock_resp_tool = MagicMock(ok=True)
    mock_resp_tool.json.return_value = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "function": {
                                "name": "consultar_costos_iac",
                                "arguments": '{"ambiente": "prod"}',
                            },
                        }
                    ],
                }
            }
        ]
    }
    mock_resp_final = MagicMock(ok=True)
    mock_resp_final.json.return_value = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "El ambiente prod cuesta $59.85 USD/mes [iac-cost-prod].",
                }
            }
        ]
    }

    with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test-key", "GEMINI_API_KEY": ""}, clear=False):
        with patch("app.dashboard.services.rag_assistant_service.requests.post", side_effect=[mock_resp_tool, mock_resp_final]) as mock_post:
            res = rag.answer("¿Cuánto cuesta prod?")
            assert res["modo_generacion"] == "rag_openai_agentic"
            assert "iac-cost-prod" in res["respuesta"]
            assert mock_post.call_count == 2


def test_mcp_server_jsonrpc_protocol_and_tools():
    server = AnzenCoreMCPServer()

    # Initialize
    init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["name"] == "anzencore-mcp"
    assert "tools" in init_resp["result"]["capabilities"]

    # Notification returns None
    assert server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # List tools
    tools_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {
        "consultar_rag",
        "consultar_reportes_temporales",
        "consultar_metricas_seguridad",
        "consultar_costos_iac",
        "consultar_cumplimiento_ods",
        "generar_reporte_pdf",
    }.issubset(tool_names)

    # Call consultar_rag tool
    call_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "consultar_rag", "arguments": {"pregunta": "Costos Azure prod"}},
        }
    )
    payload = json.loads(call_resp["result"]["content"][0]["text"])
    assert payload["intencion"] == "finops_costos"

    # Call consultar_reportes_temporales tool
    rpt_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "consultar_reportes_temporales", "arguments": {"anio": "2026"}},
        }
    )
    rpt_payload = json.loads(rpt_resp["result"]["content"][0]["text"])
    assert len(rpt_payload["reportes"]) == 7

    # Resources list & read
    res_list = server.handle_request({"jsonrpc": "2.0", "id": 5, "method": "resources/list"})
    uris = {r["uri"] for r in res_list["result"]["resources"]}
    assert "anzencore://kpis/resumen" in uris

    res_read = server.handle_request(
        {"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {"uri": "anzencore://kpis/resumen"}}
    )
    kpi_data = json.loads(res_read["result"]["contents"][0]["text"])
    assert "ale_p50_total_pen" in kpi_data

    # Unknown method returns JSON-RPC error
    err_resp = server.handle_request({"jsonrpc": "2.0", "id": 7, "method": "unknown/method"})
    assert err_resp["error"]["code"] == -32601


def test_dashboard_view_render_asistente_rag():
    view = DashboardView()
    with patch("app.dashboard.views.dashboard_view.st") as mock_st:
        def fake_columns(spec, **kwargs):
            count = spec if isinstance(spec, int) else len(spec)
            return [MagicMock() for _ in range(count)]

        mock_st.columns.side_effect = fake_columns
        mock_st.tabs.return_value = [MagicMock(), MagicMock()]
        mock_st.button.return_value = False
        mock_st.chat_input.return_value = None
        mock_st.session_state = MagicMock()
        mock_st.session_state.__contains__.return_value = False
        mock_st.session_state.rag_chat_history = []

        view.render_asistente_rag()
        assert mock_st.markdown.called
        assert mock_st.code.called
        assert mock_st.dataframe.called


def test_rag_assistant_generates_pdf_for_last_month_stats(tmp_path):
    rag = RagAssistantService()
    res = rag.answer_with_pdf("Dame las estadísticas del último mes y genérame un PDF")

    assert res["pdf_disponible"] is True
    assert res["pdf_filename"].endswith(".pdf")
    assert isinstance(res["pdf_bytes"], (bytes, bytearray))
    assert res["pdf_bytes"].startswith(b"%PDF-")
    assert len(res["pdf_bytes"]) > 1500
    assert res["filtros_detectados"].get("periodo_relativo") == "ultimo_mes"
    assert res["filtros_detectados"].get("solicita_pdf") is True
    assert "Reporte PDF generado" in res["respuesta"]

    # También vía herramienta MCP `generar_reporte_pdf`
    server = AnzenCoreMCPServer()
    out_pdf = tmp_path / "reporte_mcp.pdf"
    mcp_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "generar_reporte_pdf",
                "arguments": {
                    "pregunta": "Dame las estadísticas del último mes",
                    "ruta_salida": str(out_pdf),
                },
            },
        }
    )
    payload = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert payload["estado"] == "ok"
    assert payload["tamano_bytes"] > 1500
    assert out_pdf.exists()
    assert out_pdf.read_bytes().startswith(b"%PDF-")


def test_rag_flexible_5_apks_report_comparatives_and_remediation():
    rag = RagAssistantService()

    # 1. Reporte flexible de 5 APKs (individual + comparativo, NO un solo consolidado de 17)
    res_5 = rag.answer("Hazme un reporte de 5 apk")
    assert res_5["intencion"] == "reporte_apks"
    assert res_5["filtros_detectados"].get("limite") == 5
    assert res_5["metricas_clave"].get("apks_incluidos") == 5
    assert len(res_5["metricas_clave"].get("lista_apks", [])) == 5
    assert "Tabla comparativa (5 APKs)" in res_5["respuesta"]
    assert "Desglose individual por APK" in res_5["respuesta"]

    # 2. PDF filtrado exactamente a esas 5 APKs con detalle individual
    res_5_pdf = rag.answer_with_pdf("Hazme un reporte de 5 apk en PDF")
    assert res_5_pdf["pdf_disponible"] is True
    assert isinstance(res_5_pdf["pdf_bytes"], (bytes, bytearray))
    assert res_5_pdf["pdf_bytes"].startswith(b"%PDF-")
    assert len(res_5_pdf["pdf_bytes"]) > 2000

    # 3. Rankings flexibles (más riesgosas / más seguras / tipo de vulnerabilidad)
    res_risk = rag.answer("Dame las 3 apks más riesgosas")
    assert res_risk["intencion"] == "reporte_apks"
    assert res_risk["filtros_detectados"].get("orden") == "mayor_riesgo"
    assert res_risk["metricas_clave"].get("apks_incluidos") == 3

    res_safe = rag.answer("¿Cuáles son las 3 apps más seguras?")
    assert res_safe["intencion"] == "reporte_apks"
    assert res_safe["filtros_detectados"].get("orden") == "mas_seguras"
    assert res_safe["metricas_clave"].get("apks_incluidos") == 3

    res_sec = rag.answer("¿Qué apps tienen secretos hardcodeados?")
    assert res_sec["filtros_detectados"].get("tipo_vulnerabilidad") == "hardcoded_secret"
    assert res_sec["metricas_clave"].get("apks_incluidos", 0) >= 1

    # 4. Comparativas (múltiples APKs de distintos sectores + años)
    res_cmp = rag.answer("Compara BancaMovilPeru y ClinicaDigitalPeru")
    assert res_cmp["intencion"] == "comparativa"
    assert len(res_cmp["metricas_clave"].get("apks_comparados", [])) == 2

    res_yrs = rag.answer("Compara 2024 vs 2025 vs 2026")
    assert res_yrs["intencion"] == "comparativa"
    assert res_yrs["metricas_clave"].get("anios") == [2024, 2025, 2026]

    # 5. Plan de remediación priorizado DevSecOps
    res_rem = rag.answer("¿Qué vulnerabilidades debo corregir primero?")
    assert res_rem["intencion"] == "remediacion_priorizada"
    assert "Plan de Remediación Priorizado" in res_rem["respuesta"]
    assert res_rem["metricas_clave"].get("hallazgos_plan", 0) >= 1

    # 6. Estado de Qdrant Local vía consulta natural y MCP
    res_q = rag.answer("¿Cuál es el estado de Qdrant Local?")
    assert res_q["intencion"] == "vector_qdrant"
    assert "Qdrant Local" in res_q["respuesta"]

    server = AnzenCoreMCPServer(rag_service=rag)
    mcp_5 = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {"name": "consultar_reporte_apks", "arguments": {"limite": 5, "orden": "mayor_riesgo"}},
        }
    )
    mcp_5_payload = json.loads(mcp_5["result"]["content"][0]["text"])
    assert len(mcp_5_payload["apks"]) == 5

    q_res = server.handle_request(
        {"jsonrpc": "2.0", "id": 102, "method": "resources/read", "params": {"uri": "anzencore://rag/qdrant-status"}}
    )
    q_data = json.loads(q_res["result"]["contents"][0]["text"])
    assert q_data["provider"] == "qdrant_local"
    assert q_data["connected"] is True


def test_qdrant_local_vector_store_disk_http_and_fallback(tmp_path):
    import math
    from app.dashboard.services.qdrant_vector_store import (
        DenseEmbeddingProvider,
        QdrantVectorStore,
        deterministic_point_id,
    )

    # 1. Embedder denso local determinístico 384D normalizado L2
    emb = DenseEmbeddingProvider(local_dim=384)
    v1 = emb.embed("Riesgo financiero ALE y ROSI en BancaMovilPeru")
    v2 = emb.embed("Riesgo financiero ALE y ROSI en BancaMovilPeru")
    assert len(v1) == 384
    assert v1 == v2
    norm = math.sqrt(sum(x * x for x in v1))
    assert abs(norm - 1.0) < 1e-3
    assert deterministic_point_id("scan-1") == deterministic_point_id("scan-1")

    # 2. Modo Qdrant Local en disco persistente (sin red ni API keys)
    disk_dir = tmp_path / "qdrant_local_test"
    local_store = QdrantVectorStore(
        local_path=str(disk_dir),
        collection_name="anzencore_local_test",
        auto_sync=True,
        prefer_embedded=True,
    )
    rag_disk = RagAssistantService(vector_store=local_store)
    st_disk = rag_disk.get_vector_store_status()
    assert st_disk["provider"] == "qdrant_local"
    assert st_disk["mode"] == "local_disk"
    assert st_disk["connected"] is True
    assert st_disk["points_count"] == len(rag_disk.documents)
    assert st_disk["motor_recuperacion"] == "hybrid_bm25_qdrant_local_rrf_mmr"
    assert disk_dir.exists()

    hits_disk = local_store.search("Costos infraestructura Azure prod Infracost", limit=5)
    assert len(hits_disk) > 0
    res_disk = rag_disk.answer("¿Cuánto cuesta el ambiente prod en Azure?")
    assert res_disk["intencion"] == "finops_costos"
    assert "Qdrant Local" in res_disk["respuesta"]

    # 3. Modo servidor Qdrant Local vía HTTP (ej. Docker http://localhost:6333) mockeado
    def fake_qdrant_request(method, url, headers=None, json=None, timeout=10):
        resp = MagicMock()
        resp.status_code = 200
        resp.ok = True
        resp.text = "{}"
        if method == "GET" and url.endswith("/collections/anzencore_http"):
            resp.status_code = 404
            resp.ok = False
            return resp
        if method == "POST" and url.endswith("/points/search"):
            resp.json.return_value = {
                "result": [
                    {"id": deterministic_point_id("iac-cost-prod"), "score": 0.94, "payload": {"doc_id": "iac-cost-prod"}},
                    {"id": deterministic_point_id("olap-kpis-globales"), "score": 0.81, "payload": {"doc_id": "olap-kpis-globales"}},
                ]
            }
            return resp
        resp.json.return_value = {"result": True, "status": "ok"}
        return resp

    with patch("app.dashboard.services.qdrant_vector_store.requests.request", side_effect=fake_qdrant_request) as mock_req:
        http_store = QdrantVectorStore(
            url="http://localhost:6333",
            collection_name="anzencore_http",
            auto_sync=True,
        )
        rag_http = RagAssistantService(vector_store=http_store)
        st_http = rag_http.get_vector_store_status()
        assert st_http["mode"] == "local_http"
        assert st_http["connected"] is True
        assert st_http["motor_recuperacion"] == "hybrid_bm25_qdrant_local_rrf_mmr"
        res_http = rag_http.answer("¿Cuánto cuesta el ambiente prod en Azure?")
        assert any(s["doc_id"] == "iac-cost-prod" for s in res_http["fuentes"])
        assert mock_req.called

    # 4. Tolerancia a fallos si un servidor HTTP local configurado está apagado
    with patch("app.dashboard.services.qdrant_vector_store.requests.request", side_effect=RuntimeError("connection refused")):
        down_store = QdrantVectorStore(
            url="http://localhost:6399",
            collection_name="anzencore_down",
            auto_sync=True,
        )
        rag_fb = RagAssistantService(vector_store=down_store)
        st_fb = rag_fb.get_vector_store_status()
        assert st_fb["connected"] is False
        assert st_fb["motor_recuperacion"] == "hybrid_bm25_char_ngram_rrf_mmr"
        ans_fb = rag_fb.answer("Hazme un reporte de 5 apk")
        assert ans_fb["metricas_clave"].get("apks_incluidos") == 5


def test_rag_dual_database_feeding_hybrid_format_and_open_queries(tmp_path):
    from app.dashboard.services.qdrant_vector_store import QdrantVectorStore

    # Simular BD Relacional Supabase con escaneos, hallazgos, artefactos y reportes agente
    fake_model = MagicMock()
    fake_model.get_all_apk_scans.return_value = MagicMock(
        data=[
            {
                "id": "supa-scan-1",
                "file_name": "WalletCustomDB_v1.0.apk",
                "package_name": "pe.com.wallet.custom",
                "created_at": "2026-11-20T12:00:00Z",
                "severity_max": "Critico",
                "findings_count": 1,
            }
        ]
    )
    fake_model.get_all_apk_findings.return_value = MagicMock(
        data=[
            {
                "scan_id": "supa-scan-1",
                "finding_type": "hardcoded_secret",
                "title": "Llave Stripe en codigo nativo",
                "severity": "Critical",
            }
        ]
    )
    fake_model.get_all_apk_artifacts.return_value = MagicMock(
        data=[
            {
                "id": "art-1",
                "scan_id": "supa-scan-1",
                "artifact_type": "url",
                "artifact_value": "https://pagos-internos.anzen.pe/v2/checkout",
                "source_file": "classes.dex",
            }
        ]
    )
    fake_model.get_all_vulnerabilities.return_value = MagicMock(
        data=[
            {
                "id": 777,
                "vulnerabilidad": "Pinning TLS ausente",
                "nivel": "Alto",
                "dispositivo": "Samsung S24 Ultra",
                "detalle": "Interceptacion proxy posible",
                "fecha": "2026-11-21",
            }
        ]
    )
    fake_model.get_map_categoria_ods.return_value = MagicMock(data=[])

    q_store = QdrantVectorStore(
        local_path=str(tmp_path / "qdrant_dual"),
        collection_name="anzencore_dual_test",
        auto_sync=True,
        prefer_embedded=True,
    )
    rag = RagAssistantService(vector_store=q_store, supabase_model=fake_model, auto_connect_supabase=True)

    status = rag.get_hybrid_sources_status()
    assert status["formato"] == "hibrido_vectorial_relacional"
    assert status["bd_relacional"]["supabase_connected"] is True
    assert status["bd_relacional"]["tables"]["apk_artifacts"] >= 1
    assert "bd_relacional_supabase" in status["distribucion_por_origen"]
    assert status["bd_vectorial"]["connected"] is True
    assert status["bd_vectorial"]["points_count"] == len(rag.documents)

    # Pregunta libre sobre un artefacto guardado solo en BD Relacional y vectorizado en Qdrant
    res_art = rag.answer("¿Qué artefacto URL o url de pagos se encontró en WalletCustomDB?")
    assert res_art["intencion"] != "fuera_de_dominio"
    assert res_art["hibrido_meta"]["formato"] == "hibrido_vectorial_relacional"
    assert res_art["hibrido_meta"]["supabase_connected"] is True
    assert "pagos-internos.anzen.pe" in res_art["respuesta"]
    assert any(s.get("db_origin") == "bd_relacional_supabase" for s in res_art["fuentes"])

    # Pregunta abierta sobre arquitectura y tablas
    res_open = rag.answer("¿Cómo funciona la arquitectura MVC y qué tablas tiene Supabase?")
    assert res_open["intencion"] in ("documentacion_tecnica", "consulta_general")
    assert "Respuesta Híbrida Contextual" in res_open["respuesta"]
    assert res_open["dashboard"] is not None


def test_rag_prompt_driven_dynamic_dashboards_and_streamlit_render(tmp_path):
    from app.dashboard.services.qdrant_vector_store import QdrantVectorStore

    q_store = QdrantVectorStore(
        local_path=str(tmp_path / "qdrant_dash"),
        collection_name="anzencore_dash_test",
        auto_sync=True,
        prefer_embedded=True,
    )
    rag = RagAssistantService(vector_store=q_store)

    # 1. Dashboard para 5 APKs más riesgosas
    res_5 = rag.answer("Muéstrame un dashboard de las 5 APKs más riesgosas")
    d5 = res_5["dashboard"]
    assert d5 is not None and d5["enabled"] is True
    assert len(d5["kpis"]) >= 3
    assert any(c["chart_id"] == "apk_ale_vs_avoided" and len(c["x"]) == 5 for c in d5["charts"])
    assert len(d5["tables"]) >= 1 and len(d5["tables"][0]["rows"]) == 5

    # 2. Dashboard cambia acorde al prompt de costos IaC en prod
    res_fin = rag.answer("Dame un dashboard de los costos cloud IaC en prod con Terraform")
    dfin = res_fin["dashboard"]
    assert dfin is not None
    assert any(c["chart_id"] == "finops_resources_prod" for c in dfin["charts"])
    assert any("$59.85" in k["value"] for k in dfin["kpis"])

    # 3. Dashboard acorde a cumplimiento SBS
    res_sbs = rag.answer("Dashboard de cumplimiento SBS 504-2021 y apps bloqueadas")
    assert any(c["chart_id"] == "sbs_compliance_bar" for c in res_sbs["dashboard"]["charts"])

    # 4. Dashboard multi-intención (combina FinOps + Riesgo FAIR 2026)
    res_multi = rag.answer("Costos IaC en prod y riesgo financiero ALE en 2026")
    chart_ids_multi = {c["chart_id"] for c in res_multi["dashboard"]["charts"]}
    assert "finops_resources_prod" in chart_ids_multi
    assert "fair_ale_evolution" in chart_ids_multi

    # 5. Fuera de dominio no genera dashboard
    res_oos = rag.answer("Receta de ceviche peruano con limón")
    assert res_oos["dashboard"] is None

    # 6. Renderizado en Streamlit con Plotly cuando hay un mensaje con dashboard
    view = DashboardView()
    with patch("app.dashboard.views.dashboard_view.st") as mock_st:
        def fake_columns(spec, **kwargs):
            count = spec if isinstance(spec, int) else len(spec)
            return [MagicMock() for _ in range(count)]

        mock_st.columns.side_effect = fake_columns
        mock_st.tabs.return_value = [MagicMock(), MagicMock()]
        mock_st.button.return_value = False
        mock_st.toggle.return_value = True
        mock_st.chat_input.return_value = None
        mock_st.session_state = MagicMock()
        mock_st.session_state.__contains__.side_effect = lambda k: k == "rag_chat_history"
        mock_st.session_state.get.return_value = "dark"
        mock_st.session_state.rag_chat_history = [
            {
                "role": "assistant",
                "content": res_5["respuesta"],
                "fuentes": res_5["fuentes"],
                "dashboard": res_5["dashboard"],
                "meta": {"modo": "rag_local", "hibrido_meta": res_5["hibrido_meta"]},
            }
        ]
        view.render_asistente_rag()
        assert mock_st.plotly_chart.called
        assert mock_st.dataframe.called


def test_rag_all_apks_master_table_complex_sql_budget_and_deep_comparison(tmp_path):
    from app.dashboard.services.qdrant_vector_store import QdrantVectorStore
    import pytest

    # Incluir 1 APK real limpia (0 hallazgos) de Supabase para validar que NO se inventen hallazgos falsos
    fake_model = MagicMock()
    fake_model.get_all_apk_scans.return_value = MagicMock(
        data=[
            {
                "id": "supa-clean-1",
                "file_name": "AppLimpiaCertificada_v1.0.apk",
                "package_name": "pe.com.fintech.applimpia",
                "created_at": "2026-11-25T10:00:00Z",
                "severity_max": "Info",
                "findings_count": 0,
            }
        ]
    )
    fake_model.get_all_apk_findings.return_value = MagicMock(data=[])
    fake_model.get_all_apk_artifacts.return_value = MagicMock(data=[])
    fake_model.get_all_vulnerabilities.return_value = MagicMock(data=[])
    fake_model.get_map_categoria_ods.return_value = MagicMock(data=[])

    q_store = QdrantVectorStore(
        local_path=str(tmp_path / "qdrant_complex"),
        collection_name="anzencore_complex_test",
        auto_sync=True,
        prefer_embedded=True,
    )
    rag = RagAssistantService(vector_store=q_store, supabase_model=fake_model, auto_connect_supabase=True)

    # 0. Verificar seguridad solo lectura del HybridDatabaseEngine
    with pytest.raises(ValueError):
        rag.db_engine.run_readonly_select("DROP TABLE apk_scans")
    with pytest.raises(ValueError):
        rag.db_engine.run_readonly_select("SELECT * FROM apk_scans; DELETE FROM apk_scans")

    # 1. Informe completo de TODAS las APKs y tabla de todo (prompt literal del usuario)
    res_all = rag.answer_with_pdf("Dame el informe de todos las apks y q me genera una tabla de todo")
    assert res_all["intencion"] == "reporte_apks"
    assert res_all["filtros_detectados"].get("todos") is True
    assert res_all["metricas_clave"]["apks_incluidos"] == 18  # 17 históricas + 1 Supabase Live
    assert "AppLimpiaCertificada_v1.0.apk" in res_all["respuesta"]
    assert res_all["dashboard"] is not None
    # Sin truncamiento artificial de 10 filas en tabla maestra!
    assert len(res_all["dashboard"]["tables"][0]["rows"]) == 18
    # Verificar que la APK limpia tiene exactamente 0 hallazgos y Score 100.0 (sin falsos hallazgos inventados)
    clean_row = next(r for r in res_all["dashboard"]["tables"][0]["rows"] if r["Aplicación APK"] == "AppLimpiaCertificada_v1.0.apk")
    assert clean_row["Hallazgos"] == 0
    assert clean_row["Security Score"] == 100.0
    assert clean_row["Origen BD"] == "Supabase Live"
    assert res_all["pdf_bytes"].startswith(b"%PDF-")

    # 2. Resumen dashboard ejecutivo en el chatbot
    res_dash = rag.answer("Dame un resumen dashboard ejecutivo de todo el portafolio")
    assert res_dash["dashboard"] is not None
    assert res_dash["dashboard"]["enabled"] is True
    assert len(res_dash["dashboard"]["kpis"]) == 4
    assert len(res_dash["dashboard"]["charts"]) >= 2
    assert len(res_dash["dashboard"]["tables"]) >= 1

    # 3. Comparación profunda versión a versión usando ApkVersionComparator real
    res_cmp = rag.answer("Compara BancaMovilPeru_v2.1.0.apk vs BancaMovilPeru_v4.2.1.apk")
    assert res_cmp["intencion"] == "comparativa"
    assert res_cmp["metricas_clave"]["comparativa_tipo"] == "apks_profunda"
    assert res_cmp["metricas_clave"]["delta_security_score"] > 0
    assert res_cmp["metricas_clave"]["solucionados"] >= 1
    assert "Tabla Comparativa Lado a Lado" in res_cmp["respuesta"]
    cmp_chart_ids = {c["chart_id"] for c in res_cmp["dashboard"]["charts"]}
    assert {"cmp_deep_severity", "cmp_deep_balance", "cmp_deep_financial"}.issubset(cmp_chart_ids)

    # 4. Consulta SQL analítica compleja (GROUP BY + CWE más frecuente)
    res_sql = rag.answer("¿Cuál es el CWE más frecuente y agrupa el riesgo ALE por sector?")
    assert "analitica_agregada" in res_sql["intenciones"]
    assert res_sql["metricas_clave"].get("cwe_mas_frecuente") is not None
    assert len(res_sql["hibrido_meta"].get("sql_queries_executed") or []) >= 1
    assert "Fintech" in res_sql["respuesta"]

    # 5. Optimización What-If de presupuesto DevSecOps
    res_bud = rag.answer("Tengo un presupuesto de S/. 8,000, ¿qué vulnerabilidades debo corregir primero?")
    assert res_bud["intencion"] == "optimizacion_presupuesto"
    assert res_bud["metricas_clave"]["costo_invertido_pen"] <= 8000.0
    assert res_bud["metricas_clave"]["hallazgos_seleccionados"] >= 1
    assert res_bud["metricas_clave"]["perdida_evitada_plan_pen"] > 0
    assert any(c["chart_id"] == "budget_cost_vs_avoided" for c in res_bud["dashboard"]["charts"])

    # 6. Filtro compuesto con umbral numérico + año + estado SBS
    res_thr = rag.answer("Muéstrame las APKs en 2026 con score menor a 75 y bloqueadas por SBS")
    assert res_thr["filtros_detectados"].get("max_score") == 75.0
    assert res_thr["filtros_detectados"].get("estado_sbs") == "bloqueado"
    assert res_thr["filtros_detectados"].get("anio") == 2026
    assert res_thr["metricas_clave"].get("apks_incluidos", 0) >= 1

    # 7. Nuevas herramientas MCP (`comparar_apks`, `consultar_estadisticas_sql`, `optimizar_presupuesto_remediacion`)
    server = AnzenCoreMCPServer(rag_service=rag)
    mcp_cmp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "comparar_apks",
                "arguments": {"apk_base": "BancaMovilPeru_v2.1.0", "apk_nueva": "BancaMovilPeru_v4.2.1"},
            },
        }
    )
    cmp_payload = json.loads(mcp_cmp["result"]["content"][0]["text"])
    assert cmp_payload["delta_security_score"] > 0
    assert len(cmp_payload["tabla_comparativa_metricas"]) >= 8

    mcp_sql = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {"name": "consultar_estadisticas_sql", "arguments": {"agrupar_por": "sector"}},
        }
    )
    sql_payload = json.loads(mcp_sql["result"]["content"][0]["text"])
    assert sql_payload["estadisticas"]["resumen"]["total_apks"] == 18

