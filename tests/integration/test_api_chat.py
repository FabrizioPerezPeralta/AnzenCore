from fastapi.testclient import TestClient

from app.api.main import create_app


def test_api_chat_rag_endpoint():
    client = TestClient(create_app())
    resp = client.post(
        "/api/v1/chat",
        json={"pregunta": "¿Cuál es el costo mensual en prod con Infracost?", "top_k": 4},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["intencion"] == "finops_costos"
    assert "respuesta" in data and len(data["respuesta"]) > 20
    assert isinstance(data["fuentes"], list) and len(data["fuentes"]) > 0

    # Seguimiento multi-turno vía API REST
    resp_followup = client.post(
        "/api/v1/chat",
        json={
            "pregunta": "¿y en dev?",
            "top_k": 4,
            "historial": [{"role": "user", "content": "¿Cuál es el costo mensual en prod con Infracost?"}],
        },
    )
    assert resp_followup.status_code == 200
    data_f = resp_followup.json()
    assert data_f["intencion"] == "finops_costos"
    assert data_f["filtros_detectados"].get("ambiente") == "dev"
    assert data_f["consulta_reescrita"] is not None

    # Estadísticas del índice RAG y telemetría híbrida
    resp_stats = client.get("/api/v1/chat/stats")
    assert resp_stats.status_code == 200
    stats = resp_stats.json()
    assert stats["total_documentos_indexados"] > 60
    assert stats["motor_recuperacion"] in ("hybrid_bm25_qdrant_local_rrf_mmr", "hybrid_bm25_char_ngram_rrf_mmr")
    assert stats["vector_store"]["provider"] == "qdrant_local"
    assert stats["vector_store"]["connected"] is True
    assert stats["hybrid_sources"]["formato"] == "hibrido_vectorial_relacional"

    # Estado Qdrant Local
    resp_q = client.get("/api/v1/chat/qdrant/status")
    assert resp_q.status_code == 200
    assert resp_q.json()["provider"] == "qdrant_local"
    assert resp_q.json()["connected"] is True

    # Consulta flexible de 5 APKs vía API REST + Dashboard dinámico en respuesta
    resp_5 = client.post(
        "/api/v1/chat",
        json={"pregunta": "Hazme un reporte de 5 apk", "top_k": 5},
    )
    assert resp_5.status_code == 200
    data_5 = resp_5.json()
    assert data_5["intencion"] == "reporte_apks"
    assert data_5["metricas_clave"]["apks_incluidos"] == 5
    assert data_5["hibrido_meta"]["formato"] == "hibrido_vectorial_relacional"
    assert data_5["dashboard"]["enabled"] is True
    assert len(data_5["dashboard"]["charts"]) >= 1


def test_api_chat_rag_pdf_download():
    client = TestClient(create_app())
    resp = client.post(
        "/api/v1/chat/pdf",
        json={"pregunta": "Dame las estadísticas del último mes en PDF", "top_k": 4},
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/pdf")
    assert "attachment;" in resp.headers.get("content-disposition", "")
    assert resp.content.startswith(b"%PDF-")
    assert len(resp.content) > 1500
