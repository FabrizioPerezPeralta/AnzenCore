# API Reference (FastAPI & OpenAPI)

La API REST de **AnzenCore** está implementada en **FastAPI** (`app/api/main.py`) con limitación de tasa (`slowapi`), CORS y documentación interactiva OpenAPI en `/docs`.

## Endpoints Disponibles

| Método | Ruta | Límite | Descripción |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/v1/health` | — | Verificación de estado y disponibilidad del servicio. |
| `POST` | `/api/v1/reports` | `10/min` | Registra reportes de vulnerabilidades en Supabase (requiere Bearer JWT). |
| `POST` | `/api/v1/chat` | `20/min` | Consulta en lenguaje natural (RAG híbrido con historial multi-turno) sobre auditorías, métricas, reportes temporales, ODS y costos IaC. |
| `POST` | `/api/v1/chat/pdf` | `10/min` | Genera y descarga un **Reporte Ejecutivo en PDF (`application/pdf`)** a partir de una consulta en lenguaje natural (ej. *"estadísticas del último mes"*). |
| `GET` | `/api/v1/chat/stats` | `30/min` | Devuelve estadísticas del índice RAG híbrido (total de chunks, categorías y backend activo). |
| `GET` | `/api/v1/chat/qdrant/status` | `30/min` | Inspecciona el estado de la colección Qdrant (`data/qdrant_local`, HTTP o fallback SQLite Cosine 384D). |
| `POST` | `/api/v1/chat/qdrant/sync` | `10/min` | Re-indexa el corpus jerárquico e impacta vectores densos 384D en Qdrant (`anzencore_rag_docs`). |
| `POST` | `/api/analizar` | `5/min` | Ejecuta análisis de `apk`, `codigo_fuente`, `url` o `repo_github` (requiere Bearer JWT). |

## Flujo de Enrutamiento API

```mermaid
flowchart LR
    C["Cliente / Dashboard / Agente Móvil"] --> API["FastAPI Gateway + SlowAPI + CORS"]
    API --> H["GET /api/v1/health"]
    API --> R["POST /api/v1/reports - Bearer JWT -> Supabase OLTP"]
    API --> A["POST /api/analizar - Bearer JWT -> ApkAnalyzer SAST"]
    API --> CH["POST /api/v1/chat & /pdf & GET /stats -> RagAssistantService + ReportLab"]
    API --> QD["GET /qdrant/status & POST /qdrant/sync -> QdrantVectorStore 384D"]
```

## Ejemplos de Consulta RAG y Descarga PDF

```bash
# Consulta JSON multi-turno
curl -X POST http://localhost:8000/api/v1/chat \
  -H "Content-Type: application/json" \
  -d '{"pregunta": "Dame el Security Score y riesgo ALE en 2026", "top_k": 5, "historial": []}'

# Descarga directa de PDF analítico para el último mes
curl -X POST http://localhost:8000/api/v1/chat/pdf \
  -H "Content-Type: application/json" \
  -d '{"pregunta": "Dame las estadísticas del último mes"}' \
  --output reporte_ultimo_mes.pdf
```

Para detalles del servidor **MCP (Model Context Protocol)** complementario a la API, consulta [`docs/tecnico/mcp_rag.md`](mcp_rag.md).
