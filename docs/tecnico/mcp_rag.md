# Asistente RAG Híbrido, Reportes PDF y Servidor MCP — AnzenCore

**AnzenCore** incorpora un motor **RAG Híbrido (Retrieval-Augmented Generation)** con generación automática de **reportes ejecutivos en PDF** y un servidor nativo **MCP (Model Context Protocol)** que permiten consultar los datos de la plataforma en **lenguaje natural** desde el propio Dashboard Streamlit, mediante API REST o desde cualquier cliente MCP compatible (**Claude Desktop, Cursor, VS Code, Antigravity o MCP Inspector**).

---

## 1. Arquitectura RAG Híbrida (`app/dashboard/services/rag_assistant_service.py`)

![Arquitectura RAG Híbrida, Qdrant Local y Servidor MCP](../diagrams/arquitectura_rag_qdrant_mcp.png)

```mermaid
flowchart LR
    CH["Canales: Streamlit / FastAPI / MCP stdio"] --> CTX["Memoria Multi-Turno + Multi-Intención"]
    CTX --> BM["Okapi BM25 + Sinónimos"]
    CTX --> QD["QdrantVectorStore 384D - data/qdrant_local o HTTP o SQLite fallback"]
    BM --> RRF["Fusión RRF k=60 + Reranking MMR"]
    QD --> RRF
    RRF --> OUT["Respuesta con Citas / Exportación PDF ReportLab / Tool Calling Opcional"]
```

El motor RAG indexa dinámicamente en memoria las fuentes reales de la aplicación mediante **chunking jerárquico** (`_chunk_markdown_hierarchical(max_chars=750, overlap_chars=120)`, respetando encabezados `# / ## / ###` con solapamiento):

1. **Cubo OLAP Temporal (`ReportesTiempoService`)**: auditorías, hallazgos, escenarios FAIR/Monte Carlo (`P10 / P50 / P90`), ROSI, SBS N° 504-2021, ODS y series 2024–2026.
2. **Métricas Avanzadas (`SecurityMetricsService`)**: Security Score (0–100), calificación (`A+`–`F`), CVSS v3.1 promedio/máximo, Índice de Riesgo Ponderado (WRI) y densidad de hallazgos.
3. **Costos Cloud IaC (`IaCCostService`)**: presupuestos y comparativas FinOps (`dev`, `staging`, `prod`) en USD y PEN.
4. **Normativa, Sostenibilidad y Lakehouse**: reglas `FINTECH-01..05` (`reglas_fintech.py`), tabla `map_categoria_ods` (`mapeador_ods.py`), último snapshot ETL (`ultimo_lote_etl_dwh.json`) y capa Gold (`DWHClient`).
5. **Reportes del Agente y Documentación Completa**: `README.md`, `docs/tecnico/*`, `docs/arquitectura/*`, `docs/manuales/*`, `INFORME_PROYECTO_BI_ANZENCORE.md` e `INFORME_ODS_PUNTO_8.md`.

### Recuperación Híbrida, Qdrant Local, RRF, MMR y Consultas Flexibles
- **Base de Datos Vectorial Qdrant Local (`app/dashboard/services/qdrant_vector_store.py`)**:
  - Funciona **100% en local sin cuentas ni credenciales**: por defecto persiste la colección vectorial en disco (`QDRANT_PATH=data/qdrant_local`, colección `anzencore_rag_docs`) usando `QdrantClient(path=...)` cuando `qdrant-client` está instalado o almacenamiento vectorial persistente SQLite Cosine 384D como respaldo transparente.
  - También soporta conectarse a un servidor Qdrant local en Docker (`docker run -p 6333:6333 qdrant/qdrant`) configurando `QDRANT_URL=http://localhost:6333`.
  - Embedder denso local determinístico de 384D (L2-normalizado) para búsqueda semántica sin llaves externas, con soporte opcional de embeddings remotos (`RAG_USE_CLOUD_EMBEDDINGS=true`).
- **Consultas Flexibles y Reportes Individuales por APK**:
  - Soporta límites y rankings dinámicos (*"Hazme un reporte de 5 APKs"*, *"Top 3 apps más riesgosas"*, *"Las 4 apps más seguras"*, *"Apps bloqueadas por SBS"*, *"¿Qué apps tienen secretos hardcodeados?"*), devolviendo **tabla comparativa + desglose individual de cada APK** y KPIs recalculados únicamente sobre ese subconjunto (tanto en chat como en el **PDF descargable**).
  - Soporta **comparativas** (múltiples APKs, versiones, años `2024 vs 2025 vs 2026`, sectores y ambientes IaC) y **planes de remediación priorizados DevSecOps** con recomendaciones de `APK_FINDING_KB` y `REGLAS_FINTECH_DEF`.
- **Fusión RRF + Reranking MMR**: fusiona BM25 + búsqueda vectorial (Qdrant Cloud o subword local) mediante **Reciprocal Rank Fusion (RRF)** + boost por entidades y aplica **Maximal Marginal Relevance (MMR)**.
- **Memoria Multi-Turno y Multi-Intención**: `_contextualize_with_history` hereda filtros y reescribe consultas de seguimiento (ej. *"¿y en dev?"*, *"¿y en 2025?"*); `_detect_intents` combina múltiples secciones en una misma respuesta.
- **Evidencia Grounded, Anti-Alucinación y Tool Calling Agéntico**: en modo local (`rag_local`) extrae las oraciones más relevantes con cita `[doc_id]` y detecta consultas fuera de dominio (`fuera_de_dominio`); con `GEMINI_API_KEY` u `OPENAI_API_KEY` expone herramientas estructuradas (`consultar_reporte_apks`, `consultar_reportes_temporales`, `consultar_costos_iac`, `consultar_cumplimiento_ods`) en bucle agéntico.
- **Endpoints Qdrant en API REST**: `GET /api/v1/chat/qdrant/status`, `POST /api/v1/chat/qdrant/sync` y campo `vector_store` en `GET /api/v1/chat/stats`.

### Benchmark de Evaluación (`tests/eval/rag_eval_cases.json`)
Evaluado continuamente sobre 12 casos oficiales (`RagAssistantService.evaluate_benchmark`):
- **Recall@5:** `1.00` (100%)
- **MRR:** `0.8333`
- **Precisión de Intención (`intent_accuracy`):** `1.00` (100%)

---

## 2. Servidor MCP (`app/mcp/server.py`)

Implementa **JSON-RPC 2.0 sobre `stdio`** (especificación MCP `2024-11-05`) sin dependencias adicionales.

### Ejecución manual o desde cliente MCP
```powershell
python -m app.mcp.server
```

### Configuración para clientes MCP (`mcp_config.example.json`)
Copia la siguiente configuración en tu cliente MCP (ajustando `cwd` a la ruta absoluta del proyecto):

```json
{
  "mcpServers": {
    "anzencore": {
      "command": "python",
      "args": ["-m", "app.mcp.server"],
      "cwd": "/ruta/al/proyecto/AnzenCore"
    }
  }
}
```

### Herramientas MCP expuestas (`tools/list`)

| Herramienta | Parámetros principales | Propósito |
| :--- | :--- | :--- |
| `consultar_rag` | `pregunta`, `top_k` | Consulta en lenguaje natural (RAG híbrido) con citas y métricas clave. |
| `consultar_reportes_temporales` | `anio`, `mes`, `dia`, `sector`, `aplicacion` | Obtiene los 7 reportes BI filtrados por dimensión tiempo. |
| `consultar_metricas_seguridad` | `anio`, `sector` | Devuelve Security Score, calificación (`A+`–`F`), CVSS, WRI y tasas SBS/MASVS. |
| `consultar_costos_iac` | `ambiente` (`prod`/`staging`/`dev`/`todos`) | Desglose FinOps Terraform/Infracost en USD y PEN. |
| `consultar_cumplimiento_ods` | `sector` (`Fintech`/`Salud`/`Educacion`) | Tabla `map_categoria_ods` e indicador `% Apps MASVS L1`. |
| `generar_reporte_pdf` | `pregunta`, `ruta_salida` (opcional) | Interpreta la solicitud en lenguaje natural (ej. *"estadísticas del último mes"*), genera el reporte ejecutivo PDF y devuelve la ruta y metadatos. |
| `consultar_reporte_apks` | `limite`, `orden`, `anio`, `sector`, `estado_sbs` | Obtiene un reporte individual y comparativo de N APKs ordenados por recientes, mayor riesgo, más seguras, mayor ROSI o más hallazgos. |

### Recursos MCP expuestos (`resources/list`)
- `anzencore://kpis/resumen` — KPIs consolidados de postura de seguridad y finanzas.
- `anzencore://reportes/catalogo` — Catálogo oficial de los 7 reportes temporales BI.
- `anzencore://finops/costos-iac` — Reporte consolidado de costos cloud IaC.
- `anzencore://rag/qdrant-status` — Estado, ruta y conteo de puntos vectoriales en Qdrant Local (`anzencore_rag_docs`).

---

## 3. Consumo por API REST (`/api/v1/chat`)

### Consulta JSON multi-turno (`POST /api/v1/chat`)
```bash
curl -X POST http://localhost:8000/api/v1/chat \
  -H "Content-Type: application/json" \
  -d '{"pregunta": "¿Cuál es el riesgo financiero ALE y ROSI en 2026?", "top_k": 5, "historial": []}'
```

Respuesta JSON:
```json
{
  "respuesta": "...",
  "intencion": "riesgo_fair",
  "intenciones": ["riesgo_fair", "financiero_rosi", "reportes_temporales"],
  "modo_generacion": "rag_local",
  "filtros_detectados": {"anio": 2026},
  "consulta_reescrita": null,
  "fuentes": [...],
  "metricas_clave": {"ale_p50_pen": 0.0, "perdida_evitada_pen": 0.0, "rosi_global_pct": 0.0},
  "pdf_disponible": false,
  "pdf_filename": null,
  "periodo_etiqueta": null
}
```

### Descarga directa de Reporte PDF desde lenguaje natural (`POST /api/v1/chat/pdf`)
```bash
curl -X POST http://localhost:8000/api/v1/chat/pdf \
  -H "Content-Type: application/json" \
  -d '{"pregunta": "Dame las estadísticas del último mes"}' \
  --output reporte_ultimo_mes.pdf
```

### Estadísticas del Índice RAG (`GET /api/v1/chat/stats`) y Qdrant (`/api/v1/chat/qdrant/*`)
* `GET /api/v1/chat/stats`: Devuelve el total de chunks indexados, categorías cubiertas y motor activo (BM25 + Qdrant Vector Store / RRF + MMR).
* `GET /api/v1/chat/qdrant/status`: Consulta el estado de la colección vectorial (`data/qdrant_local`, HTTP o fallback SQLite Cosine 384D).
* `POST /api/v1/chat/qdrant/sync`: Fuerza la re-indexación del corpus y la sincronización de vectores en Qdrant.
