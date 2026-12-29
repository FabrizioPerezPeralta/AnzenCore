# Diagramas de Arquitectura — AnzenCore (`BI + SAST + RAG Híbrido + Qdrant + MCP`)

Esta sección consolida los diagramas arquitectónicos, de datos, flujos de inteligencia artificial y topología Cloud vigentes de **AnzenCore** (`v1.0.4`).

> **Generación automatizada:** Los diagramas PNG `proceso_etl_automatizado.png`, `infrastructure.png` y `arquitectura_rag_qdrant_mcp.png` se generan programáticamente mediante [`generador_diagramas_arquitectura.py`](../../app/dashboard/services/generador_diagramas_arquitectura.py), mientras que los diagramas UML (`classes_AnzenCore.png`, `packages_AnzenCore.png`) y `terraform_dependency_graph.png` se actualizan automáticamente en CI a través de [`.github/workflows/documentation.yml`](../../.github/workflows/documentation.yml).

---

## 1. Arquitectura Global del Sistema AnzenCore

Vista integral que articula la experiencia web en Streamlit (**Observatorio Público** + UX Dark/Light + rutas por `?section=`), la **API REST FastAPI**, los motores **SAST/Comparador APK**, el **Motor RAG Híbrido con Qdrant Local**, el **Servidor MCP Nativo**, el **Data Warehouse Estrella** en Supabase y el **Data Lakehouse Medallón** en Azure.

```mermaid
flowchart TB
    subgraph CLIENTS["Canales de Acceso y Clientes"]
        PUB["Browser Web - Observatorio Público pre-login"]
        ST_UI["Browser Web - Suite Autenticada Streamlit"]
        MOB["Agente Móvil Android"]
        MCP_C["Clientes MCP Externos - Claude, Cursor, VS Code, Antigravity"]
    end

    subgraph FRONT["Frontend Streamlit UX - dashboard_view.py y styles.py"]
        UX["Tema Dark/Light + Query Params ?section= + Caché TTL 30s + Alerta SBS"]
        BI4["4 Dashboards BI - Gerencia, Negocio, Técnico, Decisiones"]
        R7["7 Reportes Temporales Año/Mes/Día + Historial/Comparador APK"]
        CHAT_UI["Asistente RAG + Panel Qdrant + Exportador PDF"]
        UX --> BI4
        UX --> R7
        UX --> CHAT_UI
    end

    subgraph API["Backend API REST - app/api/main.py FastAPI"]
        EP_CORE["GET /api/v1/health | POST /api/v1/reports | POST /api/analizar"]
        EP_CHAT["POST /api/v1/chat | POST /api/v1/chat/pdf | GET /api/v1/chat/stats"]
        EP_QD["GET /api/v1/chat/qdrant/status | POST /api/v1/chat/qdrant/sync"]
    end

    subgraph SERVICES["Capa de Servicios Analíticos, SAST e IA"]
        SAST["apk_analyzer.py + apk_version_comparator.py + clasificador_owasp_cvss.py + reglas_fintech.py"]
        FIN["modelo_financiero_fair.py + simulacion_escenarios.py + calculadora_rosi.py + analitica_avanzada.py"]
        BI_SVC["reportes_tiempo_service.py + security_metrics_service.py + mapeador_ods.py + iac_cost_service.py"]
        RAG["rag_assistant_service.py + report_export_service.py - BM25 + RRF + MMR + PDF"]
        MCP_S["app/mcp/server.py - JSON-RPC 2.0 stdio - 7 Tools y 4 Resources"]
    end

    subgraph DATA["Almacenamiento Analítico, Vectorial y Lakehouse"]
        QD["QdrantVectorStore - 384D Local Disk o HTTP :6333 o Fallback SQLite Cosine"]
        SUPA["Supabase PostgreSQL - OLTP Auth/APK + Star Schema DWH + Vistas Gold"]
        ADLS["Azure ADLS Gen2 adlsanzencoreprod2ote8u - Contenedores bronze, silver, gold"]
    end

    PUB --> UX
    ST_UI --> UX
    MOB --> EP_CORE
    MCP_C -->|"stdio JSON-RPC 2.0"| MCP_S

    BI4 --> FIN
    BI4 --> BI_SVC
    R7 --> SAST
    R7 --> BI_SVC
    CHAT_UI --> RAG

    EP_CORE --> SAST
    EP_CHAT --> RAG
    EP_QD --> QD
    MCP_S --> RAG
    MCP_S --> BI_SVC

    SAST --> SUPA
    FIN --> SUPA
    RAG --> QD
    RAG --> SUPA
    SUPA <--> ADLS
```

---

## 2. Arquitectura Data Lakehouse Medallón en Microsoft Azure

**AnzenCore** implementa una arquitectura **Medallón (`Bronze`, `Silver`, `Gold`)** sobre **Azure Data Lake Storage Gen2 (`ADLS Gen2`)** con Namespace Jerárquico (`HNS`), orquestada reactivamente por **Azure Event Grid** y **Azure Data Factory**, integrada al esquema dimensional en estrella y sincronizada con **Qdrant Local**.

```mermaid
flowchart LR
    subgraph SOURCES["Fuentes de Datos"]
        S1["Binarios .APK Android"]
        S2["Scans SAST y Comparador APK"]
        S3["Reportes Agente Móvil e IaC FinOps"]
    end

    subgraph BRONZE["Capa Bronze - ADLS Gen2"]
        B1["Contenedor bronze: APKs y JSON crudos"]
        B2["Manifiestos XML y registros sin alterar"]
    end

    subgraph ORCH["Orquestación Event-Driven y Batch"]
        EG["Azure Event Grid - evgt-anzencore-storage-prod"]
        ADF["Azure Data Factory - adf-anzencore-prod"]
        CRON["GitHub Actions ETL Cron 02:00 UTC"]
    end

    subgraph SILVER["Capa Silver - Curada y Enriquecida"]
        SV1["Contenedor silver: Parquet Snappy deduplicado"]
        SV2["CWE + OWASP Mobile 2024 + MASVS v2 + CVSS v3.1 + SBS 504-2021"]
    end

    subgraph GOLD["Capa Gold - DWH, Lakehouse y Vector Index"]
        G1["Contenedor gold + data/etl_snapshots/ultimo_lote_etl_dwh.json"]
        G2["Esquema Estrella PostgreSQL + Vistas vw_gold_* + FAIR/ROSI/ODS"]
        G3["Sincronización Semántica QdrantVectorStore 384D"]
    end

    subgraph BI["Consumo Analítico, AI y MCP"]
        D1["Streamlit: 4 Dashboards BI + 7 Reportes Tiempo + Comparador APK"]
        D2["Asistente RAG Híbrido + Exportador PDF ReportLab"]
        D3["API FastAPI /api/v1/chat* + Servidor MCP stdio"]
    end

    S1 --> B1
    S2 --> B2
    S3 --> B2

    B1 -.->|"BlobCreated"| EG
    EG -.->|"Trigger"| ADF
    CRON -->|"etl_automatizado.py"| ADF
    ADF -->|"etl_pipeline.py"| SV1
    SV1 --> SV2
    SV2 --> G1
    SV2 --> G2
    G2 --> G3

    G2 --> D1
    G3 --> D2
    G2 --> D2
    G3 --> D3
```

---

## 3. Modelo Dimensional en Estrella (`Star Schema` + ODS)

El modelo analítico diseñado bajo metodología **Ralph Kimball** tiene dos representaciones complementarias en el repositorio:

1. **Esquema operativo ETL en tiempo real (`etl_automatizado.py`):** Centrado en `FACT_HALLAZGOS_FINANCIEROS` para cuantificar exposición financiera (**SLE**, **ALE P10/P50/P90**), retorno sobre seguridad (**ROSI**), dictamen regulatorio **SBS N° 504-2021** y sostenibilidad **ODS**.
2. **Esquema SQL Gold en `database/dwh/schema_dwh.sql` (`etl_pipeline.py`):** Separa los hechos de vulnerabilidades (`fact_apk_findings`) y simulaciones financieras (`fact_rosi_simulation`) junto con las vistas ejecutivas `vw_gold_executive_kpis`, `vw_gold_monthly_trends` y `vw_gold_top_owasp_categories`.

```mermaid
erDiagram
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_TIEMPO : "id_tiempo"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_APLICACION_APK : "scan_id"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_TAXONOMIA_SEGURIDAD : "id_taxonomia"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_REGLA_FINTECH : "id_regla_fintech"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ MAP_CATEGORIA_ODS : "id_mapeo_ods"

    FACT_HALLAZGOS_FINANCIEROS {
        varchar id_hecho PK
        int id_tiempo FK
        uuid scan_id FK
        varchar id_taxonomia FK
        varchar id_regla_fintech FK
        varchar id_mapeo_ods FK
        numeric cvss_base_score
        numeric sle_esperado_pen
        numeric ale_p10_pen
        numeric ale_p50_pen
        numeric ale_p90_pen
        numeric costo_remediacion_pen
        numeric perdida_evitada_pen
        numeric rosi_porcentaje
        numeric soles_salvados_ratio
    }

    DIM_TIEMPO {
        int id_tiempo PK
        date fecha
        int anio
        int trimestre
        int mes
        varchar mes_nombre
        int dia
    }

    DIM_APLICACION_APK {
        uuid scan_id PK
        varchar file_name
        varchar package_name
        varchar version_name
        varchar file_hash_sha256
        varchar dictamen_sbs
        varchar severity_max
        int findings_count
    }

    DIM_TAXONOMIA_SEGURIDAD {
        varchar id_taxonomia PK
        varchar finding_type
        varchar cwe_id
        varchar owasp_mobile_2024
        varchar masvs_v2_category
        varchar masvs_v2_control
        varchar masvs_level
        varchar cvss_vector
    }

    DIM_REGLA_FINTECH {
        varchar codigo_regla PK
        varchar nombre_regla
        varchar prioridad
        boolean es_bloqueante
        varchar articulo_sbs
    }

    MAP_CATEGORIA_ODS {
        varchar id_mapeo PK
        varchar categoria_masvs
        varchar control_masvs
        varchar nivel_masvs
        varchar sector
        varchar ods_primario
        varchar ods_secundario
        varchar ods_sectorial
        numeric peso_sostenibilidad
    }
```

---

## 4. Arquitectura RAG Híbrida, Qdrant Local y Servidor MCP (`AnzenCore AI`)

El módulo de Inteligencia Artificial combina búsqueda léxica **Okapi BM25** con recuperación vectorial densa en **Qdrant Local** (`data/qdrant_local` o Docker HTTP `:6333`, con fallback automático a **SQLite Cosine 384D**), fusionando los rankings mediante **RRF (`k=60`)** y diversificación **MMR** antes de responder con evidencia citada o exportar **PDFs ejecutivos**. Toda la capacidad está expuesta vía Streamlit UI, FastAPI (`/api/v1/chat*`) y **Servidor MCP (`app/mcp/server.py`)**.

![Arquitectura RAG Híbrida, Qdrant Local y Servidor MCP](../diagrams/arquitectura_rag_qdrant_mcp.png)

### 4.1. Flujo de Indexación, Recuperación Híbrida y MCP

```mermaid
flowchart LR
    subgraph CHANNELS["Canales"]
        C1["UI Streamlit - Asistente RAG + Qdrant UI"]
        C2["FastAPI REST - /api/v1/chat, /pdf, /stats, /qdrant/*"]
        C3["Cliente MCP stdio - 7 Tools y 4 Resources"]
    end

    subgraph INDEX["Indexación Jerárquica y Almacenamiento"]
        CH["CHUNK_CONFIGS: APKs, Hallazgos, FAIR/ROSI, 7 Reportes, ODS, FinOps"]
        BM["Índice Léxico Okapi BM25 + Sinónimos de Ciberseguridad"]
        EMB["DenseEmbeddingProvider - Embeddings 384D local hash / API"]
        QDB["QdrantVectorStore - data/qdrant_local o HTTP :6333 o SQLite Cosine"]
    end

    subgraph RANK["Fusión y Orquestación Conversacional"]
        RRF["Reciprocal Rank Fusion k=60 + Reranking MMR"]
        MEM["Memoria Multi-Turno + Detección Multi-Intención"]
        AGENT["Local-First Offline o Tool Calling Opcional Gemini/OpenAI"]
    end

    subgraph OUT["Salidas Trazables"]
        O1["Respuesta Grounded con chunk_id y score RRF"]
        O2["PDF Ejecutivo ReportLab - report_export_service.py"]
        O3["Telemetría y Sync Qdrant - status y reindex"]
    end

    C1 --> MEM
    C2 --> MEM
    C3 --> MEM
    C2 --> O3
    C3 -->|"anzencore://rag/qdrant-status"| O3

    CH --> BM
    CH --> EMB --> QDB
    BM --> RRF
    QDB --> RRF
    RRF --> MEM --> AGENT
    AGENT --> O1
    AGENT --> O2
```

### 4.2. Secuencia de Consulta Multi-Turno, Sincronización Qdrant y Exportación PDF

```mermaid
sequenceDiagram
    autonumber
    actor User as Analista / Cliente MCP / API
    participant Entry as UI Streamlit / FastAPI / MCP Server
    participant RAG as RagAssistantService
    participant BM25 as Motor Léxico BM25
    participant Qdrant as QdrantVectorStore (384D / SQLite fallback)
    participant PDF as ReportExportService (ReportLab)

    User->>Entry: Pregunta multi-turno o solicitud de reporte PDF
    Entry->>RAG: consultar(pregunta, top_k, historial) / generar_pdf()
    RAG->>RAG: Resuelve anáforas e intenciones (N APKs, comparativa, período, ODS, IaC)
    par Búsqueda Híbrida Paralela
        RAG->>BM25: Recupera Top-K léxico (CWE, SBS 504-2021, hashes)
        RAG->>Qdrant: Búsqueda coseno 384D en anzencore_rag_docs
    end
    BM25-->>RAG: Ranking BM25
    Qdrant-->>RAG: Ranking vectorial + backend activo
    RAG->>RAG: Fusión RRF (k=60) + Diversificación MMR + Opcional Tool Calling
    alt Exportación ejecutiva solicitada
        RAG->>PDF: Compila tablas KPI, CVSS, FAIR/ROSI y SBS
        PDF-->>Entry: Binario application/pdf o ruta en data/exports/
    end
    RAG-->>Entry: Respuesta fundamentada + citas + metadata Qdrant
    Entry-->>User: Renderiza en UI / JSON / Respuesta MCP JSON-RPC 2.0
```

---

## 5. Diagrama de Procesos Automatizados (Batch Cron + Event-Driven ETL + BI/RAG)

El proceso automatizado opera en **modo dual** (Batch programado diario `0 2 * * *` vía GitHub Actions + ingesta reactiva *Event-Driven* por Azure Event Grid / análisis de APKs), ejecutando cinco fases desde la captura de artefactos hasta el refresco del Dashboard BI, Reportes Temporales y vector store Qdrant.

![Diagrama de Procesos Automatizados ETL](../diagrams/proceso_etl_automatizado.png)

### 5.1. Diagrama de Secuencia del Flujo Event-Driven, DWH y Sincronización RAG

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Analista DevSecOps / Cron 02:00 UTC
    participant Bronze as ADLS Gen2 Bronze / Streamlit
    participant Grid as Azure Event Grid + ADF
    participant SAST as apk_analyzer + apk_version_comparator
    participant Risk as OWASP/CVSS + FAIR Monte Carlo 10k + ODS
    participant Gold as Supabase DWH + ADLS Gold + Qdrant 384D
    participant UI as Suite BI, 7 Reportes, RAG y MCP

    Dev->>Bronze: Sube .APK nuevo o ejecuta etl-cron.yml
    Bronze->>Grid: Evento BlobCreated o workflow_dispatch
    Grid->>SAST: Descompila Manifest, DEX, .so y compara versiones APK
    SAST->>Risk: Envía hallazgos brutos, reglas SBS y métricas Security Score/WRI
    Risk->>Risk: Calcula CVSS v3.1, ALE P10/P50/P90, ROSI y map_categoria_ods
    Risk->>Gold: UPSERT idempotente SHA-256 + Snapshot JSON + Capa Gold Parquet
    Gold->>Gold: Sincroniza chunks jerárquicos y vectores 384D en QdrantVectorStore
    Gold-->>UI: Actualiza 4 Dashboards BI, 7 Reportes Tiempo, RAG y MCP Server
```

### 5.2. Orquestación por Fases del Pipeline ETL (`etl_automatizado.py` + `etl_pipeline.py`)

```mermaid
flowchart TB
    T1["Fase 1: Cron Diario 02:00 AM UTC + Event Grid BlobCreated + etl_pipeline.py"]
    T2["Fase 2: Extracción SAST Ampliada + Comparador APK + Agente Móvil + Costos IaC FinOps"]
    T3["Fase 3: Clasificador OWASP MASVS v2 / CVSS v3.1 / SBS + Monte Carlo 10k FAIR + ROSI + ODS"]
    T4["Fase 4: Carga Idempotente SHA-256 UPSERT a 5 Dimensiones + Tabla de Hechos + Snapshot Gold + Qdrant Sync"]
    T5["Fase 5: Auditoría QA 0 Nulos/Duplicados + Eval RAG + Refresco BI, 7 Reportes, RAG, FastAPI y MCP"]

    T1 --> T2 --> T3 --> T4 --> T5
```

### 5.3. Especificación Detallada por Fases

| Fase del Pipeline | Módulos Responsables | Frecuencia / Trigger | Garantías y Artefactos Actualizados |
| :--- | :--- | :--- | :--- |
| **1. Disparo y Orquestación** | [`.github/workflows/etl-cron.yml`](../../.github/workflows/etl-cron.yml), [`etl_automatizado.py`](../../app/dashboard/services/etl_automatizado.py), [`etl_pipeline.py`](../../app/dwh/etl_pipeline.py) | Cron `'0 2 * * *'` + *Event-Driven* (Event Grid / nuevo `.apk`) | Ejecución reproducible e idempotente (`tiempo_sk = YYYYMMDD`) |
| **2. Extracción Multi-Fuente** | [`apk_analyzer.py`](../../app/dashboard/services/apk_analyzer.py), [`apk_version_comparator.py`](../../app/dashboard/services/apk_version_comparator.py), [`supabase_model.py`](../../app/dashboard/models/supabase_model.py), [`iac_cost_service.py`](../../app/dashboard/services/iac_cost_service.py) | Por cada nuevo escaneo o lote nocturno | Extrae `apk_scans`, `apk_findings`, deltas entre versiones APK, telemetría móvil e Infracost IaC |
| **3. Transformación Analítica y Finanzas** | [`clasificador_owasp_cvss.py`](../../app/dashboard/services/clasificador_owasp_cvss.py), [`reglas_fintech.py`](../../app/dashboard/config/reglas_fintech.py), [`simulacion_escenarios.py`](../../app/dashboard/services/simulacion_escenarios.py), [`calculadora_rosi.py`](../../app/dashboard/services/calculadora_rosi.py), [`mapeador_ods.py`](../../app/dashboard/services/mapeador_ods.py) | Sincrónico en memoria durante corrida ETL | 22 tipologías CWE/MASVS, CVSS v3.1, dictamen SBS 504-2021, ALE P10/P50/P90, ROSI y `map_categoria_ods` |
| **4. Carga DWH + Lakehouse + Qdrant** | `fact_hallazgos_financieros`, `fact_apk_findings`, `fact_rosi_simulation`, ADLS Gold y [`qdrant_vector_store.py`](../../app/dashboard/services/qdrant_vector_store.py) | Atomicidad por lote con clave compuesta `SHA-256` | `ON CONFLICT DO UPDATE`, snapshot `ultimo_lote_etl_dwh.json`, capa Parquet y embeddings Qdrant 384D |
| **5. Auditoría QA y Consumo BI/AI** | [`dashboard_view.py`](../../app/dashboard/views/dashboard_view.py), [`reportes_tiempo_service.py`](../../app/dashboard/services/reportes_tiempo_service.py), [`rag_assistant_service.py`](../../app/dashboard/services/rag_assistant_service.py), [`server.py`](../../app/mcp/server.py) | Inmediato al concluir carga DWH | 0 nulos, 0 duplicados, `rag_eval_cases.json`, caché 30s, Dashboards, Reportes Tiempo, RAG y MCP |

---

## 6. Topología de Infraestructura Cloud, CI/CD y FinOps (`Terraform + Azure + Supabase`)

La infraestructura de producción en **Microsoft Azure (`eastus`)** y **Supabase PostgreSQL Cloud** está definida como código en [`infra/terraform/`](../../infra/terraform/) (`azurerm ~> 3.116`) y auditada con **Infracost** (`$59.85 USD/mes` = `S/. 224.44 PEN/mes` en `prod`, con ahorro del **64.5%** frente a AKS y **75.6%** frente a VMs IaaS). En producción, los dos contenedores principales mantienen `min_replicas = 1` y `max_replicas = 2` (`0.5 vCPU`, `1.0 GiB RAM`), mientras que `dev` (`$5.25/mes`) y `staging` (`$14.63/mes`) habilitan escalado a cero.

![Diagrama de Infraestructura Cloud](../diagrams/infrastructure.png)

### 6.1. Topología Lógica por Capas en Producción

```mermaid
flowchart TB
    subgraph EXT["Clientes, CI/CD y Gobernanza IaC"]
        U["Usuarios HTTPS :443 - Observatorio Público + Suite BI"]
        MCLI["Clientes MCP stdio - Claude Desktop, Cursor, VS Code, Antigravity"]
        GHA["GitHub Actions DevSecOps - 11 Workflows CI/CD, Security, ETL, Release, Docs"]
        IAC["Terraform / OpenTofu + Infracost FinOps - dev, staging, prod"]
    end

    subgraph AZ["Microsoft Azure Cloud - rg-anzencore-prod East US - $34.85 USD/mes"]
        subgraph CAE["Azure Container Apps Environment cae-anzencore-prod"]
            C_WEB["Container App Dashboard - min=1 max=2 0.5vCPU 1GiB - $12.40/mes"]
            C_API["Container App API FastAPI - min=1 max=2 0.5vCPU 1GiB - $10.80/mes"]
        end
        QD_LOC["QdrantVectorStore + data/qdrant_local / Fallback SQLite Cosine 384D"]
        MCP_MOD["Servidor MCP stdio - app/mcp/server.py 7 Tools y 4 Resources"]
        ACR["Azure Container Registry Basic - $5.00/mes"]
        LOG["Log Analytics Workspace PerGB2018 - $5.52/mes"]
        LAKE["ADLS Gen2 adlsanzencoreprod2ote8u bronze/silver/gold + Event Grid + Data Factory"]
        DOCS["Azure Blob Storage $web - Portal MkDocs Material - $1.13/mes"]
    end

    subgraph SUP["Supabase PostgreSQL Cloud Pro - $25.00 USD/mes"]
        OLTP["Capa OLTP TLS + RLS - users, apk_scans, apk_findings, apk_artifacts, vulnerabilities"]
        DWH["Star Schema DWH + Vistas Gold vw_gold_* + map_categoria_ods + Pooler PgBouncer :6543"]
    end

    U -->|"HTTPS :8501"| C_WEB
    U -->|"HTTPS :8000 /api/v1/*"| C_API
    MCLI -->|"stdio JSON-RPC 2.0"| MCP_MOD
    MCP_MOD --> C_API
    C_WEB --> C_API
    C_WEB --> QD_LOC
    C_API --> QD_LOC

    GHA -->|"docker push"| ACR
    GHA -->|"deploy $web"| DOCS
    IAC -->|"terraform apply"| CAE
    ACR -->|"pull"| CAE
    CAE --> LOG

    C_API --> OLTP
    C_WEB --> DWH
    LAKE <--> DWH
```

---

## 7. Diagramas UML del Código Fuente y Dependencias IaC (Generación CI)

Estos artefactos complementarios se regeneran automáticamente en GitHub Actions mediante `pyreverse` y `terraform graph | dot -Tpng` al integrar cambios en `master` ([`.github/workflows/documentation.yml`](../../.github/workflows/documentation.yml)):

### 7.1. Diagrama de Clases (`classes_AnzenCore.png`)
![Clases](../diagrams/classes_AnzenCore.png)

### 7.2. Diagrama de Paquetes (`packages_AnzenCore.png`)
![Paquetes](../diagrams/packages_AnzenCore.png)

### 7.3. Grafo de Dependencias Terraform (`terraform_dependency_graph.png`)
![Dependencias Terraform](../diagrams/terraform_dependency_graph.png)
