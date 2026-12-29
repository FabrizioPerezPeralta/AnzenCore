<div align="center">
  <img src="media/logo-upt.png" alt="AnzenCore Logo" width="200"/>

  # 🛡️ AnzenCore
  **Plataforma de Inteligencia de Negocios, Análisis Estático Móvil (SAST), Cuantificación Financiera (FAIR/ROSI) y Asistente RAG Híbrido**

  [![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
  [![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
  [![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
  [![Supabase](https://img.shields.io/badge/Supabase-3ECF8E?style=for-the-badge&logo=supabase&logoColor=white)](https://supabase.com/)
  [![Qdrant](https://img.shields.io/badge/Qdrant-DC244C?style=for-the-badge&logo=qdrant&logoColor=white)](https://qdrant.tech/)
  [![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
  [![Terraform](https://img.shields.io/badge/Terraform-844FBA?style=for-the-badge&logo=terraform&logoColor=white)](https://www.terraform.io/)
</div>

<br/>

> **AnzenCore** es una plataforma de **Seguridad Móvil (SAST) e Inteligencia de Negocios (BI)** orientada a aplicaciones Android (`.apk`). Permite decompilar e inspeccionar binarios, clasificar hallazgos bajo **OWASP Mobile 2024 / MASVS v2.0 / CWE / CVSS v3.1**, cuantificar el riesgo financiero mediante el modelo **FAIR + simulación Monte Carlo + ROSI**, comparar versiones de APKs, explotar un **Data Warehouse Estrella / Lakehouse Medallón** y consultar toda la plataforma en lenguaje natural mediante un **RAG Híbrido (Qdrant + BM25 + SQL analítico)**, exportación automática a **PDF/CSV** y servidor **MCP**.

**VIDEO DEMO:** https://drive.google.com/drive/folders/1wxTV18sZZXGwVUb6EgZsYGjiurDX87rp?usp=drive_link

**Documentación del Proyecto:** [Portal de Documentación](docs/index.md) · [Informe Final BI](docs/INFORME_PROYECTO_BI_ANZENCORE.md) · [Alineación ODS](docs/INFORME_ODS_PUNTO_8.md) · [Manual de Usuario](docs/manuales/MANUAL_USUARIO.md) · [Manual Técnico](docs/manuales/MANUAL_TECNICO.md)

**Repositorio:** https://github.com/UPT-FAING-EPIS/si885-2026-ii-si885-2026-ii-proyecto-group-6

---

## 🎯 Objetivos del Proyecto

- 🤖 **Análisis Estático Móvil (SAST) y Comparador APK:** Detección automatizada de secretos expuestos, permisos peligrosos, fallas de cifrado y malas configuraciones en binarios `.apk` bajo taxonomía **OWASP Mobile 2024 / MASVS v2.0 / CVSS v3.1**, junto con comparativa profunda versión a versión y matriz multi-APK (`ApkVersionComparator`).
- 💰 **Cuantificación Financiera e Inteligencia de Negocios (BI):** Traducción de vulnerabilidades técnicas a impacto económico en Soles (PEN) y USD mediante **FAIR**, simulación estocástica **Monte Carlo**, priorización **ROSI**, *forecasting* de deuda técnica, *benchmarking* Gaussiano (Z-Score) y 7 reportes temporales (**Año / Mes / Día**).
- 🧠 **Asistente RAG Híbrido, Motor SQL Analítico y Servidor MCP:** Chatbot integrado con recuperación híbrida (**Qdrant 384D + Okapi BM25 + RRF + MMR**), motor SQL analítico de solo lectura en memoria (`HybridDatabaseEngine`), dashboards dinámicos en el chat, reportes PDF ejecutivos y servidor **Model Context Protocol (`stdio`)**.
- ☁️ **Data Lakehouse Medallón y Despliegue Cloud IaC:** Pipeline ETL automatizado (**Bronze → Silver → Gold**) integrado con **Supabase PostgreSQL** y **Azure Data Lake Gen2**, desplegado de forma reproducible en **Azure Container Apps** mediante **Terraform / OpenTofu** e **Infracost FinOps**.

---

## 💻 Stack Tecnológico

A continuación, se presentan las tecnologías que impulsan **AnzenCore**, acompañadas de sus respectivos íconos:

<details open>
<summary><b>Haz clic para contraer/expandir las tecnologías usadas</b></summary>

| Capa | Tecnologías |
| :--- | :--- |
| **Frontend / Dashboard** | <img src="https://cdn.simpleicons.org/python/3776AB" width="18"/> Python • <img src="https://cdn.simpleicons.org/streamlit/FF4B4B" width="18"/> Streamlit • <img src="https://cdn.simpleicons.org/plotly/3F4F75" width="18"/> Plotly |
| **Backend / API REST & MCP** | <img src="https://cdn.simpleicons.org/python/3776AB" width="18"/> Python • <img src="https://cdn.simpleicons.org/fastapi/009688" width="18"/> FastAPI • Model Context Protocol (`JSON-RPC 2.0`) |
| **RAG Híbrido & Motor Vectorial** | <img src="https://cdn.simpleicons.org/qdrant/DC244C" width="18"/> Qdrant (384D Local/HTTP) • <img src="https://cdn.simpleicons.org/sqlite/003B57" width="18"/> SQLite Analítico (`HybridDatabaseEngine`) • Okapi BM25 + RRF + MMR |
| **Base de Datos & Data Lakehouse** | <img src="https://cdn.simpleicons.org/postgresql/4169E1" width="18"/> PostgreSQL • <img src="https://cdn.simpleicons.org/supabase/3ECF8E" width="18"/> Supabase • Azure ADLS Gen2 / Data Factory (ETL Medallón) |
| **Infraestructura & FinOps** | <img src="https://cdn.simpleicons.org/docker/2496ED" width="18"/> Docker • <img src="https://cdn.simpleicons.org/terraform/844FBA" width="18"/> Terraform / OpenTofu • <img src="https://cdn.simpleicons.org/microsoftazure/0078D4" width="18"/> Azure Container Apps • Infracost |
| **DevSecOps & Docs** | <img src="https://cdn.simpleicons.org/githubactions/2088FF" width="18"/> GitHub Actions • <img src="https://cdn.simpleicons.org/sonarcloud/F3702A" width="18"/> SonarCloud • <img src="https://cdn.simpleicons.org/semgrep/2EC4B6" width="18"/> Semgrep • <img src="https://cdn.simpleicons.org/snyk/4C4A73" width="18"/> Snyk • MkDocs Material |
| **Testing** | <img src="https://cdn.simpleicons.org/pytest/0A9EDC" width="18"/> Pytest • Behave (BDD) • Playwright • Mutmut |

</details>

---

## 🧩 Arquitectura del Sistema y Módulos

El siguiente diagrama ilustra cómo interactúan el frontend, la API REST, el servidor MCP, el motor RAG híbrido (Qdrant + SQLite analítico), las bases de datos y la infraestructura cloud:

```mermaid
graph TD
    %% Estilos Base
    classDef default fill:#1E1E1E,stroke:#4A4A4A,stroke-width:2px,color:#FFFFFF,rx:8px,ry:8px;
    classDef azure fill:#0078D41A,stroke:#0078D4,stroke-width:2px,color:#FFFFFF,rx:8px,ry:8px;
    classDef github fill:#2088FF1A,stroke:#2088FF,stroke-width:2px,color:#FFFFFF,rx:8px,ry:8px;

    %% Actores y Clientes
    User(["👤 Usuario / Comité BI"])
    MCPClient(["🤖 Clientes MCP (Claude, Cursor, VS Code, Antigravity)"])

    subgraph CI_CD [Pipeline DevSecOps y Docs]
        GH["<img src='https://cdn.simpleicons.org/githubactions/2088FF' width='30'/><br/>GitHub Actions (CI, ETL Cron, Chaos)"]
        SQ["<img src='https://cdn.simpleicons.org/sonarcloud/F3702A' width='30'/><br/>SonarCloud / Semgrep / Snyk"]
        TF["<img src='https://cdn.simpleicons.org/terraform/844FBA' width='30'/><br/>Terraform + Infracost"]
    end

    subgraph Azure_Cloud [Azure Container Apps]
        UI["<img src='https://cdn.simpleicons.org/streamlit/FF4B4B' width='35'/><br/>Dashboard MVC (Streamlit)"]
        API["<img src='https://cdn.simpleicons.org/fastapi/009688' width='35'/><br/>API REST (FastAPI)"]
        Docker["<img src='https://cdn.simpleicons.org/docker/2496ED' width='35'/><br/>Contenedores Docker"]
        MCP["🔌 Servidor MCP (stdio)"]
    end

    subgraph Data_AI [Capa de Datos e IA Híbrida]
        DB["<img src='https://cdn.simpleicons.org/supabase/3ECF8E' width='35'/><br/>Supabase PostgreSQL<br/>(OLTP + Star Schema DWH)"]
        QD["<img src='https://cdn.simpleicons.org/qdrant/DC244C' width='35'/><br/>Qdrant Vector Store (384D)<br/>+ HybridDatabaseEngine SQL"]
        ADLS["<img src='https://cdn.simpleicons.org/microsoftazure/0078D4' width='35'/><br/>Azure ADLS Gen2 / ADF<br/>(Lakehouse Bronze-Silver-Gold)"]
    end

    %% Flujo Principal
    User -->|Interactúa| UI
    MCPClient -->|JSON-RPC 2.0| MCP
    UI -->|Consultas y Escaneo| API
    UI -->|RAG + BI + SAST| QD
    UI -->|OLTP / OLAP| DB
    API -->|Consulta / Persiste| DB
    API -->|Búsqueda Híbrida| QD
    MCP -->|Tools & Resources| QD
    DB <-->|ETL Medallón| ADLS

    %% Infraestructura
    Docker -.->|Empaqueta| UI
    Docker -.->|Empaqueta| API
    GH -->|Audita Código| SQ
    GH -->|Aprovisiona| TF
    TF -->|Despliega| Azure_Cloud

    class Azure_Cloud azure;
    class CI_CD github;
```

### Consideraciones de Seguridad (SAST / SCA / DAST)

- **SAST (Static Application Security Testing):** Realizado localmente en [`apk_analyzer.py`](app/dashboard/services/apk_analyzer.py) mediante inspección de ZIP/Manifest/DEX y expresiones regulares, respaldado en CI/CD por **Semgrep** (reglas MASVS) y **SonarCloud**.
- **SCA e IaC:** **Snyk** evalúa dependencias Python y configuraciones de Terraform/Docker en el pipeline.
- **DAST (Dynamic Application Security Testing):** Diseñado bajo arquitectura **Cloud-Native** con contenedores efímeros aislados para instrumentación dinámica sin requerir emuladores en el equipo local del usuario.

---

## 📋 Requisitos Previos

- **Python 3.12+** instalado en el entorno.
- Una cuenta en **Supabase** con las tablas OLTP y el esquema dimensional DWH aprovisionados.
- Archivo de credenciales locales en `.streamlit/secrets.toml` y/o variables de entorno en `.env` (puedes partir de [`.env.example`](.env.example)).
- Opcional: **Docker** para contenedores aislados y **Terraform >= 1.6** para despliegue en Microsoft Azure.

---

## ⚙️ Configuración de Variables

Dependiendo del entorno de ejecución, configura las siguientes variables:

### 1. Entorno Local (Streamlit)
Crear el archivo `.streamlit/secrets.toml`:
```toml
SUPABASE_URL = "https://tu-proyecto.supabase.co"
SUPABASE_KEY = "tu_anon_key"
# Opcional para lectura global administrativa desde RAG / ETL:
# SUPABASE_SERVICE_ROLE_KEY = "tu_service_role_key"
```

### 2. Entorno Backend, Qdrant y RAG (`.env`)
Configurar variables de entorno para la API, servidor MCP y almacén vectorial (ver [`.env.example`](.env.example)):
```env
SUPABASE_URL="https://tu-proyecto.supabase.co"
SUPABASE_KEY="tu_anon_key"

# Base de Datos Vectorial Qdrant Local (funciona sin API keys externas)
QDRANT_PATH="data/qdrant_local"
QDRANT_COLLECTION="anzencore_rag_docs"
QDRANT_AUTO_SYNC="true"
QDRANT_VECTOR_SIZE="384"

# Opcional: Qdrant en contenedor Docker/HTTP o síntesis LLM externa
# QDRANT_URL="http://localhost:6333"
# GEMINI_API_KEY="tu_gemini_api_key"
# OPENAI_API_KEY="tu_openai_api_key"
```

### 3. Entorno CI/CD (GitHub Actions)
```text
SONAR_TOKEN               # Análisis estático SonarCloud
SNYK_TOKEN                # Análisis SCA / IaC con Snyk
SEMGREP_APP_TOKEN         # Reglas SAST MASVS con Semgrep
AZURE_CLIENT_ID           # Autenticación OIDC hacia Azure
AZURE_CLIENT_SECRET       # Secreto de aplicación (si aplica)
AZURE_TENANT_ID
AZURE_SUBSCRIPTION_ID
SUPABASE_URL
SUPABASE_KEY
```

---

## 🚀 Despliegue y Ejecución Local

### Instalación de Dependencias
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Para desarrollo y ejecución completa de pruebas:
```powershell
python -m pip install -r requirements-dev.txt
playwright install  # Necesario para pruebas de interfaz
```

### 🖥️ Arrancar el Dashboard (Streamlit)
```powershell
streamlit run anzencore_app.py
```
> URL Local: `http://localhost:8501`

### ⚙️ Arrancar la API REST (FastAPI)
```powershell
uvicorn app.api.main:app --reload --port 8000
```
> Swagger OpenAPI Local: `http://localhost:8000/docs`

Endpoints principales:
```text
GET  /api/v1/health
POST /api/v1/reports
POST /api/analizar
POST /api/v1/chat
POST /api/v1/chat/pdf
POST /api/v1/chat/refresh
GET  /api/v1/chat/stats
GET  /api/v1/chat/qdrant/status
POST /api/v1/chat/qdrant/sync
```

### 🔌 Ejecutar Servidor MCP (Lenguaje Natural / RAG)
AnzenCore expone un servidor **Model Context Protocol (`JSON-RPC 2.0` sobre `stdio`)** compatible con Claude Desktop, Cursor, VS Code y Antigravity (ver [`mcp_config.example.json`](mcp_config.example.json) y [`docs/tecnico/mcp_rag.md`](docs/tecnico/mcp_rag.md)):
```powershell
python -m app.mcp.server
```

---

## 🐳 Ejecución vía Docker

Para ambientes aislados, el proyecto incluye Dockerfiles independientes (`Dockerfile.dashboard` y `Dockerfile.api`):

**Dashboard (Streamlit):**
```powershell
docker build -f Dockerfile.dashboard -t anzencore-dashboard .
docker run -p 8501:8501 --env SUPABASE_URL=... --env SUPABASE_KEY=... anzencore-dashboard
```

**API REST (FastAPI):**
```powershell
docker build -f Dockerfile.api -t anzencore-api .
docker run -p 8000:8000 --env SUPABASE_URL=... --env SUPABASE_KEY=... anzencore-api
```

**Qdrant Vector DB (opcional vía HTTP):**
```powershell
docker run -p 6333:6333 qdrant/qdrant
```

---

## ☁️ Despliegue Oficial en la Nube & Base de Datos

### Infraestructura como Código (Terraform / Azure Container Apps)
El despliegue oficial en la nube está orquestado con **Terraform** hacia **Azure Container Apps** (`ca-anzencore-dashboard-prod` y `ca-anzencore-api-prod`), junto con Azure Container Registry, Log Analytics, Storage para documentación estática y recursos Data Lakehouse:

```bash
cd infra/terraform/environments/prod
terraform init
terraform fmt -recursive
terraform validate
terraform plan
terraform apply
```

### Base de Datos (Supabase PostgreSQL)
La base de datos vive en Supabase PostgreSQL y sus credenciales se gestionan únicamente mediante secrets o variables de entorno.

Tablas principales requeridas en Supabase:
```text
usuarios
vulnerabilidades
apk_scans
apk_findings
apk_artifacts
apk_permissions
apk_components
report_exports
map_categoria_ods
```

### Build del Agente APK (WSL / Linux)
```bash
cd mobile/agent
buildozer android debug
cp bin/*.apk ../../assets/AnzenCore_Agent.apk
```

---

## 🧪 Pruebas y Aseguramiento de Calidad

Ejecución unificada de pruebas unitarias, de integración y cobertura:
```powershell
pytest
pytest --cov=. --cov-report=xml --cov-report=term
```

Pruebas orientadas al comportamiento (BDD):
```powershell
python -m behave tests\bdd
```

Pruebas de interfaz (UI):
```powershell
pytest tests/interface
```

Pruebas de Mutación *(Ejecutar en Linux/WSL o GitHub Actions sobre Ubuntu)*:
```bash
mutmut run
```

---

## 📚 Roadmap & Documentación

- **Guía de Integración de API Externa:** [`api_integration_guide.md`](api_integration_guide.md)
- **Evolución del Proyecto:** [`docs/roadmap/roadmap.md`](docs/roadmap/roadmap.md)
- **Asistente RAG Híbrido, Qdrant y Servidor MCP:** [`docs/tecnico/mcp_rag.md`](docs/tecnico/mcp_rag.md)
- **Data Warehouse Medallón y Esquema Estrella:** [`docs/tecnico/dwh.md`](docs/tecnico/dwh.md)
- **Diagramas de Arquitectura y Flujos BI:** [`docs/arquitectura/diagramas.md`](docs/arquitectura/diagramas.md)
- **FinOps e Infraestructura IaC:** [`docs/arquitectura/REPORTE_COSTOS_IAC.md`](docs/arquitectura/REPORTE_COSTOS_IAC.md) y [`docs/arquitectura/infraestructura.md`](docs/arquitectura/infraestructura.md)
- **Guion de Video Demo:** [`docs/manuales/GUION_VIDEO_DEMO.md`](docs/manuales/GUION_VIDEO_DEMO.md)

---

## 📐 Diagramas Complementarios de Arquitectura

*(Los diagramas UML, ETL, RAG/Qdrant y Terraform generados en PNG están disponibles en [`docs/diagrams/`](docs/diagrams/) y en [`docs/arquitectura/diagramas.md`](docs/arquitectura/diagramas.md)).*

<details>
<summary><b>1. Diagrama de Casos de Uso</b></summary>

```mermaid
flowchart LR
    Usuario([Usuario / Analista])
    Comite([Comité BI / Gerencia])

    SubirAPK(Subir y analizar APK SAST)
    CompararAPK(Comparar versiones y matriz Multi-APK)
    VerDashboards(Explorar 4 Dashboards BI y 7 Reportes)
    ConsultarRAG(Consultar Chat RAG Híbrido y SQL)
    ExportarPDF(Exportar Reportes PDF y CSV)
    ConsumirMCP(Consumir herramientas vía MCP)

    Usuario --> SubirAPK
    Usuario --> CompararAPK
    Usuario --> ConsultarRAG
    Usuario --> ExportarPDF

    Comite --> VerDashboards
    Comite --> ConsultarRAG
    Comite --> ExportarPDF
    Comite --> ConsumirMCP

    SubirAPK -. "<<include>>" .-> CompararAPK
```
</details>

<details>
<summary><b>2. Diagrama de Secuencia (Análisis APK + RAG Híbrido)</b></summary>

```mermaid
sequenceDiagram
    actor Usuario
    participant UI as Streamlit Dashboard
    participant SAST as ApkAnalyzer + CVSS/FAIR
    participant DB as Supabase PostgreSQL
    participant RAG as RagAssistantService
    participant QD as Qdrant 384D + SQLite Analítico

    Usuario->>+UI: Sube binario .apk
    UI->>+SAST: Analizar estructura, secretos y permisos
    SAST->>SAST: Calcular CVSS v3.1, FAIR Monte Carlo y ROSI
    SAST->>+DB: Persistir apk_scans, apk_findings y apk_artifacts
    DB-->>-SAST: OK
    SAST-->>-UI: Resultado y Dashboards actualizados

    Usuario->>+UI: Pregunta en lenguaje natural + filtro What-If
    UI->>+RAG: answer(pregunta) / refresh_if_stale()
    RAG->>+DB: Hidratar registros live (Supabase)
    RAG->>+QD: Búsqueda híbrida (Qdrant + BM25 + RRF + MMR + SQL)
    QD-->>-RAG: Chunks relevantes + métricas SQL exactas
    RAG-->>-UI: Respuesta grounded + Dashboard dinámico + PDF
```
</details>

<details>
<summary><b>3. Diagrama de Clases Principales</b></summary>

```mermaid
classDiagram
    class ApkAnalyzer {
        +analyze(file_bytes) ApkAnalysisResult
    }
    class ApkVersionComparator {
        +compare(base_scan, base_findings, new_scan, new_findings) Dict
        +compare_multiple(scans_with_findings) Dict
    }
    class ModeloFinancieroFAIR {
        +calcular_sle_componentes(tipo, modo) DesglosePerdidaEvento
        +evaluar_impacto_completo(...) ResultadoImpactoFinanciero
    }
    class HybridDatabaseEngine {
        +sync_tables(...)
        +run_readonly_select(sql) Dict
        +query_budget_optimization(budget_pen, max_hours) Dict
    }
    class QdrantVectorStore {
        +upsert_documents(docs) Dict
        +search(query, limit) List
    }
    class RagAssistantService {
        +retrieve(query, top_k) List
        +answer(question, top_k) Dict
        +answer_with_pdf(question) Dict
    }

    RagAssistantService --> QdrantVectorStore : vector search
    RagAssistantService --> HybridDatabaseEngine : analytical SQL
    RagAssistantService --> ApkVersionComparator : deep diff
    ApkVersionComparator --> ModeloFinancieroFAIR : risk delta
    ApkVersionComparator --> ApkAnalyzer : binary SAST
```
</details>

<details>
<summary><b>4. Diagrama de Componentes</b></summary>

```mermaid
flowchart TD
    subgraph Frontend ["Frontend MVC (Streamlit)"]
        Dashboard["dashboard_view.py + styles.py"]
        Controller["dashboard_controller.py"]
    end

    subgraph BackendAPI ["Backend API y MCP"]
        Gateway["FastAPI (app/api/main.py)"]
        MCPServer["Servidor MCP (app/mcp/server.py)"]
    end

    subgraph CoreBI ["Core SAST, BI y RAG"]
        SAST["ApkAnalyzer + Clasificador CVSS + Reglas SBS"]
        FAIR["FAIR + Monte Carlo + Calculadora ROSI"]
        RAG["RagAssistantService + RagDashboardBuilder"]
        SQL["HybridDatabaseEngine (SQLite Read-Only)"]
    end

    subgraph Almacenamiento ["Almacenamiento y Vector DB"]
        Postgres[("Supabase PostgreSQL (OLTP + DWH)")]
        Qdrant[("Qdrant Vector Store 384D")]
        Lakehouse[("Azure ADLS Gen2 (Bronze/Silver/Gold)")]
    end

    Dashboard --> Controller
    Controller --> SAST
    Controller --> FAIR
    Dashboard --> RAG
    Gateway --> RAG
    Gateway --> SAST
    MCPServer --> RAG
    RAG --> SQL
    RAG --> Qdrant
    SQL --> Postgres
    SAST --> Postgres
    Postgres <--> Lakehouse
```
</details>

<details>
<summary><b>5. Diagrama de Despliegue e Infraestructura</b></summary>

```mermaid
graph TD
    subgraph "Clientes"
        A["Navegador Web"]
        M["Clientes MCP (stdio)"]
    end

    subgraph "Microsoft Azure (rg-anzencore-prod)"
        B["Ingress HTTPS / Container Apps Env"]

        subgraph "Azure Container Apps"
            C["ca-anzencore-dashboard-prod (Streamlit :8501)"]
            D["ca-anzencore-api-prod (FastAPI :8000)"]
        end

        subgraph "Datos, Docs y Lakehouse"
            E[("Azure ADLS Gen2 + Data Factory")]
            F["Storage Static Website (MkDocs)"]
        end
    end

    subgraph "Servicios Externos / Vectorial"
        G[("Supabase PostgreSQL (OLTP + DWH)")]
        H[("Qdrant Local Disk / HTTP :6333")]
    end

    A -->|HTTPS| B
    B --> C
    B --> D
    C --> D
    C --> G
    C --> H
    D --> G
    D --> H
    M --> C
    G <--> E
```
</details>
