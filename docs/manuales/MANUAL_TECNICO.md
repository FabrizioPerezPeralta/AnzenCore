# Manual Técnico y de Arquitectura — AnzenCore v1.0

**Documentación de Ingeniería de Software, Data Warehouse, Motores Algorítmicos BI e Infraestructura DevSecOps**

---

## 1. Arquitectura General del Sistema (Patrón MVC + Microservicios)

**AnzenCore** está construido en **Python 3.12+** siguiendo una arquitectura **Modelo-Vista-Controlador (MVC)** desacoplada y respaldada por una API RESTful en **FastAPI** y base de datos **PostgreSQL en Supabase**:

```text
AnzenCore/
├── anzencore_app.py                         # Entrypoint principal del Dashboard Streamlit
├── app/
│   ├── common/                              # Constantes globales y ranking de severidades
│   ├── dashboard/                           # Aplicación MVC de Inteligencia de Negocios y SAST
│   │   ├── config/                          # Configuración, CSS, Base de Conocimiento y Reglas Fintech SBS
│   │   │   ├── kb.py                        # Base de conocimiento de hallazgos y artefactos
│   │   │   ├── reglas_fintech.py            # Motor regulatorio Res. SBS N° 504-2021 / PCI-DSS
│   │   │   ├── settings.py                  # Gestión segura de variables y secrets
│   │   │   ├── styles.py                    # Estilos CSS, tema Dark/Light e inyección anti-traducción DOM
│   │   │   └── theme.css                    # Hoja de estilos compartida (Light y Dark mode)
│   │   ├── models/
│   │   │   └── supabase_model.py            # Capa de persistencia PostgreSQL / Supabase (PBKDF2)
│   │   ├── controllers/
│   │   │   └── dashboard_controller.py      # Orquestador MVC y agregación financiera por APK
│   │   ├── views/
│   │   │   └── dashboard_view.py            # Vistas Streamlit: Observatorio Público, ?section=, TTL 30s y suite BI
│   │   └── services/                        # Motores Analíticos, Matemáticos, SAST y RAG/Qdrant
│   │       ├── apk_analyzer.py              # Motor SAST ampliado de ingeniería inversa de binarios APK
│   │       ├── apk_scan_service.py          # Construcción de payloads y validación de APKs
│   │       ├── apk_version_comparator.py    # Comparador de versiones APK (resueltos, nuevos, persistentes, deltas)
│   │       ├── clasificador_owasp_cvss.py   # Clasificador CWE / OWASP 2024 / MASVS v2 y Calculadora CVSS v3.1
│   │       ├── modelo_financiero_fair.py    # Modelo cuantitativo FAIR (SLE, ALE, 6 componentes de pérdida)
│   │       ├── simulacion_escenarios.py     # Simulación Monte Carlo (Beta-PERT / Triangular, P10/P50/P90)
│   │       ├── calculadora_rosi.py          # Priorización presupuestaria por ROSI y eficiencia de capital
│   │       ├── analitica_avanzada.py        # 4 Algoritmos BI (Forecasting, Gauss, Grafos, Costo Inacción)
│   │       ├── mapeador_ods.py              # Punto 8: Tabla map_categoria_ods e Indicador MASVS L1
│   │       ├── reportes_tiempo_service.py   # Motor OLAP temporal (Año/Mes/Día) con 7 Reportes BI
│   │       ├── security_metrics_service.py  # Motor de métricas avanzadas (Security Score, WRI, CVSS, SLA)
│   │       ├── rag_assistant_service.py     # Motor RAG Híbrido (BM25 + Qdrant 384D + RRF + MMR + PDF + Tool Calling)
│   │       ├── qdrant_vector_store.py       # Vector store Qdrant Local / HTTP :6333 con fallback SQLite Cosine 384D
│   │       ├── iac_cost_service.py          # Auditoría FinOps de Terraform/OpenTofu/Infracost
│   │       └── report_export_service.py     # Generador de reportes ejecutivos PDF (APK y analítico temporal vía ReportLab)
│   ├── api/                                 # Backend FastAPI (/health, /reports, /chat*, /chat/qdrant/*, /analizar)
│   └── mcp/
│       └── server.py                        # Servidor MCP nativo (JSON-RPC 2.0 sobre stdio, 7 herramientas y 4 recursos)
├── mobile/agent/                            # Agente móvil Android (Kivy / Buildozer)
├── infra/terraform/                         # Infraestructura como Código (Azure Container Apps)
├── tests/                                   # Suites Unitarias, Integración, BDD (Behave), Eval RAG e Interfaz (Playwright)
└── .github/workflows/                       # 11 Pipelines DevSecOps, ETL Cron, Chaos Testing, Docs y MkDocs
```

---

## 2. Especificación de los Motores Algorítmicos y Matemáticos BI

### 2.1. Calculadora Oficial CVSS v3.1 (`clasificador_owasp_cvss.py`)
Implementa la fórmula matemática oficial de **FIRST.org** para vectores CVSS v3.1:
* **Sub-score de Explotabilidad:**
  $$\text{Exploitability} = 8.22 \times AV \times AC \times PR(S) \times UI$$
* **Impact Sub-Score (ISS):**
  $$\text{ISS} = 1 - \left[ (1 - C) \times (1 - I) \times (1 - A) \right]$$
* **Base Score con función `RoundUp` a 1 decimal:** Soporta alcance sin cambios ($S = U$) y alcance cambiado ($S = C$, p. ej. en vulnerabilidades `webview_xss` y `webview_interface`).

### 2.2. Simulación Estocástica Monte Carlo (`simulacion_escenarios.py`)
* **Semilla determinista por APK:** Para garantizar reproducibilidad científica en auditorías, la función `simular_escenarios_apk` genera una semilla única a partir de los títulos y tipos de hallazgos del binario.
* **Distribuciones probabilísticas:**
  - `sample_pert(min_val, mode_val, max_val, lamb=4.0)`: Modela variables con sesgo experto (horas de peritaje forense, cuentas comprometidas, multas UIT, horas de caída y *churn* de clientes).
  - `sample_triangular(min_val, mode_val, max_val)`: Modela tarifas de mercado acotadas (tarifa hora forense y costo de adquisición de clientes CAC).

### 2.3. Los 4 Algoritmos de Analítica Avanzada (`analitica_avanzada.py`)
1. `calcular_forecasting_deuda(riesgo_actual, critical_count, meses, high_count, medium_count)`: Regresión compuesta donde la tasa de crecimiento mensual $r \in [0.015, 0.35]$ se pondera dinámicamente según el conteo real de hallazgos críticos ($+2.5\%$), altos ($+1.2\%$) y medios ($+0.4\%$).
2. `calcular_campana_gauss_benchmarking(riesgo_actual, total_vulns)`: Ajusta la media sectorial $\mu = 85,000 + 9,500 \cdot N_{\text{vulns}}$ y desviación $\sigma = \max(20,000, 0.28\mu)$, calculando el puntaje estándar $Z = \frac{X - \mu}{\sigma}$ y el percentil mediante la función de error de Gauss $\text{erf}(Z/\sqrt{2})$.
3. `generar_grafo_ataque(top_vulns)`: Construye los nodos (`ENTRY -> VULN_0 -> ... -> IMPACT`) y aristas dirigidas de la cadena de explotación (*Kill Chain*) priorizada por impacto económico.
4. `calcular_costo_inaccion(costo_base, severidad_top, dias_proyectados=30)`: Modela la acumulación diaria de deuda técnica y exposición mediante interés compuesto diario ($2.8\%$ diario para severidad crítica, $1.8\%$ alta, $0.9\%$ media).

### 2.4. Motor de Sostenibilidad ODS (`mapeador_ods.py`)
* Genera la tabla `map_categoria_ods` manteniendo constantes **ODS 9** y **ODS 16**, y conmutando dinámicamente entre **ODS 8 (Fintech)**, **ODS 3 (Salud)** y **ODS 4 (Educación)**.
* Calcula el indicador propio **`% de apps del sector que cumplen MASVS L1`** verificando que la aplicación cumpla al menos el $80\%$ de los dominios L1 y posea $0$ vulnerabilidades críticas o altas bloqueantes.

### 2.5. Motor de Métricas Avanzadas (`security_metrics_service.py`)
* Calcula **Security Score (0–100)** con penalización ponderada por severidad (`Crítico`: -22, `Alto`: -12, `Medio`: -5, `Bajo`: -2, `Info`: -0.5) y calificación cualitativa (`A+`, `A`, `B`, `C`, `D`, `F`).
* Genera el **Índice de Riesgo Ponderado (WRI)**, **CVSS v3.1 promedio/máximo**, **ratio Crítico/Alto (%)**, **densidad de hallazgos** y **esfuerzo estimado SLA en horas**, tanto por aplicación como a nivel de portafolio y período OLAP.

### 2.6. Motor RAG Híbrido, Qdrant Local, Reportes PDF y Servidor MCP (`rag_assistant_service.py`, `qdrant_vector_store.py`, `report_export_service.py` y `app/mcp/server.py`)
* Indexa dinámicamente datos OLAP, métricas de seguridad, reglas SBS, mapeo ODS, costos IaC, snapshot ETL/DWH, reportes del agente y documentación completa mediante **chunking jerárquico** (`CHUNK_CONFIGS`) con solapamiento.
* Combina **Okapi BM25 + búsqueda vectorial densa de 384 dimensiones en Qdrant Local (`qdrant_vector_store.py` sobre `data/qdrant_local` o Docker HTTP `:6333`, con fallback automático SQLite Cosine)**, fusión **Reciprocal Rank Fusion (RRF `k=60`)**, **Maximal Marginal Relevance (MMR)**, **memoria multi-turno**, **multi-intención**, **tool calling agéntico** opcional (Gemini/OpenAI), detección de **períodos relativos** (*último mes*, *última semana*, *último trimestre*) y generación de **PDFs analíticos** (`ReportExportService.build_analytics_pdf`).
* Expone el servidor **MCP** (`python -m app.mcp.server`, JSON-RPC 2.0 sobre `stdio`) con **7 herramientas** (incluyendo `generar_reporte_pdf` y `consultar_reporte_apks`) y **4 recursos** (`anzencore://kpis/resumen`, `anzencore://reportes/catalogo`, `anzencore://finops/costos-iac`, `anzencore://rag/qdrant-status`), además de los endpoints HTTP `POST /api/v1/chat`, `POST /api/v1/chat/pdf`, `GET /api/v1/chat/stats`, `GET /api/v1/chat/qdrant/status` y `POST /api/v1/chat/qdrant/sync`. Ver diagramas completos en [`docs/arquitectura/diagramas.md`](../arquitectura/diagramas.md) y detalle técnico en [`docs/tecnico/mcp_rag.md`](../tecnico/mcp_rag.md).

### 2.7. Análisis SAST Ampliado y Comparador de Versiones APK (`apk_analyzer.py` y `apk_version_comparator.py`)
* **`ApkAnalyzer`**: amplía el análisis estático con detección de firmas/certificados debug en `META-INF/`, verificación de `minSdkVersion < 23`, 18+ permisos peligrosos, nuevos detectores de secretos (Stripe, GitHub PAT, Slack, Azure, SendGrid) y 9 reglas SAST adicionales (`insecure_storage`, `sensitive_logging`, `webview_file_access`, `insecure_intent`, `dynamic_code_loading`, `hardcoded_ip`, `clipboard_leak`, `missing_certificate_pinning`, `lack_of_root_detection`), todas mapeadas a CWE, OWASP Mobile 2024, MASVS v2 y CVSS v3.1.
* **`ApkVersionComparator`**: compara dos versiones de APK (desde historial o binarios en memoria) agrupando hallazgos por clave estable `(finding_type, source_file, title)` para identificar problemas **resueltos**, **nuevos** y **persistentes**, calcular **Δ Security Score / Δ CVSS / Δ WRI / Δ SLA**, auditar cambios en permisos peligrosos y exportar el informe comparativo en Markdown.

---

## 3. Esquema de Base de Datos (Supabase PostgreSQL)

El sistema utiliza las siguientes tablas en **Supabase**:
1. `usuarios`: Registro de analistas con hash `PBKDF2-HMAC-SHA256` (`id`, `username`, `password`, `last_ping`, `created_at`).
2. `vulnerabilidades`: Reportes provenientes del agente móvil y escaneos manuales (`id`, `user_id`, `dispositivo`, `vulnerabilidad`, `nivel`, `descripcion`, `fecha`).
3. `apk_scans`: Cabecera de auditorías de binarios APK (`id`, `user_id`, `file_name`, `file_size_bytes`, `file_hash_sha256`, `package_name`, `app_name`, `version_name`, `version_code`, `status`, `severity_max`, `findings_count`, `summary`, `created_at`, `started_at`, `finished_at`).
4. `apk_findings`: Detalle de vulnerabilidades detectadas por ingeniería inversa (`id`, `scan_id`, `finding_type`, `title`, `severity`, `description`, `evidence`, `recommendation`, `source_file`, `cwe`, `owasp_mobile`).
5. `apk_artifacts`: Artefactos extraídos del binario (`id`, `scan_id`, `artifact_type`, `artifact_value`, `source_file`).
6. `report_exports`: Registro de auditoría de exportaciones PDF.
7. `map_categoria_ods`: Tabla dimensional de mapeo de categorías OWASP MASVS v2 hacia los Objetivos de Desarrollo Sostenible (ver DDL completo en [`docs/tecnico/dwh.md`](../tecnico/dwh.md)).

---

## 4. Instalación, Ejecución y Pruebas Locales

### 4.1. Configuración de Variables de Entorno
Crear el archivo `.streamlit/secrets.toml` (para el Dashboard) y `.env` (para la API FastAPI):

```toml
SUPABASE_URL = "https://tu-proyecto.supabase.co"
SUPABASE_KEY = "tu-anon-public-key"
SUPABASE_SERVICE_ROLE_KEY = "tu-service-role-key"
```

### 4.2. Instalación y Ejecución

```powershell
# 1. Instalar dependencias de producción y desarrollo
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt

# 2. Levantar el Dashboard de Inteligencia de Negocios (Puerto 8501)
python -m streamlit run anzencore_app.py

# 3. Levantar la API REST FastAPI (Puerto 8000)
python -m uvicorn app.api.main:app --reload --port 8000
```

### 4.3. Ejecución Independiente de los Motores BI por Consola

Cada servicio matemático cuenta con un bloque `__main__` de demostración y validación:

```powershell
# Demostración de Clasificador OWASP MASVS v2 / CWE y Calculadora CVSS v3.1
python -X utf8 app/dashboard/services/clasificador_owasp_cvss.py

# Demostración de Reglas Regulatorias Fintech (Res. SBS N° 504-2021)
python -X utf8 app/dashboard/config/reglas_fintech.py

# Demostración del Modelo Financiero FAIR (SLE / ALE en PEN y USD)
python -X utf8 app/dashboard/services/modelo_financiero_fair.py

# Demostración de Calculadora de Priorización ROSI
python -X utf8 app/dashboard/services/calculadora_rosi.py

# Demostración del Mapeador ODS (map_categoria_ods) e Indicador MASVS L1
python -X utf8 app/dashboard/services/mapeador_ods.py
```

---

## 5. Despliegue Cloud con Terraform (Azure Container Apps)

```bash
cd infra/terraform/environments/prod
terraform init
terraform fmt -check -recursive ../../
terraform validate
terraform plan -out=tfplan
terraform apply tfplan
```
