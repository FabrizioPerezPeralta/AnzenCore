<img src="media/logo-upt.png" style="width:1.088in;height:1.46256in" alt="Logo Universidad Privada de Tacna" />

**UNIVERSIDAD PRIVADA DE TACNA**

**FACULTAD DE INGENIERÍA**

**Escuela Profesional de Ingeniería de Sistemas**

**Proyecto *AnzenCore - Analizador de Vulnerabilidades Móviles***

Curso: *Inteligencia de Negocios (SI-885)*

Docente: *Mag. Ing. Patrick Cuadros Quiroga*

Integrantes:

- **Perez Peralta, Fabrizio Salvador Elias (2023077476)**
- **Cortez Mamani, Julio Samuel (2023077283)**
- **Arocutipa Arocutipa, Gian Franco (2023076790)**

**Tacna – Perú**

**2026**

---

**Sistema *AnzenCore v1.0***

**Informe de Factibilidad**

**Versión *1.0***

| CONTROL DE VERSIONES | | | | | |
|---|---|---|---|---|---|
| **Versión** | **Hecha por** | **Revisada por** | **Aprobada por** | **Fecha** | **Motivo** |
| 1.0 | Perez Peralta, F.; Cortez Mamani, J.; Arocutipa Arocutipa, G. | Mag. Ing. Patrick Cuadros Quiroga | Mag. Ing. Patrick Cuadros Quiroga | 14/12/2026 | Versión Final Completa con Análisis FinOps Infracost |

---

# **ÍNDICE GENERAL**

1. [Descripción del Proyecto](#1-descripción-del-proyecto)
2. [Riesgos](#2-riesgos)
3. [Análisis de la Situación Actual](#3-análisis-de-la-situación-actual)
4. [Estudio de Factibilidad](#4-estudio-de-factibilidad)
   - [4.1 Factibilidad Técnica](#41-factibilidad-técnica)
   - [4.2 Factibilidad Económica (Incluye Reporte FinOps Infracost)](#42-factibilidad-económica)
   - [4.3 Factibilidad Operativa](#43-factibilidad-operativa)
   - [4.4 Factibilidad Legal](#44-factibilidad-legal)
   - [4.5 Factibilidad Social](#45-factibilidad-social)
   - [4.6 Factibilidad Ambiental](#46-factibilidad-ambiental)
5. [Análisis Financiero](#5-análisis-financiero)
   - [5.1 Justificación de la Inversión](#51-justificación-de-la-inversión)
   - [5.2 Criterios de Inversión (B/C, VAN, TIR y ROSI)](#52-criterios-de-inversión)
6. [Conclusiones](#6-conclusiones)

---

# **Informe de Factibilidad**

## 1. Descripción del Proyecto

### 1.1 Nombre del proyecto
**AnzenCore - Analizador de Vulnerabilidades Móviles y Plataforma de Inteligencia de Negocios (AnzenCore BI v1.0)**

### 1.2 Duración del proyecto
El proyecto se planificó y ejecutó en un horizonte de **4 meses (16 semanas)** durante el ciclo académico **2026-II**, estructurado en 6 fases iterativas (arquitectura MVC, Data Warehouse Star Schema + ETL, motor SAST OWASP MASVS v2 / CVSS v3.1, simulación estocástica FAIR/Monte Carlo/ROSI, Dashboards BI + RAG Híbrido con Qdrant + MCP, y automatización Cloud Terraform/Infracost).

### 1.3 Descripción
**AnzenCore** es una plataforma integral de **Inteligencia de Negocios (BI), análisis estático de seguridad móvil (SAST) y cuantificación financiera del riesgo cibernético** orientada a aplicaciones Android (`.apk`), con especial énfasis en el sector **Banca Móvil y Fintech del Perú**.

El sistema permite cargar un binario `.apk` (vía interfaz web Streamlit, API REST FastAPI o Agente Móvil Android `AnzenCore_Agent.apk`), aplicar ingeniería inversa y análisis estático automatizado (`apk_analyzer.py`), clasificar hallazgos según **OWASP Mobile Top 10 (2024)**, **OWASP MASVS v2.0**, **CWE** y **CVSS v3.1**, validar el cumplimiento regulatorio de la **Resolución SBS N° 504-2021** (`FINTECH-01` a `FINTECH-05`), y traducir las vulnerabilidades técnicas en **pérdida esperada anual (ALE P10/P50/P90)** mediante el modelo **FAIR**, **10,000 iteraciones de Monte Carlo (Beta-PERT)** y **Retorno sobre la Inversión en Seguridad (ROSI)**.

Adicionalmente, consolida la información en un **Data Warehouse en Estrella** sobre **Supabase PostgreSQL** y una **Arquitectura Medallón (Bronze, Silver, Gold)** en **Azure ADLS Gen2**, alimentando **4 Dashboards BI**, **7 Reportes Temporales**, un **Comparador de Versiones APK**, un **Asistente Conversacional RAG Híbrido (BM25 + Qdrant 384D + RRF + MMR)** con exportación automática a PDF y un **Servidor MCP (Model Context Protocol)**.

### 1.4 Objetivos

#### 1.4.1 Objetivo general
Evaluar y demostrar la viabilidad técnica, económica, operativa, legal, social y ambiental de implementar **AnzenCore** como plataforma de análisis de vulnerabilidades móviles e Inteligencia de Negocios en la nube de Microsoft Azure y Supabase, garantizando su sostenibilidad financiera mediante prácticas **FinOps (Infracost)** y **ROSI**.

#### 1.4.2 Objetivos Específicos
- **OE-01:** Determinar los requerimientos de hardware, software y servicios cloud serverless necesarios para ejecutar el motor SAST, el Data Warehouse dimensional y el asistente RAG sin sobrecostos de infraestructura.
- **OE-02:** Cuantificar con precisión los costos de desarrollo, operación y despliegue multi-ambiente (`dev`, `staging`, `prod`) utilizando los reportes reales de **Terraform / OpenTofu** e **Infracost** (`infracost.yml`, `cost-report.json`).
- **OE-03:** Validar el cumplimiento normativo frente a la **Resolución SBS N° 504-2021**, **Ley N° 29733** (Protección de Datos Personales) y estándares internacionales **OWASP MASVS v2.0** y **PCI-DSS v4.0**.
- **OE-04:** Calcular los indicadores financieros del proyecto (**Relación Beneficio/Costo B/C**, **Valor Actual Neto VAN**, **Tasa Interna de Retorno TIR** y **ROSI**) para sustentar la inversión ante la alta dirección.

---

## 2. Riesgos

| Código | Riesgo Identificado | Probabilidad | Impacto | Estrategia de Mitigación |
|---|---|---|---|---|
| **R-01** | **Sobrecosto en servicios Cloud** por tráfico elevado o réplicas permanentes mal dimensionadas. | Media | Alto | Uso de **Azure Container Apps (Consumption Plan)** con `min_replicas=1, max_replicas=2` (y escalado a cero en `dev`/`staging`), auditado en cada PR mediante **Infracost CI/CD** y etiquetas contables `CC-FINTECH-SEC-06`. |
| **R-02** | **Falsos positivos o negativos en análisis SAST** de APKs ofuscados o empaquetados. | Media | Medio | Matriz determinista de 22 tipologías en `clasificador_owasp_cvss.py`, detección de falta de ofuscación R8/ProGuard y comparador de versiones (`apk_version_comparator.py`) para verificar remediaciones. |
| **R-03** | **Exposición de credenciales o datos sensibles** de las aplicaciones auditadas. | Baja | Crítico | Hashing `PBKDF2-HMAC-SHA256` (260,000 iteraciones), Row Level Security (RLS) en Supabase, autenticación Bearer JWT, rate limiting (`slowapi`) y análisis SAST/SCA continuo con **Semgrep**, **Snyk** y **SonarCloud**. |
| **R-04** | **Caída de disponibilidad o latencia en Supabase / API** durante auditorías masivas. | Baja | Medio | Pruebas automatizadas de resiliencia mediante **Chaos Testing** (`.github/workflows/chaos-testing.yml`), caché TTL de 30s en Streamlit y almacenamiento vectorial local en disco (`QdrantLocal` / SQLite fallback). |
| **R-05** | **Resistencia organizacional** al cambio de reportes técnicos aislados hacia métricas financieras FAIR/ROSI. | Media | Medio | Dashboards diferenciados por perfil (Gerencia, Negocio/CMI, Técnico, Decisiones) y asistente RAG en lenguaje natural que explica los resultados con citas verificables. |

---

## 3. Análisis de la Situación Actual

### 3.1 Planteamiento del problema
En el mercado peruano de **Banca Móvil y Fintech**, las aplicaciones Android (`.apk`) concentran la mayor parte de las transacciones financieras digitales. Sin embargo, las áreas de desarrollo y ciberseguridad enfrentan tres brechas críticas:
1. **Desconexión entre hallazgos técnicos y decisiones gerenciales:** Los escáneres tradicionales generan listados extensos de códigos CWE y puntajes CVSS que los comités directivos no pueden traducir directamente a impacto monetario (soles en riesgo) ni a presupuesto de remediación.
2. **Exposición a sanciones regulatorias:** Liberar una aplicación móvil con secretos hardcodeados (`CWE-798`), sin *Certificate Pinning* (`CWE-295`) o con almacenamiento inseguro (`CWE-312`) vulnera la **Resolución SBS N° 504-2021** y la **Ley N° 29733**, exponiendo a multas de hasta **100 UIT (S/. 535,000 PEN)** y fraude financiero.
3. **Ineficiencia en la priorización del backlog:** Sin un cálculo de **ROSI (Retorno sobre la Inversión en Seguridad)**, los equipos corrigen vulnerabilidades por orden de aparición en lugar de priorizar aquellas que evitan mayores pérdidas económicas por cada sol invertido.

### 3.2 Consideraciones de hardware y software

| Categoría | Componente Evaluado | Especificación / Tecnología Seleccionada | Justificación |
|---|---|---|---|
| **Hardware Desarrollo** | Estaciones de trabajo del equipo | 3 Laptops (Core i5/Ryzen 5+, 16 GB RAM, 512 GB SSD, Windows 11 / WSL2) | Suficiente para ejecutar Python 3.12, Docker, Streamlit, FastAPI y pruebas locales. |
| **Cómputo Cloud** | Serverless Containers | **Azure Container Apps** (Consumption Plan: `0.5 vCPU`, `1.0 GiB RAM`, 1–2 réplicas) | Elimina el costo fijo de clústeres AKS o VMs IaaS, pagando solo por `vCPU-s` y `GiB-s` consumidos. |
| **Base de Datos / DWH** | Motor Relacional + Analítico | **Supabase PostgreSQL** (Pro Plan 8 GB en `prod`, Free Tier en `dev`/`staging`) | Unifica OLTP (8 tablas) y Data Warehouse en estrella con RLS y backups diarios. |
| **Data Lakehouse** | Almacenamiento Medallón | **Azure Data Lake Storage Gen2 (ADLS Gen2)** + **Azure Blob Storage (Standard LRS)** | Almacena capas `bronze`, `silver` (Parquet Snappy), `gold` y el portal estático MkDocs. |
| **Base Vectorial IA** | Motor Semántico RAG | **Qdrant Vector Store (384D)** en disco local (`data/qdrant_local`) / SQLite fallback | Cero costo de licencia externa; búsqueda híbrida BM25 + vectorial sin latencia de red. |
| **Stack Software** | Lenguaje, Frameworks y CI/CD | Python 3.12, Streamlit, FastAPI, Pandas, Plotly, ReportLab, Terraform/OpenTofu, Infracost, GitHub Actions | Ecosistema open-source maduro, sin costos de licenciamiento propietario. |

---

## 4. Estudio de Factibilidad

El estudio de factibilidad evalúa la viabilidad integral de **AnzenCore** considerando la arquitectura real implementada en el repositorio, los costos de infraestructura verificados mediante **Infracost v0.10** sobre los módulos **Terraform/OpenTofu** (`infra/terraform/`) y el impacto operativo y normativo en el entorno peruano.

### 4.1 Factibilidad Técnica
El proyecto es **100% factible técnicamente**, dado que la totalidad del stack tecnológico se basa en herramientas maduras, abiertas y probadas en producción:
- **Frontend y Visualización BI:** `Streamlit` bajo patrón **MVC** (`app/dashboard/models/`, `controllers/`, `views/`, `services/`) con soporte de temas Dark/Light, caché TTL de 30s y gráficos interactivos con `Plotly`.
- **Backend e Integración:** `FastAPI` (`app/api/main.py`) con limitación de tasa (`slowapi`), validación `Pydantic`, autenticación Bearer JWT y documentación OpenAPI automática en `/docs`.
- **Motor SAST y Cuantificación:** Análisis estático nativo en Python (`zipfile`, parsing binario de `AndroidManifest.xml`, regex de secretos, heurística de bytecode `classes.dex`) sin requerir emuladores pesados en el cliente, complementado por motores matemáticos propios (`modelo_financiero_fair.py`, `simulacion_escenarios.py` con 10,000 iteraciones Beta-PERT, `calculadora_rosi.py`, `analitica_avanzada.py`).
- **Inteligencia Artificial y Protocolo MCP:** Motor RAG híbrido (`Okapi BM25` + `QdrantVectorStore 384D` + `Fusión RRF k=60` + `Reranking MMR`) con evaluación continua (`Recall@5 = 1.00`, `MRR = 0.8333`) y servidor `MCP` nativo (`JSON-RPC 2.0` sobre `stdio`).
- **Infraestructura como Código (IaC) y DevSecOps:** Despliegue automatizado con **Terraform/OpenTofu** hacia **Azure Container Apps** (`eastus`), **Azure Container Registry (ACR)**, **Log Analytics Workspace** y **11 workflows de GitHub Actions** (CI, SonarCloud, Semgrep, Snyk, Chaos Testing, ETL Cron, Terraform, Infracost, Deploy, Release, Documentation).

### 4.2 Factibilidad Económica

Para determinar la viabilidad económica se analizaron los costos de desarrollo (4 meses) y los costos de infraestructura cloud proyectados mediante **Infracost** (`infracost.yml`, `infra/terraform/infracost-usage.yml` y `infra/terraform/cost-report.json`), aplicando un tipo de cambio referencial de **`1 USD = S/. 3.75 PEN`**.

#### 4.2.1 Costos Generales (Materiales y Equipos durante los 4 meses)

| Ítem | Descripción | Cantidad | Costo Unitario (S/.) | Subtotal (S/.) |
|---|---|---|---|---|
| 1 | Uso/depreciación de equipos de cómputo (3 laptops) | 3 equipos x 4 meses | S/. 150.00 / mes | S/. 1,800.00 |
| 2 | Útiles de oficina, impresiones y anillados de informes | Global (4 meses) | S/. 120.00 | S/. 120.00 |
| 3 | Accesorios periféricos y almacenamiento externo (USB/SSD) | 3 unidades | S/. 80.00 | S/. 240.00 |
| **Total Costos Generales** | | | | **S/. 2,160.00** |

#### 4.2.2 Costos Operativos durante el Desarrollo (4 meses)

| Ítem | Descripción | Consumo Mensual (S/.) | Meses | Subtotal (S/.) |
|---|---|---|---|---|
| 1 | Servicio de energía eléctrica (equipos de desarrollo) | S/. 90.00 | 4 | S/. 360.00 |
| 2 | Servicio de Internet fibra óptica de alta velocidad | S/. 110.00 | 4 | S/. 440.00 |
| 3 | Espacio de trabajo / servicios básicos compartidos | S/. 100.00 | 4 | S/. 400.00 |
| **Total Costos Operativos** | | | | **S/. 1,200.00** |

#### 4.2.3 Costos del Ambiente Cloud (Análisis FinOps con Infracost + Terraform)

El proyecto cuenta con aprovisionamiento IaC multi-ambiente (`dev`, `staging`, `prod`) auditado por **Infracost**. A continuación se presenta el desglose exacto extraído de `infra/terraform/cost-report.json` e `infracost-usage.yml`:

```mermaid
flowchart LR
    subgraph FINOPS["Portafolio Cloud Infracost AnzenCore - Total 3 Ambientes: $79.73 USD/mes"]
        DEV["Ambiente DEV\n$5.25 USD/mes\n(S/. 19.69 PEN)"]
        STG["Ambiente STAGING\n$14.63 USD/mes\n(S/. 54.86 PEN)"]
        PROD["Ambiente PROD\n$59.85 USD/mes\n(S/. 224.44 PEN)"]
    end

    PROD --> AZ["Azure Cloud: $34.85 USD/mes\n(Container Apps + ACR + Logs + Blob)"]
    PROD --> SB["Supabase Pro DWH: $25.00 USD/mes\n(PostgreSQL 8 GB + Backups + RLS)"]
```

##### A. Resumen Multi-Ambiente (`infracost.yml`)

| Ambiente IaC | Ruta Terraform / OpenTofu | Costo Azure (USD/mes) | Costo Supabase DWH (USD/mes) | Total Mensual (USD) | Total Mensual (PEN `S/.`) | Total Anual (PEN `S/.`) |
|---|---|---:|---:|---:|---:|---:|
| **Desarrollo (`dev`)** | `infra/terraform/environments/dev` | $5.25 | $0.00 | **$5.25** | **S/. 19.69** | S/. 236.28 |
| **Pre-Producción (`staging`)** | `infra/terraform/environments/staging` | $14.63 | $0.00 | **$14.63** | **S/. 54.86** | S/. 658.32 |
| **Producción (`prod`)** | `infra/terraform/environments/prod` | $34.85 | $25.00 | **$59.85** | **S/. 224.44** | **S/. 2,693.28** |
| **Portafolio Completo** | **3 Ambientes** | **$54.73** | **$25.00** | **$79.73** | **S/. 298.99** | **S/. 3,587.85** |

##### B. Desglose Detallado de Recursos en Producción (`anzencore-azure-prod`)

| Recurso Terraform (`address`) | Servicio Cloud | SKU / Configuración | Consumo Mensual (`infracost-usage.yml`) | Mensual (USD) | Mensual (PEN) | Anual (PEN) |
|---|---|---|---|---:|---:|---:|
| `module.anzencore.azurerm_container_app.dashboard` | Azure Container Apps (Dashboard Streamlit BI) | Consumption (0.5 vCPU, 1.0 GiB RAM, min=1, max=2) | 518,400 vCPU-s \| 1,036,800 GiB-s \| 250k reqs | $12.40 | S/. 46.50 | S/. 558.00 |
| `module.anzencore.azurerm_container_app.api` | Azure Container Apps (API Backend FastAPI) | Consumption (0.5 vCPU, 1.0 GiB RAM, min=1, max=2) | 432,000 vCPU-s \| 864,000 GiB-s \| 500k reqs | $10.80 | S/. 40.50 | S/. 486.00 |
| `module.anzencore.azurerm_container_registry.main` | Azure Container Registry (ACR) | Basic Tier (10 GB incluidos) | 730 h (1 registro + 5 GB imágenes Docker) | $5.00 | S/. 18.75 | S/. 225.00 |
| `module.anzencore.azurerm_log_analytics_workspace.main` | Azure Monitor Log Analytics | PerGB2018 (Retención 30 días) | 7 GB ingestados (2 GB facturables sobre 5 GB free) | $5.52 | S/. 20.70 | S/. 248.40 |
| `module.anzencore.azurerm_storage_account.docs` | Azure Blob Storage (Portal MkDocs) | Standard LRS (Static Website) | 10 GB Hot LRS + 55,000 ops | $1.13 | S/. 4.24 | S/. 50.88 |
| `module.anzencore.azurerm_container_app_environment.main` | Container Apps Environment | Consumption Plan Managed | Incluido sin costo fijo | $0.00 | S/. 0.00 | S/. 0.00 |
| `module.anzencore.azurerm_resource_group.main` | Azure Resource Group (`rg-anzencore-prod`) | Gobernanza + Tags FinOps | 1 Resource Group | $0.00 | S/. 0.00 | S/. 0.00 |
| `external.supabase_postgresql.dwh` | Supabase PostgreSQL DWH (Star Schema) | Pro Plan (8 GB DB, Backups, RLS) | 730 h (Alta disponibilidad) | $25.00 | S/. 93.75 | S/. 1,125.00 |
| **TOTAL PRODUCCIÓN (`prod`)** | **8 Recursos Aprovisionados** | **Serverless + Star Schema** | **SLA 99.9%** | **$59.85** | **S/. 224.44** | **S/. 2,693.28** |

##### C. Comparativa FinOps vs. Arquitecturas Tradicionales

| Alternativa de Infraestructura | Costo Mensual (USD) | Costo Mensual (PEN) | Costo Anual (PEN) | Ahorro Obtenido con AnzenCore |
|---|---:|---:|---:|---|
| **1. AnzenCore Serverless (Container Apps + Supabase)** | **$59.85** | **S/. 224.44** | **S/. 2,693.28** | **Línea Base Óptima** |
| **2. Cluster Kubernetes (Azure AKS 2x B2s + LB + DB)** | $168.40 | S/. 631.50 | S/. 7,578.00 | **64.5% de ahorro (S/. 4,884.72/año)** |
| **3. Máquinas Virtuales IaaS (2x D2s_v5 + AppGW + PG)** | $245.00 | S/. 918.75 | S/. 11,025.00 | **75.6% de ahorro (S/. 8,331.72/año)** |

> **Costo de Ambiente durante Desarrollo (4 meses):** En etapa de desarrollo (`dev` + pruebas en `staging`), el consumo cloud asciende a `4 meses × ($5.25 + $14.63) × 3.75` = **S/. 298.20 PEN** (o **S/. 78.75 PEN** usando únicamente `dev`). Se considera **S/. 298.20 PEN** para cubrir ambos entornos previos a producción.

#### 4.2.4 Costos de Personal (Solo Desarrollo — 4 meses)
El equipo está conformado por 3 ingenieros/desarrolladores con dedicación parcial de **20 horas semanales** (80 horas/mes por integrante, total 320 horas/integrante en 4 meses), en horario flexible de lunes a viernes (18:00–22:00 h):

| Rol en el Proyecto | Integrante | Horas Totales (4 meses) | Tarifa/Hora (S/.) | Costo Total (S/.) |
|---|---|---|---|---|
| **Arquitecto Cloud / DevSecOps & Backend API** | Perez Peralta, Fabrizio Salvador Elias | 320 h | S/. 25.00 | S/. 8,000.00 |
| **Ingeniero de Datos (DWH/ETL) & Motor BI/FAIR** | Cortez Mamani, Julio Samuel | 320 h | S/. 25.00 | S/. 8,000.00 |
| **Especialista SAST Móvil, RAG/MCP & Frontend MVC** | Arocutipa Arocutipa, Gian Franco | 320 h | S/. 25.00 | S/. 8,000.00 |
| **Total Costos de Personal** | **3 Integrantes (960 horas)** | **960 h** | — | **S/. 24,000.00** |

#### 4.2.5 Costos Totales del Desarrollo del Sistema

| Rubro de Costo | Monto (S/.) | Porcentaje (%) |
|---|---|---:|
| 1. Costos Generales | S/. 2,160.00 | 7.81% |
| 2. Costos Operativos durante el Desarrollo | S/. 1,200.00 | 4.34% |
| 3. Costos del Ambiente Cloud (`dev` + `staging` x 4 meses) | S/. 298.20 | 1.08% |
| 4. Costos de Personal (Desarrollo) | S/. 24,000.00 | 86.77% |
| **INVERSIÓN TOTAL DEL PROYECTO (CAPEX Desarrollo)** | **S/. 27,658.20** | **100.00%** |

- **Costo Operativo Anual en Producción (OPEX Cloud):** **S/. 2,693.28 PEN/año** (`$59.85 USD/mes` según Infracost `prod`).
- **Forma de Pago / Financiamiento:** Inversión académica/interna financiada al 100% con recursos propios del equipo de proyecto; para adopción empresarial, esquema SaaS o licenciamiento corporativo con pago por hitos entregables.

---

### 4.3 Factibilidad Operativa
El sistema es **operativamente factible** porque automatiza procesos que hoy requieren múltiples herramientas desconectadas:
- **Curva de aprendizaje mínima:** Interfaz web intuitiva en Streamlit con temas Dark/Light, observatorio público sin fricción, asistente conversacional RAG en español y exportación de reportes PDF en un clic.
- **Mantenimiento automatizado:** El pipeline ETL diario (`02:00 UTC`), las pruebas CI/CD (`pytest`, `behave`, `mutmut`, `Semgrep`, `Snyk`) y los despliegues por Terraform reducen la carga operativa del equipo TI.
- **Lista de Interesados (Stakeholders):**
  1. Gerencia General y Directorio (Comité de Riesgos).
  2. CISO / Oficial de Seguridad de la Información.
  3. Analistas DevSecOps y Desarrolladores Android.
  4. Auditores Internos y Reguladores (SBS).
  5. Docente Supervisor (Mag. Ing. Patrick Cuadros Quiroga) y Equipo de Desarrollo (UPT).

### 4.4 Factibilidad Legal
**AnzenCore** no presenta conflictos legales; por el contrario, facilita el cumplimiento normativo peruano e internacional:
- **Resolución SBS N° 504-2021:** Valida automáticamente controles críticos de ciberseguridad para entidades financieras y Fintech (`FINTECH-01` a `FINTECH-05`).
- **Ley N° 29733 (Ley de Protección de Datos Personales - Perú):** Protege credenciales mediante `PBKDF2-HMAC-SHA256`, aplica RLS en base de datos y audita fugas de datos en almacenamiento local móvil (`CWE-312`).
- **Propiedad Intelectual y Licenciamiento:** Utiliza exclusivamente bibliotecas open-source permisivas (MIT, Apache 2.0, BSD) y analiza binarios `.apk` bajo autorización expresa del propietario de la aplicación (auditoría defensiva / DevSecOps).

### 4.5 Factibilidad Social
El impacto social es altamente positivo y se alinea explícitamente con la **Agenda 2030 de las Naciones Unidas** mediante la tabla `map_categoria_ods`:
- **ODS 9 (Industria, Innovación e Infraestructura):** Promueve infraestructura digital resiliente y segura.
- **ODS 16 (Paz, Justicia e Instituciones Sólidas):** Reduce el fraude digital y protege la privacidad ciudadana.
- **ODS 8 (Trabajo Decente y Crecimiento Económico — Meta 8.10):** Fortalece la confianza en la banca móvil e inclusión financiera en el Perú (adaptable también a **ODS 3 Salud** y **ODS 4 Educación**).

### 4.6 Factibilidad Ambiental
Al adoptar una arquitectura **Cloud-Native Serverless (Azure Container Apps)** en lugar de servidores físicos locales o máquinas virtuales encendidas 24/7 con baja utilización:
- Se optimiza el consumo energético mediante escalado automático bajo demanda y reducción de huella de carbono en centros de datos de Microsoft Azure (compromiso *Carbon Negative*).
- Se elimina el consumo de papel al digitalizar al 100% los informes de auditoría, actas de pase a producción y reportes ejecutivos PDF.

---

## 5. Análisis Financiero

### 5.1 Justificación de la Inversión

#### 5.1.1 Beneficios del Proyecto

**Beneficios Tangibles:**
1. **Evitación de Pérdidas por Brechas y Multas Regulatorias ($\Delta\text{ALE}$):** Según la simulación de Monte Carlo del propio motor (`simulacion_escenarios.py` y `calculadora_rosi.py`), mitigar preventivamente las 5 reglas críticas Fintech (`FINTECH-01` a `FINTECH-05`) evita una pérdida anual esperada de **S/. 712,102.50 PEN** (incluyendo multas SBS de hasta 100 UIT = S/. 535,000 PEN) con una inversión de parcheo de apenas **S/. 8,360.00 PEN** (ROSI de **8,418.0%**).
2. **Ahorro en Horas de Auditoría Manual:** Reduce en **70%** el tiempo de inspección manual de APKs y redacción de informes ejecutivos (ahorro estimado de 40 horas/mes a S/. 95.00/hora = **S/. 3,800.00 PEN/mes** = **S/. 45,600.00 PEN/año**).
3. **Ahorro en Infraestructura Cloud (FinOps):** Ahorro de **S/. 4,884.72 PEN/año** frente a Azure AKS y **S/. 8,331.72 PEN/año** frente a VMs IaaS tradicionales.

**Beneficios Intangibles:**
- Traducción efectiva del riesgo técnico hacia el lenguaje financiero de la Alta Dirección.
- Mejora en la reputación institucional y retención de clientes (*reducción de churn*).
- Cumplimiento proactivo de auditorías SBS, PCI-DSS v4.0 y OWASP MASVS v2.0.
- Toma de decisiones basada en evidencia probabilística (P10/P50/P90) y no en percepción subjetiva.

#### 5.1.2 Flujo de Caja Proyectado (Horizonte 3 Años — Escenario Conservador de Adopción)

Considerando únicamente los **ahorros operativos directos** (automatización de auditoría: S/. 45,600/año + ahorro cloud vs AKS: S/. 4,884.72/año + fracción conservadora del riesgo evitado atribuible a detección temprana: S/. 35,000/año = **Beneficio Bruto Anual de S/. 85,484.72 PEN**) frente a la **Inversión Inicial ($I_0 = \text{S/. } 27,658.20$)** y el **OPEX Cloud anual ($\text{S/. } 2,693.28$)**, con un **Costo de Oportunidad de Capital (COK) = 12% anual**:

| Concepto | Año 0 | Año 1 | Año 2 | Año 3 |
|---|---:|---:|---:|---:|
| Inversión Inicial (CAPEX Desarrollo) | -S/. 27,658.20 | S/. 0.00 | S/. 0.00 | S/. 0.00 |
| Beneficios Tangibles Anuales (Ahorros + Riesgo Evitado Conservador) | S/. 0.00 | S/. 85,484.72 | S/. 85,484.72 | S/. 85,484.72 |
| Costo Operativo Cloud Anual (OPEX Infracost `prod`) | S/. 0.00 | -S/. 2,693.28 | -S/. 2,693.28 | -S/. 2,693.28 |
| Mantenimiento y Evolución Anual (15% CAPEX) | S/. 0.00 | -S/. 4,148.73 | -S/. 4,148.73 | -S/. 4,148.73 |
| **Flujo de Caja Neto (PEN)** | **-S/. 27,658.20** | **S/. 78,642.71** | **S/. 78,642.71** | **S/. 78,642.71** |
| **Flujo Descontado (COK = 12%)** | **-S/. 27,658.20** | **S/. 70,216.71** | **S/. 62,693.49** | **S/. 55,976.33** |

### 5.2 Criterios de Inversión

#### 5.2.1 Relación Beneficio/Costo (B/C)
$$\text{VP(Beneficios)} = \frac{85,484.72}{1.12} + \frac{85,484.72}{1.12^2} + \frac{85,484.72}{1.12^3} = \text{S/. } 205,320.23\text{ PEN}$$
$$\text{VP(Costos Totales)} = 27,658.20 + \frac{6,842.01}{1.12} + \frac{6,842.01}{1.12^2} + \frac{6,842.01}{1.12^3} = \text{S/. } 44,091.56\text{ PEN}$$
$$\text{B/C} = \frac{205,320.23}{44,091.56} = \mathbf{4.66}$$
Como **$\text{B/C} = 4.66 > 1$**, el proyecto es **altamente rentable y se acepta**.

#### 5.2.2 Valor Actual Neto (VAN)
$$\text{VAN} = -27,658.20 + 70,216.71 + 62,693.49 + 55,976.33 = \mathbf{\text{S/. } 161,228.33\text{ PEN}}$$
Como **$\text{VAN} > 0$**, el proyecto genera valor económico neto positivo y **se acepta**.

#### 5.2.3 Tasa Interna de Retorno (TIR)
Resolviendo $\sum_{t=0}^{3} \frac{FC_t}{(1+\text{TIR})^t} = 0$ para el flujo $[-27,658.20;\; 78,642.71;\; 78,642.71;\; 78,642.71]$:
$$\text{TIR} \approx \mathbf{279.6\%\text{ anual}}$$
Como **$\text{TIR} (279.6\%) \gg \text{COK} (12\%)$**, la rentabilidad del capital invertido supera ampliamente el costo de oportunidad, confirmando la viabilidad financiera. Además, el **Periodo de Recuperación (Payback)** es de aproximadamente **4.2 meses**.

---

## 6. Conclusiones

1. **Viabilidad Técnica Comprobada:** La arquitectura de **AnzenCore** basada en Python 3.12, Streamlit MVC, FastAPI, Supabase PostgreSQL, Azure ADLS Gen2 y Qdrant 384D está completamente implementada, probada y automatizada mediante 11 pipelines DevSecOps y Terraform/OpenTofu.
2. **Eficiencia Económica Validada por Infracost:** El análisis FinOps con **Infracost** demuestra que operar **AnzenCore** en producción sobre **Azure Container Apps + Supabase Pro** cuesta apenas **$59.85 USD/mes (S/. 224.44 PEN/mes)**, logrando ahorros de **64.5%** frente a AKS y **75.6%** frente a VMs IaaS.
3. **Retorno Financiero Excepcional:** Con una inversión de desarrollo de **S/. 27,658.20 PEN**, el proyecto alcanza un **VAN de S/. 161,228.33 PEN**, una **TIR de 279.6%** y una relación **B/C de 4.66** a 3 años, además de demostrar un **ROSI de 8,418%** en la remediación preventiva de vulnerabilidades móviles Fintech.
4. **Cumplimiento Integral:** El proyecto es **técnica, económica, operativa, legal, social y ambientalmente viable**, posicionándose como una solución estratégica para la ciberseguridad y la Inteligencia de Negocios en el sector financiero peruano.
